//! Newcamd server side: one TCP listener that speaks NCam's server protocol.
//!
//! Ported from `module-newcamd.c`:
//! * `newcamd_server_init()`   - send the 14 byte seed (with optional multics)
//! * `network_message_send()`  - frame, encrypt, send
//! * `network_message_receive()` - receive, decrypt, split
//! * `newcamd_server()`        - command dispatch
//! * `newcamd_process_ecm()` / `newcamd_process_emm()` / `newcamd_reply_ka()`
//!
//! Only `std` is used, so the daemon stays dependency free.

use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ncam_des::login_key;
use ncam_protocol::{login_password, CardData, CommType, Msg, NcdProto, Session};

use crate::config::{Account, Config};
use crate::constcw::{ConstCw, EcmRequest};

// Command bytes from `globals.h` / `module-newcamd.h`.
const CMD_CARD_DATA_REQ: u8 = Msg::CardDataReq as u8;
const CMD_KEEPALIVE: u8 = Msg::Keepalive as u8;
/// `MSG_SERVER_2_CLIENT_GET_VERSION = 0xD6`
const CMD_GET_VERSION: u8 = 0xD6;

/// Shared state between the listener threads.
pub struct Shared {
    pub cfg: Config,
    pub constcw: ConstCw,
}

impl Shared {
    /// `get_account()` - NCam matches on the user name and then compares the
    /// md5-crypt hash it computed from the stored password with the one the
    /// client sent.
    pub fn find_account(&self, user: &str) -> Option<&Account> {
        self.cfg.accounts.iter().find(|a| a.user == user)
    }
}

/// `newcamd_auth_client()` - seed derivation.  When the client connects we
/// send 14 random bytes; the session key is `login_key(seed, ncd_key)`.
fn send_seed(stream: &mut TcpStream) -> std::io::Result<[u8; 14]> {
    let seed = ncam_protocol::server_seed_14();
    stream.write_all(&seed)?;
    stream.flush()?;
    Ok(seed)
}

fn read_login_payload(session: &mut Session, stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut buf = [0u8; ncam_des::CWS_NETMSGSIZE];
    // The C code reads the login message with the *seed* key, then re-keys.
    match session.recv(stream, &mut buf, CommType::Server) {
        Ok(frame) => Ok(frame.to_vec()),
        Err(e) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())),
    }
}

/// Split `user\0password\0` as sent in MSG_CLIENT_2_SERVER_LOGIN.
fn split_login(payload: &[u8]) -> Option<(String, String)> {
    let mut parts = payload.split(|&b| b == 0);
    let user = String::from_utf8_lossy(parts.next()?).into_owned();
    let pwd = String::from_utf8_lossy(parts.next()?).into_owned();
    Some((user, pwd))
}

/// One accepted connection.
pub fn handle_client(
    mut stream: TcpStream,
    shared: Arc<Mutex<Shared>>,
    port: u16,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    // Newcamd TCP has no framing beyond the length prefix; disable Nagle like
    // NCam does for its camd sockets.
    let _ = stream.set_nodelay(true);

    let cfg = {
        let guard = shared.lock().expect("config lock");
        guard.cfg.clone()
    };
    let ncd_key = cfg
        .newcamd
        .iter()
        .find(|p| p.port == port)
        .map(|p| p.key)
        .unwrap_or([0u8; 14]);

    let seed = send_seed(&mut stream)?;

    let mut session = Session::new(NcdProto::Ncd525);
    session.proto = NcdProto::Auto; // NCam detects 524/525 from the frame
    let mut key = [0u8; 16];
    login_key(&seed, &ncd_key, ncd_key.len(), &mut key);
    session.key = Some(key);

    let payload = match read_login_payload(&mut session, &mut stream) {
        Ok(p) => p,
        Err(_) => return Ok(()), // client vanished, nothing to log
    };
    if payload.len() < 5 || payload[2] != Msg::Client2ServerLogin as u8 {
        return Ok(());
    }

    let (user, password) = match split_login(&payload[3..]) {
        Some(v) => v,
        None => return reject(&mut session, &mut stream),
    };

    let account = {
        let guard = shared.lock().expect("config lock");
        guard.find_account(&user).cloned()
    };

    let account = match account {
        Some(a) => a,
        None => return reject(&mut session, &mut stream),
    };

    // `$1$abcdefgh$` is hard coded in `connect_newcamd_server()`, and the
    // server compares against the same hash of the stored password.
    let expected = login_password(&account.password);
    if password != expected {
        return reject(&mut session, &mut stream);
    }

    // ACK with the seed key, then switch to the password-derived key.
    session.send_cmd(&mut stream, Msg::Client2ServerLoginAck, CommType::Server)?;
    let mut key2 = [0u8; 16];
    login_key(&seed, expected.as_bytes(), expected.len(), &mut key2);
    session.key = Some(key2);

    serve_loop(&mut stream, &mut session, &shared, &account)
}

fn reject(session: &mut Session, stream: &mut TcpStream) -> std::io::Result<()> {
    session.send_cmd(stream, Msg::Client2ServerLoginNak, CommType::Server)?;
    Ok(())
}

fn serve_loop(
    stream: &mut TcpStream,
    session: &mut Session,
    shared: &Arc<Mutex<Shared>>,
    account: &Account,
) -> std::io::Result<()> {
    let mut buf = [0u8; ncam_des::CWS_NETMSGSIZE];
    loop {
        let frame = match session.recv(stream, &mut buf, CommType::Server) {
            Ok(f) => f.to_vec(),
            Err(ncam_protocol::FrameError::Closed) => return Ok(()),
            Err(e) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    e.to_string(),
                ))
            }
        };
        if frame.len() < 3 {
            continue;
        }
        // `buffer[2]` is the command, as in `newcamd_server()`.  Match
        // patterns cannot use `as`, so the command byte is compared with the
        // numeric constants of `Msg`.
        let cmd = frame[2];
        match cmd {
            CMD_CARD_DATA_REQ => {
                let mut payload = card_data_payload(account);
                session.send(stream, &mut payload, CommType::Server, 0, None)?;
            }
            CMD_KEEPALIVE => {
                session.send_cmd(stream, Msg::Keepalive, CommType::Server)?;
            }
            0x80 | 0x81 => {
                // ECM: answer from constcw, otherwise "not found".
                let (sid, cw) = lookup_cw(shared, &frame, &session.header);
                match cw {
                    Some(cw) => {
                        let mut payload = ecm_cw_payload(&cw);
                        session.send(stream, &mut payload, CommType::Server, sid, None)?;
                    }
                    None => {
                        let mut payload = ecm_not_found_payload(&frame);
                        session.send(stream, &mut payload, CommType::Server, sid, None)?;
                    }
                }
            }
            cmd if (0x82..=0x91).contains(&cmd) => {
                // `newcamd_process_emm()`: EMMs are accepted and dropped (the
                // C code tails an emm log file when logging is enabled).
                let mut payload = [frame[2], 0x10, 0x00];
                session.send(stream, &mut payload, CommType::Server, 0, None)?;
            }
            CMD_GET_VERSION => {
                let mut payload = version_payload();
                session.send(stream, &mut payload, CommType::Server, 0, None)?;
            }
            _ => {}
        }
    }
}

/// `MSG_CARD_DATA` answer built from the account idents, following NCam's
/// wire layout (`CardData::parse` is the reference).
fn card_data_payload(account: &Account) -> Vec<u8> {
    let mut payload = vec![Msg::CardData as u8, 0, 0, 1];
    // caid: NCam picks the first ident for the card report.
    let caid = account.ident.first().map(|i| i.0).unwrap_or(0);
    payload.push((caid >> 8) as u8);
    payload.push(caid as u8);
    payload.push(0);
    payload.push(0);
    // 6 byte hexserial.  `module-newcamd.c` sends six zero bytes when there is
    // no physical card behind the filter (`memset(&mbuf[8], 0, 6)`), which is
    // exactly the Rust daemon's case.
    payload.extend_from_slice(&[0x00u8; 6][..]);
    payload.push(account.ident.len().min(255) as u8);
    for (caid, provid) in &account.ident {
        let _ = caid;
        payload.push(((provid >> 16) & 0xFF) as u8);
        payload.push(((provid >> 8) & 0xFF) as u8);
        payload.push((provid & 0xFF) as u8);
        payload.extend_from_slice(&[0, 0, 0, 0]);
        // shared address: 4 bytes per provider
        payload.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    }
    payload
}

/// `newcamd_process_ecm()` - the ECM request carries `caid` and the returned
/// DCW frame is `[ecm[0], 0x10, 0x10, 16 x CW]`.
fn ecm_cw_payload(cw: &[u8; 16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(19);
    payload.push(0x80);
    payload.push(0x10);
    payload.push(0x10);
    payload.extend_from_slice(cw);
    payload
}

/// 3 byte "ECM not found" answer: `[ecm[0], 0x00, 0x00]`.
fn ecm_not_found_payload(frame: &[u8]) -> Vec<u8> {
    vec![frame[2], 0x00, 0x00]
}

/// `newcamd_send_version()` - `[0xD6, 0, 4, '1', '.', '6', '7']`.
fn version_payload() -> Vec<u8> {
    const EXT_VERSION_STR: &[u8] = b"1.67";
    let mut payload = vec![CMD_GET_VERSION, 0x00, EXT_VERSION_STR.len() as u8];
    payload.extend_from_slice(EXT_VERSION_STR);
    payload
}

/// Look up the DCW for an ECM frame.
///
/// `newcamd_process_ecm()` takes the request fields from the *frame header*
/// (`cl->ncd_header`), which `Session::recv` keeps, not from the ECM body:
/// * `srvid = header[4] << 8 | header[5]`
/// * `caid  = header[6] << 8 | header[7]`
/// * `prid  = header[8] << 16 | header[9] << 8 | header[10]`
///
/// `ecmlen = SCT_LEN(&buf[2])` is the length of the ECM body that starts at
/// `frame[5]` (after sid(2) + cmd(1) + length(2)).
fn lookup_cw(
    shared: &Arc<Mutex<Shared>>,
    frame: &[u8],
    header: &[u8; 12],
) -> (u16, Option<[u8; 16]>) {
    let sid = ((frame[0] as u16) << 8) | frame[1] as u16;
    if frame.len() < 5 {
        return (sid, None);
    }
    // `SCT_LEN(buf+2)` reads the two length bytes that follow the command.
    let ecmlen = ((((frame[3] & 0x0F) as usize) << 8) | frame[4] as usize) + 3;
    if ecmlen < 4 || ecmlen + 2 > frame.len() {
        return (sid, None);
    }

    let req = EcmRequest {
        caid: ((header[6] as u16) << 8) | header[7] as u16,
        prid: ((header[8] as u32) << 16) | ((header[9] as u32) << 8) | header[10] as u32,
        srvid: ((header[4] as u16) << 8) | header[5] as u16,
        pmtpid: 0,
        vpid: 0,
        pid: 0,
    };

    let guard = shared.lock().expect("config lock");
    if let Some(cw) = guard.constcw.lookup(&req) {
        return (sid, Some(*cw));
    }
    // NCam falls back to the port's filter table when the header has no caid;
    // the Rust daemon keeps that behaviour by retrying with caid 0.
    if req.caid != 0 {
        let wildcard = EcmRequest { caid: 0, ..req };
        return (sid, guard.constcw.lookup(&wildcard).copied());
    }
    (sid, None)
}

/// Bind and serve forever, one thread per client (like NCam's `s_handler`).
pub fn serve(shared: Arc<Mutex<Shared>>, port: u16) -> std::io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    println!("newcamd: listening on 0.0.0.0:{port}");
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("newcamd: accept failed: {e}");
                continue;
            }
        };
        let shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            if let Err(e) = handle_client(stream, shared, port) {
                eprintln!("newcamd: client error: {e}");
            }
        });
    }
    Ok(())
}

/// Also expose the card payload helper for tests.
pub fn card_data_for_test(account: &Account) -> (CardData, Vec<u8>) {
    let payload = card_data_payload(account);
    let parsed = CardData::parse(&payload).expect("generated card data parses");
    (parsed, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn card_data_layout_matches_ncam() {
        let account = Account {
            user: "usuario".into(),
            password: "secreto".into(),
            ident: vec![(0x0B02, 0x000001), (0x0B02, 0x000002)],
            ..Default::default()
        };
        let (card, payload) = card_data_for_test(&account);
        assert_eq!(payload[0], Msg::CardData as u8);
        assert_eq!(card.caid, 0x0B02);
        assert_eq!(card.providers, vec![1, 2]);
    }

    #[test]
    fn tcp_handshake_end_to_end() {
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("ephemeral port");
        let port = listener.local_addr().unwrap().port();

        let cfg = Config {
            accounts: vec![Account {
                user: "usuario".into(),
                password: "secreto".into(),
                ident: vec![(0x0B02, 0x000001)],
                ..Default::default()
            }],
            newcamd: vec![crate::config::NewcamdPort {
                port,
                key: [
                    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                    0x0E,
                ],
                key_is_set: true,
            }],
            ..Default::default()
        };
        let shared = Arc::new(Mutex::new(Shared {
            cfg,
            constcw: ConstCw::default(),
        }));

        let server = {
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("one client");
                let _ = handle_client(stream, shared, port);
            })
        };

        // Sleep-free handshake: connect, then run the module client.
        let mut sock = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let mut seed = [0u8; 14];
        sock.read_exact(&mut seed).expect("server seed");
        assert!(!ncam_protocol::is_multics_seed(&seed));

        // `client_login()` takes the seed it already saw and does not read it
        // again, exactly like `connect_newcamd_server()` after `keymod`.
        let card_key = [
            0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        ];
        // A socket is a single object for both directions but `client_login()`
        // wants two independent `&mut`s: duplicate the handle (same TCP
        // connection, as the C code uses one fd for read and write).
        let mut reader = sock.try_clone().expect("dup socket handle");
        let (_key, payload) = ncam_protocol::client_login(
            &mut reader,
            &mut sock,
            &seed,
            "usuario",
            "secreto",
            &card_key,
            0x8181,
            NcdProto::Ncd525,
        )
        .expect("login succeeds and card data arrives");

        let card = CardData::parse(&payload).expect("card data parses");
        assert_eq!(card.caid, 0x0B02);
        let _ = server.join();
    }

    #[test]
    fn ecm_payloads_follow_the_c_layout() {
        let cw = [0xAAu8; 16];
        let found = ecm_cw_payload(&cw);
        assert_eq!(found.len(), 19);
        assert_eq!(&found[..3], &[0x80, 0x10, 0x10]);
        assert_eq!(&found[3..], &cw);

        let missing = ecm_not_found_payload(&[0, 0, 0x81, 0, 0]);
        assert_eq!(missing, vec![0x81, 0x00, 0x00]);
    }
}
