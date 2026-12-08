//! Newcamd protocol engine - a Rust port of NCam's `module-newcamd.c`.
//!
//! The crate implements the parts of the module that are pure protocol logic:
//!
//! * frame layout of Newcamd 5.24 / 5.25 (`network_message_send` /
//!   `network_message_receive`),
//! * login handshake (client and server side), including the DES key schedule,
//! * service-id table plumbing helpers shared with NCam (`ndc_id`, the
//!   service-id name lookup, ...).
//!
//! Transport (sockets) is intentionally left to the caller so the same engine
//! can run over `std::net`, `tokio`, or an embedded TCP stack.  [`Framer`] only
//! needs a `Read + Write` pair, [`Framer::session`] keeps the crypto state.
//!
//! Everything is checked against the original C implementation: the tests
//! under `tests/` replay a full login against reference vectors.

#![forbid(unsafe_code)]

use std::io::{Read, Write};

pub use ncam_des as des;

/// Maximum Newcamd frame body (`CWS_NETMSGSIZE` in the C code).
pub const CWS_NETMSGSIZE: usize = 1024;

/// First command number of the Newcamd command space.
pub const CWS_FIRSTCMDNO: u8 = 0xE0;

/// Frame timeout used by the hardened C receive loop
/// (`NCD_FRAME_TIMEOUT_SEC`).
pub const NCD_FRAME_TIMEOUT_SEC: u64 = 10;

/// Message types (`net_msg_type_t` in `module-newcamd.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Msg {
    Client2ServerLogin = 0xE0,
    Client2ServerLoginAck = 0xE1,
    Client2ServerLoginNak = 0xE2,
    CardDataReq = 0xE3,
    CardData = 0xE4,
    Server2ClientName = 0xE5,
    Server2ClientNameAck = 0xE6,
    Server2ClientNameNak = 0xE7,
    Server2ClientLogin = 0xE8,
    Server2ClientLoginAck = 0xE9,
    Server2ClientLoginNak = 0xEA,
    Admin = 0xEB,
    AdminAck = 0xEC,
    AdminLogin = 0xED,
    AdminLoginAck = 0xEE,
    AdminLoginNak = 0xEF,
    AdminCommand = 0xF0,
    AdminCommandAck = 0xF1,
    AdminCommandNak = 0xF2,
    /// `MSG_KEEPALIVE = CWS_FIRSTCMDNO + 0x1D`
    Keepalive = 0xFD,
    Server2ClientOsd = 0xD1,
    Server2ClientAllCards = 0xD2,
    Server2ClientAddCard = 0xD3,
    Server2ClientRemoveCard = 0xD4,
    Server2ClientChangeKey = 0xD5,
    Server2ClientGetVersion = 0xD6,
    Server2ClientAddSid = 0xD7,
    Client2ServerCardDiscover = 0xD8,
}

impl Msg {
    pub fn from_u8(v: u8) -> Option<Msg> {
        use Msg::*;
        Some(match v {
            0xE0 => Client2ServerLogin,
            0xE1 => Client2ServerLoginAck,
            0xE2 => Client2ServerLoginNak,
            0xE3 => CardDataReq,
            0xE4 => CardData,
            0xE5 => Server2ClientName,
            0xE6 => Server2ClientNameAck,
            0xE7 => Server2ClientNameNak,
            0xE8 => Server2ClientLogin,
            0xE9 => Server2ClientLoginAck,
            0xEA => Server2ClientLoginNak,
            0xEB => Admin,
            0xEC => AdminAck,
            0xED => AdminLogin,
            0xEE => AdminLoginAck,
            0xEF => AdminLoginNak,
            0xF0 => AdminCommand,
            0xF1 => AdminCommandAck,
            0xF2 => AdminCommandNak,
            0xFD => Keepalive,
            0xD1 => Server2ClientOsd,
            0xD2 => Server2ClientAllCards,
            0xD3 => Server2ClientAddCard,
            0xD4 => Server2ClientRemoveCard,
            0xD5 => Server2ClientChangeKey,
            0xD6 => Server2ClientGetVersion,
            0xD7 => Server2ClientAddSid,
            0xD8 => Client2ServerCardDiscover,
            _ => return None,
        })
    }
}

/// Which side of the connection is sending (`comm_type_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommType {
    Client,
    Server,
}

/// Newcamd protocol flavour (`ncd_proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NcdProto {
    Auto,
    Ncd524,
    Ncd525,
}

/// `custom_data_t` - the 7 byte extended header used by mgcamd clients.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CustomData {
    pub sid: u16,
    pub caid: u16,
    pub provid: u32,
    pub x: u8,
}

/// Errors produced by the framing layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The peer closed the connection.
    Closed,
    /// A frame header declared an impossible length.
    InvalidLength { len: usize },
    /// `decrypt()` rejected the frame (wrong key or corrupted data).
    Decrypt,
    /// The peer answered with a NAK (`MSG_CLIENT_2_SERVER_LOGIN_NAK`).
    LoginRejected,
    /// A frame carried an unexpected command byte.
    UnexpectedCommand(u8),
    /// The output buffer is too small.
    BufferTooSmall { needed: usize },
    /// The underlying transport failed.
    Io(String),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Closed => write!(f, "connection closed"),
            FrameError::InvalidLength { len } => write!(f, "invalid frame length {len}"),
            FrameError::Decrypt => write!(f, "frame could not be decrypted (wrong DES key?)"),
            FrameError::LoginRejected => write!(f, "login rejected by the server"),
            FrameError::UnexpectedCommand(c) => write!(f, "unexpected command byte {c:#04x}"),
            FrameError::BufferTooSmall { needed } => write!(f, "buffer too small, need {needed}"),
            FrameError::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            FrameError::Closed
        } else {
            FrameError::Io(e.to_string())
        }
    }
}

pub type Result<T> = std::result::Result<T, FrameError>;

/// Per-connection DES/framing state, the Rust equivalent of the fields NCam
/// keeps inside `struct s_client` (`ncd_msgid`, `ncd_header`, `ncd_skey`,
/// `ncd_proto`).
pub struct Session {
    pub proto: NcdProto,
    pub msg_id: u16,
    /// Client id sent in the login frame (`ndc_id()` / mgcamd id).
    pub client_id: u16,
    /// Last received 8/12 byte header, used as the template for replies.
    pub header: [u8; 12],
    /// 16 byte session key (`ncd_skey`).
    pub key: Option<[u8; 16]>,
    pub seed: u32,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            proto: NcdProto::Ncd525,
            msg_id: 0,
            client_id: 0x8181,
            header: [0u8; 12],
            key: None,
            seed: ncam_des::random_seed(),
        }
    }
}

impl Session {
    pub fn new(proto: NcdProto) -> Self {
        Session {
            proto,
            ..Default::default()
        }
    }

    fn head_size(&self) -> usize {
        if self.proto == NcdProto::Ncd524 {
            8
        } else {
            12
        }
    }

    /// Compare the received message id against the expected one.  NCam only
    /// logs mismatches (`network_message_receive`), it never rejects them.
    pub fn message_id_matches(&self, received: u16) -> bool {
        self.msg_id == received
    }

    /// `network_message_send()` - encrypts `payload` and writes one frame.
    ///
    /// `payload` is the message body *without* the Newcamd header; command and
    /// two length bytes are supplied by the caller exactly like in the C code
    /// (the first three payload bytes are `cmd, len_hi, len_lo`).
    pub fn send<W: Write>(
        &mut self,
        w: &mut W,
        payload: &mut [u8],
        comm: CommType,
        sid: u16,
        custom: Option<&CustomData>,
    ) -> Result<usize> {
        let head_size = self.head_size();
        let len = payload.len();
        if len < 3 || len + head_size > CWS_NETMSGSIZE {
            return Err(FrameError::InvalidLength { len });
        }

        // body length lives in the low nibble of byte 1 and byte 2
        payload[1] = (payload[1] & 0xF0) | (((len - 3) >> 8) as u8 & 0x0F);
        payload[2] = ((len - 3) & 0xFF) as u8;

        let mut netbuf = [0u8; CWS_NETMSGSIZE];
        netbuf[head_size..head_size + len].copy_from_slice(payload);
        let mut frame_len = len + head_size;

        if comm == CommType::Client {
            self.msg_id = self.msg_id.wrapping_add(1);
        }
        netbuf[2] = (self.msg_id >> 8) as u8;
        netbuf[3] = (self.msg_id & 0xFF) as u8;

        if sid != 0 {
            // mgclient expects the server header of the request to be copied
            if self.proto == NcdProto::Ncd525 {
                netbuf[4..11].copy_from_slice(&self.header[4..11]);
            }
            let off = if self.proto == NcdProto::Ncd524 { 6 } else { 4 };
            netbuf[off] = (sid >> 8) as u8;
            netbuf[off + 1] = sid as u8;
        }

        if let Some(cd) = custom {
            netbuf[4] = (cd.sid >> 8) as u8;
            netbuf[5] = cd.sid as u8;
            netbuf[6] = (cd.caid >> 8) as u8;
            netbuf[7] = cd.caid as u8;
            netbuf[8] = ((cd.provid >> 16) & 0xFF) as u8;
            netbuf[9] = ((cd.provid >> 8) & 0xFF) as u8;
            netbuf[10] = (cd.provid & 0xFF) as u8;
        }

        netbuf[0] = ((frame_len - 2) >> 8) as u8;
        netbuf[1] = ((frame_len - 2) & 0xFF) as u8;

        if let Some(key) = &self.key {
            frame_len = ncam_des::encrypt(&mut netbuf, frame_len, Some(key), self.seed)
                .ok_or(FrameError::InvalidLength { len: frame_len })?;
        }

        netbuf[0] = ((frame_len - 2) >> 8) as u8;
        netbuf[1] = ((frame_len - 2) & 0xFF) as u8;

        w.write_all(&netbuf[..frame_len]).map_err(FrameError::from)?;
        Ok(frame_len)
    }

    /// `network_message_receive()` - reads, decrypts and splits one frame.
    ///
    /// Returns a slice of `out` holding the payload (starting at the command
    /// byte), matching `buffer[2..]` of the C implementation.
    /// The returned slice borrows `out`, **not** `self`: the explicit
    /// `'a` on both is what lets callers keep using the session afterwards
    /// (`self.recv_cmd()` right after `self.recv()` would otherwise conflict).
    pub fn recv<'a, R: Read>(
        &mut self,
        r: &mut R,
        out: &'a mut [u8],
        comm: CommType,
    ) -> Result<&'a [u8]> {
        let mut netbuf = [0u8; CWS_NETMSGSIZE];

        read_exact_or_closed(r, &mut netbuf[..2])?;
        let body_len = ((netbuf[0] as usize) << 8) | netbuf[1] as usize;
        if body_len == 0 || body_len > CWS_NETMSGSIZE - 2 {
            return Err(FrameError::InvalidLength { len: body_len });
        }
        read_exact_or_closed(r, &mut netbuf[2..2 + body_len])?;
        let mut len = body_len + 2;

        if self.key.is_some() {
            let plain = ncam_des::decrypt(&mut netbuf, len, self.key.as_ref())
                .ok_or(FrameError::Decrypt)?;
            len = plain;
        }

        if len < 11 {
            return Err(FrameError::InvalidLength { len });
        }

        if self.proto == NcdProto::Auto {
            self.proto = autodetect(&netbuf[..len])?;
        }

        let ncd_off = if self.proto == NcdProto::Ncd525 { 4 } else { 0 };
        let return_len = ((((netbuf[9 + ncd_off] & 0x0F) as usize) << 8)
            | netbuf[10 + ncd_off] as usize)
            + 3;
        if return_len > len - (8 + ncd_off) {
            return Err(FrameError::InvalidLength { len: return_len });
        }

        let msg_id = ((netbuf[2] as u16) << 8) | netbuf[3] as u16;
        self.msg_id = msg_id;

        let header_len = 8 + ncd_off;
        self.header[..header_len].copy_from_slice(&netbuf[..header_len]);

        if return_len + 2 > out.len() {
            return Err(FrameError::BufferTooSmall {
                needed: return_len + 2,
            });
        }
        // For server mode the C code exposes the sid in buffer[0..2]; keep the
        // same layout so callers can share code with the C module.
        match comm {
            CommType::Server => {
                let sid_off = if self.proto == NcdProto::Ncd525 { 4 } else { 6 };
                out[0] = netbuf[sid_off];
                out[1] = netbuf[sid_off + 1];
            }
            CommType::Client => {
                out[0] = netbuf[2];
                out[1] = netbuf[3];
            }
        }
        out[2..2 + return_len].copy_from_slice(&netbuf[header_len..header_len + return_len]);
        Ok(&out[..2 + return_len])
    }

    /// Send a command with no payload (`network_cmd_no_data_send`).
    pub fn send_cmd<W: Write>(&mut self, w: &mut W, cmd: Msg, comm: CommType) -> Result<usize> {
        let mut payload = [cmd as u8, 0, 0];
        self.send(w, &mut payload, comm, 0, None)
    }

    /// Receive a command with no payload (`network_cmd_no_data_receive`).
    pub fn recv_cmd<R: Read>(&mut self, r: &mut R, comm: CommType) -> Result<u8> {
        let mut buf = [0u8; CWS_NETMSGSIZE];
        let frame = self.recv(r, &mut buf, comm)?;
        if frame.len() != 5 {
            return Err(FrameError::InvalidLength { len: frame.len() });
        }
        Ok(frame[2])
    }
}

fn read_exact_or_closed<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        match r.read(&mut buf[off..]) {
            Ok(0) => return Err(FrameError::Closed),
            Ok(n) => off += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::from(e)),
        }
    }
    Ok(())
}

/// `ncd_proto == NCD_AUTO` detection from `network_message_receive()`.
fn autodetect(frame: &[u8]) -> Result<NcdProto> {
    if frame.len() < 15 {
        return Err(FrameError::InvalidLength { len: frame.len() });
    }
    let l5 = ((((frame[13] & 0x0F) as usize) << 8) | frame[14] as usize) + 3;
    let l4 = ((((frame[9] & 0x0F) as usize) << 8) | frame[10] as usize) + 3;
    if l5 + 12 <= frame.len() && ((frame[12] & 0xF0) == 0xE0 || (frame[12] & 0xF0) == 0x80) {
        Ok(NcdProto::Ncd525)
    } else if l4 + 8 <= frame.len() && ((frame[8] & 0xF0) == 0xE0 || (frame[9] & 0xF0) == 0x80) {
        Ok(NcdProto::Ncd524)
    } else {
        Err(FrameError::InvalidLength { len: frame.len() })
    }
}

/// `ndc_id()` - the client identifier advertised during login, selected with
/// the reader's `ncd_stealth` setting.
pub fn ndc_id(stealth: u8) -> u16 {
    match stealth {
        1 => 0x6D67, // mgcamd
        2 => 0x6D63, // "mpcs"
        3 => 0x6576, // evocamd
        4 => 0x0000, // generic
        5 => 0x8888, // OSCam
        _ => 0x8181, // NCam
    }
}

/// `newcamd_get_client_name()` - resolve a client id to a human readable name.
pub const CLIENT_IDS: &[(u16, &str)] = &[
    (0x0000, "generic"),
    (0x02C2, "Opticum"),
    (0x0665, "rq-sssp-client-CS"),
    (0x0666, "rqcamd"),
    (0x0667, "rq-echo-client"),
    (0x0669, "rq-sssp-client-CW"),
    (0x0769, "JlsRq"),
    (0x414C, "AlexCS"),
    (0x4333, "camd3"),
    (0x4343, "CCcam"),
    (0x434C, "Cardlink"),
    (0x4453, "DiabloCam-UW"),
    (0x4543, "eyetvCamd"),
    (0x4765, "Octagon"),
    (0x4C43, "LCE"),
    (0x4E58, "NextYE2k"),
    (0x5342, "SBCL"),
    (0x5456, "Tecview"),
    (0x5644, "vdr-sc"),
    (0x5743, "WiCard"),
    (0x6378, "cx"),
    (0x6502, "Tvheadend"),
    (0x6576, "evocamd"),
    (0x6762, "gbox2CS"),
    (0x6B61, "Kaffeine"),
    (0x6B63, "kpcs"),
    (0x6D63, "mpcs"),
    (0x6D67, "mgcamd"),
    (0x6E65, "NextYE2k"),
    (0x6E73, "NewCS"),
    (0x7264, "radegast"),
    (0x7363, "Scam"),
    (0x7763, "WinCSC"),
    (0x7878, "tsdecrypt"),
    (0x8181, "NCam"),
    (0x8888, "OSCam"),
    (0x9911, "ACamd"),
    (0x9922, "DVBplug"),
];

pub fn client_name(id: u16) -> &'static str {
    CLIENT_IDS
        .iter()
        .find(|(cid, _)| *cid == id)
        .map(|(_, name)| *name)
        .unwrap_or("unknown - please report")
}

/// One entry of the Newcamd SID deny list (`send_sid_list()` in the C code).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SidEntry {
    pub sid: u16,
    /// 0x01 marks the entry as "deny" in mgcamd.
    pub flag: u8,
}

impl SidEntry {
    pub fn deny(sid: u16) -> Self {
        SidEntry { sid, flag: 0x01 }
    }
}

/// Split a SID list into `MSG_SERVER_2_CLIENT_ADDSID` chunks of at most 50
/// entries, exactly like `send_sid_list()` does.
pub fn sid_list_chunks(entries: &[SidEntry]) -> Vec<Vec<u8>> {
    const MAX_SIDS_PER_MSG: usize = 50;
    entries
        .chunks(MAX_SIDS_PER_MSG)
        .map(|chunk| {
            let mut out = Vec::with_capacity(chunk.len() * 3);
            for e in chunk {
                out.push((e.sid >> 8) as u8);
                out.push(e.sid as u8);
                out.push(e.flag);
            }
            out
        })
        .collect()
}

/// Pseudo-random 14 byte seed for the login handshake
/// (`get_random_bytes(buf, 14)` in `newcamd_auth_client()`).
///
/// Uses a `SplitMix64` generator seeded from the nanosecond clock, xored with
/// the process id so two servers started in the same nanosecond still differ.
pub fn server_seed_14() -> [u8; 14] {
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut state = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x853c_49e6_748f_ea9b)
        ^ ((std::process::id() as u64) << 32);
    let mut next = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut out = [0u8; 14];
    let mut i = 0;
    while i < 14 {
        let v = next();
        for b in v.to_le_bytes() {
            if i < 14 {
                out[i] = b;
                i += 1;
            }
        }
    }
    out
}

/// `check multics seed` detection used by `connect_newcamd_server()`.
///
/// Returns true when the 14 byte seed carries the Multics checksum in bytes
/// 3, 7 and 11.
pub fn is_multics_seed(keymod: &[u8; 14]) -> bool {
    let a = (keymod[0] ^ b'M').wrapping_add(keymod[1]).wrapping_add(keymod[2]);
    let b = keymod[4]
        .wrapping_add(keymod[5] ^ b'C')
        .wrapping_add(keymod[6]);
    let c = keymod[8]
        .wrapping_add(keymod[9])
        .wrapping_add(keymod[10] ^ b'S');
    a == keymod[3] && b == keymod[7] && c == keymod[11]
}

/// Password obfuscation used on the wire: `__md5_crypt(pwd, "$1$abcdefgh$")`.
///
/// Newcamd transmits the crypt() hash of the account password instead of the
/// password itself.
pub fn login_password(pwd: &str) -> String {
    ncam_des::md5::md5_crypt(pwd, "$1$abcdefgh$")
}

/// Client side of the login handshake (`connect_newcamd_server()`).
///
/// `read` / `write` are the already connected transport, `seed14` is the
/// server seed, `user` the account name, `pwd` the clear text password and
/// `card_key` the configured 14 byte DES key.
///
/// Returns `(session_key, card_data_payload)` where the payload is the body of
/// the `MSG_CARD_DATA` reply (index 0 is the command byte).
pub fn client_login<R: Read, W: Write>(
    read: &mut R,
    write: &mut W,
    seed14: &[u8; 14],
    user: &str,
    pwd: &str,
    card_key: &[u8],
    client_id: u16,
    proto: NcdProto,
) -> Result<([u8; 16], Vec<u8>)> {
    let mut key = [0u8; 16];
    ncam_des::login_key(seed14, card_key, card_key.len().min(14), &mut key);

    let passwd_crypt = login_password(pwd);
    let mut payload = Vec::with_capacity(user.len() + passwd_crypt.len() + 3);
    payload.push(Msg::Client2ServerLogin as u8);
    payload.push(0);
    payload.push(0);
    payload.extend_from_slice(user.as_bytes());
    payload.push(0);
    payload.extend_from_slice(passwd_crypt.as_bytes());
    payload.push(0);

    let mut session = Session::new(proto);
    session.client_id = client_id;
    session.key = Some(key);
    session.send(write, &mut payload, CommType::Client, client_id, None)?;

    let answer = session.recv_cmd(read, CommType::Client)?;
    if answer == Msg::Client2ServerLoginNak as u8 {
        return Err(FrameError::LoginRejected);
    }
    if answer != Msg::Client2ServerLoginAck as u8 {
        return Err(FrameError::UnexpectedCommand(answer));
    }

    // second key: seed revisited with the password hash
    let mut key2 = [0u8; 16];
    ncam_des::login_key(seed14, passwd_crypt.as_bytes(), passwd_crypt.len(), &mut key2);

    session.key = Some(key2);
    session.send_cmd(write, Msg::CardDataReq, CommType::Client)?;
    let mut buf = [0u8; CWS_NETMSGSIZE];
    let frame = session.recv(read, &mut buf, CommType::Client)?;
    if frame.len() < 5 || frame[2] != Msg::CardData as u8 {
        return Err(FrameError::UnexpectedCommand(frame.get(2).copied().unwrap_or(0)));
    }
    Ok((key2, frame[2..].to_vec()))
}

/// Parsed `MSG_CARD_DATA` reply (`CAID`, user id, hexserial, providers).
///
/// `payload` is the frame body returned by [`client_login`] (`frame[2..]`),
/// i.e. it starts with the `MSG_CARD_DATA` command byte, matching the layout
/// NCam parses in `connect_newcamd_server()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardData {
    pub user_id: u8,
    pub caid: u16,
    pub hexserial: [u8; 6],
    /// 3 byte provider ids (`prid`) as sent in the fixed 11 byte records.
    pub providers: Vec<u32>,
    /// Shared address (`SA`) bytes that follow each provider record.
    pub shared_address: Vec<[u8; 4]>,
}

impl CardData {
    pub fn parse(payload: &[u8]) -> Option<CardData> {
        if payload.len() < 15 || payload[0] != Msg::CardData as u8 {
            return None;
        }
        let user_id = payload[3];
        let caid = ((payload[4] as u16) << 8) | payload[5] as u16;
        let mut hexserial = [0u8; 6];
        hexserial.copy_from_slice(&payload[8..14]);
        let nprov = payload[14] as usize;
        let mut providers = Vec::with_capacity(nprov);
        let mut shared_address = Vec::with_capacity(nprov);
        for i in 0..nprov {
            let base = 15 + 11 * i;
            if base + 11 > payload.len() {
                return None;
            }
            let provid = ((payload[base] as u32) << 16)
                | ((payload[base + 1] as u32) << 8)
                | payload[base + 2] as u32;
            providers.push(provid);
            let mut sa = [0u8; 4];
            sa.copy_from_slice(&payload[base + 7..base + 11]);
            shared_address.push(sa);
        }
        Some(CardData {
            user_id,
            caid,
            hexserial,
            providers,
            shared_address,
        })
    }
}

/// SHA-256 style hex helper used by the WebIF password hashing in NCam.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msg_roundtrip() {
        for v in [0xE0u8, 0xE4, 0xD3, 0xFD, 0x81] {
            if let Some(msg) = Msg::from_u8(v) {
                assert_eq!(msg as u8, v);
            }
        }
        assert!(Msg::from_u8(0x01).is_none());
    }

    #[test]
    fn sid_chunks_are_50_long() {
        let entries: Vec<_> = (1..=120u16).map(SidEntry::deny).collect();
        let chunks = sid_list_chunks(&entries);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].len(), 150);
        assert_eq!(chunks[1].len(), 150);
        assert_eq!(chunks[2].len(), 60);
        assert_eq!(&chunks[0][..3], &[0x00, 0x01, 0x01]);
    }

    #[test]
    fn multics_detection() {
        let mut seed = [0u8; 14];
        seed[0] = b'M';
        seed[3] = seed[0] ^ b'M';
        seed[4] = b'C';
        seed[7] = seed[4] ^ b'C';
        seed[8] = b'S';
        seed[11] = seed[8] ^ b'S';
        assert!(is_multics_seed(&seed));
        seed[3] ^= 1;
        assert!(!is_multics_seed(&seed));
    }

    #[test]
    fn client_names() {
        assert_eq!(client_name(0x6D67), "mgcamd");
        assert_eq!(client_name(0x8181), "NCam");
        assert_eq!(client_name(0x1234), "unknown - please report");
    }

    #[test]
    fn login_password_matches_reference() {
        assert_eq!(
            login_password("password"),
            "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"
        );
    }
}
