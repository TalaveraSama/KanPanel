//! End-to-end handshake test: the Rust server and client halves talk to each
//! other over an in-memory duplex pipe and must agree on keys and card data.

use std::io::{Read, Write};

use ncam_protocol::{
    client_login, server_seed_14, CardData, CommType, CustomData, Msg, NcdProto, Session,
};

/// Minimal bidirectional pipe for the tests.
struct Pipe {
    to_server: Vec<u8>,
    to_client: Vec<u8>,
}

impl Pipe {
    fn new() -> Self {
        Pipe {
            to_server: Vec::new(),
            to_client: Vec::new(),
        }
    }
}

struct Endpoint<'a> {
    incoming: &'a mut Vec<u8>,
    outgoing: &'a mut Vec<u8>,
}

/// Half of an [`Endpoint`]: owns one direction so `client_login()` can take
/// two independent `&mut` borrows (the C code passes one fd for both).
struct Sink<'a>(&'a mut Vec<u8>);
struct Source<'a>(&'a mut Vec<u8>);

impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
        Ok(n)
    }
}

impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Read for Endpoint<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.incoming.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.incoming.len());
        buf[..n].copy_from_slice(&self.incoming[..n]);
        self.incoming.drain(..n);
        Ok(n)
    }
}

impl Write for Endpoint<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.outgoing.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

const CARD_KEY: [u8; 14] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
];

fn run_handshake(proto: NcdProto) -> (CardData, [u8; 16]) {
    let seed = server_seed_14();
    let mut pipe = Pipe::new();

    // --- server side -----------------------------------------------------
    let mut server = Session::new(proto);
    server.seed = seed[0] as u32;
    let mut server_key = [0u8; 16];
    ncam_des::login_key(&seed, &CARD_KEY, CARD_KEY.len(), &mut server_key);
    server.key = Some(server_key);

    {
        let mut ep = Endpoint {
            incoming: &mut pipe.to_server,
            outgoing: &mut pipe.to_client,
        };
        // login request
        let mut buf = [0u8; 1024];
        let frame = server.recv(&mut ep, &mut buf, CommType::Server).unwrap().to_vec();
        assert_eq!(frame[2], Msg::Client2ServerLogin as u8);
        assert_eq!(&frame[5..12], b"usuario");

        // accept and rekey with the password hash
        server.send_cmd(&mut ep, Msg::Client2ServerLoginAck, CommType::Server).unwrap();
        let pwd_hash = ncam_protocol::login_password("secreto");
        let mut key2 = [0u8; 16];
        ncam_des::login_key(&seed, pwd_hash.as_bytes(), pwd_hash.len(), &mut key2);
        server.key = Some(key2);

        // card data request
        let frame = server.recv(&mut ep, &mut buf, CommType::Server).unwrap().to_vec();
        assert_eq!(frame[2], Msg::CardDataReq as u8);

        // card data reply (offsets follow NCam's parser):
        // cmd, 2 reserved, user id, CAID hi/lo, 2 reserved, 6 byte hexserial,
        // provider count, then 11 bytes per provider.
        let mut payload = vec![Msg::CardData as u8, 0, 0, 1, 0x0B, 0x02, 0x00, 0x00];
        payload.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        payload.push(2);
        for provid in [0x00_00_01u32, 0x00_00_02u32] {
            payload.push((provid >> 16) as u8);
            payload.push((provid >> 8) as u8);
            payload.push(provid as u8);
            payload.extend_from_slice(&[0, 0, 0, 0]);
            payload.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        }
        assert_eq!(payload.len(), 15 + 2 * 11);
        // The whole card data must fit into one 1024 byte frame; with two
        // providers it is 46 bytes.
        assert!(payload.len() < 1024);
        server
            .send(&mut ep, &mut payload, CommType::Server, 0, Some(&CustomData::default()))
            .unwrap();
    }

    // --- client side -----------------------------------------------------
    let mut client_out = std::mem::take(&mut pipe.to_server);
    let mut client_in = std::mem::take(&mut pipe.to_client);
    // Two halves of the same connection: `read` pulls from the server and
    // `write` pushes to it.  (Passing `&mut ep` twice would not borrow-check.)
    let mut source = Source(&mut client_in);
    let mut sink = Sink(&mut client_out);
    let (key, payload) = client_login(
        &mut source,
        &mut sink,
        &seed,
        "usuario",
        "secreto",
        &CARD_KEY,
        0x8181,
        proto,
    )
    .unwrap();

    let card = CardData::parse(&payload).expect("card data parses");
    (card, key)
}

#[test]
fn handshake_525() {
    let (card, _key) = run_handshake(NcdProto::Ncd525);
    assert_eq!(card.caid, 0x0B02);
    assert_eq!(card.hexserial, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    assert_eq!(card.providers, vec![1, 2]);
    assert_eq!(card.shared_address[0], [0xAA, 0xBB, 0xCC, 0xDD]);
}

#[test]
fn handshake_524() {
    let (card, _key) = run_handshake(NcdProto::Ncd524);
    assert_eq!(card.caid, 0x0B02);
    assert_eq!(card.providers, vec![1, 2]);
}

#[test]
fn wrong_password_is_rejected() {
    let seed = server_seed_14();
    let mut pipe = Pipe::new();
    let mut server = Session::new(NcdProto::Ncd525);
    let mut key = [0u8; 16];
    ncam_des::login_key(&seed, &CARD_KEY, CARD_KEY.len(), &mut key);
    server.key = Some(key);

    {
        let mut ep = Endpoint {
            incoming: &mut pipe.to_server,
            outgoing: &mut pipe.to_client,
        };
        let mut buf = [0u8; 1024];
        server.recv(&mut ep, &mut buf, CommType::Server).unwrap();
        server
            .send_cmd(&mut ep, Msg::Client2ServerLoginNak, CommType::Server)
            .unwrap();
    }

    let mut client_out = std::mem::take(&mut pipe.to_server);
    let mut client_in = std::mem::take(&mut pipe.to_client);
    let mut source = Source(&mut client_in);
    let mut sink = Sink(&mut client_out);
    assert!(
        client_login(
            &mut source,
            &mut sink,
            &seed,
            "usuario",
            "mala",
            &CARD_KEY,
            0x8181,
            NcdProto::Ncd525
        )
        .is_err()
    );
}
