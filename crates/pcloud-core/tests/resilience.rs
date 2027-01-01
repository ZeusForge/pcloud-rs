//! Resilience of the connection layer, against local mock servers only:
//! refused connections, TLS handshakes that are never answered, dripped out,
//! reset or closed, retries with backoff and jitter, the cap on new
//! connections, keep-alive and the read timeout. Nothing here leaves the
//! loopback interface.

mod common;

use common::*;
use pcloud_core::api::ApiClient;
use pcloud_core::net::{NetConfig, SLOT_FILE};
use pcloud_core::proto::{encode_value, Request, Value};
use pcloud_core::transport::{Conn, Connector, Stream, TlsConnector};
use pcloud_core::{ConnectError, ConnectKind, ConnectStage, Error};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// A throwaway certificate authority and a certificate for the mock TLS
// server, made with the openssl command line tool (ECDSA P-256, valid from
// 2020 to 2100) and embedded so that the repository holds text files only.
// The authority's private key was deleted right after signing; only these
// tests trust it, and only for the mock server on the loopback interface.

// The test CA's certificate (468 bytes of DER).
const TEST_CA_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0xd0, 0x30, 0x82, 0x01, 0x75, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x47,
    0xf7, 0x59, 0xef, 0x54, 0x41, 0xa9, 0x95, 0x8b, 0xaa, 0x71, 0x1d, 0xf3, 0xbd, 0xea, 0x1c, 0x47,
    0xb9, 0xfc, 0xf9, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x34, 0x31, 0x32, 0x30, 0x30, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x29, 0x70, 0x63, 0x6c, 0x6f,
    0x75, 0x64, 0x2d, 0x72, 0x73, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x20, 0x28, 0x74,
    0x72, 0x75, 0x73, 0x74, 0x65, 0x64, 0x20, 0x62, 0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x20,
    0x6f, 0x6e, 0x6c, 0x79, 0x29, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x30, 0x30, 0x30, 0x31, 0x30, 0x31,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x34, 0x31, 0x32, 0x30, 0x30, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x29, 0x70, 0x63, 0x6c, 0x6f, 0x75, 0x64, 0x2d, 0x72, 0x73, 0x20, 0x74, 0x65,
    0x73, 0x74, 0x20, 0x43, 0x41, 0x20, 0x28, 0x74, 0x72, 0x75, 0x73, 0x74, 0x65, 0x64, 0x20, 0x62,
    0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x20, 0x6f, 0x6e, 0x6c, 0x79, 0x29, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x63, 0x5c, 0x76, 0xb7, 0xdf, 0xf2, 0x79, 0x5c,
    0x6a, 0x0c, 0x8c, 0xe4, 0x1c, 0xcf, 0x8c, 0xfb, 0x1c, 0x63, 0xb7, 0x9e, 0x03, 0xda, 0x58, 0xb7,
    0x0b, 0x3e, 0x0d, 0xaf, 0x25, 0x34, 0xa8, 0x14, 0x7c, 0x72, 0xeb, 0xf2, 0xf6, 0x06, 0x9d, 0x46,
    0x66, 0xe3, 0xea, 0xa8, 0xc6, 0x4f, 0xc5, 0xd3, 0xd7, 0xc8, 0x08, 0x1b, 0x96, 0x27, 0xdb, 0xae,
    0x84, 0xb8, 0x16, 0xab, 0x51, 0xd3, 0xbe, 0xe4, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03,
    0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xf8, 0xba, 0xd6, 0xa9, 0x19, 0x8f, 0x16, 0x34, 0xc2,
    0xda, 0x1e, 0xde, 0x08, 0xed, 0x25, 0xe0, 0xcf, 0x0e, 0x81, 0xc9, 0x30, 0x1f, 0x06, 0x03, 0x55,
    0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xf8, 0xba, 0xd6, 0xa9, 0x19, 0x8f, 0x16, 0x34,
    0xc2, 0xda, 0x1e, 0xde, 0x08, 0xed, 0x25, 0xe0, 0xcf, 0x0e, 0x81, 0xc9, 0x30, 0x0f, 0x06, 0x03,
    0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06,
    0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21,
    0x00, 0xd1, 0x25, 0xcd, 0xf5, 0x5a, 0x23, 0xe8, 0x33, 0x8c, 0xcf, 0x07, 0x31, 0x7a, 0x13, 0x21,
    0x7f, 0xfc, 0x8a, 0x9c, 0xe8, 0x31, 0xba, 0xf4, 0x22, 0x08, 0xa3, 0x65, 0xd0, 0x6a, 0xb7, 0x6b,
    0x00, 0x02, 0x21, 0x00, 0xe7, 0xdc, 0x69, 0x88, 0xda, 0x9e, 0xd1, 0x88, 0x5c, 0xd5, 0xe1, 0xd9,
    0x3f, 0xa7, 0x92, 0x67, 0xc7, 0xad, 0x31, 0xd8, 0x17, 0x8f, 0xcb, 0xe5, 0xef, 0x95, 0xa4, 0xe4,
    0xf3, 0x04, 0x68, 0xdc,
];

// The mock server's certificate for `localhost` and 127.0.0.1, signed by the test CA (484 bytes of DER).
const TEST_CERT_DER: &[u8] = &[
    0x30, 0x82, 0x01, 0xe0, 0x30, 0x82, 0x01, 0x85, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x79,
    0x91, 0x32, 0x42, 0x6f, 0x5f, 0xd5, 0x49, 0xa6, 0xe7, 0x85, 0xb3, 0xdd, 0x41, 0x2c, 0xb4, 0xb0,
    0xb3, 0x66, 0x3d, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x34, 0x31, 0x32, 0x30, 0x30, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x29, 0x70, 0x63, 0x6c, 0x6f,
    0x75, 0x64, 0x2d, 0x72, 0x73, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x20, 0x28, 0x74,
    0x72, 0x75, 0x73, 0x74, 0x65, 0x64, 0x20, 0x62, 0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x20,
    0x6f, 0x6e, 0x6c, 0x79, 0x29, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x30, 0x30, 0x30, 0x31, 0x30, 0x31,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x09, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x30, 0x59, 0x30,
    0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x05, 0xdc, 0x6f, 0x62, 0xdf, 0x28, 0x23, 0xcc,
    0x11, 0x99, 0x00, 0x66, 0xa2, 0xaa, 0xd6, 0x56, 0xfd, 0xf8, 0x26, 0x2f, 0xea, 0x04, 0x37, 0xad,
    0xaa, 0xc1, 0x2a, 0xbc, 0x31, 0xcb, 0x18, 0x47, 0xbf, 0xb0, 0xd2, 0xac, 0x83, 0x6d, 0x77, 0x91,
    0xe2, 0xe6, 0x04, 0xf2, 0x0f, 0xfa, 0x3a, 0xe4, 0xb0, 0xfe, 0x73, 0x41, 0x67, 0x0b, 0x07, 0xce,
    0xa5, 0x15, 0x93, 0xfa, 0xc8, 0x8a, 0xc7, 0xf2, 0xa3, 0x81, 0x92, 0x30, 0x81, 0x8f, 0x30, 0x0c,
    0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03,
    0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03,
    0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03,
    0x01, 0x30, 0x1a, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x13, 0x30, 0x11, 0x82, 0x09, 0x6c, 0x6f,
    0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73, 0x74, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x41, 0xf6, 0x64, 0xd6, 0x49, 0x7f, 0x7f, 0xf0,
    0xff, 0xe8, 0x2f, 0x75, 0x5c, 0xd6, 0xed, 0xee, 0xf8, 0xe5, 0xa2, 0xec, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xf8, 0xba, 0xd6, 0xa9, 0x19, 0x8f, 0x16,
    0x34, 0xc2, 0xda, 0x1e, 0xde, 0x08, 0xed, 0x25, 0xe0, 0xcf, 0x0e, 0x81, 0xc9, 0x30, 0x0a, 0x06,
    0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21,
    0x00, 0xdc, 0xa6, 0xf8, 0xe8, 0xa9, 0x90, 0xf8, 0xc3, 0x9e, 0x6c, 0x19, 0x19, 0x96, 0x1d, 0x85,
    0xd8, 0xe1, 0x2f, 0x08, 0x2c, 0x11, 0xf0, 0x1d, 0xd6, 0x5c, 0xe7, 0x6b, 0x11, 0x07, 0x20, 0x09,
    0x56, 0x02, 0x21, 0x00, 0xcc, 0x0b, 0x74, 0x25, 0x38, 0x7b, 0xc7, 0x2e, 0xef, 0x4d, 0x2e, 0x02,
    0xec, 0x6f, 0x28, 0x1e, 0xb7, 0x77, 0x16, 0x46, 0x4e, 0x58, 0x94, 0xe4, 0x0b, 0x00, 0xea, 0x2f,
    0x1e, 0xf2, 0x2d, 0xd0,
];

// The mock server's private key (PKCS#8, 138 bytes of DER).
const TEST_KEY_DER: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x1d, 0x22, 0xcc, 0x08, 0x3c, 0xb2, 0xbd, 0x99, 0xe1, 0x30, 0x82, 0xdd,
    0x42, 0x63, 0x0f, 0x91, 0xb1, 0xbc, 0x55, 0x88, 0x32, 0x55, 0x1e, 0xac, 0xe0, 0x45, 0xe1, 0x25,
    0xa2, 0xd6, 0xe9, 0x22, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x05, 0xdc, 0x6f, 0x62, 0xdf, 0x28,
    0x23, 0xcc, 0x11, 0x99, 0x00, 0x66, 0xa2, 0xaa, 0xd6, 0x56, 0xfd, 0xf8, 0x26, 0x2f, 0xea, 0x04,
    0x37, 0xad, 0xaa, 0xc1, 0x2a, 0xbc, 0x31, 0xcb, 0x18, 0x47, 0xbf, 0xb0, 0xd2, 0xac, 0x83, 0x6d,
    0x77, 0x91, 0xe2, 0xe6, 0x04, 0xf2, 0x0f, 0xfa, 0x3a, 0xe4, 0xb0, 0xfe, 0x73, 0x41, 0x67, 0x0b,
    0x07, 0xce, 0xa5, 0x15, 0x93, 0xfa, 0xc8, 0x8a, 0xc7, 0xf2,
];
const HOST: &str = "api-test.example";

/// The policy under test with short pauses, so that the tests are quick:
/// `retries` retries, 2 ms doubling to 20 ms, no cap on new connections.
fn fast_net(retries: u32) -> NetConfig {
    NetConfig {
        connect_timeout: Some(Duration::from_secs(10)),
        retries,
        retry_base: Duration::from_millis(2),
        retry_max: Duration::from_millis(20),
        connect_rate: 0,
        ..NetConfig::default()
    }
}

fn list_root() -> Request {
    Request::new("listfolder").str("auth", TOKEN).num("folderid", ROOT)
}

fn make_folder(name: &str) -> Request {
    Request::new("createfolder").str("auth", TOKEN).num("folderid", DOCS).str("name", name)
}

fn connect_error(e: Error) -> ConnectError {
    match e {
        Error::Connect(c) => c,
        other => panic!("expected a connection error, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// A mock TLS server with a script
// ---------------------------------------------------------------------------

/// What the mock server does with one accepted connection.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    /// Accept and never send a byte: the handshake pCloud sometimes never answers.
    Silent,
    /// Announce a 16 KiB TLS record and send it one byte at a time.
    Drip,
    /// Close with the ClientHello unread: the client sees a connection reset.
    Reset,
    /// Read the ClientHello and close: the client sees the connection end.
    Close,
    /// Answer with something that is not TLS.
    NotTls,
    /// Complete the TLS handshake and serve the fake API.
    Serve,
}

struct MockTls {
    port: u16,
    accepted: Arc<AtomicUsize>,
    api: Arc<FakeServer>,
}

impl MockTls {
    /// Listen on a free loopback port. Connection number `i` gets
    /// `script[i]`; the ones after the script are served.
    fn start(script: &[Step]) -> MockTls {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let api = FakeServer::new();
        let config = server_config();
        let script = script.to_vec();
        std::thread::spawn({
            let (accepted, api) = (accepted.clone(), api.clone());
            move || {
                for s in listener.incoming() {
                    let Ok(s) = s else { return };
                    let n = accepted.fetch_add(1, Ordering::SeqCst);
                    let step = script.get(n).copied().unwrap_or(Step::Serve);
                    let (api, config) = (api.clone(), config.clone());
                    std::thread::spawn(move || run_step(step, s, api, config));
                }
            }
        });
        MockTls { port, accepted, api }
    }

    /// How many connections the server has accepted. A client is done with a
    /// connection that is never answered without any help from the server, so
    /// the listener thread may not have seen it yet: it gets time to catch up
    /// with the `expected` number.
    fn accepted(&self, expected: usize) -> usize {
        let patience = Instant::now() + Duration::from_secs(30);
        loop {
            let n = self.accepted.load(Ordering::SeqCst);
            if n >= expected || Instant::now() >= patience {
                return n;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A client for this server that trusts the test authority.
    fn connector(&self, net: &NetConfig) -> TlsConnector {
        TlsConnector::with_roots(test_roots()).unwrap().with_port(self.port).with_net(net)
    }

    fn api_client(&self, net: NetConfig) -> ApiClient {
        ApiClient::new(Box::new(self.connector(&net)), Some("127.0.0.1".into())).with_net(net)
    }
}

fn run_step(step: Step, mut s: TcpStream, api: Arc<FakeServer>, config: Arc<rustls::ServerConfig>) {
    match step {
        Step::Silent => hold(s),
        Step::Drip => {
            // the header of a handshake record of 0x4000 bytes, then its bytes one by one
            let _ = s.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            while s.write_all(&[0]).is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Step::Reset => {
            // wait for the ClientHello, then close without reading it
            let _ = s.peek(&mut [0u8; 1]);
        }
        Step::Close => {
            let _ = s.read(&mut [0u8; 4096]);
            let _ = s.shutdown(Shutdown::Write);
            hold(s);
        }
        Step::NotTls => {
            let _ = s.read(&mut [0u8; 4096]);
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            let _ = s.shutdown(Shutdown::Write);
            hold(s);
        }
        Step::Serve => {
            if let Ok(conn) = rustls::ServerConnection::new(config) {
                api.serve("127.0.0.1".into(), rustls::StreamOwned::new(conn, s));
            }
        }
    }
}

/// Keep a connection open until the other side closes it.
fn hold(mut s: TcpStream) {
    let mut buf = [0u8; 4096];
    while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
}

fn server_config() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_DER.to_vec()));
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(TEST_CERT_DER.to_vec())], key)
        .unwrap();
    Arc::new(config)
}

fn test_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(TEST_CA_DER.to_vec())).unwrap();
    roots
}

/// A loopback port on which nothing listens.
fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

// ---------------------------------------------------------------------------
// One connection attempt: how each failure is reported
// ---------------------------------------------------------------------------

#[test]
fn a_refused_connection_is_reported_as_retryable() {
    let connector = TlsConnector::with_roots(test_roots()).unwrap().with_port(closed_port()).with_net(&fast_net(0));
    let e = connector.connect("127.0.0.1").err().expect("nothing listens on that port");
    assert!(e.is_transient());
    let c = connect_error(e);
    assert_eq!((c.stage, c.kind, c.attempts), (ConnectStage::Tcp, ConnectKind::Refused, 1), "{c}");
    assert!(c.to_string().starts_with("cannot connect to 127.0.0.1: "), "{c}");
    #[cfg(target_os = "linux")]
    assert_eq!(c.to_string(), "cannot connect to 127.0.0.1: Connection refused (os error 111)");
}

#[test]
fn a_handshake_that_is_never_answered_times_out() {
    let srv = MockTls::start(&[Step::Silent]);
    // the read timeout (60 s by default) must play no part in this
    let net = NetConfig { connect_timeout: Some(Duration::from_millis(300)), ..fast_net(0) };
    let t = Instant::now();
    let e = srv.connector(&net).connect("127.0.0.1").err().expect("the server never answers");
    let took = t.elapsed();
    assert!(e.is_transient());
    let c = connect_error(e);
    assert_eq!((c.stage, c.kind), (ConnectStage::Tls, ConnectKind::TimedOut), "{c}");
    assert_eq!(c.to_string(), "TLS handshake with 127.0.0.1 timed out: not completed within 0.3 s");
    // (a socket timeout may fire a timer tick early)
    assert!(took >= Duration::from_millis(250), "gave up too early: {took:?}");
    assert!(took < Duration::from_secs(30), "the connect timeout did not apply: {took:?}");
    assert_eq!(srv.accepted(1), 1);
}

#[test]
fn a_dripped_handshake_cannot_stretch_the_deadline() {
    // One byte every 20 ms: a timeout per read would never fire, and the
    // record would take more than five minutes to arrive.
    let srv = MockTls::start(&[Step::Drip]);
    let net = NetConfig { connect_timeout: Some(Duration::from_millis(400)), ..fast_net(0) };
    let t = Instant::now();
    let e = srv.connector(&net).connect("127.0.0.1").err().expect("the handshake never completes");
    let took = t.elapsed();
    let c = connect_error(e);
    assert_eq!((c.stage, c.kind), (ConnectStage::Tls, ConnectKind::TimedOut), "{c}");
    assert!(took >= Duration::from_millis(350), "gave up too early: {took:?}");
    assert!(took < Duration::from_secs(30), "the deadline did not hold: {took:?}");
}

#[test]
fn a_handshake_that_is_reset_or_closed_is_retryable() {
    for step in [Step::Reset, Step::Close] {
        let srv = MockTls::start(&[step]);
        let e = srv.connector(&fast_net(0)).connect("127.0.0.1").err().expect("the server hangs up");
        assert!(e.is_transient(), "{step:?}");
        let c = connect_error(e);
        assert_eq!((c.stage, c.kind), (ConnectStage::Tls, ConnectKind::Reset), "{step:?}: {c}");
        assert!(c.to_string().starts_with("TLS handshake with 127.0.0.1 failed: "), "{step:?}: {c}");
        if step == Step::Close {
            assert_eq!(c.to_string(), "TLS handshake with 127.0.0.1 failed: the server closed the connection");
        }
    }
}

#[test]
fn a_garbled_handshake_is_retryable_but_a_rejected_certificate_is_not() {
    // not TLS at all: possibly a fault of this one connection
    let srv = MockTls::start(&[Step::NotTls]);
    let e = srv.connector(&fast_net(0)).connect("127.0.0.1").err().expect("the reply is not TLS");
    assert!(e.is_transient());
    let c = connect_error(e);
    assert_eq!((c.stage, c.kind), (ConnectStage::Tls, ConnectKind::Io), "{c}");

    // a certificate from an authority this client does not trust: no new connection can fix that
    let srv = MockTls::start(&[]);
    let stranger = TlsConnector::with_roots(rustls::RootCertStore::empty()).unwrap().with_port(srv.port).with_net(&fast_net(0));
    let e = stranger.connect("127.0.0.1").err().expect("the certificate is not trusted");
    assert!(!e.is_transient());
    let c = connect_error(e);
    assert_eq!((c.stage, c.kind), (ConnectStage::Tls, ConnectKind::Tls), "{c}");
    assert!(c.to_string().starts_with("TLS handshake with 127.0.0.1 failed: invalid peer certificate"), "{c}");

    // the name is checked as well: this certificate is for localhost and 127.0.0.1 only
    let e = srv.connector(&fast_net(0)).connect("localhost").err();
    assert!(e.is_none(), "{e:?}");
}

// ---------------------------------------------------------------------------
// Whole API calls over real TLS
// ---------------------------------------------------------------------------

#[test]
fn a_call_gets_through_after_hung_reset_and_closed_handshakes() {
    // pCloud's failure modes in a row, then a healthy server. (The timeout
    // also applies to the handshake that works, so it is not a tight one.)
    let srv = MockTls::start(&[Step::Silent, Step::Reset, Step::Close]);
    let net = NetConfig { connect_timeout: Some(Duration::from_secs(2)), ..fast_net(5) };
    let api = srv.api_client(net);
    let v = api.call(&list_root()).unwrap();
    assert!(v.get("metadata").is_some());
    assert_eq!(srv.accepted(4), 4, "three failed handshakes, then the one that worked");
    assert_eq!(srv.api.commands(), ["listfolder"], "the request itself was sent once");
    // keep-alive: later calls, a mutation among them, reuse the TLS connection
    api.call_write(&make_folder("over-tls")).unwrap();
    api.call(&list_root()).unwrap();
    assert_eq!(srv.accepted(4), 4);
    assert_eq!(srv.api.write_commands(), ["createfolder"]);
}

#[test]
fn a_mutation_is_retried_while_connecting_and_executed_once() {
    let srv = MockTls::start(&[Step::Reset, Step::Silent]);
    let net = NetConfig { connect_timeout: Some(Duration::from_secs(2)), ..fast_net(5) };
    let api = srv.api_client(net);
    api.call_write(&make_folder("after-two-bad-handshakes")).unwrap();
    assert_eq!(srv.accepted(3), 3);
    assert_eq!(srv.api.write_commands(), ["createfolder"], "executed exactly once");
}

#[test]
fn giving_up_reports_the_last_failure_and_the_number_of_attempts() {
    // three handshakes that are never answered, two retries
    let srv = MockTls::start(&[Step::Silent; 3]);
    let net = NetConfig { connect_timeout: Some(Duration::from_millis(200)), ..fast_net(2) };
    let e = srv.api_client(net).call(&list_root()).unwrap_err();
    assert_eq!(e.to_string(), "TLS handshake with 127.0.0.1 timed out: not completed within 0.2 s (gave up after 3 attempts)");
    assert_eq!(srv.accepted(3), 3);
    assert!(srv.api.commands().is_empty());

    // refused every time
    let net = fast_net(2);
    let connector = TlsConnector::with_roots(test_roots()).unwrap().with_port(closed_port()).with_net(&net);
    let api = ApiClient::new(Box::new(connector), Some("127.0.0.1".into())).with_net(net);
    let c = connect_error(api.call_write(&make_folder("never")).unwrap_err());
    assert_eq!((c.kind, c.attempts), (ConnectKind::Refused, 3), "{c}");
    assert!(c.to_string().ends_with(" (gave up after 3 attempts)"), "{c}");
}

#[test]
fn a_rejected_certificate_is_not_retried() {
    let srv = MockTls::start(&[]);
    let net = fast_net(5);
    let stranger = TlsConnector::with_roots(rustls::RootCertStore::empty()).unwrap().with_port(srv.port).with_net(&net);
    let api = ApiClient::new(Box::new(stranger), Some("127.0.0.1".into())).with_net(net);
    let c = connect_error(api.call(&list_root()).unwrap_err());
    assert_eq!((c.kind, c.attempts), (ConnectKind::Tls, 1), "{c}");
    assert_eq!(srv.accepted(1), 1, "one attempt only");
}

// ---------------------------------------------------------------------------
// The retry policy, with a connector that fails as scripted
// ---------------------------------------------------------------------------

/// Fails its first attempts with the scripted errors; the attempts after
/// those reach the fake API over a loopback connection.
struct Flaky {
    inner: FakeConnector,
    failures: Mutex<VecDeque<Error>>,
    attempts: Arc<Mutex<Vec<Instant>>>,
}

impl Connector for Flaky {
    fn connect(&self, host: &str) -> pcloud_core::Result<Box<dyn Stream>> {
        self.attempts.lock().unwrap().push(Instant::now());
        match self.failures.lock().unwrap().pop_front() {
            Some(e) => Err(e),
            None => self.inner.connect(host),
        }
    }
}

/// The times of a [`Flaky`] connector's connection attempts.
#[derive(Clone)]
struct Attempts(Arc<Mutex<Vec<Instant>>>);

impl Attempts {
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn times(&self) -> Vec<Instant> {
        self.0.lock().unwrap().clone()
    }
}

fn flaky_api(srv: &Arc<FakeServer>, failures: Vec<Error>, net: NetConfig) -> (ApiClient, Attempts) {
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let connector = Flaky { inner: FakeConnector(srv.clone()), failures: Mutex::new(failures.into()), attempts: attempts.clone() };
    (ApiClient::new(Box::new(connector), Some(HOST.into())).with_net(net), Attempts(attempts))
}

fn failed(stage: ConnectStage, kind: ConnectKind, detail: &str) -> Error {
    Error::Connect(ConnectError::new(HOST, stage, kind, detail))
}

fn refused() -> Error {
    failed(ConnectStage::Tcp, ConnectKind::Refused, "Connection refused (os error 111)")
}

fn hung_handshake() -> Error {
    failed(ConnectStage::Tls, ConnectKind::TimedOut, "not completed within 20 s")
}

fn reset_handshake() -> Error {
    failed(ConnectStage::Tls, ConnectKind::Reset, "Connection reset by peer (os error 104)")
}

#[test]
fn failed_connections_are_retried_for_reads_and_for_mutations() {
    let srv = FakeServer::new();
    let (api, attempts) = flaky_api(&srv, vec![refused(), refused(), hung_handshake(), reset_handshake()], fast_net(5));
    api.call(&list_root()).unwrap();
    assert_eq!(attempts.count(), 5, "four failures, then the connection that worked");
    assert_eq!(srv.commands(), ["listfolder"], "sent once");

    // Nothing was sent on a connection that never came up, so a mutation is
    // retried in the same way, and executed exactly once.
    let srv = FakeServer::new();
    let (api, attempts) = flaky_api(&srv, vec![refused(), hung_handshake(), reset_handshake()], fast_net(5));
    api.call_write(&make_folder("after-retries")).unwrap();
    assert_eq!(attempts.count(), 4);
    assert_eq!(srv.write_commands(), ["createfolder"], "executed exactly once");
}

#[test]
fn the_retry_count_is_a_budget_per_call() {
    let srv = FakeServer::new();
    let (api, attempts) = flaky_api(&srv, (0..6).map(|_| refused()).collect(), fast_net(2));
    // two retries: three attempts, and the error says so
    let e = api.call(&list_root()).unwrap_err();
    assert_eq!(attempts.count(), 3);
    assert_eq!(e.to_string(), format!("cannot connect to {HOST}: Connection refused (os error 111) (gave up after 3 attempts)"));
    assert!(matches!(&e, Error::Connect(c) if c.kind == ConnectKind::Refused && c.attempts == 3), "{e:?}");
    // the next call starts with a full budget
    assert!(api.call_write(&make_folder("never")).is_err());
    assert_eq!(attempts.count(), 6);
    assert!(srv.commands().is_empty(), "no request was ever sent");
    // and once the server accepts connections again, so does the client
    api.call(&list_root()).unwrap();
    assert_eq!(attempts.count(), 7);

    // no retries at all: one attempt, reported as it is
    let (api, attempts) = flaky_api(&srv, vec![refused()], fast_net(0));
    let e = api.call(&list_root()).unwrap_err();
    assert_eq!(attempts.count(), 1);
    assert_eq!(e.to_string(), format!("cannot connect to {HOST}: Connection refused (os error 111)"));
}

#[test]
fn what_a_new_connection_cannot_fix_is_not_retried() {
    let srv = FakeServer::new();
    let bad_certificate = failed(ConnectStage::Tls, ConnectKind::Tls, "invalid peer certificate: UnknownIssuer");
    let (api, attempts) = flaky_api(&srv, vec![bad_certificate], fast_net(5));
    let e = api.call(&list_root()).unwrap_err();
    assert_eq!(attempts.count(), 1);
    assert_eq!(e.to_string(), format!("TLS handshake with {HOST} failed: invalid peer certificate: UnknownIssuer"));

    // a set-up problem that is not tied to one attempt
    let (api, attempts) = flaky_api(&srv, vec![Error::Tls("no usable certificates in the system trust store".into())], fast_net(5));
    assert!(matches!(api.call_write(&make_folder("never")).unwrap_err(), Error::Tls(_)));
    assert_eq!(attempts.count(), 1);
    assert!(srv.commands().is_empty());
}

#[test]
fn retries_back_off_exponentially() {
    let srv = FakeServer::new();
    // nominal pauses of 40, 80 and 160 ms, of which at least half is always waited
    let net = NetConfig { retry_base: Duration::from_millis(40), retry_max: Duration::from_secs(1), ..fast_net(3) };
    let (api, attempts) = flaky_api(&srv, vec![refused(), refused(), refused()], net);
    api.call(&list_root()).unwrap();
    let at = attempts.times();
    let gaps: Vec<Duration> = at.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps.len(), 3);
    for (gap, least) in gaps.iter().zip([20, 40, 80]) {
        assert!(*gap >= Duration::from_millis(least), "pauses {gaps:?}");
    }
}

#[test]
fn a_mutation_that_was_sent_is_never_sent_again() {
    // The connection is refused once (retried), then the server takes the
    // request and hangs up without a reply: it may have executed it.
    let srv = FakeServer::with(Behaviour { drop_on_command: Some("createfolder"), ..Default::default() });
    let (api, attempts) = flaky_api(&srv, vec![refused()], fast_net(5));
    let e = api.call_write(&make_folder("sent-once")).unwrap_err();
    assert!(matches!(e, Error::Io(_)), "{e:?}");
    assert_eq!(attempts.count(), 2, "no third connection: the request is not repeated");

    // A read-only request in the same situation is repeated...
    let srv = FakeServer::with(Behaviour { drop_on_command: Some("listfolder"), ..Default::default() });
    let (api, attempts) = flaky_api(&srv, vec![], fast_net(1));
    api.call(&list_root()).unwrap();
    assert_eq!(attempts.count(), 2);
    // ...unless retries are switched off.
    let srv = FakeServer::with(Behaviour { drop_on_command: Some("listfolder"), ..Default::default() });
    let (api, attempts) = flaky_api(&srv, vec![], fast_net(0));
    assert!(matches!(api.call(&list_root()).unwrap_err(), Error::Io(_)));
    assert_eq!(attempts.count(), 1);
}

#[test]
fn a_stale_pooled_connection_costs_no_retry() {
    // The server closes the connection after the first request, as it does
    // with idle keep-alive connections. Even with retries switched off, the
    // next call goes through on a new connection.
    let srv = FakeServer::with(Behaviour { drop_after: Some(1), ..Default::default() });
    let (api, attempts) = flaky_api(&srv, vec![], fast_net(0));
    api.call(&list_root()).unwrap();
    api.call(&list_root()).unwrap();
    assert_eq!(attempts.count(), 2);
    assert!(srv.state.lock().unwrap().dropped);
}

#[test]
fn idle_connections_are_reused() {
    let srv = FakeServer::new();
    let (api, attempts) = flaky_api(&srv, vec![], fast_net(0));
    for _ in 0..5 {
        api.call(&list_root()).unwrap();
    }
    api.call_write(&make_folder("same-connection")).unwrap();
    assert_eq!(attempts.count(), 1, "one connection for six calls");

    let (api, attempts) = flaky_api(&srv, vec![], fast_net(0));
    let api = api.with_max_idle(0);
    for _ in 0..3 {
        api.call(&list_root()).unwrap();
    }
    assert_eq!(attempts.count(), 3, "keep-alive switched off");
}

#[test]
fn new_connections_are_spaced_by_the_connect_rate() {
    let srv = FakeServer::new();
    // 20 per second: one new connection every 50 ms
    let net = NetConfig { connect_rate: 20, ..fast_net(0) };
    let (api, attempts) = flaky_api(&srv, vec![], net);
    let api = api.with_max_idle(0); // every call needs a new connection
    let start = Instant::now();
    for _ in 0..4 {
        api.call(&list_root()).unwrap();
    }
    for (i, at) in attempts.times().iter().enumerate() {
        let earliest = Duration::from_millis(50) * i as u32;
        assert!(*at - start >= earliest, "connection {i} was opened after {:?}", *at - start);
    }

    // retries wait for a slot too: three attempts are at least 100 ms apart in total
    let (api, attempts) = flaky_api(&srv, vec![refused(), refused()], NetConfig { connect_rate: 20, ..fast_net(2) });
    let start = Instant::now();
    api.call(&list_root()).unwrap();
    assert!(attempts.times()[2] - start >= Duration::from_millis(100));
}

#[test]
fn the_connect_cap_is_shared_through_the_state_directory() {
    let srv = FakeServer::new();
    let dir = tempfile::tempdir().unwrap();
    let slot = dir.path().join(SLOT_FILE);
    // the file holds the time at which the most recent connection was started
    let last_start = || std::fs::read_to_string(&slot).unwrap().trim().parse::<u64>().unwrap();
    let micros_now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64;
    let net = NetConfig { connect_rate: 10, ..fast_net(0) };

    let (api, _) = flaky_api(&srv, vec![], net.clone());
    let api = api.with_shared_connect_limit(dir.path());
    let before = micros_now();
    api.call(&list_root()).unwrap();
    let first = last_start();
    assert!(first >= before && first <= micros_now(), "{first} (started at {before})");

    // "another process" with the same directory has to wait until 100 ms after that
    let (other, attempts) = flaky_api(&srv, vec![], net);
    let other = other.with_shared_connect_limit(dir.path());
    other.call(&list_root()).unwrap();
    assert_eq!(attempts.count(), 1);
    let second = last_start();
    assert!(second >= first + 100_000, "{first}, then {second}");

    // a pooled connection needs no slot
    other.call(&list_root()).unwrap();
    assert_eq!(last_start(), second);

    // without a cap the file is not touched at all
    let unused = tempfile::tempdir().unwrap();
    let (api, _) = flaky_api(&srv, vec![], fast_net(0));
    api.with_shared_connect_limit(unused.path()).call(&list_root()).unwrap();
    assert!(!unused.path().join(SLOT_FILE).exists());
}

// ---------------------------------------------------------------------------
// The read timeout
// ---------------------------------------------------------------------------

/// Notes the read timeouts set on its connections.
struct Recording {
    inner: FakeConnector,
    log: Arc<Mutex<Vec<Option<Duration>>>>,
}

struct Recorded {
    inner: Box<dyn Stream>,
    log: Arc<Mutex<Vec<Option<Duration>>>>,
}

impl Read for Recorded {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for Recorded {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Stream for Recorded {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.log.lock().unwrap().push(timeout);
        self.inner.set_read_timeout(timeout)
    }
}

impl Connector for Recording {
    fn connect(&self, host: &str) -> pcloud_core::Result<Box<dyn Stream>> {
        Ok(Box::new(Recorded { inner: self.inner.connect(host)?, log: self.log.clone() }))
    }
}

#[test]
fn replies_to_mutations_may_take_at_least_180_seconds() {
    // the read timeouts set on one pooled connection by: two reads, a mutation, a read
    let timeouts = |read_timeout_secs: u64| {
        let srv = FakeServer::new();
        let log = Arc::new(Mutex::new(Vec::new()));
        let connector = Recording { inner: FakeConnector(srv.clone()), log: log.clone() };
        let net = NetConfig::from_options(20, read_timeout_secs, 0, 0);
        let api = ApiClient::new(Box::new(connector), Some(HOST.into())).with_net(net);
        api.call(&list_root()).unwrap();
        api.call(&list_root()).unwrap();
        api.call_write(&make_folder("slow-commit")).unwrap();
        api.call(&list_root()).unwrap();
        let log = log.lock().unwrap().clone();
        log
    };
    let secs = |s| Some(Duration::from_secs(s));
    assert_eq!(timeouts(60), [secs(60), secs(180), secs(60)], "the default");
    assert_eq!(timeouts(5), [secs(5), secs(180), secs(5)], "a short read timeout does not shorten it");
    assert_eq!(timeouts(600), [secs(600)], "a longer one applies to everything");
    assert_eq!(timeouts(0), [None], "no limit");
}

/// A loopback connection whose far end is handled by `server` on a thread.
fn served_by(server: impl FnOnce(TcpStream) + Send + 'static) -> Conn {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (far, _) = listener.accept().unwrap();
    near.set_nodelay(true).unwrap();
    far.set_nodelay(true).unwrap();
    std::thread::spawn(move || server(far));
    Conn::new(Box::new(near), "slow.example".into())
}

fn read_request(s: &mut TcpStream) {
    let mut len = [0u8; 2];
    s.read_exact(&mut len).unwrap();
    let mut frame = vec![0u8; u16::from_le_bytes(len) as usize];
    s.read_exact(&mut frame).unwrap();
}

/// A response frame carrying 4000 bytes.
fn big_reply() -> Vec<u8> {
    let body = encode_value(&Value::hash([("result", Value::Num(0)), ("blob", Value::bytes(&[7u8; 4000]))]));
    let mut frame = (body.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&body);
    frame
}

#[test]
fn the_read_timeout_is_an_idle_limit_not_a_limit_on_the_transfer() {
    let timeout = Duration::from_millis(600);
    // the reply arrives in 8 pieces, 120 ms apart: about a second in all
    let (tx, rx) = mpsc::channel();
    let mut conn = served_by(move |mut s| {
        read_request(&mut s);
        let reply = big_reply();
        for piece in reply.chunks(reply.len().div_ceil(8)) {
            std::thread::sleep(Duration::from_millis(120));
            let before = Instant::now();
            if s.write_all(piece).is_err() {
                break;
            }
            let _ = tx.send((before, Instant::now()));
        }
        drop(tx);
        hold(s);
    });
    conn.set_read_timeout(Some(timeout)).unwrap();
    let t = Instant::now();
    conn.send(&list_root()).unwrap();
    let reply = conn.recv();
    let took = t.elapsed();
    // The longest the client can have waited for data: from the start, or
    // from when one piece was about to be written, until the next piece was out.
    let mut longest_pause = Duration::ZERO;
    let mut since = t;
    for (before, after) in rx {
        longest_pause = longest_pause.max(after - since);
        since = before;
    }
    if longest_pause >= Duration::from_millis(500) {
        // not the client's doing: this machine stalled the server thread for too long
        eprintln!("inconclusive: the mock server paused for {longest_pause:?}");
        return;
    }
    let reply = reply.expect("data kept arriving, so the read timeout must not fire");
    assert!(took > timeout, "the transfer took {took:?}, longer than the read timeout");
    assert_eq!(reply.get("blob").and_then(Value::as_bytes).map(<[u8]>::len), Some(4000));
}

#[test]
fn a_stalled_reply_fails_after_the_read_timeout_with_a_clear_message() {
    // not a single byte of a reply
    let mut conn = served_by(|mut s| {
        read_request(&mut s);
        hold(s);
    });
    conn.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    conn.send(&list_root()).unwrap();
    let t = Instant::now();
    let (reply, answered) = conn.recv_tracked();
    let e = reply.unwrap_err();
    assert!(!answered);
    assert!(e.is_transient());
    assert_eq!(e.to_string(), "i/o error: no data from slow.example for 0.3 s (read timeout)");
    assert!(t.elapsed() >= Duration::from_millis(250), "{:?}", t.elapsed());

    // the reply stops half way
    let (tx, sent_half) = mpsc::channel();
    let mut conn = served_by(move |mut s| {
        read_request(&mut s);
        let _ = s.write_all(&big_reply()[..100]);
        let _ = tx.send(());
        hold(s);
    });
    conn.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    conn.send(&list_root()).unwrap();
    // (that half is out before the client starts to wait, however slow the server thread is)
    sent_half.recv().unwrap();
    let (reply, answered) = conn.recv_tracked();
    assert!(answered, "part of a reply had arrived");
    assert_eq!(reply.unwrap_err().to_string(), "i/o error: no data from slow.example for 0.3 s (read timeout)");
}

#[test]
fn a_read_that_timed_out_is_retried_on_a_new_connection() {
    // The first connection takes the request and never answers; with a
    // retry the call still succeeds, on the second connection.
    struct FirstHangs {
        healthy: FakeConnector,
        attempts: AtomicUsize,
    }
    /// A connection that waits for its reply as long as it takes, so that
    /// a busy machine cannot make the second attempt time out as well.
    struct Patient(Box<dyn Stream>);
    impl Read for Patient {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl Write for Patient {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }
    impl Stream for Patient {
        fn set_read_timeout(&mut self, _: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Connector for FirstHangs {
        fn connect(&self, host: &str) -> pcloud_core::Result<Box<dyn Stream>> {
            if self.attempts.fetch_add(1, Ordering::SeqCst) > 0 {
                return Ok(Box::new(Patient(self.healthy.connect(host)?)));
            }
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let near = TcpStream::connect(listener.local_addr()?)?;
            let (far, _) = listener.accept()?;
            std::thread::spawn(move || hold(far));
            Ok(Box::new(near))
        }
    }
    let srv = FakeServer::new();
    let connector = FirstHangs { healthy: FakeConnector(srv.clone()), attempts: AtomicUsize::new(0) };
    let net = NetConfig { read_timeout: Some(Duration::from_millis(300)), ..fast_net(1) };
    let api = ApiClient::new(Box::new(connector), Some(HOST.into())).with_net(net);
    let t = Instant::now();
    api.call(&list_root()).unwrap();
    assert!(t.elapsed() >= Duration::from_millis(250));
    assert_eq!(srv.commands(), ["listfolder"]);
}
