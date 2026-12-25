//! Blocking TLS transport (rustls + system trust store) and binapi framing.

use crate::error::{Error, Result};
use crate::proto::{decode_value, Request, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// US binapi endpoint (what the official pcloudcc uses for US accounts). EU
/// accounts are moved automatically by a 2321 `location.binapi` reply; `--host` overrides.
pub const DEFAULT_HOST: &str = "binapi.pcloud.com";
pub const DEFAULT_PORT: u16 = 443;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub const READ_TIMEOUT: Duration = Duration::from_secs(180);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(120);
/// Largest response frame we accept (a recursive listfolder of a big tree can be large).
pub const MAX_RESPONSE: u32 = 256 << 20;

pub trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Something that can open a byte stream to an API host.
pub trait Connector: Send + Sync {
    fn connect(&self, host: &str) -> Result<Box<dyn Stream>>;
}

/// TLS over TCP/443 using rustls with the ring provider and the OS trust store.
pub struct TlsConnector {
    config: Arc<rustls::ClientConfig>,
    port: u16,
}

impl TlsConnector {
    pub fn new() -> Result<Self> {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            return Err(Error::Tls("no usable certificates in the system trust store".into()));
        }
        tracing::debug!(roots = added, load_errors = loaded.errors.len(), "loaded system trust store");
        // ring provider (no aws-lc / cmake build dependency); rustls marks it
        // deprecated only because it lacks post-quantum key exchange.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector { config: Arc::new(config), port: DEFAULT_PORT })
    }
}

impl Connector for TlsConnector {
    fn connect(&self, host: &str) -> Result<Box<dyn Stream>> {
        let addrs: Vec<_> = (host, self.port).to_socket_addrs()?.collect();
        let mut last = None;
        let mut tcp = None;
        for a in &addrs {
            match TcpStream::connect_timeout(a, CONNECT_TIMEOUT) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let tcp = match tcp {
            Some(t) => t,
            None => {
                return Err(last
                    .map(Error::Io)
                    .unwrap_or_else(|| Error::Protocol(format!("no addresses for {host}"))))
            }
        };
        tcp.set_read_timeout(Some(READ_TIMEOUT))?;
        tcp.set_write_timeout(Some(WRITE_TIMEOUT))?;
        tcp.set_nodelay(true)?;
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| Error::Tls(format!("invalid server name {host}")))?;
        let conn = rustls::ClientConnection::new(self.config.clone(), name).map_err(|e| Error::Tls(e.to_string()))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        // complete the handshake now so certificate errors surface here
        while tls.conn.is_handshaking() {
            tls.conn
                .complete_io(&mut tls.sock)
                .map_err(|e| Error::Tls(format!("TLS handshake with {host} failed: {e}")))?;
        }
        Ok(Box::new(tls))
    }
}

/// One API connection.
pub struct Conn {
    stream: Box<dyn Stream>,
    pub host: String,
}

impl Conn {
    pub fn new(stream: Box<dyn Stream>, host: String) -> Self {
        Conn { stream, host }
    }

    pub fn send(&mut self, req: &Request) -> Result<()> {
        let frame = req.encode()?;
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Send a request frame followed by its upload payload. The payload
    /// length must match the `data_len` declared in the frame header.
    pub fn send_with_data(&mut self, req: &Request, data: &[u8]) -> Result<()> {
        if req.data_len != Some(data.len() as u64) {
            return Err(Error::Encode("upload payload length does not match the request header".into()));
        }
        let frame = req.encode()?;
        self.stream.write_all(&frame)?;
        self.stream.write_all(data)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Read one response frame (u32 LE length + value).
    pub fn recv(&mut self) -> Result<Value> {
        self.recv_tracked().0
    }

    /// Like [`Conn::recv`], but also reports whether any response byte arrived
    /// before a failure. Mutations use this to retry only when the server
    /// cannot have answered (a stale keep-alive connection).
    pub fn recv_tracked(&mut self) -> (Result<Value>, bool) {
        let mut first = [0u8; 1];
        loop {
            match self.stream.read(&mut first) {
                Ok(0) => {
                    let e = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "connection closed before response");
                    return (Err(Error::Io(e)), false);
                }
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return (Err(Error::Io(e)), false),
            }
        }
        (self.recv_rest(first[0]), true)
    }

    fn recv_rest(&mut self, b0: u8) -> Result<Value> {
        let mut lenb = [b0, 0, 0, 0];
        self.stream.read_exact(&mut lenb[1..])?;
        let len = u32::from_le_bytes(lenb);
        if len > MAX_RESPONSE {
            return Err(Error::Protocol(format!("response frame too large ({len} bytes)")));
        }
        // grow incrementally so a hostile length cannot force a huge allocation up front
        let mut body = Vec::with_capacity((len as usize).min(1 << 20));
        (&mut self.stream).take(u64::from(len)).read_to_end(&mut body)?;
        if body.len() != len as usize {
            return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated response")));
        }
        Ok(decode_value(&body)?)
    }

    /// Read exactly `n` bytes of an out-of-band data payload.
    pub fn read_data(&mut self, n: u64, max: u64) -> Result<Vec<u8>> {
        if n > max {
            return Err(Error::Protocol(format!("data payload too large ({n} bytes)")));
        }
        let mut buf = Vec::with_capacity((n as usize).min(1 << 20));
        (&mut self.stream).take(n).read_to_end(&mut buf)?;
        if buf.len() as u64 != n {
            return Err(Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated data payload")));
        }
        Ok(buf)
    }
}
