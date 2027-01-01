//! Blocking TLS transport (rustls + system trust store) and binapi framing.
//!
//! A connection attempt (TCP connect plus TLS handshake) has one deadline,
//! [`NetConfig::connect_timeout`]: pCloud's front end sometimes accepts a
//! connection and then never answers the TLS handshake, and without the
//! deadline such a connection would hold up a call for minutes. The name
//! lookup before it is left to the system resolver and its own timeouts.
//! Failed attempts are reported as [`Error::Connect`], which says whether a
//! new attempt may help; the retry loop lives in [`crate::api`].
//!
//! Once connected, the read timeout is an idle timeout: it limits how long a
//! single read may wait for data, not how long a transfer may take.

use crate::error::{ConnectError, ConnectKind, ConnectStage, Error, Result};
use crate::net::NetConfig;
use crate::proto::{decode_value, Request, Value};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// US binapi endpoint (what the official pcloudcc uses for US accounts). EU
/// accounts are moved automatically by a 2321 `location.binapi` reply; `--host` overrides.
pub const DEFAULT_HOST: &str = "binapi.pcloud.com";
pub const DEFAULT_PORT: u16 = 443;
/// Largest response frame we accept (a recursive listfolder of a big tree can be large).
pub const MAX_RESPONSE: u32 = 256 << 20;

/// A byte stream to an API host.
pub trait Stream: Read + Write + Send {
    /// Limit how long a single read may wait for data (`None`: no limit).
    /// Streams without a socket underneath may ignore it.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        let _ = timeout;
        Ok(())
    }
}

impl Stream for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

impl Stream for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.sock.set_read_timeout(timeout)
    }
}

/// Something that can open a byte stream to an API host.
pub trait Connector: Send + Sync {
    fn connect(&self, host: &str) -> Result<Box<dyn Stream>>;
}

/// TLS over TCP/443 using rustls with the ring provider and the OS trust store.
pub struct TlsConnector {
    config: Arc<rustls::ClientConfig>,
    port: u16,
    connect_timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
}

impl TlsConnector {
    /// Trusts the certificates of the system trust store; default timeouts.
    pub fn new() -> Result<Self> {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots = rustls::RootCertStore::empty();
        let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 {
            return Err(Error::Tls("no usable certificates in the system trust store".into()));
        }
        tracing::debug!(roots = added, load_errors = loaded.errors.len(), "loaded system trust store");
        Self::with_roots(roots)
    }

    /// Trusts exactly `roots` (tests use this with their own certificate
    /// authority); default timeouts.
    pub fn with_roots(roots: rustls::RootCertStore) -> Result<Self> {
        // ring provider (no aws-lc / cmake build dependency); rustls marks it
        // deprecated only because it lacks post-quantum key exchange.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let net = NetConfig::default();
        Ok(TlsConnector {
            config: Arc::new(config),
            port: DEFAULT_PORT,
            connect_timeout: net.connect_timeout,
            read_timeout: net.read_timeout,
            write_timeout: net.write_timeout,
        })
    }

    /// Use the timeouts of `net`.
    pub fn with_net(mut self, net: &NetConfig) -> Self {
        self.connect_timeout = net.connect_timeout;
        self.read_timeout = net.read_timeout;
        self.write_timeout = net.write_timeout;
        self
    }

    /// Connect to another port than 443.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    fn io_failure(&self, host: &str, stage: ConnectStage, e: &std::io::Error) -> Error {
        let kind = io_kind(e);
        let detail = match (kind, self.connect_timeout) {
            // our own deadline: say how long that was
            (ConnectKind::TimedOut, Some(t)) if stage == ConnectStage::Tls => format!("not completed within {}", fmt_secs(t)),
            (ConnectKind::TimedOut, Some(t)) => format!("no answer within {}", fmt_secs(t)),
            _ if e.kind() == ErrorKind::UnexpectedEof => "the server closed the connection".into(),
            _ => e.to_string(),
        };
        Error::Connect(ConnectError::new(host, stage, kind, detail))
    }

    /// The addresses of `host`. The lookup is the system resolver's and has
    /// its own timeouts; the connection deadline starts once it has answered.
    fn resolve(&self, host: &str) -> Result<Vec<SocketAddr>> {
        let failed = |detail: String| Error::Connect(ConnectError::new(host, ConnectStage::Resolve, ConnectKind::Resolve, detail));
        let addrs: Vec<SocketAddr> = (host, self.port).to_socket_addrs().map_err(|e| failed(e.to_string()))?.collect();
        if addrs.is_empty() {
            return Err(failed("the name has no addresses".into()));
        }
        Ok(addrs)
    }

    /// TCP connect within the deadline. The time left is shared between the
    /// addresses still to try, so one that does not answer cannot use it all up.
    fn connect_tcp(&self, host: &str, addrs: &[SocketAddr], deadline: Option<Instant>) -> Result<TcpStream> {
        let mut worst: Option<std::io::Error> = None;
        for (i, addr) in addrs.iter().enumerate() {
            let attempt = match deadline {
                None => TcpStream::connect(addr),
                Some(d) => {
                    let share = d.saturating_duration_since(Instant::now()) / (addrs.len() - i) as u32;
                    if share.is_zero() {
                        Err(std::io::Error::from(ErrorKind::TimedOut))
                    } else {
                        TcpStream::connect_timeout(addr, share)
                    }
                }
            };
            match attempt {
                Ok(s) => return Ok(s),
                // report the most telling failure: a refusal rather than, say, an unreachable second address
                Err(e) if worst.as_ref().is_none_or(|w| rank(io_kind(&e)) > rank(io_kind(w))) => worst = Some(e),
                Err(_) => {}
            }
        }
        let e = worst.unwrap_or_else(|| ErrorKind::AddrNotAvailable.into());
        Err(self.io_failure(host, ConnectStage::Tcp, &e))
    }

    fn handshake_failure(&self, host: &str, e: &std::io::Error) -> Error {
        // rustls reports what it objects to (certificate, protocol, alert) as InvalidData
        let tls = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>());
        match tls {
            Some(t) => {
                let kind = if tls_error_is_final(t) { ConnectKind::Tls } else { ConnectKind::Io };
                Error::Connect(ConnectError::new(host, ConnectStage::Tls, kind, t.to_string()))
            }
            None if e.kind() == ErrorKind::InvalidData => {
                Error::Connect(ConnectError::new(host, ConnectStage::Tls, ConnectKind::Tls, e.to_string()))
            }
            None => self.io_failure(host, ConnectStage::Tls, e),
        }
    }
}

/// How a failed connect or handshake I/O call is classified.
fn io_kind(e: &std::io::Error) -> ConnectKind {
    match e.kind() {
        ErrorKind::ConnectionRefused => ConnectKind::Refused,
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof | ErrorKind::NotConnected => {
            ConnectKind::Reset
        }
        // a socket timeout is WouldBlock on Unix and TimedOut on Windows
        ErrorKind::TimedOut | ErrorKind::WouldBlock => ConnectKind::TimedOut,
        _ => ConnectKind::Io,
    }
}

fn rank(k: ConnectKind) -> u8 {
    match k {
        ConnectKind::Refused => 4,
        ConnectKind::Reset => 3,
        ConnectKind::TimedOut => 2,
        _ => 1,
    }
}

/// TLS errors that a new connection cannot fix: the server's certificate is
/// not acceptable, the two sides have no protocol version or cipher in
/// common, or the server rejected the handshake with an alert (other than
/// `internal_error`, which says the fault is the server's own). Anything else
/// (a garbled or unexpected message) may be a fault of this one connection.
/// Retrying never weakens the checks: every handshake is verified in full.
fn tls_error_is_final(e: &rustls::Error) -> bool {
    match e {
        rustls::Error::InvalidCertificate(_)
        | rustls::Error::NoCertificatesPresented
        | rustls::Error::UnsupportedNameType
        | rustls::Error::PeerIncompatible(_) => true,
        rustls::Error::AlertReceived(alert) => *alert != rustls::AlertDescription::InternalError,
        _ => false,
    }
}

fn fmt_secs(d: Duration) -> String {
    if d.subsec_millis() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{:.1} s", d.as_secs_f64())
    }
}

/// The socket during the TLS handshake: every read and write gets what is
/// left of the connection deadline as its timeout, so the handshake as a
/// whole cannot take longer, however slowly the server sends.
struct Handshaking<'a> {
    sock: &'a TcpStream,
    deadline: Option<Instant>,
}

impl Handshaking<'_> {
    fn arm(&self) -> std::io::Result<()> {
        if let Some(d) = self.deadline {
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            self.sock.set_read_timeout(Some(left))?;
            self.sock.set_write_timeout(Some(left))?;
        }
        Ok(())
    }
}

impl Read for Handshaking<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.sock.read(buf)
    }
}

impl Write for Handshaking<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.arm()?;
        self.sock.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

impl Connector for TlsConnector {
    fn connect(&self, host: &str) -> Result<Box<dyn Stream>> {
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| Error::Tls(format!("invalid server name {host}")))?;
        let addrs = self.resolve(host)?;
        // an absurdly long timeout (the addition would overflow) is no deadline at all
        let deadline = self.connect_timeout.and_then(|t| Instant::now().checked_add(t));
        let tcp = self.connect_tcp(host, &addrs, deadline)?;
        let tcp_err = |e: std::io::Error| self.io_failure(host, ConnectStage::Tcp, &e);
        tcp.set_nodelay(true).map_err(tcp_err)?;
        let conn = rustls::ClientConnection::new(self.config.clone(), name).map_err(|e| Error::Tls(e.to_string()))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        // Complete the handshake now, within the deadline, so that certificate
        // errors and a server that never answers both surface here.
        let mut io = Handshaking { sock: &tls.sock, deadline };
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut io).map_err(|e| self.handshake_failure(host, &e))?;
        }
        tls.sock.set_read_timeout(self.read_timeout).map_err(tcp_err)?;
        tls.sock.set_write_timeout(self.write_timeout).map_err(tcp_err)?;
        Ok(Box::new(tls))
    }
}

/// One API connection.
pub struct Conn {
    stream: Box<dyn Stream>,
    pub host: String,
    /// The read timeout last set with [`Conn::set_read_timeout`] (outer `None`: never set).
    read_timeout: Option<Option<Duration>>,
}

impl Conn {
    pub fn new(stream: Box<dyn Stream>, host: String) -> Self {
        Conn { stream, host, read_timeout: None }
    }

    /// Limit how long a single read may wait for data (`None`: no limit):
    /// an idle timeout, not a limit on the whole response.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        if self.read_timeout != Some(timeout) {
            self.stream.set_read_timeout(timeout)?;
            self.read_timeout = Some(timeout);
        }
        Ok(())
    }

    /// A read error; a socket timeout gets a message that says what happened.
    fn read_error(&self, e: std::io::Error) -> Error {
        // a socket timeout is WouldBlock on Unix and TimedOut on Windows
        if !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
            return Error::Io(e);
        }
        let msg = match self.read_timeout.flatten() {
            Some(t) => format!("no data from {} for {} (read timeout)", self.host, fmt_secs(t)),
            None => format!("timed out waiting for data from {}", self.host),
        };
        Error::Io(std::io::Error::new(ErrorKind::TimedOut, msg))
    }

    fn write_error(&self, e: std::io::Error) -> Error {
        if !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
            return Error::Io(e);
        }
        Error::Io(std::io::Error::new(ErrorKind::TimedOut, format!("{} stopped accepting data (write timeout)", self.host)))
    }

    fn write_all(&mut self, parts: &[&[u8]]) -> Result<()> {
        for p in parts {
            if let Err(e) = self.stream.write_all(p) {
                return Err(self.write_error(e));
            }
        }
        match self.stream.flush() {
            Ok(()) => Ok(()),
            Err(e) => Err(self.write_error(e)),
        }
    }

    pub fn send(&mut self, req: &Request) -> Result<()> {
        let frame = req.encode()?;
        self.write_all(&[&frame])
    }

    /// Send a request frame followed by its upload payload. The payload
    /// length must match the `data_len` declared in the frame header.
    pub fn send_with_data(&mut self, req: &Request, data: &[u8]) -> Result<()> {
        if req.data_len != Some(data.len() as u64) {
            return Err(Error::Encode("upload payload length does not match the request header".into()));
        }
        let frame = req.encode()?;
        self.write_all(&[&frame, data])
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
                    let e = std::io::Error::new(ErrorKind::UnexpectedEof, "connection closed before response");
                    return (Err(Error::Io(e)), false);
                }
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return (Err(self.read_error(e)), false),
            }
        }
        (self.recv_rest(first[0]), true)
    }

    fn recv_rest(&mut self, b0: u8) -> Result<Value> {
        let mut lenb = [b0, 0, 0, 0];
        if let Err(e) = self.stream.read_exact(&mut lenb[1..]) {
            return Err(self.read_error(e));
        }
        let len = u32::from_le_bytes(lenb);
        if len > MAX_RESPONSE {
            return Err(Error::Protocol(format!("response frame too large ({len} bytes)")));
        }
        // grow incrementally so a hostile length cannot force a huge allocation up front
        let mut body = Vec::with_capacity((len as usize).min(1 << 20));
        if let Err(e) = (&mut self.stream).take(u64::from(len)).read_to_end(&mut body) {
            return Err(self.read_error(e));
        }
        if body.len() != len as usize {
            return Err(Error::Io(std::io::Error::new(ErrorKind::UnexpectedEof, "truncated response")));
        }
        Ok(decode_value(&body)?)
    }

    /// Read exactly `n` bytes of an out-of-band data payload.
    pub fn read_data(&mut self, n: u64, max: u64) -> Result<Vec<u8>> {
        if n > max {
            return Err(Error::Protocol(format!("data payload too large ({n} bytes)")));
        }
        let mut buf = Vec::with_capacity((n as usize).min(1 << 20));
        if let Err(e) = (&mut self.stream).take(n).read_to_end(&mut buf) {
            return Err(self.read_error(e));
        }
        if buf.len() as u64 != n {
            return Err(Error::Io(std::io::Error::new(ErrorKind::UnexpectedEof, "truncated data payload")));
        }
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_errors_while_connecting_are_classified() {
        let kind = |k: ErrorKind| io_kind(&std::io::Error::from(k));
        assert_eq!(kind(ErrorKind::ConnectionRefused), ConnectKind::Refused);
        for k in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::UnexpectedEof,
            ErrorKind::NotConnected,
        ] {
            assert_eq!(kind(k), ConnectKind::Reset, "{k:?}");
        }
        // a socket timeout is WouldBlock on Unix and TimedOut on Windows
        for k in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            assert_eq!(kind(k), ConnectKind::TimedOut, "{k:?}");
        }
        for k in [
            ErrorKind::NetworkUnreachable,
            ErrorKind::HostUnreachable,
            ErrorKind::AddrNotAvailable,
            ErrorKind::PermissionDenied,
            ErrorKind::Other,
        ] {
            assert_eq!(kind(k), ConnectKind::Io, "{k:?}");
        }
        // of several addresses that failed, the most telling failure is reported
        assert!(rank(ConnectKind::Refused) > rank(ConnectKind::Reset));
        assert!(rank(ConnectKind::Reset) > rank(ConnectKind::TimedOut));
        assert!(rank(ConnectKind::TimedOut) > rank(ConnectKind::Io));
    }

    #[test]
    fn only_tls_errors_that_a_new_connection_cannot_fix_are_final() {
        use rustls::{AlertDescription, CertificateError, Error as E, InvalidMessage, PeerIncompatible};
        for e in [
            E::InvalidCertificate(CertificateError::UnknownIssuer),
            E::InvalidCertificate(CertificateError::Expired),
            E::InvalidCertificate(CertificateError::NotValidForName),
            E::NoCertificatesPresented,
            E::UnsupportedNameType,
            E::PeerIncompatible(PeerIncompatible::Tls12NotOffered),
            E::AlertReceived(AlertDescription::HandshakeFailure),
            E::AlertReceived(AlertDescription::ProtocolVersion),
        ] {
            assert!(tls_error_is_final(&e), "{e}");
        }
        for e in [
            E::AlertReceived(AlertDescription::InternalError),
            E::InvalidMessage(InvalidMessage::InvalidContentType),
            E::DecryptError,
            E::General("x".into()),
        ] {
            assert!(!tls_error_is_final(&e), "{e}");
        }
    }

    #[test]
    fn timeouts_are_shown_in_seconds() {
        assert_eq!(fmt_secs(Duration::from_secs(20)), "20 s");
        assert_eq!(fmt_secs(Duration::from_millis(300)), "0.3 s");
        assert_eq!(fmt_secs(Duration::from_millis(1500)), "1.5 s");
    }
}
