//! Local SOCKS5 CONNECT server and TCP relay.
//!
//! The relay inspects the first application request before forwarding it into
//! the network. The listener is intended to replace the old C proxy endpoint
//! used by the TUN-to-SOCKS tunnel.

use crate::desync::DesyncPart;
use crate::packets::{
    is_http_request, is_tls_client_hello, modify_http_request, parse_http_host,
    parse_tls_sni, rewrite_tls_sni_pattern, split_tls_record,
};
use crate::sender::apply_tcp_desync;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub struct DpiSettings {
    pub parts: Vec<DesyncPart>,
    pub oob_byte: Option<u8>,
    pub http_modifier_flags: u8,
    pub fake_sni_pattern: Option<String>,
    pub tls_record_split_position: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct Socks5Config {
    pub bind: SocketAddr,
    pub connect_timeout: Duration,
    pub dpi: DpiSettings,
}

impl Default for Socks5Config {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:1080".parse().expect("static socket address"),
            connect_timeout: Duration::from_secs(8),
            dpi: DpiSettings::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksError {
    Io(String),
    InvalidVersion,
    NoAcceptableAuthentication,
    UnsupportedCommand(u8),
    UnsupportedAddressType(u8),
    InvalidDomain,
}

impl std::fmt::Display for SocksError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "SOCKS5 I/O error: {error}"),
            Self::InvalidVersion => write!(f, "invalid SOCKS5 version"),
            Self::NoAcceptableAuthentication => write!(f, "no acceptable SOCKS5 authentication method"),
            Self::UnsupportedCommand(command) => write!(f, "unsupported SOCKS5 command: {command}"),
            Self::UnsupportedAddressType(kind) => write!(f, "unsupported SOCKS5 address type: {kind}"),
            Self::InvalidDomain => write!(f, "invalid SOCKS5 domain name"),
        }
    }
}
impl std::error::Error for SocksError {}

impl From<io::Error> for SocksError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl SocksTarget {
    pub fn to_socket_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::Ip(address) => Ok(vec![*address]),
            Self::Domain(host, port) => (host.as_str(), *port).to_socket_addrs().map(Iterator::collect),
        }
    }
}

/// Performs the SOCKS5 no-authentication negotiation.
pub fn negotiate_no_auth<S: Read + Write>(stream: &mut S) -> Result<(), SocksError> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;
    if header[0] != 5 {
        return Err(SocksError::InvalidVersion);
    }

    let method_count = header[1] as usize;
    let mut methods = vec![0u8; method_count];
    stream.read_exact(&mut methods)?;

    if methods.contains(&0) {
        stream.write_all(&[5, 0])?;
        stream.flush()?;
        Ok(())
    } else {
        stream.write_all(&[5, 0xff])?;
        stream.flush()?;
        Err(SocksError::NoAcceptableAuthentication)
    }
}

/// Reads and validates a SOCKS5 CONNECT request.
pub fn read_connect_request<R: Read>(stream: &mut R) -> Result<SocksTarget, SocksError> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 5 || header[2] != 0 {
        return Err(SocksError::InvalidVersion);
    }
    if header[1] != 1 {
        return Err(SocksError::UnsupportedCommand(header[1]));
    }

    let host = match header[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets)?;
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes)?;
            let port = u16::from_be_bytes(port_bytes);
            SocksTarget::Ip(SocketAddr::from((octets, port)))
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length)?;
            let mut bytes = vec![0u8; length[0] as usize];
            if bytes.is_empty() {
                return Err(SocksError::InvalidDomain);
            }
            stream.read_exact(&mut bytes)?;
            let domain = String::from_utf8(bytes).map_err(|_| SocksError::InvalidDomain)?;
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes)?;
            let port = u16::from_be_bytes(port_bytes);
            SocksTarget::Domain(domain, port)
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets)?;
            let mut port_bytes = [0u8; 2];
            stream.read_exact(&mut port_bytes)?;
            let port = u16::from_be_bytes(port_bytes);
            SocksTarget::Ip(SocketAddr::from((octets, port)))
        }
        kind => return Err(SocksError::UnsupportedAddressType(kind)),
    };

    match host {
        SocksTarget::Ip(address) if address.port() == 0 => Err(SocksError::InvalidDomain),
        SocksTarget::Domain(_, 0) => Err(SocksError::InvalidDomain),
        other => Ok(other),
    }
}

/// Writes a SOCKS5 reply with an IPv4 zero bind address.
pub fn write_reply<W: Write>(stream: &mut W, reply_code: u8) -> io::Result<()> {
    stream.write_all(&[5, reply_code, 0, 1, 0, 0, 0, 0, 0, 0])?;
    stream.flush()
}

pub fn start_socks5_server(
    config: Socks5Config,
    stop: Arc<AtomicBool>,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(config.bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let config = Arc::new(config);

    thread::Builder::new()
        .name("byedpi-socks5-listener".into())
        .spawn(move || {
            while !stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let config = Arc::clone(&config);
                        let stop = Arc::clone(&stop);
                        let _ = thread::Builder::new()
                            .name("byedpi-socks5-client".into())
                            .spawn(move || {
                                if let Err(error) = serve_client(stream, &config, &stop) {
                                    eprintln!("ByeDPI SOCKS5 client error: {error}");
                                }
                            });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => {
                        eprintln!("ByeDPI SOCKS5 listener error: {error}");
                        break;
                    }
                }
            }
        })?;

    Ok(address)
}

fn serve_client(
    mut client: TcpStream,
    config: &Socks5Config,
    stop: &AtomicBool,
) -> Result<(), SocksError> {
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    negotiate_no_auth(&mut client)?;

    let target = match read_connect_request(&mut client) {
        Ok(target) => target,
        Err(error) => {
            let reply = match error {
                SocksError::UnsupportedCommand(_) => 7,
                SocksError::UnsupportedAddressType(_) | SocksError::InvalidDomain => 8,
                _ => 1,
            };
            let _ = write_reply(&mut client, reply);
            return Err(error);
        }
    };

    let remote_address = target
        .to_socket_addrs()?
        .into_iter()
        .next()
        .ok_or_else(|| SocksError::Io("target DNS returned no addresses".into()))?;

    let mut remote = match TcpStream::connect_timeout(&remote_address, config.connect_timeout) {
        Ok(stream) => stream,
        Err(error) => {
            let _ = write_reply(&mut client, 5);
            return Err(SocksError::Io(error.to_string()));
        }
    };

    remote.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_millis(180)))?;
    remote.set_write_timeout(Some(Duration::from_secs(10)))?;
    write_reply(&mut client, 0)?;

    let Some(mut initial) = read_initial_payload(&mut client, stop)? else {
        return Ok(());
    };

    process_initial_payload(&remote, &mut initial, &config.dpi)
        .map_err(|error| SocksError::Io(error.to_string()))?;

    client.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut client_read = client.try_clone()?;
    let mut remote_write = remote.try_clone()?;
    let mut remote_read = remote.try_clone()?;
    let mut client_write = client.try_clone()?;

    let reverse = thread::Builder::new()
        .name("byedpi-socks5-downstream".into())
        .spawn(move || {
            let _ = io::copy(&mut remote_read, &mut client_write);
            let _ = client_write.shutdown(std::net::Shutdown::Write);
        })?;

    let mut buffer = [0u8; 32 * 1024];
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        match client_read.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                if let Err(error) = remote_write.write_all(&buffer[..count]) {
                    if error.kind() == io::ErrorKind::BrokenPipe {
                        break;
                    }
                    return Err(SocksError::Io(error.to_string()));
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(SocksError::Io(error.to_string())),
        }
    }

    let _ = remote_write.shutdown(std::net::Shutdown::Write);
    let _ = reverse.join();
    Ok(())
}

fn read_initial_payload(
    client: &mut TcpStream,
    stop: &AtomicBool,
) -> io::Result<Option<Vec<u8>>> {
    let mut payload = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let deadline = std::time::Instant::now() + Duration::from_millis(550);

    loop {
        if stop.load(Ordering::Acquire) || std::time::Instant::now() >= deadline {
            break;
        }
        match client.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                payload.extend_from_slice(&buffer[..count]);
                if payload.len() >= 64 * 1024 || initial_payload_complete(&payload) {
                    break;
                }
                if !looks_like_http_prefix(&payload) && !looks_like_tls_prefix(&payload) {
                    break;
                }
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }

    if payload.is_empty() {
        Ok(None)
    } else {
        Ok(Some(payload))
    }
}

fn looks_like_http_prefix(data: &[u8]) -> bool {
    const METHODS: [&[u8]; 9] = [
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ",
        b"CONNECT ", b"TRACE ", b"PATCH ",
    ];
    METHODS.iter().any(|method| {
        let compared = data.len().min(method.len());
        data[..compared] == method[..compared]
    })
}

fn looks_like_tls_prefix(data: &[u8]) -> bool {
    data.first() == Some(&0x16)
}

fn initial_payload_complete(data: &[u8]) -> bool {
    if data.starts_with(b"\x16\x03") && data.len() >= 5 {
        let length = u16::from_be_bytes([data[3], data[4]]) as usize;
        return data.len() >= 5 + length;
    }
    if looks_like_http_prefix(data) {
        return data.windows(4).any(|window| window == b"\r\n\r\n");
    }
    true
}

fn process_initial_payload(
    remote: &TcpStream,
    payload: &mut Vec<u8>,
    settings: &DpiSettings,
) -> io::Result<()> {
    if is_http_request(payload) && settings.http_modifier_flags != 0 {
        let _ = modify_http_request(payload, settings.http_modifier_flags);
    }

    if is_tls_client_hello(payload) {
        if let Some(pattern) = &settings.fake_sni_pattern {
            let _ = rewrite_tls_sni_pattern(payload, pattern, 0xD1_5A_0001);
        }

        if let Some(offset) = settings.tls_record_split_position {
            if let Ok(split) = split_tls_record(payload, offset) {
                *payload = split;
            }
        }
    }

    if settings.parts.is_empty() {
        remote.write_all(payload)
    } else {
        let count = apply_tcp_desync(remote, payload, &settings.parts, &[], settings.oob_byte)
            .map_err(|error| io::Error::other(error.to_string()))?;
        if count < payload.len() {
            remote.write_all(&payload[count..])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_ipv4_socks_connect_request() {
        let request = [5, 1, 0, 1, 192, 0, 2, 10, 1, 187];
        let target = read_connect_request(&mut Cursor::new(request)).unwrap();
        assert_eq!(
            target,
            SocksTarget::Ip(SocketAddr::from(([192, 0, 2, 10], 443)))
        );
    }

    #[test]
    fn parses_domain_socks_connect_request() {
        let mut request = vec![5, 1, 0, 3, 11];
        request.extend_from_slice(b"example.org");
        request.extend_from_slice(&[0x01, 0xbb]);
        let target = read_connect_request(&mut Cursor::new(request)).unwrap();
        assert_eq!(target, SocksTarget::Domain("example.org".into(), 443));
    }

    #[test]
    fn parses_ipv6_socks_connect_request() {
        let mut request = vec![5, 1, 0, 4];
        request.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        request.extend_from_slice(&[0, 80]);
        let target = read_connect_request(&mut Cursor::new(request)).unwrap();
        assert_eq!(
            target,
            SocksTarget::Ip(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 80)))
        );
    }

    #[test]
    fn rejects_udp_associate_until_udp_relay_is_implemented() {
        let request = [5, 3, 0, 1, 127, 0, 0, 1, 0x04, 0x38];
        assert_eq!(
            read_connect_request(&mut Cursor::new(request)),
            Err(SocksError::UnsupportedCommand(3))
        );
    }

    #[test]
    fn writes_standard_success_reply() {
        let mut output = Vec::new();
        write_reply(&mut output, 0).unwrap();
        assert_eq!(output, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn detects_http_and_tls_first_payload_boundaries() {
        assert!(initial_payload_complete(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"));
        assert!(!initial_payload_complete(b"GET / HTTP/1.1\r\nHost: test\r\n"));
        assert!(!initial_payload_complete(&[0x16, 0x03, 0x01, 0, 8, 1, 2]));
        assert!(initial_payload_complete(&[0x16, 0x03, 0x01, 0, 2, 1, 2]));
    }

    #[test]
    fn host_filter_helpers_are_available_for_engine() {
        let request = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let host = parse_http_host(request).unwrap();
        assert_eq!(&request[host.range], b"example.org");
        assert!(parse_tls_sni(&[]).is_none());
    }
}
