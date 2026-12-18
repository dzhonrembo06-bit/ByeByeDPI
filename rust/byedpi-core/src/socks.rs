//! Local SOCKS5 CONNECT server and TCP relay.
//!
//! The relay inspects the first application request before forwarding it into
//! the network. The listener is intended to replace the old C proxy endpoint
//! used by the TUN-to-SOCKS tunnel.

use crate::desync::DesyncPart;
#[cfg(test)]
use crate::desync::OffsetSpec;
use crate::packets::{parse_http_host, parse_tls_sni};
use crate::sender::apply_tcp_desync;
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, ToSocketAddrs,
    UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const PROTO_TCP: u8 = 0x01;
const PROTO_UDP: u8 = 0x02;
const PROTO_HTTP: u8 = 0x04;
const PROTO_HTTPS: u8 = 0x08;
const PROTO_IPV4: u8 = 0x10;

#[derive(Debug, Clone, Default)]
pub struct DpiGroupSettings {
    pub protocol_mask: u8,
    pub hosts: Vec<String>,
    pub parts: Vec<DesyncPart>,
    pub tls_record_offsets: Vec<crate::desync::OffsetSpec>,
    pub oob_byte: Option<u8>,
    pub http_modifier_flags: u8,
    pub fake_sni_patterns: Vec<String>,
    pub fake_ttl: Option<u8>,
    pub fake_offset: Option<crate::desync::OffsetSpec>,
    pub fake_randomize: bool,
    pub fake_use_original: bool,
    pub fake_tls_size: Option<i64>,
    pub tls_minor: Option<u8>,
    pub udp_fake_count: u32,
    pub drop_sack: bool,
    pub detect_flags: u8,
    pub priority: i32,
    pub tcp_md5_sig: bool,
    pub port_range: Option<(u16, u16)>,
    pub rounds: Option<(u32, u32)>,
    pub fake_data: Option<Vec<u8>>,
    pub auto_mode_flags: u8,
}

impl DpiGroupSettings {
    fn matches_ip_family(&self, destination: std::net::SocketAddr) -> bool {
        if self
            .port_range
            .is_some_and(|(first, last)| destination.port() < first || destination.port() > last)
        {
            return false;
        }
        if self.protocol_mask & PROTO_IPV4 == 0 {
            return true;
        }
        destination.is_ipv4()
            || matches!(destination, std::net::SocketAddr::V6(address) if address.ip().to_ipv4_mapped().is_some())
    }

    fn matches_host(&self, payload: &[u8]) -> bool {
        if self.hosts.is_empty() {
            return true;
        }
        let range = crate::packets::parse_tls_sni(payload).or_else(|| {
            crate::packets::parse_http_host(payload)
                .ok()
                .map(|host| host.range)
        });
        let Some(range) = range else {
            return false;
        };
        let Some(host) = payload.get(range) else {
            return false;
        };
        let host = host.iter().map(u8::to_ascii_lowercase).collect::<Vec<_>>();
        self.hosts.iter().any(|entry| {
            let candidate = entry.as_bytes();
            host == candidate
                || (host.len() > candidate.len()
                    && host.ends_with(candidate)
                    && host[host.len() - candidate.len() - 1] == b'.')
        })
    }

    pub fn matches_tcp_payload(&self, payload: &[u8], destination: std::net::SocketAddr) -> bool {
        if self.protocol_mask & PROTO_UDP != 0 || !self.matches_ip_family(destination) {
            return false;
        }
        let selected = self.protocol_mask & (PROTO_HTTP | PROTO_HTTPS);
        let protocol_matches = if self.protocol_mask & !PROTO_IPV4 == 0 {
            true
        } else {
            (selected & PROTO_HTTP != 0 && crate::packets::is_http_request(payload))
                || (selected & PROTO_HTTPS != 0 && crate::packets::is_tls_client_hello(payload))
        };
        protocol_matches && self.matches_host(payload)
    }

    pub fn matches_udp_destination(&self, destination: std::net::SocketAddr) -> bool {
        self.protocol_mask & PROTO_TCP == 0
            && self.protocol_mask & (PROTO_HTTP | PROTO_HTTPS) == 0
            && self.matches_ip_family(destination)
    }

    pub fn transform_tcp_payload(&self, payload: &mut Vec<u8>) {
        if crate::packets::is_http_request(payload) {
            if self.http_modifier_flags != 0 {
                let _ = crate::packets::modify_http_request(payload, self.http_modifier_flags);
            }
            return;
        }
        if crate::packets::is_tls_client_hello(payload) {
            if let Some(minor) = self.tls_minor {
                if payload.len() >= 3 {
                    payload[2] = minor;
                }
            }
            self.apply_tls_record_offsets(payload);
        }
    }

    fn apply_tls_record_offsets(&self, payload: &mut Vec<u8>) {
        if self.tls_record_offsets.is_empty() || !crate::packets::is_tls_client_hello(payload) {
            return;
        }
        let original = payload.clone();
        let mut positions = Vec::new();
        let mut cursor = 0usize;
        let mut random_seed = 0xD15A_0001_u64;

        for spec in &self.tls_record_offsets {
            for repeat in 0..spec.effective_repeat() {
                let adjusted = crate::desync::OffsetSpec {
                    position: spec
                        .position
                        .saturating_add(spec.step.saturating_mul(repeat as i64)),
                    repeat: 0,
                    step: 0,
                    ..*spec
                };
                let Some(mut position) =
                    crate::desync::resolve_offset(adjusted, &original, cursor, random_seed)
                else {
                    break;
                };
                random_seed = random_seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1);

                if adjusted.position < 0
                    || adjusted.anchor != crate::desync::Anchor::None
                    || adjusted.relative != crate::desync::RelativePosition::Absolute
                {
                    position = position.saturating_sub(crate::packets::TLS_RECORD_HEADER);
                }
                if positions.last().is_some_and(|last| position <= *last) {
                    return;
                }
                positions.push(position);
                cursor = position + crate::packets::TLS_RECORD_HEADER;
            }
        }

        if let Ok(split) = crate::packets::split_tls_record_at_positions(&original, &positions) {
            *payload = split;
        }
    }
}

#[derive(Debug, Clone)]
pub struct DpiSettings {
    // Legacy flattened fields are retained for import/export compatibility.
    pub parts: Vec<DesyncPart>,
    pub oob_byte: Option<u8>,
    pub http_modifier_flags: u8,
    pub fake_sni_pattern: Option<String>,
    pub tls_record_split_position: Option<usize>,
    pub tls_record_offsets: Vec<crate::desync::OffsetSpec>,
    pub protocol_mask: u8,
    pub host_filter: Option<String>,
    pub no_domain: bool,
    pub default_ttl: Option<u8>,
    pub fake_ttl: Option<u8>,
    pub udp_fake_count: u32,
    pub udp_enabled: bool,
    pub tcp_fast_open: bool,
    pub drop_sack: bool,

    // Active Rust engine configuration.
    pub bind: SocketAddr,
    pub outbound_bind: Option<IpAddr>,
    pub max_connections: usize,
    pub buffer_size: usize,
    pub disable_udp: bool,
    pub groups: Vec<DpiGroupSettings>,
}

impl Default for DpiSettings {
    fn default() -> Self {
        Self {
            parts: Vec::new(),
            oob_byte: None,
            http_modifier_flags: 0,
            fake_sni_pattern: None,
            tls_record_split_position: None,
            tls_record_offsets: Vec::new(),
            protocol_mask: 0,
            host_filter: None,
            no_domain: false,
            default_ttl: None,
            fake_ttl: None,
            udp_fake_count: 0,
            udp_enabled: false,
            tcp_fast_open: false,
            drop_sack: false,
            bind: "127.0.0.1:1080".parse().expect("static socket address"),
            outbound_bind: None,
            max_connections: 512,
            buffer_size: 16_384,
            disable_udp: false,
            groups: vec![DpiGroupSettings::default()],
        }
    }
}

impl DpiSettings {
    pub fn select_tcp_group(
        &self,
        payload: &[u8],
        destination: std::net::SocketAddr,
    ) -> Option<usize> {
        self.groups
            .iter()
            .position(|group| group.matches_tcp_payload(payload, destination))
    }

    pub fn select_udp_group(&self, destination: std::net::SocketAddr) -> Option<usize> {
        if self.disable_udp {
            return None;
        }
        self.groups
            .iter()
            .position(|group| group.matches_udp_destination(destination))
    }

    pub fn transform_tcp_payload(&self, group_index: usize, payload: &mut Vec<u8>) -> bool {
        let Some(group) = self.groups.get(group_index) else {
            return false;
        };
        group.transform_tcp_payload(payload);
        true
    }

    pub fn resolve_domain(&self, target: &SocksTarget) -> io::Result<Vec<std::net::SocketAddr>> {
        match target {
            SocksTarget::Ip(address) => Ok(vec![*address]),
            SocksTarget::Domain(_, _) if self.no_domain => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "domain resolution is disabled by -N",
            )),
            SocksTarget::Domain(host, port) => (host.as_str(), *port)
                .to_socket_addrs()
                .map(|addresses| addresses.collect()),
        }
    }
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
            Self::NoAcceptableAuthentication => {
                write!(f, "no acceptable SOCKS5 authentication method")
            }
            Self::UnsupportedCommand(command) => write!(f, "unsupported SOCKS5 command: {command}"),
            Self::UnsupportedAddressType(kind) => {
                write!(f, "unsupported SOCKS5 address type: {kind}")
            }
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
            Self::Domain(host, port) => (host.as_str(), *port)
                .to_socket_addrs()
                .map(|addresses| addresses.collect()),
        }
    }

    fn port(&self) -> u16 {
        match self {
            Self::Ip(address) => address.port(),
            Self::Domain(_, port) => *port,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksCommand {
    Connect,
    UdpAssociate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocksRequest {
    pub command: SocksCommand,
    pub target: SocksTarget,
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

/// Reads a SOCKS5 CONNECT or UDP ASSOCIATE request.
pub fn read_request<R: Read>(stream: &mut R) -> Result<SocksRequest, SocksError> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 5 || header[2] != 0 {
        return Err(SocksError::InvalidVersion);
    }
    let command = match header[1] {
        1 => SocksCommand::Connect,
        3 => SocksCommand::UdpAssociate,
        command => return Err(SocksError::UnsupportedCommand(command)),
    };

    let target = match header[3] {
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

    if command == SocksCommand::Connect && target.port() == 0 {
        return Err(SocksError::InvalidDomain);
    }

    Ok(SocksRequest { command, target })
}

/// Reads a CONNECT request and rejects other SOCKS5 commands.
pub fn read_connect_request<R: Read>(stream: &mut R) -> Result<SocksTarget, SocksError> {
    let request = read_request(stream)?;
    if request.command != SocksCommand::Connect {
        return Err(SocksError::UnsupportedCommand(3));
    }
    Ok(request.target)
}

/// Writes a SOCKS5 reply with an IPv4 zero bind address.
pub fn write_reply<W: Write>(stream: &mut W, reply_code: u8) -> io::Result<()> {
    stream.write_all(&[5, reply_code, 0, 1, 0, 0, 0, 0, 0, 0])?;
    stream.flush()
}

pub fn serve_socks5_server(config: Socks5Config, stop: Arc<AtomicBool>) -> io::Result<()> {
    let listener = TcpListener::bind(config.bind)?;
    run_socks5_listener(listener, config, stop)
}

/// Convenience wrapper for native Rust callers which want a background listener.
pub fn start_socks5_server(config: Socks5Config, stop: Arc<AtomicBool>) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(config.bind)?;
    let address = listener.local_addr()?;
    thread::Builder::new()
        .name("byedpi-socks5-listener".into())
        .spawn(move || {
            if let Err(error) = run_socks5_listener(listener, config, stop) {
                eprintln!("ByeDPI SOCKS5 listener stopped with error: {error}");
            }
        })?;
    Ok(address)
}

fn run_socks5_listener(
    listener: TcpListener,
    config: Socks5Config,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    let config = Arc::new(config);
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = config.dpi.max_connections.max(1);

    while !stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let mut current = active.load(Ordering::Acquire);
                let reserved = loop {
                    if current >= maximum {
                        break false;
                    }
                    match active.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break true,
                        Err(actual) => current = actual,
                    }
                };
                if !reserved {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    continue;
                }

                let config = Arc::clone(&config);
                let stop = Arc::clone(&stop);
                let active = Arc::clone(&active);
                let _ = thread::Builder::new()
                    .name("byedpi-socks5-client".into())
                    .spawn(move || {
                        let _guard = ActiveConnection(active);
                        if let Err(error) = serve_client(stream, &config, &stop) {
                            if !stop.load(Ordering::Acquire) {
                                eprintln!("ByeDPI SOCKS5 client error: {error}");
                            }
                        }
                    });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }

    Ok(())
}

struct ActiveConnection(Arc<AtomicUsize>);

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_client(
    mut client: TcpStream,
    config: &Socks5Config,
    stop: &AtomicBool,
) -> Result<(), SocksError> {
    client.set_nodelay(true)?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    negotiate_no_auth(&mut client)?;

    let request = match read_request(&mut client) {
        Ok(request) => request,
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

    if request.command == SocksCommand::UdpAssociate {
        if config.dpi.disable_udp {
            let _ = write_reply(&mut client, 7);
            return Err(SocksError::UnsupportedCommand(3));
        }
        return serve_udp_associate(client, request.target, config, stop)
            .map_err(|error| SocksError::Io(error.to_string()));
    }
    let target = request.target;

    let remote_address = match config.dpi.resolve_domain(&target)?.into_iter().next() {
        Some(address) => address,
        None => {
            let _ = write_reply(&mut client, 4);
            return Err(SocksError::Io("target DNS returned no addresses".into()));
        }
    };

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

    process_initial_payload(&mut remote, remote_address, &mut initial, &config.dpi)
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

fn bind_dual_stack_udp() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_reuse_address(true)?;
    let address = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0));
    socket.bind(&address.into())?;
    Ok(socket.into())
}

fn serve_udp_associate(
    mut control: TcpStream,
    _requested_client: SocksTarget,
    config: &Socks5Config,
    stop: &AtomicBool,
) -> io::Result<()> {
    let peer_ip = control.peer_addr()?.ip();
    let local_ip = control.local_addr()?.ip();
    let socket = bind_dual_stack_udp()?;
    let udp_address = socket.local_addr()?;
    let advertised_ip = if config.bind.ip().is_unspecified() {
        local_ip
    } else {
        config.bind.ip()
    };
    write_udp_associate_reply(
        &mut control,
        SocketAddr::new(advertised_ip, udp_address.port()),
    )?;

    control.set_read_timeout(Some(Duration::from_millis(250)))?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let mut client_udp: Option<SocketAddr> = None;
    let mut packet = vec![0u8; 65_535];
    let mut control_probe = [0u8; 1];

    while !stop.load(Ordering::Acquire) {
        match control.peek(&mut control_probe) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }

        let (count, source) = match socket.recv_from(&mut packet) {
            Ok(received) => received,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::TimedOut =>
            {
                continue
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };

        if normalize_ip(source.ip()) != normalize_ip(peer_ip) {
            continue;
        }
        match client_udp {
            None => client_udp = Some(source),
            Some(expected) if expected != source => continue,
            _ => {}
        }

        let Some((target, payload)) = parse_udp_packet(&packet[..count]) else {
            continue;
        };
        let destination = match target.to_socket_addrs()?.into_iter().next() {
            Some(destination) => destination,
            None => continue,
        };

        let sent = socket.send_to(payload, destination)?;
        if sent != payload.len() {
            continue;
        }

        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut response = vec![0u8; 65_535];
        let response_result = socket.recv_from(&mut response);
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;

        let Ok((response_len, remote_source)) = response_result else {
            continue;
        };
        if normalize_socket_addr(remote_source) != normalize_socket_addr(destination) {
            continue;
        }

        let mut wrapped = Vec::with_capacity(response_len + 22);
        encode_udp_packet(remote_source, &response[..response_len], &mut wrapped);
        if let Some(client_address) = client_udp {
            let _ = socket.send_to(&wrapped, client_address);
        }
    }

    Ok(())
}

fn write_udp_associate_reply<W: Write>(stream: &mut W, address: SocketAddr) -> io::Result<()> {
    let mut reply = vec![5, 0, 0];
    match address.ip() {
        IpAddr::V4(ip) => {
            reply.push(1);
            reply.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            reply.push(4);
            reply.extend_from_slice(&ip.octets());
        }
    }
    reply.extend_from_slice(&address.port().to_be_bytes());
    stream.write_all(&reply)?;
    stream.flush()
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(address) => {
            let octets = address.octets();
            if octets[..10] == [0; 10] && octets[10..12] == [0xff, 0xff] {
                IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ))
            } else {
                IpAddr::V6(address)
            }
        }
    }
}

fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(address.ip()), address.port())
}

fn parse_udp_packet(packet: &[u8]) -> Option<(SocksTarget, &[u8])> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let mut cursor = 4;
    let target_host = match packet[3] {
        1 => {
            let octets: [u8; 4] = packet.get(cursor..cursor + 4)?.try_into().ok()?;
            cursor += 4;
            IpAddr::V4(Ipv4Addr::from(octets)).to_string()
        }
        3 => {
            let length = *packet.get(cursor)? as usize;
            cursor += 1;
            let name = std::str::from_utf8(packet.get(cursor..cursor + length)?).ok()?;
            cursor += length;
            name.to_owned()
        }
        4 => {
            let octets: [u8; 16] = packet.get(cursor..cursor + 16)?.try_into().ok()?;
            cursor += 16;
            IpAddr::V6(Ipv6Addr::from(octets)).to_string()
        }
        _ => return None,
    };
    let port_bytes: [u8; 2] = packet.get(cursor..cursor + 2)?.try_into().ok()?;
    cursor += 2;
    let port = u16::from_be_bytes(port_bytes);
    if port == 0 || cursor > packet.len() {
        return None;
    }

    let target = match target_host.parse::<IpAddr>() {
        Ok(ip) => SocksTarget::Ip(SocketAddr::new(ip, port)),
        Err(_) => SocksTarget::Domain(target_host, port),
    };
    Some((target, &packet[cursor..]))
}

fn encode_udp_packet(source: SocketAddr, payload: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(&[0, 0, 0]);
    match normalize_ip(source.ip()) {
        IpAddr::V4(ip) => {
            output.push(1);
            output.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            output.push(4);
            output.extend_from_slice(&ip.octets());
        }
    }
    output.extend_from_slice(&source.port().to_be_bytes());
    output.extend_from_slice(payload);
}

fn read_initial_payload(client: &mut TcpStream, stop: &AtomicBool) -> io::Result<Option<Vec<u8>>> {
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
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
        b"TRACE ",
        b"PATCH ",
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
    remote: &mut TcpStream,
    destination: SocketAddr,
    payload: &mut Vec<u8>,
    settings: &DpiSettings,
) -> io::Result<()> {
    let Some(group_index) = settings.select_tcp_group(payload, destination) else {
        return remote.write_all(payload);
    };
    settings.transform_tcp_payload(group_index, payload);

    let group = &settings.groups[group_index];
    if group.parts.is_empty() {
        return remote.write_all(payload);
    }

    let count = apply_tcp_desync(remote, payload, group, &[])
        .map_err(|error| io::Error::other(error.to_string()))?;
    if count < payload.len() {
        remote.write_all(&payload[count..])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desync::OffsetSpec;
    use std::io::Cursor;

    #[test]
    fn strategy_groups_keep_tcp_and_udp_options_separate() {
        let mut settings = DpiSettings::default();
        settings.groups[0].protocol_mask = PROTO_TCP | PROTO_HTTP | PROTO_HTTPS;
        settings.groups[0].parts.push(DesyncPart {
            mode: crate::DesyncMethod::Split,
            offset: OffsetSpec {
                position: 1,
                ..OffsetSpec::default()
            },
        });
        settings.groups.push(DpiGroupSettings {
            protocol_mask: PROTO_UDP,
            udp_fake_count: 2,
            ..DpiGroupSettings::default()
        });
        settings.groups.push(DpiGroupSettings::default());

        let destination = "203.0.113.1:443".parse().unwrap();
        assert_eq!(
            settings.select_tcp_group(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n", destination),
            Some(0)
        );
        assert_eq!(
            settings.select_tcp_group(&[0x16, 0x03, 0x01, 0, 1, 1], destination),
            Some(0)
        );
        assert_eq!(
            settings.select_tcp_group(b"not-http-or-tls", destination),
            Some(2)
        );
        assert_eq!(settings.select_udp_group(destination), Some(1));
    }

    #[test]
    fn host_filter_matches_subdomains_not_partial_labels() {
        let group = DpiGroupSettings {
            protocol_mask: PROTO_TCP | PROTO_HTTP,
            hosts: vec!["example.org".into()],
            ..DpiGroupSettings::default()
        };
        let destination = "203.0.113.1:80".parse().unwrap();

        assert!(group.matches_tcp_payload(
            b"GET / HTTP/1.1\r\nHost: sub.example.org\r\n\r\n",
            destination
        ));
        assert!(!group.matches_tcp_payload(
            b"GET / HTTP/1.1\r\nHost: notexample.org\r\n\r\n",
            destination
        ));
        assert!(
            !group.matches_tcp_payload(b"GET / HTTP/1.1\r\nHost: other.net\r\n\r\n", destination)
        );
    }

    #[test]
    fn no_domain_prevents_dns_resolution_but_keeps_ip_targets() {
        let settings = DpiSettings {
            no_domain: true,
            ..DpiSettings::default()
        };
        let ip = SocksTarget::Ip("192.0.2.1:443".parse().unwrap());
        assert_eq!(
            settings.resolve_domain(&ip).unwrap(),
            vec!["192.0.2.1:443".parse().unwrap()]
        );
        let domain = SocksTarget::Domain("example.org".into(), 443);
        assert_eq!(
            settings.resolve_domain(&domain).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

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
            SocksTarget::Ip(SocketAddr::from((
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                80
            )))
        );
    }

    #[test]
    fn parses_udp_associate_request() {
        let request = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];
        let parsed = read_request(&mut Cursor::new(request)).unwrap();
        assert_eq!(parsed.command, SocksCommand::UdpAssociate);
        assert_eq!(
            parsed.target,
            SocksTarget::Ip(SocketAddr::from(([0, 0, 0, 0], 0)))
        );
    }

    #[test]
    fn parses_and_encodes_socks_udp_datagrams() {
        let mut packet = vec![0, 0, 0, 3, 11];
        packet.extend_from_slice(b"example.org");
        packet.extend_from_slice(&[0, 53]);
        packet.extend_from_slice(b"dns-query");
        let (target, payload) = parse_udp_packet(&packet).unwrap();
        assert_eq!(target, SocksTarget::Domain("example.org".into(), 53));
        assert_eq!(payload, b"dns-query");

        let source = SocketAddr::from(([1, 1, 1, 1], 53));
        let mut encoded = Vec::new();
        encode_udp_packet(source, b"dns-reply", &mut encoded);
        let (reply_target, reply_payload) = parse_udp_packet(&encoded).unwrap();
        assert_eq!(reply_target, SocksTarget::Ip(source));
        assert_eq!(reply_payload, b"dns-reply");
    }

    #[test]
    fn normalizes_ipv4_mapped_ipv6_addresses() {
        let mapped = IpAddr::V6("::ffff:192.0.2.10".parse().unwrap());
        let ipv4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(normalize_ip(mapped), ipv4);
        assert_eq!(
            normalize_socket_addr(SocketAddr::new(mapped, 53)),
            SocketAddr::new(ipv4, 53)
        );
    }

    #[test]
    fn rejects_fragmented_socks_udp_datagrams() {
        let packet = [0, 0, 1, 1, 1, 1, 1, 1, 0, 53, 7];
        assert!(parse_udp_packet(&packet).is_none());
    }

    #[test]
    fn writes_standard_success_reply() {
        let mut output = Vec::new();
        write_reply(&mut output, 0).unwrap();
        assert_eq!(output, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn detects_http_and_tls_first_payload_boundaries() {
        assert!(initial_payload_complete(
            b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"
        ));
        assert!(!initial_payload_complete(
            b"GET / HTTP/1.1\r\nHost: test\r\n"
        ));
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
