//! Rust TUN-to-userspace-stack bridge.
//!
//! Android supplies the already-authorized TUN file descriptor from
//! VpnService. The rest of the packet bridge, TCP/IP stack, TCP/UDP flow
//! handling and DPI processing run in Rust.

use byedpi_core::{desync::DesyncPart, sender::apply_tcp_desync, socks::DpiSettings};
use futures::{Sink, SinkExt, Stream, StreamExt};
use netstack_smoltcp::{tcp::TcpStream as StackTcpStream, StackBuilder};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{mpsc, Mutex},
    time::{sleep, timeout, Instant},
};
use tokio_util::sync::CancellationToken;

pub trait SocketProtector: Send + Sync + 'static {
    /// Calls Android VpnService.protect(fd) for an outbound socket.
    fn protect(&self, fd: RawFd) -> io::Result<()>;
}

#[derive(Default)]
pub struct NoopSocketProtector;

impl SocketProtector for NoopSocketProtector {
    fn protect(&self, _fd: RawFd) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct TunnelConfig {
    pub mtu: usize,
    pub tcp_buffer_size: u32,
    pub dpi: DpiSettings,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            mtu: 8500,
            tcp_buffer_size: 256 * 1024,
            dpi: DpiSettings::default(),
        }
    }
}

impl TunnelConfig {
    pub fn from_args(args: &[String]) -> Result<Self, byedpi_core::args::DpiArgsError> {
        let dpi = DpiSettings::from_args(args)?;
        Ok(Self {
            mtu: 8500,
            tcp_buffer_size: 256 * 1024,
            dpi,
        })
    }
}

type FlowKey = (SocketAddr, SocketAddr);

/// Runs the pure-Rust IP stack on a duplicate of the Android VpnService TUN fd.
///
/// The caller retains ownership of its original file descriptor. Cancellation
/// tears down the forwarding tasks and drops the duplicated descriptor.
pub async fn run_tunnel_fd(
    tun_fd: RawFd,
    config: TunnelConfig,
    protector: Arc<dyn SocketProtector>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let (tun_reader, tun_writer) = TunFd::split(tun_fd)?;

    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .stack_buffer_size(2048)
        .tcp_buffer_size(1024)
        .tcp_recv_buffer_size(config.tcp_buffer_size)
        .tcp_send_buffer_size(config.tcp_buffer_size)
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(config.mtu)
        .build()?;

    if let Some(runner) = runner {
        tokio::spawn(runner);
    }

    let (mut stack_sink, mut stack_stream) = stack.split();

    let cancel_in = cancel.clone();
    let tun_to_stack = tokio::spawn(async move {
        let mut reader = tun_reader;
        loop {
            let packet = tokio::select! {
                _ = cancel_in.cancelled() => return Ok::<(), io::Error>(()),
                packet = reader.next() => packet,
            };
            match packet {
                Some(Ok(packet)) => stack_sink.send(packet).await?,
                Some(Err(error)) => return Err(error),
                None => return Ok(()),
            }
        }
    });

    let cancel_out = cancel.clone();
    let stack_to_tun = tokio::spawn(async move {
        let mut writer = tun_writer;
        loop {
            let packet = tokio::select! {
                _ = cancel_out.cancelled() => return Ok::<(), io::Error>(()),
                packet = stack_stream.next() => packet,
            };
            match packet {
                Some(Ok(packet)) => writer.send(packet).await?,
                Some(Err(error)) => return Err(error),
                None => return Ok(()),
            }
        }
    });

    let tcp_task = if let Some(listener) = tcp_listener {
        let dpi = config.dpi.clone();
        let protector = Arc::clone(&protector);
        let cancel_tcp = cancel.clone();
        Some(tokio::spawn(async move {
            accept_tcp_flows(listener, dpi, protector, cancel_tcp).await
        }))
    } else {
        None
    };

    let udp_task = if let Some(socket) = udp_socket {
        let protector = Arc::clone(&protector);
        let dpi = config.dpi.clone();
        let cancel_udp = cancel.clone();
        Some(tokio::spawn(async move {
            forward_udp_flows(socket, dpi, protector, cancel_udp).await
        }))
    } else {
        None
    };

    cancel.cancelled().await;
    tun_to_stack.abort();
    stack_to_tun.abort();
    if let Some(task) = tcp_task {
        task.abort();
    }
    if let Some(task) = udp_task {
        task.abort();
    }

    Ok(())
}

async fn accept_tcp_flows(
    mut listener: netstack_smoltcp::TcpListener,
    dpi: DpiSettings,
    protector: Arc<dyn SocketProtector>,
    cancel: CancellationToken,
) -> io::Result<()> {
    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            next = listener.next() => next,
        };
        let Some((app_stream, local, remote)) = next else {
            return Ok(());
        };

        let dpi = dpi.clone();
        let protector = Arc::clone(&protector);
        let cancel_flow = cancel.clone();
        tokio::spawn(async move {
            if let Err(error) =
                handle_tcp_flow(app_stream, local, remote, dpi, protector, cancel_flow).await
            {
                log::warn!("TCP flow {local} -> {remote} failed: {error}");
            }
        });
    }
}

async fn handle_tcp_flow(
    mut app_stream: StackTcpStream,
    local: SocketAddr,
    remote: SocketAddr,
    dpi: DpiSettings,
    protector: Arc<dyn SocketProtector>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let mut upstream = connect_protected_tcp(remote, protector, dpi.default_ttl).await?;
    let Some(mut initial) = read_initial_payload(&mut app_stream, &cancel).await? else {
        return Ok(());
    };

    let group_index = dpi.select_tcp_group(&initial, remote);
    if let Some(index) = group_index {
        dpi.transform_tcp_payload(index, &mut initial);
    }
    let selected_group = group_index.and_then(|index| dpi.groups.get(index).cloned());

    // MSG_OOB and TTL changes use a blocking first-flight sender only.
    let standard = upstream.into_std()?;
    let standard = tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
        standard.set_nonblocking(false)?;
        if let Some(group) = selected_group.filter(|group| !group.parts.is_empty()) {
            let sent = apply_tcp_desync(&standard, &initial, &group, &[])
                .map_err(|error| io::Error::other(error.to_string()))?;
            if sent < initial.len() {
                use std::io::Write;
                let mut socket = &standard;
                socket.write_all(&initial[sent..])?;
            }
        } else {
            use std::io::Write;
            let mut socket = &standard;
            socket.write_all(&initial)?;
        }
        standard.set_nonblocking(true)?;
        Ok(standard)
    })
    .await
    .map_err(|error| io::Error::other(format!("DPI sender worker failed: {error}")))??;

    upstream = TcpStream::from_std(standard)?;
    tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        result = tokio::io::copy_bidirectional(&mut app_stream, &mut upstream) => {
            result.map(|_| ())
        }
    }
}

async fn read_initial_payload(
    stream: &mut StackTcpStream,
    cancel: &CancellationToken,
) -> io::Result<Option<Vec<u8>>> {
    let deadline = Instant::now() + Duration::from_millis(550);
    let mut payload = Vec::new();
    let mut buffer = [0u8; 16 * 1024];

    loop {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let read = tokio::select! {
            _ = cancel.cancelled() => break,
            result = timeout(remaining, stream.read(&mut buffer)) => result,
        };

        match read {
            Ok(Ok(0)) => break,
            Ok(Ok(count)) => {
                payload.extend_from_slice(&buffer[..count]);
                if payload.len() >= 64 * 1024 || initial_payload_complete(&payload) {
                    break;
                }
                if !looks_like_http_prefix(&payload) && !looks_like_tls_prefix(&payload) {
                    break;
                }
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Ok(Err(error)) => return Err(error),
            Err(_) => break,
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

fn set_outbound_ttl(fd: RawFd, destination: SocketAddr, ttl: u8) -> io::Result<()> {
    let value = ttl as libc::c_int;
    let (level, option) = if destination.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_TTL)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    };
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

async fn connect_protected_tcp(
    destination: SocketAddr,
    protector: Arc<dyn SocketProtector>,
    default_ttl: Option<u8>,
) -> io::Result<TcpStream> {
    let socket = match destination {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.set_nodelay(true)?;
    if let Some(ttl) = default_ttl {
        set_outbound_ttl(socket.as_raw_fd(), destination, ttl)?;
    }
    protector.protect(socket.as_raw_fd())?;
    socket.connect(destination).await
}

async fn forward_udp_flows(
    udp_socket: netstack_smoltcp::UdpSocket,
    dpi: DpiSettings,
    protector: Arc<dyn SocketProtector>,
    cancel: CancellationToken,
) -> io::Result<()> {
    let (mut udp_read, mut udp_write) = udp_socket.split();
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(Vec<u8>, SocketAddr, SocketAddr)>();

    let writer_cancel = cancel.clone();
    let writer = tokio::spawn(async move {
        loop {
            let item = tokio::select! {
                _ = writer_cancel.cancelled() => return Ok::<(), io::Error>(()),
                item = reply_rx.recv() => item,
            };
            let Some((data, source, destination)) = item else {
                return Ok(());
            };
            udp_write.send((data, source, destination)).await?;
        }
    });

    let flows: Arc<Mutex<HashMap<FlowKey, mpsc::UnboundedSender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    loop {
        let item = tokio::select! {
            _ = cancel.cancelled() => break,
            item = udp_read.next() => item,
        };
        let Some((data, local, remote)) = item else {
            break;
        };
        let Some(group_index) = dpi.select_udp_group(remote) else {
            continue;
        };
        let group = dpi.groups[group_index].clone();
        let key = (local, remote);

        let existing = flows.lock().await.get(&key).cloned();
        if let Some(sender) = existing {
            let _ = sender.send(data);
            continue;
        }

        let socket = match bind_protected_udp(remote, Arc::clone(&protector)).await {
            Ok(socket) => socket,
            Err(error) => {
                log::warn!("UDP flow {local} -> {remote} socket failed: {error}");
                continue;
            }
        };

        let (flow_tx, mut flow_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        {
            let mut guard = flows.lock().await;
            if let Some(existing) = guard.get(&key) {
                let _ = existing.send(data);
                continue;
            }
            guard.insert(key, flow_tx);
        }

        let reply_tx = reply_tx.clone();
        let flows = Arc::clone(&flows);
        let cancel_flow = cancel.clone();
        let default_ttl = dpi.default_ttl;
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_535];
            let idle_timeout = Duration::from_secs(120);
            let mut last_activity = Instant::now();

            loop {
                let remaining = idle_timeout.saturating_sub(last_activity.elapsed());
                let result = tokio::select! {
                    _ = cancel_flow.cancelled() => break,
                    Some(outbound) = flow_rx.recv() => {
                        last_activity = Instant::now();
                        if let Err(error) = send_udp_with_group(
                            &socket, remote, &outbound, &group, default_ttl
                        ).await {
                            log::warn!("UDP send {local} -> {remote} failed: {error}");
                            break;
                        }
                        continue;
                    }
                    result = timeout(remaining, socket.recv_from(&mut buffer)) => result,
                };

                match result {
                    Ok(Ok((count, source))) if normalize_socket_addr(source) == remote => {
                        last_activity = Instant::now();
                        if reply_tx
                            .send((buffer[..count].to_vec(), remote, local))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                    Ok(Err(_)) | Err(_) => break,
                }
            }

            flows.lock().await.remove(&key);
        });
    }

    writer.abort();
    Ok(())
}

async fn send_udp_with_group(
    socket: &UdpSocket,
    destination: SocketAddr,
    payload: &[u8],
    group: &byedpi_core::socks::DpiGroupSettings,
    default_ttl: Option<u8>,
) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let original_ttl = get_socket_ttl(fd, destination)?;
    let fake_ttl = group.fake_ttl.or(default_ttl).unwrap_or(original_ttl as u8);
    let fallback_fake = [0u8; 64];
    let fake_data = group.fake_data.as_deref().unwrap_or(&fallback_fake);

    let result = async {
        if group.udp_fake_count > 0 && !fake_data.is_empty() {
            set_outbound_ttl(fd, destination, fake_ttl)?;
            for _ in 0..group.udp_fake_count {
                let sent = socket.send_to(fake_data, destination).await?;
                if sent != fake_data.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial UDP fake packet",
                    ));
                }
            }
        }

        let sent = socket.send_to(payload, destination).await?;
        if sent != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial UDP datagram",
            ));
        }
        Ok(())
    }
    .await;

    let restore = set_outbound_ttl(fd, destination, default_ttl.unwrap_or(original_ttl as u8));
    match (result, restore) {
        (Err(error), _) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn get_socket_ttl(fd: RawFd, destination: SocketAddr) -> io::Result<i32> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let (level, option) = if destination.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_TTL)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    };
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

async fn bind_protected_udp(
    destination: SocketAddr,
    protector: Arc<dyn SocketProtector>,
) -> io::Result<UdpSocket> {
    let domain = match destination {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    let bind_address = match destination {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    socket.bind(&bind_address.into())?;
    protector.protect(socket.as_raw_fd())?;
    let standard: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(standard)
}

fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                address
            }
        }
        _ => address,
    }
}

struct TunFd {
    fd: Arc<tokio::io::unix::AsyncFd<OwnedFd>>,
}

impl TunFd {
    fn split(fd: RawFd) -> io::Result<(TunReader, TunWriter)> {
        // dup() ensures the tunnel bridge does not close the descriptor owned
        // by Android's ParcelFileDescriptor.
        let duplicated = unsafe { libc::dup(fd) };
        if duplicated < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
        let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }

        let fd = Arc::new(tokio::io::unix::AsyncFd::new(owned)?);
        Ok((
            TunReader {
                fd: Arc::clone(&fd),
            },
            TunWriter { fd, pending: None },
        ))
    }
}

struct TunReader {
    fd: Arc<tokio::io::unix::AsyncFd<OwnedFd>>,
}

impl Stream for TunReader {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let mut readiness = match self.fd.poll_read_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(Ok(guard)) => guard,
            };

            let mut packet = vec![0u8; 65_535];
            match readiness.try_io(|inner| {
                let result = unsafe {
                    libc::read(
                        inner.get_ref().as_raw_fd(),
                        packet.as_mut_ptr().cast(),
                        packet.len(),
                    )
                };
                if result < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(result as usize)
                }
            }) {
                Ok(Ok(0)) => return Poll::Ready(None),
                Ok(Ok(count)) => {
                    packet.truncate(count);
                    return Poll::Ready(Some(Ok(packet)));
                }
                Ok(Err(error)) => return Poll::Ready(Some(Err(error))),
                Err(_would_block) => continue,
            }
        }
    }
}

struct TunWriter {
    fd: Arc<tokio::io::unix::AsyncFd<OwnedFd>>,
    pending: Option<Vec<u8>>,
}

impl Sink<Vec<u8>> for TunWriter {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.pending.is_some() {
            self.as_mut().poll_flush(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(mut self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        if self.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "TUN writer already has a pending packet",
            ));
        }
        self.pending = Some(item);
        Ok(())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        loop {
            let Some(packet) = self.pending.as_ref() else {
                return Poll::Ready(Ok(()));
            };
            let mut readiness = match self.fd.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(guard)) => guard,
            };
            let packet_len = packet.len();
            match readiness.try_io(|inner| {
                let result = unsafe {
                    libc::write(
                        inner.get_ref().as_raw_fd(),
                        packet.as_ptr().cast(),
                        packet.len(),
                    )
                };
                if result < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(result as usize)
                }
            }) {
                Ok(Ok(count)) if count == packet_len => {
                    self.pending = None;
                    return Poll::Ready(Ok(()));
                }
                Ok(Ok(_)) => {
                    self.pending = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial write to packet-oriented TUN fd",
                    )));
                }
                Ok(Err(error)) => {
                    self.pending = None;
                    return Poll::Ready(Err(error));
                }
                Err(_would_block) => continue,
            }
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.as_mut().poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_v4_mapped_v6_peer_addresses() {
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:443".parse().unwrap();
        let native: SocketAddr = "192.0.2.1:443".parse().unwrap();
        assert_eq!(normalize_socket_addr(mapped), native);
    }

    #[test]
    fn tunnel_defaults_match_original_android_tun_mtu() {
        let config = TunnelConfig::default();
        assert_eq!(config.mtu, 8500);
        assert!(config.tcp_buffer_size >= 64 * 1024);
    }
}
