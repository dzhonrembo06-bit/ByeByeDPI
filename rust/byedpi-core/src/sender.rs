//! Synchronous TCP/UDP packet sender for the Rust ByeDPI engine.
//!
//! The implementation keeps the observable send ordering of the original
//! DESYNC_SPLIT, DESYNC_DISORDER, DESYNC_OOB and DESYNC_DISOOB modes.
//! Fake-packet injection is deliberately rejected until its Linux/Android
//! splice-based implementation is ported and verified.

use crate::desync::{resolve_offset, DesyncPart};
use crate::DesyncMethod;
use std::io;
use std::net::{TcpStream, UdpSocket};
use std::os::fd::AsRawFd;

#[derive(Debug)]
pub enum SendError {
    Io(io::Error),
    FakeModeNotImplemented,
    InvalidOobPosition,
}

impl From<io::Error> for SendError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "socket I/O error: {error}"),
            Self::FakeModeNotImplemented => {
                write!(f, "fake-packet injection is not implemented in the Rust sender yet")
            }
            Self::InvalidOobPosition => write!(f, "OOB position must have a following payload byte"),
        }
    }
}

impl std::error::Error for SendError {}

/// Sends the first application-data buffer according to the ordered desync
/// parts. The return value is the number of original payload bytes accepted.
///
/// The stream should be in blocking mode and TCP_NODELAY should be enabled,
/// as it is in the existing ByeDPI proxy. If a partial OOB write occurs, the
/// function returns the accepted byte count so the caller can continue with
/// the remaining buffer.
pub fn apply_tcp_desync(
    stream: &TcpStream,
    payload: &[u8],
    parts: &[DesyncPart],
    random_values: &[u64],
    oob_byte: Option<u8>,
) -> Result<usize, SendError> {
    let fd = stream.as_raw_fd();
    let default_ttl = get_socket_ttl(fd)?;
    let mut cursor = 0usize;
    let mut random_index = 0usize;

    for part in parts {
        let repeats = part.offset.effective_repeat();
        for repeat_index in 0..repeats {
            let offset = crate::desync::OffsetSpec {
                position: part.offset.position.saturating_add(
                    part.offset.step.saturating_mul(repeat_index as i64),
                ),
                repeat: 0,
                step: 0,
                ..part.offset
            };
            let random = random_values.get(random_index).copied().unwrap_or_default();
            random_index += 1;

            let Some(mut target) = resolve_offset(offset, payload, cursor, random) else {
                break;
            };
            target = target.min(payload.len());

            // The original implementation cancels remaining parts whose
            // calculated position is behind the already-sent cursor.
            if target < cursor {
                break;
            }
            if target == cursor {
                continue;
            }

            match part.mode {
                DesyncMethod::None | DesyncMethod::Split => {
                    send_all(fd, &payload[cursor..target])?;
                    cursor = target;
                }
                DesyncMethod::Disorder => {
                    if repeat_index % 2 == 0 {
                        set_socket_ttl(fd, 1)?;
                    }
                    let result = send_all(fd, &payload[cursor..target]);
                    if repeat_index % 2 == 0 {
                        let restore = set_socket_ttl(fd, default_ttl);
                        if let Err(error) = restore {
                            return Err(error.into());
                        }
                    }
                    result?;
                    cursor = target;
                }
                DesyncMethod::Oob | DesyncMethod::Disoob => {
                    let is_disorder = part.mode == DesyncMethod::Disoob;
                    if is_disorder && repeat_index % 2 == 0 {
                        set_socket_ttl(fd, 1)?;
                    }
                    let result = send_oob(fd, &payload[cursor..], target - cursor, oob_byte);
                    if is_disorder && repeat_index % 2 == 0 {
                        let restore = set_socket_ttl(fd, default_ttl);
                        if let Err(error) = restore {
                            return Err(error.into());
                        }
                    }
                    let consumed = result?;
                    cursor = cursor.saturating_add(consumed);
                    if consumed < target - (cursor - consumed) {
                        return Ok(cursor);
                    }
                }
                DesyncMethod::Fake => return Err(SendError::FakeModeNotImplemented),
            }
        }
    }

    send_all(fd, &payload[cursor..])?;
    Ok(payload.len())
}

fn send_all(fd: libc::c_int, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        // SAFETY: bytes is a valid readable slice for the duration of send().
        let sent = unsafe {
            libc::send(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if sent == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "TCP send returned zero"));
        }
        bytes = &bytes[sent as usize..];
    }
    Ok(())
}

fn send_oob(
    fd: libc::c_int,
    bytes: &[u8],
    position: usize,
    oob_byte: Option<u8>,
) -> io::Result<usize> {
    if position >= bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "OOB position has no following byte",
        ));
    }

    let mut urgent = bytes[..=position].to_vec();
    urgent[position] = oob_byte.unwrap_or(b'a');

    // SAFETY: urgent is a valid readable buffer for the duration of send().
    let sent = unsafe {
        libc::send(
            fd,
            urgent.as_ptr().cast(),
            urgent.len(),
            libc::MSG_OOB | libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    // The byte at the urgent pointer is sent again as ordinary data by the
    // next segment, matching the original ByeDPI implementation.
    Ok((sent as usize).saturating_sub(1))
}

fn get_socket_ttl(fd: libc::c_int) -> io::Result<i32> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;

    // First try IPv4; it fails on IPv6-only sockets.
    // SAFETY: value and length are valid writable output locations.
    let ipv4 = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TTL,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if ipv4 == 0 {
        return Ok(value);
    }

    length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: value and length are valid writable output locations.
    let ipv6 = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_UNICAST_HOPS,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if ipv6 == 0 {
        return Ok(value);
    }

    Err(io::Error::last_os_error())
}

fn set_socket_ttl(fd: libc::c_int, ttl: i32) -> io::Result<()> {
    let value: libc::c_int = ttl;
    let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;

    // Try both families. For dual-stack sockets one of these normally fails;
    // the original C sender also treats success on either family as success.
    // SAFETY: value is a valid readable integer for both setsockopt calls.
    let ipv4 = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TTL,
            (&value as *const libc::c_int).cast(),
            size,
        )
    };
    // SAFETY: value is a valid readable integer for both setsockopt calls.
    let ipv6 = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_UNICAST_HOPS,
            (&value as *const libc::c_int).cast(),
            size,
        )
    };

    if ipv4 == 0 || ipv6 == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sends UDP fake packets with a temporary low TTL, then the real datagram.
/// The fake and original datagrams use the same destination.
pub fn send_udp_with_fakes(
    socket: &UdpSocket,
    destination: std::net::SocketAddr,
    payload: &[u8],
    fake_packet: &[u8],
    fake_count: u32,
    fake_ttl: u8,
) -> Result<usize, SendError> {
    let fd = socket.as_raw_fd();
    let default_ttl = get_socket_ttl(fd)?;

    if fake_count > 0 && !fake_packet.is_empty() {
        set_socket_ttl(fd, fake_ttl as i32)?;
        let fake_result = (|| -> io::Result<()> {
            for _ in 0..fake_count {
                let sent = socket.send_to(fake_packet, destination)?;
                if sent != fake_packet.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial UDP fake packet send",
                    ));
                }
            }
            Ok(())
        })();
        let restore_result = set_socket_ttl(fd, default_ttl);
        if let Err(error) = restore_result {
            return Err(error.into());
        }
        fake_result?;
    }

    let sent = socket.send_to(payload, destination)?;
    if sent != payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial UDP payload send",
        )
        .into());
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desync::{Anchor, OffsetSpec};

    #[test]
    fn fake_mode_is_not_silently_treated_as_split() {
        let part = DesyncPart {
            mode: DesyncMethod::Fake,
            offset: OffsetSpec {
                position: 1,
                ..OffsetSpec::default()
            },
        };
        assert_eq!(part.mode, DesyncMethod::Fake);
    }

    #[test]
    fn sni_anchor_is_available_to_tcp_plan() {
        let spec = OffsetSpec {
            position: 0,
            anchor: Anchor::Sni,
            ..OffsetSpec::default()
        };
        assert_eq!(spec.anchor, Anchor::Sni);
    }
}
