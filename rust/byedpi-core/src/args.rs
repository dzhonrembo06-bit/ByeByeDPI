//! Parser for the legacy ByeDPI command-line options.
//!
//! -A creates a new strategy group and -B selects an existing group. The
//! groups remain independent so protocol filters never leak between TCP,
//! HTTP, TLS and UDP strategies.

use crate::{
    desync::{DesyncPart, OffsetSpec},
    socks::{DpiGroupSettings, DpiSettings},
    DesyncMethod,
};
use std::net::{IpAddr, SocketAddr};

const PROTO_TCP: u8 = 0x01;
const PROTO_UDP: u8 = 0x02;
const PROTO_HTTP: u8 = 0x04;
const PROTO_HTTPS: u8 = 0x08;
const PROTO_IPV4: u8 = 0x10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpiArgsError {
    MissingValue(char),
    InvalidValue(char, String),
    UnsupportedFlag(char),
    UnsupportedValue(char, String),
    InvalidHostList(String),
}

impl std::fmt::Display for DpiArgsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingValue(flag) => write!(f, "missing value for -{flag}"),
            Self::InvalidValue(flag, value) => write!(f, "invalid value for -{flag}: {value}"),
            Self::UnsupportedFlag(flag) => write!(f, "unsupported ByeDPI option: -{flag}"),
            Self::UnsupportedValue(flag, value) => {
                write!(f, "unsupported value for -{flag}: {value}")
            }
            Self::InvalidHostList(value) => write!(f, "invalid host list: {value}"),
        }
    }
}

impl std::error::Error for DpiArgsError {}

impl DpiSettings {
    pub fn from_args(args: &[String]) -> Result<Self, DpiArgsError> {
        let mut settings = Self::default();
        let mut index = usize::from(args.first().is_some_and(|arg| !arg.starts_with('-')));
        let mut current_group = 0usize;

        while index < args.len() {
            let raw = args[index].as_str();
            index += 1;
            if raw == "-" {
                continue;
            }

            let (flag, attached) = parse_option(raw)?;
            let value = |index: &mut usize| -> Result<String, DpiArgsError> {
                if !attached.is_empty() {
                    Ok(attached.clone())
                } else if let Some(next) = args.get(*index) {
                    *index += 1;
                    Ok(next.clone())
                } else {
                    Err(DpiArgsError::MissingValue(flag))
                }
            };

            match flag {
                'A' => {
                    let detect_flags = parse_auto_flags(&attached)?;
                    settings.groups.push(DpiGroupSettings {
                        detect_flags,
                        ..DpiGroupSettings::default()
                    });
                    current_group = settings.groups.len() - 1;
                }
                'B' => {
                    let text = value(&mut index)?;
                    if text == "i" {
                        settings.groups[current_group].port_range = Some((1, 1));
                    } else {
                        let group = parse_integer(&text)
                            .filter(|number| *number > 0 && *number <= settings.groups.len() as i64)
                            .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                        current_group = group as usize - 1;
                    }
                }
                'F' if attached.is_empty() => settings.tcp_fast_open = true,
                'N' if attached.is_empty() => settings.no_domain = true,
                'U' if attached.is_empty() => settings.disable_udp = true,
                'Y' if attached.is_empty() => {
                    settings.groups[current_group].drop_sack = true;
                    settings.drop_sack = true;
                }
                's' | 'd' | 'o' | 'q' | 'f' => {
                    let text = value(&mut index)?;
                    let mode = match flag {
                        's' => DesyncMethod::Split,
                        'd' => DesyncMethod::Disorder,
                        'o' => DesyncMethod::Oob,
                        'q' => DesyncMethod::Disoob,
                        'f' => DesyncMethod::Fake,
                        _ => unreachable!(),
                    };
                    let offset = OffsetSpec::parse(&text)
                        .map_err(|_| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.groups[current_group]
                        .parts
                        .push(DesyncPart { mode, offset });
                }
                'r' => {
                    let text = value(&mut index)?;
                    let offset = OffsetSpec::parse(&text)
                        .map_err(|_| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    if offset.position < 0 || offset.position > u16::MAX as i64 {
                        return Err(DpiArgsError::InvalidValue(flag, text));
                    }
                    settings.groups[current_group]
                        .tls_record_offsets
                        .push(offset);
                }
                'e' => {
                    let text = value(&mut index)?;
                    let byte = parse_byte_value(&text)
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.groups[current_group].oob_byte = Some(byte);
                }
                't' => {
                    let text = value(&mut index)?;
                    let ttl = parse_integer(&text)
                        .filter(|number| (1..=255).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.groups[current_group].fake_ttl = Some(ttl as u8);
                }
                'g' => {
                    let text = value(&mut index)?;
                    let ttl = parse_integer(&text)
                        .filter(|number| (1..=255).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.default_ttl = Some(ttl as u8);
                }
                'a' => {
                    let text = value(&mut index)?;
                    let count = parse_integer(&text)
                        .filter(|number| (0..=i32::MAX as i64).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.groups[current_group].udp_fake_count = count as u32;
                }
                'n' => {
                    let text = value(&mut index)?;
                    if text.is_empty() {
                        return Err(DpiArgsError::InvalidValue(flag, text));
                    }
                    settings.groups[current_group].fake_sni_patterns.push(text);
                }
                'H' => {
                    let text = value(&mut index)?;
                    let hosts = parse_host_list(&text)?;
                    settings.groups[current_group].hosts.extend(hosts);
                }
                'M' => {
                    let text = value(&mut index)?;
                    for modifier in text.split(',').filter(|item| !item.is_empty()) {
                        match modifier {
                            "h" => settings.groups[current_group].http_modifier_flags |= 0x01,
                            "r" => settings.groups[current_group].http_modifier_flags |= 0x02,
                            "d" => settings.groups[current_group].http_modifier_flags |= 0x04,
                            _ => {
                                return Err(DpiArgsError::UnsupportedValue(
                                    flag,
                                    modifier.to_owned(),
                                ))
                            }
                        }
                    }
                }
                'K' => {
                    let text = value(&mut index)?;
                    for protocol in text.split(',').filter(|item| !item.is_empty()) {
                        match protocol {
                            "t" => {
                                settings.groups[current_group].protocol_mask |=
                                    PROTO_TCP | PROTO_HTTPS
                            }
                            "h" => {
                                settings.groups[current_group].protocol_mask |=
                                    PROTO_TCP | PROTO_HTTP
                            }
                            "u" => settings.groups[current_group].protocol_mask |= PROTO_UDP,
                            "i" => settings.groups[current_group].protocol_mask |= PROTO_IPV4,
                            _ => {
                                return Err(DpiArgsError::UnsupportedValue(
                                    flag,
                                    protocol.to_owned(),
                                ))
                            }
                        }
                    }
                }
                'i' => {
                    let text = value(&mut index)?;
                    settings.bind = parse_bind_address(&text)
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                }
                'I' => {
                    let text = value(&mut index)?;
                    settings.outbound_bind = Some(
                        text.parse::<IpAddr>()
                            .map_err(|_| DpiArgsError::InvalidValue(flag, text.clone()))?,
                    );
                }
                'p' => {
                    let text = value(&mut index)?;
                    let port = parse_integer(&text)
                        .filter(|number| (1..=u16::MAX as i64).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.bind.set_port(port as u16);
                }
                'b' => {
                    let text = value(&mut index)?;
                    settings.buffer_size = parse_integer(&text)
                        .filter(|number| (1..=i32::MAX as i64 / 4).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?
                        as usize;
                }
                'c' => {
                    let text = value(&mut index)?;
                    settings.max_connections = parse_integer(&text)
                        .filter(|number| (1..=(0xffff / 2 - 1) as i64).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?
                        as usize;
                }
                'O' => {
                    let text = value(&mut index)?;
                    settings.groups[current_group].fake_offset = Some(
                        OffsetSpec::parse(&text)
                            .map_err(|_| DpiArgsError::InvalidValue(flag, text.clone()))?,
                    );
                }
                'Q' => {
                    let text = value(&mut index)?;
                    parse_fake_flags(&mut settings.groups[current_group], &text)?;
                }
                'm' => {
                    let text = value(&mut index)?;
                    let minor = parse_integer(&text)
                        .filter(|number| (0..=255).contains(number))
                        .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?;
                    settings.groups[current_group].tls_minor = Some(minor as u8);
                }
                'S' if attached.is_empty() => {
                    settings.groups[current_group].tcp_md5_sig = true;
                }
                'V' => {
                    let text = value(&mut index)?;
                    settings.groups[current_group].port_range = Some(
                        parse_port_range(&text)
                            .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?,
                    );
                }
                'R' => {
                    let text = value(&mut index)?;
                    settings.groups[current_group].rounds = Some(
                        parse_round_range(&text)
                            .ok_or_else(|| DpiArgsError::InvalidValue(flag, text.clone()))?,
                    );
                }
                'l' => {
                    let text = value(&mut index)?;
                    settings.groups[current_group].fake_data = Some(parse_fake_data(&text)?);
                }
                'x' => {
                    let _ = value(&mut index)?;
                }
                'h' | 'v' => return Err(DpiArgsError::UnsupportedFlag(flag)),
                'j' | 'y' | 'L' | 'u' | '/' | 'T' | 'W' | 'Z' | 'C' | 'P' => {
                    return Err(DpiArgsError::UnsupportedFlag(flag));
                }
                other => return Err(DpiArgsError::UnsupportedFlag(other)),
            }
        }

        if let Some(first) = settings.groups.first() {
            settings.parts = first.parts.clone();
            settings.oob_byte = first.oob_byte;
            settings.http_modifier_flags = first.http_modifier_flags;
            settings.fake_ttl = first.fake_ttl;
            settings.udp_fake_count = first.udp_fake_count;
            settings.protocol_mask = first.protocol_mask;
            settings.host_filter = (!first.hosts.is_empty()).then(|| first.hosts.join(" "));
            settings.tls_record_offsets = first.tls_record_offsets.clone();
            settings.udp_enabled = settings
                .groups
                .iter()
                .any(|group| group.protocol_mask & PROTO_UDP != 0 || group.udp_fake_count > 0);
            settings.drop_sack = settings.groups.iter().any(|group| group.drop_sack);
        }

        Ok(settings)
    }
}

fn parse_option(argument: &str) -> Result<(char, String), DpiArgsError> {
    if !argument.starts_with('-') || argument == "-" {
        return Err(DpiArgsError::UnsupportedFlag('?'));
    }

    if let Some(body) = argument.strip_prefix("--") {
        let (name, value) = body.split_once('=').unwrap_or((body, ""));
        let flag = match name {
            "ip" => 'i',
            "conn-ip" => 'I',
            "port" => 'p',
            "max-conn" => 'c',
            "buf-size" => 'b',
            "no-domain" => 'N',
            "no-udp" => 'U',
            "def-ttl" => 'g',
            "tfo" => 'F',
            "auto" => 'A',
            "proto" => 'K',
            "hosts" => 'H',
            "split" => 's',
            "disorder" => 'd',
            "oob" => 'o',
            "disoob" => 'q',
            "fake" => 'f',
            "ttl" => 't',
            "fake-offset" => 'O',
            "fake-sni" => 'n',
            "oob-char" => 'e',
            "mod-http" => 'M',
            "tls-record" => 'r',
            "tls-minor" => 'm',
            "udp-fake-count" => 'a',
            "drop-sack" => 'Y',
            "fake-mode" => 'Q',
            "port-filter" => 'V',
            "round" => 'R',
            "help" => return Err(DpiArgsError::UnsupportedFlag('h')),
            "version" => return Err(DpiArgsError::UnsupportedFlag('v')),
            _ => return Err(DpiArgsError::UnsupportedValue('-', name.to_owned())),
        };
        return Ok((flag, value.to_owned()));
    }

    let mut chars = argument[1..].chars();
    let flag = chars.next().ok_or(DpiArgsError::UnsupportedFlag('?'))?;
    Ok((flag, chars.as_str().to_owned()))
}

fn parse_fake_data(value: &str) -> Result<Vec<u8>, DpiArgsError> {
    if let Some(inline) = value.strip_prefix(':') {
        return decode_c_escapes(inline)
            .ok_or_else(|| DpiArgsError::InvalidValue('l', value.to_owned()));
    }
    std::fs::read(value).map_err(|_| DpiArgsError::InvalidValue('l', value.to_owned()))
}
fn decode_c_escapes(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        let ch = *bytes.get(i)?;
        i += 1;
        match ch {
            b'r' => out.push(b'\r'),
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'f' => out.push(0x0c),
            b'b' => out.push(0x08),
            b'v' => out.push(0x0b),
            b'a' => out.push(0x07),
            b'\\' => out.push(b'\\'),
            b'x' => {
                let end = (i + 2).min(bytes.len());
                if end == i {
                    return None;
                }
                let s = std::str::from_utf8(&bytes[i..end]).ok()?;
                out.push(u8::from_str_radix(s, 16).ok()?);
                i = end;
            }
            b'0'..=b'7' => {
                let start = i - 1;
                let end = (start + 3).min(bytes.len());
                let s = std::str::from_utf8(&bytes[start..end]).ok()?;
                let n = s.bytes().take_while(|x| (b'0'..=b'7').contains(x)).count();
                if n == 0 {
                    return None;
                }
                out.push(u8::from_str_radix(&s[..n], 8).ok()?);
                i = start + n;
            }
            other => out.push(other),
        }
    }
    Some(out)
}

fn parse_host_list(value: &str) -> Result<Vec<String>, DpiArgsError> {
    let source = if let Some(inline) = value.strip_prefix(':') {
        inline.to_owned()
    } else {
        std::fs::read_to_string(value)
            .map_err(|_| DpiArgsError::InvalidHostList(value.to_owned()))?
    };

    let mut hosts = Vec::new();
    for token in source.split(|character: char| character.is_ascii_whitespace()) {
        if token.is_empty() {
            continue;
        }
        let host = token.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(DpiArgsError::InvalidHostList(token.to_owned()));
        }
        hosts.push(host);
    }
    if hosts.is_empty() {
        return Err(DpiArgsError::InvalidHostList(value.to_owned()));
    }
    Ok(hosts)
}

fn parse_auto_flags(value: &str) -> Result<u8, DpiArgsError> {
    let mut flags = 0u8;
    for option in value.split(',').filter(|part| !part.is_empty()) {
        for character in option.chars() {
            match character {
                't' => flags |= 0x01,
                'r' => flags |= 0x02,
                's' => flags |= 0x04,
                'c' => flags |= 0x08,
                'n' | 'p' | '=' | '.' | '0'..='9' => {}
                _ => return Err(DpiArgsError::UnsupportedValue('A', option.to_owned())),
            }
        }
    }
    Ok(flags)
}

fn parse_fake_flags(group: &mut DpiGroupSettings, value: &str) -> Result<(), DpiArgsError> {
    for option in value.split(',').filter(|part| !part.is_empty()) {
        if option == "r" {
            group.fake_randomize = true;
        } else if option == "o" {
            group.fake_use_original = true;
        } else if let Some(number) = option.strip_prefix("m=") {
            group.fake_tls_size = Some(
                parse_integer(number)
                    .ok_or_else(|| DpiArgsError::InvalidValue('Q', option.to_owned()))?,
            );
        } else {
            return Err(DpiArgsError::UnsupportedValue('Q', option.to_owned()));
        }
    }
    Ok(())
}

fn parse_bind_address(value: &str) -> Option<SocketAddr> {
    let address = [
        "socks4://",
        "socks5://",
        "socks://",
        "ss://",
        "http://",
        "sni://",
        "tcp://",
    ]
    .iter()
    .find_map(|scheme| value.strip_prefix(scheme))
    .unwrap_or(value);

    if let Ok(address) = address.parse::<SocketAddr>() {
        return Some(address);
    }
    address
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 1080))
}

fn parse_byte_value(value: &str) -> Option<u8> {
    if let Some(number) = parse_integer(value) {
        return (0..=255).contains(&number).then_some(number as u8);
    }
    if value.len() == 1 {
        return Some(value.as_bytes()[0]);
    }
    if let Some(hex) = value.strip_prefix(r#"\x"#) {
        return u8::from_str_radix(hex, 16).ok();
    }
    match value {
        r#"\n"# => Some(b'\n'),
        r#"\r"# => Some(b'\r'),
        r#"\t"# => Some(b'\t'),
        r#"\\"# => Some(b'\\'),
        _ => None,
    }
}

fn parse_port_range(value: &str) -> Option<(u16, u16)> {
    let (first, last) = value.split_once('-').unwrap_or((value, value));
    let first =
        parse_integer(first).filter(|number| (1..=u16::MAX as i64).contains(number))? as u16;
    let last = parse_integer(last).filter(|number| (1..=u16::MAX as i64).contains(number))? as u16;
    (first <= last).then_some((first, last))
}

fn parse_round_range(value: &str) -> Option<(u32, u32)> {
    let (first, last) = value.split_once('-').unwrap_or((value, value));
    let first =
        parse_integer(first).filter(|number| (1..=i32::MAX as i64).contains(number))? as u32;
    let last = parse_integer(last).filter(|number| (1..=i32::MAX as i64).contains(number))? as u32;
    (first <= last).then_some((first, last))
}

fn parse_integer(value: &str) -> Option<i64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let negative = value.starts_with('-');
    let positive = value.starts_with('+');
    let unsigned = if negative || positive {
        &value[1..]
    } else {
        value
    };
    let (radix, digits) = if let Some(value) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        (16, value)
    } else if unsigned.len() > 1 && unsigned.starts_with('0') {
        (8, &unsigned[1..])
    } else {
        (10, unsigned)
    };
    if digits.is_empty() {
        return Some(0);
    }
    let parsed = i64::from_str_radix(digits, radix).ok()?;
    if negative {
        parsed.checked_neg()
    } else {
        Some(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(values: &[&str]) -> DpiSettings {
        let args = values
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>();
        DpiSettings::from_args(&args).unwrap()
    }

    #[test]
    fn parses_default_android_generated_arguments_into_separate_groups() {
        let settings = parse(&[
            "ciadpi",
            "-i127.0.0.1",
            "-p1080",
            "-c512",
            "-b16384",
            "-Kt,h",
            "-o1",
            "-e97",
            "-An",
            "-Ku",
            "-a1",
            "-An",
        ]);
        assert_eq!(settings.groups.len(), 3);
        assert_eq!(settings.bind, "127.0.0.1:1080".parse().unwrap());
        assert_eq!(settings.max_connections, 512);
        assert_eq!(settings.buffer_size, 16_384);

        let tcp = &settings.groups[0];
        assert_eq!(tcp.parts.len(), 1);
        assert_eq!(tcp.parts[0].mode, DesyncMethod::Oob);
        assert_eq!(tcp.parts[0].offset.position, 1);
        assert_eq!(tcp.oob_byte, Some(b'a'));
        assert_eq!(tcp.protocol_mask, PROTO_TCP | PROTO_HTTP | PROTO_HTTPS);

        let udp = &settings.groups[1];
        assert_eq!(udp.protocol_mask, PROTO_UDP);
        assert_eq!(udp.udp_fake_count, 1);
    }

    #[test]
    fn parses_tls_record_flags_and_host_suffixes_per_group() {
        let settings = parse(&[
            "ciadpi",
            "-Kt,h",
            "-Mh,d,r",
            "-r12+s",
            "-H:Example.org sub.example.net",
        ]);
        let group = &settings.groups[0];
        assert_eq!(group.http_modifier_flags, 0x07);
        assert_eq!(group.tls_record_offsets.len(), 1);
        assert_eq!(group.tls_record_offsets[0].position, 12);
        assert_eq!(
            group.tls_record_offsets[0].anchor,
            crate::desync::Anchor::Sni
        );
        assert_eq!(group.hosts, ["example.org", "sub.example.net"]);
    }

    #[test]
    fn parses_fake_packet_flags() {
        let settings = parse(&[
            "ciadpi",
            "-o1",
            "-O1",
            "-Qm=256,r,o",
            "-nexample.org",
            "-t8",
        ]);
        let group = &settings.groups[0];
        assert_eq!(group.fake_offset.as_ref().unwrap().position, 1);
        assert_eq!(group.fake_tls_size, Some(256));
        assert!(group.fake_randomize);
        assert!(group.fake_use_original);
        assert_eq!(group.fake_sni_patterns, ["example.org"]);
        assert_eq!(group.fake_ttl, Some(8));
    }

    #[test]
    fn parses_long_options_and_outbound_defaults() {
        let settings = parse(&[
            "ciadpi",
            "--ip=127.0.0.1",
            "--port=2080",
            "--def-ttl=64",
            "--no-domain",
            "--proto=t,h",
        ]);
        assert_eq!(settings.bind, "127.0.0.1:2080".parse().unwrap());
        assert_eq!(settings.default_ttl, Some(64));
        assert!(settings.no_domain);
    }

    #[test]
    fn parses_custom_fake_packet_from_inline_c_escaped_data() {
        let settings = parse(&["ciadpi", "-l:\\x01\\x02\\n"]);
        assert_eq!(
            settings.groups[0].fake_data.as_deref(),
            Some(&[1u8, 2, b'\n'][..])
        );
    }

    #[test]
    fn rejects_invalid_host_list_and_invalid_ports() {
        let args = vec!["ciadpi".into(), "-H:example..org".into()];
        assert!(DpiSettings::from_args(&args).is_err());
        let args = vec!["ciadpi".into(), "-p0".into()];
        assert!(DpiSettings::from_args(&args).is_err());
    }
}
