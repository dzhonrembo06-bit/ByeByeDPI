//! Rust representation of ByeDPI desynchronization directives.
//!
//! This module ports the legacy offset-expression grammar and calculates
//! packet split points. The socket sender (TTL, MSG_OOB, fake packets and
//! partial-write handling) is a separate module and is not implemented here.

use crate::packets::{parse_http_host, parse_tls_sni};
use crate::DesyncMethod;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Anchor {
    #[default]
    None,
    Sni,
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelativePosition {
    #[default]
    Absolute,
    End,
    Middle,
    Random,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OffsetSpec {
    pub position: i64,
    /// Zero in the old C representation means one application of the part.
    pub repeat: u32,
    pub step: i64,
    pub anchor: Anchor,
    pub relative: RelativePosition,
    /// Keeps the old OFFSET_START resume behavior.
    pub start: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OffsetParseError {
    MissingNumber,
    InvalidNumber,
    InvalidRepeat,
    InvalidStep,
    InvalidAnchor,
    InvalidRelativePosition,
    TrailingInput,
    Overflow,
}

impl OffsetSpec {
    /// Parses expressions accepted by the original C parse_offset():
    /// 1, -3, 0x10, 1:3, 1:3:2, 1+he, 1+sr, 1+ne.
    pub fn parse(input: &str) -> Result<Self, OffsetParseError> {
        let bytes = input.as_bytes();
        let (position, mut cursor) =
            parse_c_integer(bytes, 0).ok_or(OffsetParseError::MissingNumber)?;

        let mut result = Self {
            position,
            ..Self::default()
        };

        if bytes.get(cursor) == Some(&b':') {
            cursor += 1;
            let (repeat, next) =
                parse_c_integer(bytes, cursor).ok_or(OffsetParseError::InvalidRepeat)?;
            if repeat <= 0 || repeat > i32::MAX as i64 {
                return Err(OffsetParseError::InvalidRepeat);
            }
            result.repeat = repeat as u32;
            cursor = next;

            if bytes.get(cursor) == Some(&b':') {
                cursor += 1;
                let (step, next) =
                    parse_c_integer(bytes, cursor).ok_or(OffsetParseError::InvalidStep)?;
                if step < 0 || step > i32::MAX as i64 {
                    return Err(OffsetParseError::InvalidStep);
                }
                result.step = step;
                cursor = next;
            }
        }

        if bytes.get(cursor) == Some(&b'+') {
            let anchor = *bytes
                .get(cursor + 1)
                .ok_or(OffsetParseError::InvalidAnchor)?;
            result.anchor = match anchor {
                b's' => Anchor::Sni,
                b'h' => Anchor::Host,
                b'n' => Anchor::None,
                _ => return Err(OffsetParseError::InvalidAnchor),
            };

            if let Some(relative) = bytes.get(cursor + 2).copied() {
                result.relative = match relative {
                    b'e' => RelativePosition::End,
                    b'm' => RelativePosition::Middle,
                    b'r' => RelativePosition::Random,
                    b's' => {
                        result.start = true;
                        RelativePosition::Absolute
                    }
                    _ => return Err(OffsetParseError::InvalidRelativePosition),
                };
                cursor += 3;
            } else {
                cursor += 2;
            }
        }

        if cursor != bytes.len() {
            return Err(OffsetParseError::TrailingInput);
        }
        Ok(result)
    }

    pub fn effective_repeat(self) -> u32 {
        self.repeat.max(1)
    }
}

/// A single instruction in the ByeDPI parts array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesyncPart {
    pub mode: DesyncMethod,
    pub offset: OffsetSpec,
}

/// Calculates the byte position for one directive.
///
/// random_value is supplied by the caller so tests can be deterministic and
/// production code can inject its chosen random source.
pub fn resolve_offset(
    spec: OffsetSpec,
    payload: &[u8],
    cursor: usize,
    random_value: u64,
) -> Option<usize> {
    let (base, anchor_len) = match spec.anchor {
        Anchor::Sni => {
            let range = parse_tls_sni(payload)?;
            (range.start, range.end - range.start)
        }
        Anchor::Host => {
            let parsed = parse_http_host(payload).ok()?;
            (parsed.range.start, parsed.range.end - parsed.range.start)
        }
        Anchor::None => (0, 0),
    };

    let value = if spec.anchor != Anchor::None {
        let relative = match spec.relative {
            RelativePosition::Absolute => 0,
            RelativePosition::End => anchor_len,
            RelativePosition::Middle => anchor_len / 2,
            RelativePosition::Random => {
                if anchor_len == 0 {
                    return None;
                }
                (random_value % anchor_len as u64) as usize
            }
        };
        (base as i64)
            .checked_add(spec.position)?
            .checked_add(relative as i64)?
    } else {
        match spec.relative {
            RelativePosition::Absolute => {
                if spec.position < 0 {
                    (payload.len() as i64).checked_add(spec.position)?
                } else {
                    spec.position
                }
            }
            RelativePosition::End => (payload.len() as i64).checked_add(spec.position)?,
            RelativePosition::Middle => (payload.len() / 2) as i64 + spec.position,
            RelativePosition::Random => {
                if cursor >= payload.len() {
                    return None;
                }
                cursor as i64
                    + (random_value % (payload.len() - cursor) as u64) as i64
                    + spec.position
            }
        }
    };

    if value < 0 {
        return None;
    }
    usize::try_from(value).ok()
}

/// Expands repeated directives using the legacy repeat-count and step semantics.
pub fn resolve_repeated_offsets(
    spec: OffsetSpec,
    payload: &[u8],
    cursor: usize,
    random_values: &[u64],
) -> Vec<usize> {
    let count = spec.effective_repeat() as usize;
    let mut positions = Vec::with_capacity(count);
    for index in 0..count {
        let adjusted = OffsetSpec {
            position: spec
                .position
                .saturating_add(spec.step.saturating_mul(index as i64)),
            repeat: 0,
            step: 0,
            ..spec
        };
        let random = random_values.get(index).copied().unwrap_or_default();
        if let Some(position) = resolve_offset(adjusted, payload, cursor, random) {
            positions.push(position);
        } else {
            break;
        }
    }
    positions
}

/// Maps the original one-letter CLI part switch to the typed Rust mode.
pub fn mode_from_switch(switch: char) -> Option<DesyncMethod> {
    match switch {
        's' => Some(DesyncMethod::Split),
        'd' => Some(DesyncMethod::Disorder),
        'o' => Some(DesyncMethod::Oob),
        'q' => Some(DesyncMethod::Disoob),
        'f' => Some(DesyncMethod::Fake),
        _ => None,
    }
}

/// Parses a C strtol(base=0)-style integer prefix from the supplied byte slice.
fn parse_c_integer(input: &[u8], start: usize) -> Option<(i64, usize)> {
    let mut cursor = start;
    while input.get(cursor).is_some_and(u8::is_ascii_whitespace) {
        cursor += 1;
    }

    let negative = match input.get(cursor) {
        Some(b'-') => {
            cursor += 1;
            true
        }
        Some(b'+') => {
            cursor += 1;
            false
        }
        _ => false,
    };

    let (radix, digits_start) =
        if input.get(cursor) == Some(&b'0') && matches!(input.get(cursor + 1), Some(b'x' | b'X')) {
            (16u32, cursor + 2)
        } else if input.get(cursor) == Some(&b'0') {
            (8u32, cursor)
        } else {
            (10u32, cursor)
        };

    let mut value: i64 = 0;
    let mut digits = 0usize;
    cursor = digits_start;
    while let Some(byte) = input.get(cursor).copied() {
        let digit = match byte {
            b'0'..=b'9' => (byte - b'0') as u32,
            b'a'..=b'f' => (byte - b'a' + 10) as u32,
            b'A'..=b'F' => (byte - b'A' + 10) as u32,
            _ => break,
        };
        if digit >= radix {
            break;
        }
        value = value.checked_mul(radix as i64)?;
        value = value.checked_add(digit as i64)?;
        digits += 1;
        cursor += 1;
    }

    if digits == 0 {
        return None;
    }
    if negative {
        value = value.checked_neg()?;
    }
    Some((value, cursor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::parse_tls_sni;

    fn tls_client_hello(host: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);

        let mut sni = Vec::new();
        sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        body.extend_from_slice(&(sni.len() as u16 + 4).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni);

        let mut handshake = vec![1];
        handshake.push(((body.len() >> 16) & 0xff) as u8);
        handshake.push(((body.len() >> 8) & 0xff) as u8);
        handshake.push((body.len() & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_legacy_offset_expression_syntax() {
        assert_eq!(
            OffsetSpec::parse("1:3:2+he").unwrap(),
            OffsetSpec {
                position: 1,
                repeat: 3,
                step: 2,
                anchor: Anchor::Host,
                relative: RelativePosition::End,
                start: false,
            }
        );
        assert_eq!(OffsetSpec::parse("0x10").unwrap().position, 16);
        assert_eq!(OffsetSpec::parse("-3").unwrap().position, -3);
        assert_eq!(OffsetSpec::parse("1+ss").unwrap().start, true);
    }

    #[test]
    fn rejects_invalid_offset_expressions() {
        assert_eq!(
            OffsetSpec::parse("1:0"),
            Err(OffsetParseError::InvalidRepeat)
        );
        assert_eq!(
            OffsetSpec::parse("1+x"),
            Err(OffsetParseError::InvalidAnchor)
        );
        assert_eq!(
            OffsetSpec::parse("1+hegarbage"),
            Err(OffsetParseError::TrailingInput)
        );
    }

    #[test]
    fn resolves_tls_sni_relative_offsets() {
        let payload = tls_client_hello(b"example.org");
        let sni = parse_tls_sni(&payload).unwrap();

        let start = resolve_offset(
            OffsetSpec {
                position: 2,
                anchor: Anchor::Sni,
                ..OffsetSpec::default()
            },
            &payload,
            0,
            0,
        )
        .unwrap();
        assert_eq!(start, sni.start + 2);

        let end = resolve_offset(
            OffsetSpec {
                position: 0,
                anchor: Anchor::Sni,
                relative: RelativePosition::End,
                ..OffsetSpec::default()
            },
            &payload,
            0,
            0,
        )
        .unwrap();
        assert_eq!(end, sni.end);
    }

    #[test]
    fn expands_repeated_parts_by_step() {
        let payload = b"0123456789";
        let offsets = resolve_repeated_offsets(
            OffsetSpec {
                position: 1,
                repeat: 3,
                step: 2,
                ..OffsetSpec::default()
            },
            payload,
            0,
            &[],
        );
        assert_eq!(offsets, [1, 3, 5]);
    }

    #[test]
    fn maps_original_part_switches() {
        assert_eq!(mode_from_switch('s'), Some(DesyncMethod::Split));
        assert_eq!(mode_from_switch('d'), Some(DesyncMethod::Disorder));
        assert_eq!(mode_from_switch('o'), Some(DesyncMethod::Oob));
        assert_eq!(mode_from_switch('q'), Some(DesyncMethod::Disoob));
        assert_eq!(mode_from_switch('f'), Some(DesyncMethod::Fake));
        assert_eq!(mode_from_switch('x'), None);
    }
}
