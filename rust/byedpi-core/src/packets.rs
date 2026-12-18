//! Safe protocol inspection and packet transformations.
//!
//! These routines operate on byte slices only. Socket I/O and Android TUN
//! integration are separate layers.

use std::ops::Range;

pub const HTTP: u8 = 0x04;
pub const HTTPS: u8 = 0x08;
pub const TLS_RECORD_HEADER: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpParseError {
    NotRequest,
    MissingHostHeader,
    InvalidHostHeader,
    InvalidPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHost {
    /// Hostname bytes in the original request (brackets excluded for IPv6).
    pub range: Range<usize>,
    /// Port from Host:, or 80 when not explicitly provided.
    pub port: u16,
}

pub fn is_http_request(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }

    [
        b"HEAD".as_slice(),
        b"GET",
        b"POST",
        b"PUT",
        b"DELETE",
        b"OPTIONS",
        b"CONNECT",
        b"TRACE",
        b"PATCH",
    ]
    .iter()
    .any(|method| data.starts_with(method))
}

pub fn is_tls_client_hello(data: &[u8]) -> bool {
    data.len() > TLS_RECORD_HEADER && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x01
}

pub fn is_tls_server_hello(data: &[u8]) -> bool {
    data.len() > TLS_RECORD_HEADER && data[0] == 0x16 && data[1] == 0x03 && data[5] == 0x02
}

fn read_u16(data: &[u8], offset: usize) -> Option<usize> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
}

#[derive(Debug, Clone)]
struct TlsSniLayout {
    name_range: Range<usize>,
    name_len_offset: usize,
    list_len_offset: usize,
    extension_len_offset: usize,
    extensions_len_offset: usize,
    handshake_len_offset: usize,
    record_len_offset: usize,
}

/// Locates the first SNI host_name and all enclosing TLS length fields.
fn find_tls_sni_layout(data: &[u8]) -> Option<TlsSniLayout> {
    if !is_tls_client_hello(data) || data.len() < 9 {
        return None;
    }

    let record_len = read_u16(data, 3)?;
    let record_end = TLS_RECORD_HEADER.checked_add(record_len)?;
    if record_end > data.len() {
        return None;
    }

    let handshake_len = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | data[8] as usize;
    let handshake_end = 9usize.checked_add(handshake_len)?;
    if handshake_end > record_end || handshake_len < 34 {
        return None;
    }

    let mut cursor = 9 + 2 + 32;
    let session_id_len = *data.get(cursor)? as usize;
    cursor = cursor.checked_add(1 + session_id_len)?;

    let cipher_suites_len = read_u16(data, cursor)?;
    cursor = cursor.checked_add(2 + cipher_suites_len)?;

    let compression_len = *data.get(cursor)? as usize;
    cursor = cursor.checked_add(1 + compression_len)?;

    let extensions_len_offset = cursor;
    let extensions_len = read_u16(data, cursor)?;
    cursor = cursor.checked_add(2)?;
    let extensions_end = cursor.checked_add(extensions_len)?;
    if extensions_end > handshake_end {
        return None;
    }

    while cursor.checked_add(4)? <= extensions_end {
        let extension_type = read_u16(data, cursor)?;
        let extension_len = read_u16(data, cursor + 2)?;
        let extension_data = cursor + 4;
        let extension_end = extension_data.checked_add(extension_len)?;
        if extension_end > extensions_end {
            return None;
        }

        if extension_type == 0 {
            if extension_len < 5 {
                return None;
            }
            let list_len = read_u16(data, extension_data)?;
            let list_end = extension_data.checked_add(2 + list_len)?;
            if list_end > extension_end {
                return None;
            }

            let mut name_cursor = extension_data + 2;
            while name_cursor.checked_add(3)? <= list_end {
                let name_type = *data.get(name_cursor)?;
                let name_len = read_u16(data, name_cursor + 1)?;
                let name_start = name_cursor + 3;
                let name_end = name_start.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0 && name_len > 0 {
                    return Some(TlsSniLayout {
                        name_range: name_start..name_end,
                        name_len_offset: name_cursor + 1,
                        list_len_offset: extension_data,
                        extension_len_offset: cursor + 2,
                        extensions_len_offset,
                        handshake_len_offset: 6,
                        record_len_offset: 3,
                    });
                }
                name_cursor = name_end;
            }
            return None;
        }

        cursor = extension_end;
    }

    None
}

/// Returns the byte range of the first SNI host_name in a complete TLS ClientHello.
pub fn parse_tls_sni(data: &[u8]) -> Option<Range<usize>> {
    Some(find_tls_sni_layout(data)?.name_range)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRewriteError {
    MissingSni,
    InvalidHost,
    LengthOverflow,
}

/// Replaces the TLS ClientHello SNI name and updates every enclosing length.
/// The pattern syntax mirrors ByeDPI: '*' -> digit or lowercase letter,
/// '?' -> lowercase letter, '#' -> digit. A seed makes wildcard output
/// reproducible in unit tests and injectable from the engine's RNG.
pub fn rewrite_tls_sni_pattern(
    data: &mut Vec<u8>,
    pattern: &str,
    seed: u64,
) -> Result<(), TlsRewriteError> {
    let pattern = pattern.as_bytes();
    if pattern.is_empty() || pattern.len() > 255 || pattern.contains(&0) {
        return Err(TlsRewriteError::InvalidHost);
    }

    let layout = find_tls_sni_layout(data).ok_or(TlsRewriteError::MissingSni)?;
    let old_len = layout.name_range.len();
    let mut rng = seed.max(1);
    let mut replacement = Vec::with_capacity(pattern.len());
    for byte in pattern {
        let value = match byte {
            b'*' => {
                let n = next_random(&mut rng) % 36;
                if n < 10 {
                    b'0' + n as u8
                } else {
                    b'a' + (n - 10) as u8
                }
            }
            b'?' => b'a' + (next_random(&mut rng) % 26) as u8,
            b'#' => b'0' + (next_random(&mut rng) % 10) as u8,
            other => *other,
        };
        replacement.push(value);
    }

    let delta = replacement.len() as i64 - old_len as i64;
    data.splice(layout.name_range, replacement);

    update_u16_length(data, layout.name_len_offset, delta)?;
    update_u16_length(data, layout.list_len_offset, delta)?;
    update_u16_length(data, layout.extension_len_offset, delta)?;
    update_u16_length(data, layout.extensions_len_offset, delta)?;
    update_u24_length(data, layout.handshake_len_offset, delta)?;
    update_u16_length(data, layout.record_len_offset, delta)?;

    Ok(())
}

fn update_u16_length(data: &mut [u8], offset: usize, delta: i64) -> Result<(), TlsRewriteError> {
    let current = read_u16(data, offset).ok_or(TlsRewriteError::LengthOverflow)? as i64;
    let updated = current + delta;
    if !(0..=u16::MAX as i64).contains(&updated) {
        return Err(TlsRewriteError::LengthOverflow);
    }
    data[offset..offset + 2].copy_from_slice(&(updated as u16).to_be_bytes());
    Ok(())
}

fn update_u24_length(data: &mut [u8], offset: usize, delta: i64) -> Result<(), TlsRewriteError> {
    let bytes = data
        .get(offset..offset + 3)
        .ok_or(TlsRewriteError::LengthOverflow)?;
    let current = ((bytes[0] as i64) << 16) | ((bytes[1] as i64) << 8) | bytes[2] as i64;
    let updated = current + delta;
    if !(0..=0xFF_FFFF).contains(&updated) {
        return Err(TlsRewriteError::LengthOverflow);
    }
    data[offset] = ((updated >> 16) & 0xff) as u8;
    data[offset + 1] = ((updated >> 8) & 0xff) as u8;
    data[offset + 2] = (updated & 0xff) as u8;
    Ok(())
}

fn next_random(state: &mut u64) -> u64 {
    // xorshift64*; the caller owns the seed and can make behavior reproducible.
    let mut value = *state;
    value ^= value >> 12;
    value ^= value << 25;
    value ^= value >> 27;
    *state = value;
    value.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// Parses the Host header from a complete-enough HTTP request buffer.
pub fn parse_http_host(data: &[u8]) -> Result<HttpHost, HttpParseError> {
    if !is_http_request(data) {
        return Err(HttpParseError::NotRequest);
    }

    let line = data
        .windows(6)
        .position(|window| window.eq_ignore_ascii_case(b"\nHost:"))
        .ok_or(HttpParseError::MissingHostHeader)?;

    let mut start = line + 6;
    while data
        .get(start)
        .is_some_and(|byte| *byte == b' ' || *byte == b'\t')
    {
        start += 1;
    }

    let relative_end = data[start..]
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(HttpParseError::InvalidHostHeader)?;
    let mut end = start + relative_end;
    while end > start && matches!(data[end - 1], b' ' | b'\t' | b'\r') {
        end -= 1;
    }
    if start >= end {
        return Err(HttpParseError::InvalidHostHeader);
    }

    let (host_start, host_end, port) = if data[start] == b'[' {
        let close = data[start + 1..end]
            .iter()
            .position(|byte| *byte == b']')
            .map(|index| start + 1 + index)
            .ok_or(HttpParseError::InvalidHostHeader)?;
        let after = close + 1;
        let port = if after == end {
            80
        } else {
            if data.get(after) != Some(&b':') {
                return Err(HttpParseError::InvalidHostHeader);
            }
            parse_port(&data[after + 1..end])?
        };
        (start + 1, close, port)
    } else {
        let host_port = &data[start..end];
        let colon_count = host_port.iter().filter(|byte| **byte == b':').count();
        if colon_count > 1 {
            (start, end, 80)
        } else if let Some(colon) = host_port.iter().position(|byte| *byte == b':') {
            let port = parse_port(&host_port[colon + 1..])?;
            (start, start + colon, port)
        } else {
            (start, end, 80)
        }
    };

    if host_start == host_end {
        return Err(HttpParseError::InvalidHostHeader);
    }

    Ok(HttpHost {
        range: host_start..host_end,
        port,
    })
}

fn parse_port(value: &[u8]) -> Result<u16, HttpParseError> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(HttpParseError::InvalidPort);
    }
    let text = std::str::from_utf8(value).map_err(|_| HttpParseError::InvalidPort)?;
    let port = text
        .parse::<u32>()
        .map_err(|_| HttpParseError::InvalidPort)?;
    if !(1..=u16::MAX as u32).contains(&port) {
        return Err(HttpParseError::InvalidPort);
    }
    Ok(port as u16)
}

/// Applies the original HTTP obfuscation flags:
/// bit 0 = mixed-case Host header name, bit 1 = tabs in Host whitespace,
/// bit 2 = alternating uppercase hostname characters.
pub fn modify_http_request(data: &mut [u8], flags: u8) -> Result<(), HttpParseError> {
    let host = parse_http_host(data)?;
    let value_start = host.range.start;
    let value_end = host.range.end;

    let colon = data[..value_start]
        .iter()
        .rposition(|byte| *byte == b':')
        .ok_or(HttpParseError::InvalidHostHeader)?;
    let header_start = colon
        .checked_sub(4)
        .ok_or(HttpParseError::InvalidHostHeader)?;
    if !data[header_start..colon].eq_ignore_ascii_case(b"host") {
        return Err(HttpParseError::InvalidHostHeader);
    }

    if flags & 0x01 != 0 {
        data[header_start..colon].copy_from_slice(b"hOsT");
    }
    if flags & 0x04 != 0 {
        for index in (value_start..value_end).step_by(2) {
            data[index] = data[index].to_ascii_uppercase();
        }
    }
    if flags & 0x02 != 0 {
        let whitespace_start = colon + 1;
        let whitespace_len = value_start - whitespace_start;
        data.copy_within(value_start..value_end, whitespace_start);
        let tabs_start = whitespace_start + (value_end - value_start);
        data[tabs_start..tabs_start + whitespace_len].fill(b'\t');
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsSplitError {
    TruncatedHeader,
    NotTlsRecord,
    LengthMismatch,
    OffsetOutOfRange,
    EmptyFragment,
}

/// Splits one TLS record into two adjacent records at a payload offset.
pub fn split_tls_record(record: &[u8], payload_offset: usize) -> Result<Vec<u8>, TlsSplitError> {
    if record.len() < TLS_RECORD_HEADER {
        return Err(TlsSplitError::TruncatedHeader);
    }
    if record[0] != 0x16 && record[0] != 0x17 {
        return Err(TlsSplitError::NotTlsRecord);
    }

    let payload_len = read_u16(record, 3).ok_or(TlsSplitError::TruncatedHeader)?;
    if record.len() != TLS_RECORD_HEADER + payload_len {
        return Err(TlsSplitError::LengthMismatch);
    }
    if payload_offset > payload_len {
        return Err(TlsSplitError::OffsetOutOfRange);
    }
    if payload_len == 0 || payload_offset == 0 || payload_offset == payload_len {
        return Err(TlsSplitError::EmptyFragment);
    }

    let second_len = payload_len - payload_offset;
    let mut output = Vec::with_capacity(record.len() + TLS_RECORD_HEADER);

    let mut first_header = record[..TLS_RECORD_HEADER].to_vec();
    first_header[3..5].copy_from_slice(&(payload_offset as u16).to_be_bytes());
    output.extend_from_slice(&first_header);
    output.extend_from_slice(&record[TLS_RECORD_HEADER..TLS_RECORD_HEADER + payload_offset]);

    let mut second_header = record[..TLS_RECORD_HEADER].to_vec();
    second_header[3..5].copy_from_slice(&(second_len as u16).to_be_bytes());
    output.extend_from_slice(&second_header);
    output.extend_from_slice(&record[TLS_RECORD_HEADER + payload_offset..]);

    Ok(output)
}

/// Inserts one or more TLS record boundaries into a single TLS record.
///
/// The offsets are measured in the record payload (after the 5-byte record
/// header). This is the safe, allocation-based equivalent of the original
/// ByeDPI part_tls() operation. Any bytes following the first TLS record are
/// preserved unchanged.
pub fn split_tls_record_at_positions(
    record: &[u8],
    positions: &[usize],
) -> Result<Vec<u8>, TlsSplitError> {
    if record.len() < TLS_RECORD_HEADER {
        return Err(TlsSplitError::TruncatedHeader);
    }
    if record[0] != 0x16 && record[0] != 0x17 {
        return Err(TlsSplitError::NotTlsRecord);
    }

    let record_payload_len = read_u16(record, 3).ok_or(TlsSplitError::TruncatedHeader)?;
    let record_end = TLS_RECORD_HEADER
        .checked_add(record_payload_len)
        .ok_or(TlsSplitError::LengthMismatch)?;
    if record_end > record.len() {
        return Err(TlsSplitError::LengthMismatch);
    }

    let mut boundaries = Vec::with_capacity(positions.len() + 2);
    boundaries.push(0usize);
    let mut previous = 0usize;
    for &position in positions {
        if position == 0 || position >= record_payload_len || position <= previous {
            return Err(TlsSplitError::OffsetOutOfRange);
        }
        boundaries.push(position);
        previous = position;
    }
    if positions.is_empty() {
        return Ok(record.to_vec());
    }
    boundaries.push(record_payload_len);

    let payload = &record[TLS_RECORD_HEADER..record_end];
    let mut output = Vec::with_capacity(record.len() + positions.len() * TLS_RECORD_HEADER);

    for segment in boundaries.windows(2) {
        let start = segment[0];
        let end = segment[1];
        let segment_len = end - start;
        if segment_len == 0 || segment_len > u16::MAX as usize {
            return Err(TlsSplitError::EmptyFragment);
        }

        output.extend_from_slice(&record[..3]);
        output.extend_from_slice(&(segment_len as u16).to_be_bytes());
        output.extend_from_slice(&payload[start..end]);
    }

    output.extend_from_slice(&record[record_end..]);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(host: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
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
    fn recognizes_supported_http_methods() {
        assert!(is_http_request(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n"));
        assert!(is_http_request(
            b"CONNECT host:443 HTTP/1.1\r\nHost: host\r\n"
        ));
        assert!(!is_http_request(b"get / HTTP/1.1\r\nHost: test\r\n\r\n"));
        assert!(!is_http_request(b"INVALID"));
    }

    #[test]
    fn parses_http_host_and_default_port() {
        let request = b"GET / HTTP/1.1\r\nhOsT: example.org \r\n\r\n";
        let host = parse_http_host(request).unwrap();
        assert_eq!(&request[host.range], b"example.org");
        assert_eq!(host.port, 80);
    }

    #[test]
    fn parses_http_host_with_custom_port_and_ipv6() {
        let request = b"GET / HTTP/1.1\r\nHost: example.org:8443\r\n\r\n";
        let host = parse_http_host(request).unwrap();
        assert_eq!(&request[host.range], b"example.org");
        assert_eq!(host.port, 8443);

        let request = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
        let host = parse_http_host(request).unwrap();
        assert_eq!(&request[host.range], b"2001:db8::1");
        assert_eq!(host.port, 8080);
    }

    #[test]
    fn rejects_invalid_http_ports() {
        let request = b"GET / HTTP/1.1\r\nHost: example.org:0\r\n\r\n";
        assert_eq!(parse_http_host(request), Err(HttpParseError::InvalidPort));
    }

    #[test]
    fn parses_tls_client_hello_sni() {
        let packet = client_hello(b"example.org");
        let sni = parse_tls_sni(&packet).unwrap();
        assert_eq!(&packet[sni], b"example.org");
    }

    #[test]
    fn rewriting_tls_sni_updates_nested_lengths() {
        let mut packet = client_hello(b"example.org");
        let old_record_len = read_u16(&packet, 3).unwrap();
        rewrite_tls_sni_pattern(&mut packet, "test.invalid", 7).unwrap();

        let sni = parse_tls_sni(&packet).unwrap();
        assert_eq!(&packet[sni], b"test.invalid");
        assert_eq!(read_u16(&packet, 3).unwrap(), old_record_len + 1);
        assert_eq!(packet.len(), TLS_RECORD_HEADER + old_record_len + 1);
    }

    #[test]
    fn rewriting_tls_sni_expands_wildcards_deterministically() {
        let mut first = client_hello(b"example.org");
        let mut second = first.clone();
        rewrite_tls_sni_pattern(&mut first, "node-??.example", 123).unwrap();
        rewrite_tls_sni_pattern(&mut second, "node-??.example", 123).unwrap();
        assert_eq!(first, second);

        let sni = parse_tls_sni(&first).unwrap();
        assert_eq!(&first[sni.start..sni.start + 5], b"node-");
        assert!(first[sni].iter().all(|byte| byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || *byte == b'.'
            || *byte == b'-'));
    }

    #[test]
    fn malformed_tls_lengths_are_rejected() {
        let mut packet = client_hello(b"example.org");
        packet[3] = 0xff;
        assert_eq!(parse_tls_sni(&packet), None);
    }

    #[test]
    fn splits_tls_record_at_multiple_ordered_positions() {
        let record = [0x16, 0x03, 0x01, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0xaa];
        let split = split_tls_record_at_positions(&record, &[2, 5]).unwrap();
        assert_eq!(
            split,
            [
                0x16, 0x03, 0x01, 0, 2, 1, 2, 0x16, 0x03, 0x01, 0, 3, 3, 4, 5, 0x16, 0x03, 0x01, 0,
                3, 6, 7, 8, 0xaa
            ]
        );
    }

    #[test]
    fn rejects_unsorted_or_duplicate_tls_record_splits() {
        let record = [0x16, 0x03, 0x01, 0, 6, 1, 2, 3, 4, 5, 6];
        assert_eq!(
            split_tls_record_at_positions(&record, &[4, 2]),
            Err(TlsSplitError::OffsetOutOfRange)
        );
        assert_eq!(
            split_tls_record_at_positions(&record, &[2, 2]),
            Err(TlsSplitError::OffsetOutOfRange)
        );
    }

    #[test]
    fn splits_tls_record_and_updates_both_lengths() {
        let record = [0x16, 0x03, 0x01, 0, 6, 1, 2, 3, 4, 5, 6];
        let split = split_tls_record(&record, 2).unwrap();
        assert_eq!(&split[..7], &[0x16, 0x03, 0x01, 0, 2, 1, 2]);
        assert_eq!(&split[7..], &[0x16, 0x03, 0x01, 0, 4, 3, 4, 5, 6]);
    }

    #[test]
    fn http_modification_preserves_byte_length() {
        let mut request = b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n".to_vec();
        let original_len = request.len();
        modify_http_request(&mut request, 0x07).unwrap();
        assert_eq!(request.len(), original_len);
        assert!(request.windows(5).any(|window| window == b"hOsT:"));
        assert!(request.windows(4).any(|window| window == b"ExAm"));
    }
}
