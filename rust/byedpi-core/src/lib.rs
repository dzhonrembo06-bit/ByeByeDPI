//! Rust-side configuration and argument generation for the ByeByeDPI rewrite.
//!
//! This crate is deliberately independent of Android APIs so the same logic can
//! be tested on a desktop host and compiled for Android targets.

// Shared Rust protocol, command-line, desynchronization and socket layers.
pub mod args;
pub mod desync;
pub mod fake_packets;
pub mod packets;
pub mod sender;
pub mod socks;

use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DesyncMethod {
    None,
    Split,
    Disorder,
    Fake,
    #[default]
    Oob,
    Disoob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostsMode {
    #[default]
    Disable,
    Blacklist,
    Whitelist,
}

/// Mirrors the options exposed by the previous Android UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    pub ip: String,
    pub port: i32,
    pub max_connections: i32,
    pub buffer_size: i32,
    pub default_ttl: i32,
    pub no_domain: bool,
    pub desync_http: bool,
    pub desync_https: bool,
    pub desync_udp: bool,
    pub desync_method: DesyncMethod,
    pub split_position: i32,
    pub split_at_host: bool,
    pub fake_ttl: i32,
    pub fake_sni: String,
    pub oob_char: String,
    pub host_mixed_case: bool,
    pub domain_mixed_case: bool,
    pub host_remove_spaces: bool,
    pub tls_record_split: bool,
    pub tls_record_split_position: i32,
    pub tls_record_split_at_sni: bool,
    pub hosts_mode: HostsMode,
    pub hosts: Option<String>,
    pub tcp_fast_open: bool,
    pub udp_fake_count: i32,
    pub drop_sack: bool,
    pub fake_offset: i32,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            ip: "127.0.0.1".to_owned(),
            port: 1080,
            max_connections: 512,
            buffer_size: 16_384,
            default_ttl: 0,
            no_domain: false,
            desync_http: true,
            desync_https: true,
            desync_udp: true,
            desync_method: DesyncMethod::Oob,
            split_position: 1,
            split_at_host: false,
            fake_ttl: 8,
            fake_sni: "www.iana.org".to_owned(),
            oob_char: "a".to_owned(),
            host_mixed_case: false,
            domain_mixed_case: false,
            host_remove_spaces: false,
            tls_record_split: false,
            tls_record_split_position: 0,
            tls_record_split_at_sni: false,
            hosts_mode: HostsMode::Disable,
            hosts: None,
            tcp_fast_open: false,
            udp_fake_count: 1,
            drop_sack: false,
            fake_offset: 0,
        }
    }
}

impl UiSettings {
    /// Converts the same visual settings as the previous Kotlin implementation
    /// into ByeDPI command-line arguments, preserving option order and spelling.
    pub fn to_args(&self) -> Result<Vec<String>, ConfigError> {
        if !(1..=65535).contains(&self.port) {
            return Err(ConfigError::InvalidPort(self.port));
        }

        let mut args = vec!["ciadpi".to_owned()];

        if !self.ip.is_empty() {
            args.push(format!("-i{}", self.ip));
        }
        if self.port != 0 {
            args.push(format!("-p{}", self.port));
        }
        if self.max_connections != 0 {
            args.push(format!("-c{}", self.max_connections));
        }
        if self.buffer_size != 0 {
            args.push(format!("-b{}", self.buffer_size));
        }

        let mut protocols = Vec::new();
        if self.desync_https {
            protocols.push("t");
        }
        if self.desync_http {
            protocols.push("h");
        }

        let hosts = self
            .hosts
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| format!(":{}", value.replace('\n', " ")));

        match (&self.hosts_mode, hosts) {
            (HostsMode::Blacklist, Some(hosts)) => {
                args.push(format!("-H{hosts}"));
                args.push("-An".to_owned());
                if !protocols.is_empty() {
                    args.push(format!("-K{}", protocols.join(",")));
                }
            }
            (HostsMode::Whitelist, Some(hosts)) => {
                if !protocols.is_empty() {
                    args.push(format!("-K{}", protocols.join(",")));
                }
                args.push(format!("-H{hosts}"));
            }
            _ => {
                if !protocols.is_empty() {
                    args.push(format!("-K{}", protocols.join(",")));
                }
            }
        }

        if self.default_ttl != 0 {
            args.push(format!("-g{}", self.default_ttl));
        }
        if self.no_domain {
            args.push("-N".to_owned());
        }

        if self.split_position != 0 {
            let position = format!(
                "{}{}",
                self.split_position,
                if self.split_at_host { "+h" } else { "" }
            );
            let option = match self.desync_method {
                DesyncMethod::Split => "-s",
                DesyncMethod::Disorder => "-d",
                DesyncMethod::Oob => "-o",
                DesyncMethod::Disoob => "-q",
                DesyncMethod::Fake => "-f",
                DesyncMethod::None => "",
            };
            if !option.is_empty() {
                args.push(format!("{option}{position}"));
            }
        }

        if self.desync_method == DesyncMethod::Fake {
            if self.fake_ttl != 0 {
                args.push(format!("-t{}", self.fake_ttl));
            }
            if !self.fake_sni.is_empty() {
                args.push(format!("-n{}", self.fake_sni));
            }
            if self.fake_offset != 0 {
                args.push(format!("-O{}", self.fake_offset));
            }
        }

        if matches!(self.desync_method, DesyncMethod::Oob | DesyncMethod::Disoob) {
            let first_code_unit = self
                .oob_char
                .encode_utf16()
                .next()
                .ok_or(ConfigError::EmptyOobCharacter)?;
            let first_byte = (first_code_unit as u8) as i8;
            args.push(format!("-e{first_byte}"));
        }

        let mut http_modifiers = Vec::new();
        if self.host_mixed_case {
            http_modifiers.push("h");
        }
        if self.domain_mixed_case {
            http_modifiers.push("d");
        }
        if self.host_remove_spaces {
            http_modifiers.push("r");
        }
        if !http_modifiers.is_empty() {
            args.push(format!("-M{}", http_modifiers.join(",")));
        }

        if self.tls_record_split && self.tls_record_split_position != 0 {
            let position = format!(
                "{}{}",
                self.tls_record_split_position,
                if self.tls_record_split_at_sni {
                    "+s"
                } else {
                    ""
                }
            );
            args.push(format!("-r{position}"));
        }

        if self.tcp_fast_open {
            args.push("-F".to_owned());
        }
        if self.drop_sack {
            args.push("-Y".to_owned());
        }

        args.push("-An".to_owned());

        if self.desync_udp {
            args.push("-Ku".to_owned());
            if self.udp_fake_count != 0 {
                args.push(format!("-a{}", self.udp_fake_count));
            }
            args.push("-An".to_owned());
        }

        Ok(args)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidPort(i32),
    EmptyOobCharacter,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPort(port) => write!(f, "invalid proxy port: {port}"),
            Self::EmptyOobCharacter => write!(f, "OOB character cannot be empty"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Splits a command string using the quoting and escaping rules of the old
/// Kotlin shellSplit() helper. This is not a shell: no pipes, redirects,
/// variable expansion, globbing, or command substitution are performed.
pub fn shell_split(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut quote_char = ' ';
    let mut escaping = false;
    let mut quoting = false;
    let mut last_close_quote_index: Option<usize> = None;
    let mut current = String::new();

    for (index, ch) in chars.iter().copied().enumerate() {
        if escaping {
            current.push(ch);
            escaping = false;
        } else if ch == '\\' && quoting {
            if chars.get(index + 1).copied() == Some(quote_char) {
                escaping = true;
            } else {
                current.push(ch);
            }
        } else if quoting && ch == quote_char {
            quoting = false;
            last_close_quote_index = Some(index);
        } else if !quoting && (ch == '\'' || ch == '"') {
            quoting = true;
            quote_char = ch;
        } else if !quoting && ch.is_whitespace() {
            if !current.is_empty() || last_close_quote_index == Some(index.saturating_sub(1)) {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }

    if !current.is_empty() || last_close_quote_index == Some(chars.len().saturating_sub(1)) {
        tokens.push(current);
    }

    tokens
}

#[derive(Serialize)]
struct FfiResult {
    ok: bool,
    args: Option<Vec<String>>,
    error: Option<String>,
}

/// JSON-in/JSON-out ABI intended for the Android bridge during migration.
///
/// Input is a JSON UiSettings object; omitted fields use the original defaults.
/// Output is {"ok":true,"args":[...]} or {"ok":false,"error":"..."}.
/// The caller must release the returned pointer with byedpi_string_free.
///
/// # Safety
/// settings_json must be a valid NUL-terminated UTF-8 string or null.
#[no_mangle]
pub unsafe extern "C" fn byedpi_ui_settings_to_args_json(
    settings_json: *const c_char,
) -> *mut c_char {
    if settings_json.is_null() {
        return ptr::null_mut();
    }

    // SAFETY: the caller promises a valid NUL-terminated UTF-8 string.
    let input = match CStr::from_ptr(settings_json).to_str() {
        Ok(value) => value,
        Err(error) => {
            return ffi_result(FfiResult {
                ok: false,
                args: None,
                error: Some(format!("invalid UTF-8 input: {error}")),
            });
        }
    };

    let response = match serde_json::from_str::<UiSettings>(input) {
        Ok(settings) => match settings.to_args() {
            Ok(args) => FfiResult {
                ok: true,
                args: Some(args),
                error: None,
            },
            Err(error) => FfiResult {
                ok: false,
                args: None,
                error: Some(error.to_string()),
            },
        },
        Err(error) => FfiResult {
            ok: false,
            args: None,
            error: Some(format!("invalid settings JSON: {error}")),
        },
    };

    ffi_result(response)
}

fn ffi_result(response: FfiResult) -> *mut c_char {
    match serde_json::to_string(&response)
        .ok()
        .and_then(|json| CString::new(json).ok())
    {
        Some(value) => value.into_raw(),
        None => ptr::null_mut(),
    }
}

/// Frees strings returned by this crate's C ABI.
///
/// # Safety
/// value must be null or a pointer previously returned by this crate.
#[no_mangle]
pub unsafe extern "C" fn byedpi_string_free(value: *mut c_char) {
    if !value.is_null() {
        // SAFETY: value must have been returned by CString::into_raw above.
        drop(CString::from_raw(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_match_existing_kotlin_argument_order() {
        let args = UiSettings::default().to_args().unwrap();
        assert_eq!(
            args,
            [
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
            ]
        );
    }

    #[test]
    fn blacklist_hosts_preserve_legacy_order_and_newline_conversion() {
        let settings = UiSettings {
            hosts_mode: HostsMode::Blacklist,
            hosts: Some("example.org\nvideo.example".to_owned()),
            ..UiSettings::default()
        };
        let args = settings.to_args().unwrap();
        assert!(args.contains(&"-H:example.org video.example".to_owned()));
        let host_index = args
            .iter()
            .position(|arg| arg == "-H:example.org video.example")
            .unwrap();
        assert_eq!(args[host_index + 1], "-An");
        assert!(args.contains(&"-Kt,h".to_owned()));
    }

    #[test]
    fn whitelist_hosts_add_protocols_before_host_filter() {
        let settings = UiSettings {
            hosts_mode: HostsMode::Whitelist,
            hosts: Some("example.org".to_owned()),
            ..UiSettings::default()
        };
        let args = settings.to_args().unwrap();
        let protocols = args.iter().position(|arg| arg == "-Kt,h").unwrap();
        let hosts = args.iter().position(|arg| arg == "-H:example.org").unwrap();
        assert!(protocols < hosts);
    }

    #[test]
    fn fake_mode_adds_fake_packet_options_without_oob_byte() {
        let settings = UiSettings {
            desync_method: DesyncMethod::Fake,
            split_position: 4,
            split_at_host: true,
            fake_ttl: 11,
            fake_sni: "example.com".to_owned(),
            fake_offset: -2,
            ..UiSettings::default()
        };
        let args = settings.to_args().unwrap();
        assert!(args.contains(&"-f4+h".to_owned()));
        assert!(args.contains(&"-t11".to_owned()));
        assert!(args.contains(&"-nexample.com".to_owned()));
        assert!(args.contains(&"-O-2".to_owned()));
        assert!(!args.iter().any(|arg| arg.starts_with("-e")));
    }

    #[test]
    fn http_modifiers_and_tls_record_split_keep_flag_order() {
        let settings = UiSettings {
            host_mixed_case: true,
            domain_mixed_case: true,
            host_remove_spaces: true,
            tls_record_split: true,
            tls_record_split_position: 12,
            tls_record_split_at_sni: true,
            tcp_fast_open: true,
            drop_sack: true,
            ..UiSettings::default()
        };
        let args = settings.to_args().unwrap();
        let modifier = args.iter().position(|arg| arg == "-Mh,d,r").unwrap();
        let tls = args.iter().position(|arg| arg == "-r12+s").unwrap();
        let fast_open = args.iter().position(|arg| arg == "-F").unwrap();
        let sack = args.iter().position(|arg| arg == "-Y").unwrap();
        assert!(modifier < tls && tls < fast_open && fast_open < sack);
    }

    #[test]
    fn empty_oob_character_is_reported_instead_of_panicking() {
        let settings = UiSettings {
            oob_char: String::new(),
            ..UiSettings::default()
        };
        assert_eq!(settings.to_args(), Err(ConfigError::EmptyOobCharacter));
    }

    #[test]
    fn shell_split_handles_quotes_and_escaped_quote_characters() {
        assert_eq!(
            shell_split(r#"--ip 127.0.0.1 --host "one two" 'three four' a\"b"#),
            [
                "--ip",
                "127.0.0.1",
                "--host",
                "one two",
                "three four",
                r#"a\b"#
            ]
        );
        assert_eq!(shell_split(r#"--name "a\"b""#), ["--name", r#"a"b"#]);
    }

    #[test]
    fn desync_method_names_match_preference_values() {
        assert_eq!(
            serde_json::from_str::<DesyncMethod>(r#""disoob""#).unwrap(),
            DesyncMethod::Disoob
        );
        assert_eq!(
            serde_json::from_str::<DesyncMethod>(r#""oob""#).unwrap(),
            DesyncMethod::Oob
        );
    }

    #[test]
    fn invalid_proxy_ports_are_rejected() {
        for port in [0, -1, 65_536] {
            let settings = UiSettings {
                port,
                ..UiSettings::default()
            };
            assert_eq!(settings.to_args(), Err(ConfigError::InvalidPort(port)));
        }
    }

    #[test]
    fn oob_character_uses_the_legacy_utf16_low_byte() {
        let settings = UiSettings {
            oob_char: "я".to_owned(),
            ..UiSettings::default()
        };
        let args = settings.to_args().unwrap();
        assert!(args.contains(&"-e79".to_owned()));
    }

    #[test]
    fn omitted_json_fields_use_legacy_defaults() {
        let settings: UiSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(settings, UiSettings::default());
    }
}
