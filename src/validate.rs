//! Shared lexical validation rules for arguments, keys, headers, credentials, and cookies.

use std::ffi::OsStr;

const FORBIDDEN_REQUEST_HEADERS: [&str; 10] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "proxy-authorization",
    "accept-encoding",
];

const REDACTED_HEADERS: [&str; 5] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];

const SESSION_HEADERS: [&str; 4] = ["accept", "accept-language", "x-team", "x-tenant"];

const WINDOWS_DEVICE_NAMES: [&str; 22] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub fn arg_utf8(arg: &OsStr) -> Option<&str> {
    arg.to_str()
}

pub fn is_valid_file_arg(value: &str) -> bool {
    !value.is_empty() && value != "-"
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

pub fn is_key(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_key_byte)
}

pub fn trim_ascii_spaces(value: &str) -> &str {
    value.trim_matches(' ')
}

fn is_printable_ascii(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}

pub fn checked_header_value(raw: &str) -> Option<&str> {
    let value = trim_ascii_spaces(raw);
    if value.is_empty() || !is_printable_ascii(value) {
        None
    } else {
        Some(value)
    }
}

fn has_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

pub fn has_whitespace_or_control(value: &str) -> bool {
    value
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
}

fn named_in(name: &str, names: &[&str]) -> bool {
    names.iter().any(|&known| name.eq_ignore_ascii_case(known))
}

pub fn is_forbidden_request_header(name: &str) -> bool {
    named_in(name, &FORBIDDEN_REQUEST_HEADERS)
}

pub fn is_redacted_header(name: &str) -> bool {
    named_in(name, &REDACTED_HEADERS)
}

pub fn session_header_name(name: &str) -> Option<&'static str> {
    SESSION_HEADERS
        .iter()
        .copied()
        .find(|&known| name.eq_ignore_ascii_case(known))
}

pub fn parse_basic_auth(value: &str) -> Option<(&str, &str)> {
    let (username, password) = value.split_once(':')?;
    if username.is_empty() || has_control(username) || has_control(password) {
        None
    } else {
        Some((username, password))
    }
}

fn has_reserved_cookie_prefix(name: &str) -> bool {
    name.starts_with("__Host-") || name.starts_with("__Secure-")
}

pub fn is_cookie_name(name: &str) -> bool {
    is_key(name) && !has_reserved_cookie_prefix(name)
}

pub fn is_cookie_value(value: &str) -> bool {
    value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
    })
}

fn is_download_first_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn is_download_rest_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

pub fn is_safe_download_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    if bytes.is_empty() || bytes.len() > 120 {
        return false;
    }
    if !is_download_first_byte(bytes[0]) {
        return false;
    }
    if !bytes[1..].iter().copied().all(is_download_rest_byte) {
        return false;
    }
    if segment.ends_with('.') {
        return false;
    }

    let stem = segment.split_once('.').map_or(segment, |(stem, _)| stem);
    !WINDOWS_DEVICE_NAMES
        .iter()
        .any(|&device| stem.eq_ignore_ascii_case(device))
}

fn is_printable_header_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

pub fn push_header_value(out: &mut Vec<u8>, value: &[u8]) {
    for &byte in value {
        if is_printable_header_byte(byte) {
            out.push(byte);
        } else {
            out.push(b'\\');
            out.push(b'x');
            out.push(HEX[usize::from(byte >> 4)]);
            out.push(HEX[usize::from(byte & 0x0f)]);
        }
    }
}
