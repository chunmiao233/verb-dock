//! Shared URL expansion, validation, and address-token recognition.

use url::Url;

use crate::error::{AppError, Result};
use crate::item;
use crate::validate::has_whitespace_or_control;

pub fn parse_url(raw: &str) -> Result<Url> {
    if raw.is_empty() || raw == "-" || raw.contains('#') || has_whitespace_or_control(raw) {
        return Err(AppError::Usage);
    }

    let expanded = if starts_http_scheme(raw) {
        raw.to_owned()
    } else if let Some(rest) = raw.strip_prefix(':') {
        expand_colon_address(rest)?
    } else {
        if raw.starts_with('/') || has_unsupported_scheme(raw) {
            return Err(AppError::Usage);
        }
        reject_bare_numeric_host(raw)?;
        format!("http://{raw}")
    };

    validate_authority(&expanded)?;
    let url = Url::parse(&expanded).map_err(|_| AppError::Usage)?;

    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(AppError::Usage);
    }

    Ok(url)
}

pub fn looks_like_address(raw: &str) -> bool {
    if starts_http_scheme(raw) {
        return parse_url(raw).is_ok();
    }

    !item::is_valid_item(raw) && parse_url(raw).is_ok()
}

pub fn starts_http_scheme(value: &str) -> bool {
    starts_ascii_case_prefix(value, b"http://") || starts_ascii_case_prefix(value, b"https://")
}

fn expand_colon_address(rest: &str) -> Result<String> {
    if rest.is_empty() {
        return Ok("http://localhost/".to_owned());
    }
    if rest.starts_with('/') {
        return Ok(format!("http://localhost{rest}"));
    }

    let end = authority_component_end(rest);
    let port = &rest[..end];
    if !valid_port(port) {
        return Err(AppError::Usage);
    }

    Ok(format!("http://localhost:{rest}"))
}

fn reject_bare_numeric_host(raw: &str) -> Result<()> {
    let end = authority_component_end(raw);
    let authority = &raw[..end];

    if authority.starts_with('[') {
        return Ok(());
    }

    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    if !host.is_empty() && host.as_bytes().iter().all(u8::is_ascii_digit) {
        Err(AppError::Usage)
    } else {
        Ok(())
    }
}

fn authority_component_end(value: &str) -> usize {
    let length = value.len();
    value.find(&['/', '?', '\\'][..]).unwrap_or(length)
}

fn validate_authority(expanded: &str) -> Result<()> {
    let scheme_end = expanded.find("://").ok_or(AppError::Usage)?;
    let after_scheme = &expanded[scheme_end + 3..];
    let end = authority_component_end(after_scheme);
    let authority = &after_scheme[..end];

    if authority.is_empty() || authority.contains('@') {
        return Err(AppError::Usage);
    }

    if let Some(inner_and_rest) = authority.strip_prefix('[') {
        let close = inner_and_rest.find(']').ok_or(AppError::Usage)?;
        if close == 0 {
            return Err(AppError::Usage);
        }

        let remainder = &inner_and_rest[close + 1..];
        if !remainder.is_empty() {
            let port = remainder.strip_prefix(':').ok_or(AppError::Usage)?;
            if !valid_port(port) {
                return Err(AppError::Usage);
            }
        }
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(AppError::Usage);
        }

        let colon_count = authority.matches(':').count();
        if colon_count > 1 {
            return Err(AppError::Usage);
        }

        if let Some((host, port)) = authority.split_once(':')
            && (host.is_empty() || !valid_port(port))
        {
            return Err(AppError::Usage);
        }
    }

    Ok(())
}

fn valid_port(port: &str) -> bool {
    if port.is_empty() || !port.as_bytes().iter().all(u8::is_ascii_digit) {
        return false;
    }
    matches!(port.parse::<u32>(), Ok(1..=65535))
}

fn starts_ascii_case_prefix(value: &str, prefix: &[u8]) -> bool {
    value
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn has_unsupported_scheme(value: &str) -> bool {
    let bytes = value.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }

    let mut index = 1;
    while let Some(byte) = bytes.get(index) {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'+' | b'-' | b'.') {
            index += 1;
        } else {
            break;
        }
    }

    bytes.get(index) == Some(&b':')
        && bytes.get(index + 1) == Some(&b'/')
        && bytes.get(index + 2) == Some(&b'/')
}
