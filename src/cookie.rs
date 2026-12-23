//! Strict same-origin `Set-Cookie` subset and session cookie header generation.

use std::collections::BTreeMap;

use crate::validate::{is_cookie_name, is_cookie_value, trim_ascii_spaces};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieEntry {
    pub value: String,
    pub secure: bool,
}

pub type CookieJar = BTreeMap<String, CookieEntry>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CookieAction {
    Delete,
    Store(CookieEntry),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSetCookie {
    pub name: String,
    pub action: CookieAction,
}

fn default_path_allowed(request_path: &str) -> bool {
    request_path
        .strip_prefix('/')
        .is_some_and(|rest| !rest.contains('/'))
}

fn is_same_site_value(value: &str) -> bool {
    value.eq_ignore_ascii_case("lax")
        || value.eq_ignore_ascii_case("strict")
        || value.eq_ignore_ascii_case("none")
}

pub fn parse_set_cookie(
    request_path: &str,
    is_https: bool,
    raw: impl AsRef<[u8]>,
) -> Option<ParsedSetCookie> {
    let bytes = raw.as_ref();
    if bytes.is_empty() || !bytes.is_ascii() {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let mut segments = text.split(';');
    let first = trim_ascii_spaces(segments.next()?);
    if first.is_empty() {
        return None;
    }
    let (name, value) = first.split_once('=')?;
    if !is_cookie_name(name) || !is_cookie_value(value) {
        return None;
    }

    let mut path_seen = false;
    let mut secure = false;
    let mut http_only_seen = false;
    let mut same_site_seen = false;
    let mut max_age_zero = false;

    for raw_attribute in segments {
        let attribute = trim_ascii_spaces(raw_attribute);
        if attribute.is_empty() {
            return None;
        }

        if let Some((attribute_name, attribute_value)) = attribute.split_once('=') {
            if attribute_name.eq_ignore_ascii_case("path") {
                if path_seen || attribute_value != "/" {
                    return None;
                }
                path_seen = true;
            } else if attribute_name.eq_ignore_ascii_case("samesite") {
                if same_site_seen || !is_same_site_value(attribute_value) {
                    return None;
                }
                same_site_seen = true;
            } else if attribute_name.eq_ignore_ascii_case("max-age") {
                if max_age_zero || attribute_value != "0" {
                    return None;
                }
                max_age_zero = true;
            } else {
                return None;
            }
        } else if attribute.eq_ignore_ascii_case("secure") {
            if secure {
                return None;
            }
            secure = true;
        } else if attribute.eq_ignore_ascii_case("httponly") {
            if http_only_seen {
                return None;
            }
            http_only_seen = true;
        } else {
            return None;
        }
    }

    if !path_seen && !default_path_allowed(request_path) {
        return None;
    }
    if secure && !is_https {
        return None;
    }

    let action = if value.is_empty() || max_age_zero {
        CookieAction::Delete
    } else {
        CookieAction::Store(CookieEntry {
            value: value.to_owned(),
            secure,
        })
    };

    Some(ParsedSetCookie {
        name: name.to_owned(),
        action,
    })
}

pub fn apply_set_cookie(
    jar: &mut CookieJar,
    request_path: &str,
    is_https: bool,
    raw: impl AsRef<[u8]>,
) -> bool {
    let Some(parsed) = parse_set_cookie(request_path, is_https, raw) else {
        return false;
    };

    match parsed.action {
        CookieAction::Delete => {
            jar.remove(&parsed.name);
        }
        CookieAction::Store(entry) => {
            jar.insert(parsed.name, entry);
        }
    }
    true
}

pub fn is_stored_cookie_valid(name: &str, value: &str, secure: bool, is_https: bool) -> bool {
    if !is_cookie_name(name) || value.is_empty() || !is_cookie_value(value) {
        return false;
    }
    !secure || is_https
}

pub fn cookie_header_value(jar: &CookieJar, is_https: bool) -> Option<String> {
    let mut pairs = Vec::new();

    for (name, entry) in jar {
        if entry.value.is_empty() || (entry.secure && !is_https) {
            continue;
        }
        if !is_cookie_name(name) || !is_cookie_value(&entry.value) {
            continue;
        }
        let value = &entry.value;
        pairs.push(format!("{name}={value}"));
    }

    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}
