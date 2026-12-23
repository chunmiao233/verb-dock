//! Strict JSON media-type matching, pretty formatting, and ANSI highlighting.

use serde_json::Value;

pub const MAX_PRETTY_BYTES: usize = 4 * 1024 * 1024;

const JSON_SUFFIX: &[u8] = b"+json";
const SGR_RESET: &[u8] = b"\x1b[0m";
const SGR_KEY: &[u8] = b"\x1b[36m";
const SGR_STRING: &[u8] = b"\x1b[32m";
const SGR_NUMBER: &[u8] = b"\x1b[33m";
const SGR_LITERAL: &[u8] = b"\x1b[35m";

pub fn is_json_content_type(value: Option<&str>) -> bool {
    value.is_some_and(is_json_media_type)
}

pub fn is_json_media_type(value: &str) -> bool {
    let length = value.len();
    let end = value.find(';').unwrap_or(length);
    let media = value[..end].trim_matches(&[' ', '\t'][..]);

    if media.eq_ignore_ascii_case("application/json") {
        return true;
    }

    let Some((kind, subtype)) = media.split_once('/') else {
        return false;
    };
    if !kind.eq_ignore_ascii_case("application") {
        return false;
    }

    let bytes = subtype.as_bytes();
    if bytes.len() <= JSON_SUFFIX.len() {
        return false;
    }
    if !bytes[bytes.len() - JSON_SUFFIX.len()..].eq_ignore_ascii_case(JSON_SUFFIX) {
        return false;
    }

    bytes.iter().copied().all(is_token_byte)
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub fn format_json(input: &[u8], color: bool) -> Option<Vec<u8>> {
    let formatted = pretty_json(input)?;
    if color {
        Some(highlight_json(&formatted))
    } else {
        Some(formatted)
    }
}

pub fn pretty_json(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() > MAX_PRETTY_BYTES {
        return None;
    }

    let value = serde_json::from_slice::<Value>(input).ok()?;
    let mut output = serde_json::to_vec_pretty(&value).ok()?;
    output.push(b'\n');
    Some(output)
}

pub fn highlight_json(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len().saturating_mul(2));
    append_highlighted_json(input, &mut output);
    output
}

fn append_highlighted_json(input: &[u8], output: &mut Vec<u8>) {
    let mut index = 0;

    while index < input.len() {
        match input[index] {
            b'"' => {
                let start = index;
                index += 1;

                while index < input.len() {
                    match input[index] {
                        b'\\' => {
                            index += 1;
                            if index < input.len() {
                                index += 1;
                            }
                        }
                        b'"' => {
                            index += 1;
                            break;
                        }
                        _ => index += 1,
                    }
                }

                let mut lookahead = index;
                while lookahead < input.len()
                    && matches!(input[lookahead], b' ' | b'\t' | b'\r' | b'\n')
                {
                    lookahead += 1;
                }

                let sgr = if lookahead < input.len() && input[lookahead] == b':' {
                    SGR_KEY
                } else {
                    SGR_STRING
                };
                push_colored(output, sgr, &input[start..index]);
            }
            b't' if input[index..].starts_with(b"true") => {
                push_colored(output, SGR_LITERAL, b"true");
                index += 4;
            }
            b'f' if input[index..].starts_with(b"false") => {
                push_colored(output, SGR_LITERAL, b"false");
                index += 5;
            }
            b'n' if input[index..].starts_with(b"null") => {
                push_colored(output, SGR_LITERAL, b"null");
                index += 4;
            }
            b'-' | b'0'..=b'9' => {
                let start = index;
                index += 1;
                while index < input.len()
                    && matches!(input[index], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    index += 1;
                }
                push_colored(output, SGR_NUMBER, &input[start..index]);
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
}

fn push_colored(output: &mut Vec<u8>, start: &[u8], token: &[u8]) {
    output.extend_from_slice(start);
    output.extend_from_slice(token);
    output.extend_from_slice(SGR_RESET);
}
