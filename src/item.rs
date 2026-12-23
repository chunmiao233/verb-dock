//! Shared parsing and validation for positional ITEM arguments.

use serde_json::Value;

use crate::error::{AppError, Result};
use crate::validate::{checked_header_value, is_forbidden_request_header, is_key};

pub enum ItemValue<'a> {
    Header(&'a str),
    Query(&'a str),
    Text(&'a str),
    Json(Value),
}

pub struct ParsedItem<'a> {
    pub key: &'a str,
    pub value: ItemValue<'a>,
}

#[derive(Clone, Copy)]
enum ItemKind {
    Header,
    Query,
    Text,
    Json,
}

pub fn parse_item(item: &str) -> Result<ParsedItem<'_>> {
    let bytes = item.as_bytes();
    let separator = bytes
        .iter()
        .position(|byte| *byte == b':' || *byte == b'=')
        .ok_or(AppError::Usage)?;

    let (kind, separator_len) = match (bytes[separator], bytes.get(separator + 1).copied()) {
        (b':', Some(b'=')) => (ItemKind::Json, 2),
        (b'=', Some(b'=')) => (ItemKind::Query, 2),
        (b':', _) => (ItemKind::Header, 1),
        (b'=', _) => (ItemKind::Text, 1),
        _ => return Err(AppError::Usage),
    };

    let key = &item[..separator];
    if !is_key(key) {
        return Err(AppError::Usage);
    }

    let raw_value = &item[separator + separator_len..];
    if raw_value.starts_with('@') {
        return Err(AppError::Usage);
    }

    let value = match kind {
        ItemKind::Header => {
            if is_forbidden_request_header(key) {
                return Err(AppError::Usage);
            }
            let value = checked_header_value(raw_value).ok_or(AppError::Usage)?;
            ItemValue::Header(value)
        }
        ItemKind::Query => ItemValue::Query(raw_value),
        ItemKind::Text => ItemValue::Text(raw_value),
        ItemKind::Json => {
            let value = serde_json::from_str::<Value>(raw_value).map_err(|_| AppError::Usage)?;
            ItemValue::Json(value)
        }
    };

    Ok(ParsedItem { key, value })
}

pub fn is_valid_item(item: &str) -> bool {
    parse_item(item).is_ok()
}
