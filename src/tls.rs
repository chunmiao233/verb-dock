//! Ring provider installation and single-certificate PEM trust configuration.

use std::path::Path;
use std::sync::Once;

use reqwest::blocking::ClientBuilder;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;

use crate::error::{AppError, Result};

const BEGIN_MARKER: &str = "-----BEGIN CERTIFICATE-----";
const END_MARKER: &str = "-----END CERTIFICATE-----";
const ASCII_WHITESPACE: [char; 6] = [' ', '\t', '\n', '\r', '\x0b', '\x0c'];

static RING_PROVIDER: Once = Once::new();

// Keep the pinned ring provider for the frozen dependency set.
#[allow(deprecated)]
pub fn install_ring_provider() {
    RING_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn configure_tls(builder: ClientBuilder, ca_file: Option<&Path>) -> Result<ClientBuilder> {
    install_ring_provider();

    match ca_file {
        Some(path) => {
            let certificate = load_ca_certificate(path)?;
            Ok(builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(certificate))
        }
        None => Ok(builder),
    }
}

pub fn load_ca_certificate(path: &Path) -> Result<reqwest::Certificate> {
    let bytes = std::fs::read(path)?;
    let der = decode_single_pem_certificate(&bytes)?;

    let certificate = reqwest::Certificate::from_der(&der).map_err(|_| AppError::Io)?;

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(der))
        .map_err(|_| AppError::Io)?;

    Ok(certificate)
}

fn decode_single_pem_certificate(input: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(input).map_err(|_| AppError::Io)?;
    let trimmed = text.trim_matches(&ASCII_WHITESPACE[..]);

    if !trimmed.starts_with(BEGIN_MARKER)
        || !trimmed.ends_with(END_MARKER)
        || trimmed.len() < BEGIN_MARKER.len() + END_MARKER.len()
    {
        return Err(AppError::Io);
    }

    let body = &trimmed[BEGIN_MARKER.len()..trimmed.len() - END_MARKER.len()];
    if body.is_empty()
        || !body.as_bytes()[0].is_ascii_whitespace()
        || !body.as_bytes()[body.len() - 1].is_ascii_whitespace()
    {
        return Err(AppError::Io);
    }

    let mut encoded = Vec::new();
    for &byte in body.as_bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' || b64_value(byte).is_some() {
            encoded.push(byte);
        } else {
            return Err(AppError::Io);
        }
    }

    if encoded.is_empty() || !encoded.len().is_multiple_of(4) {
        return Err(AppError::Io);
    }

    decode_base64(&encoded)
}

fn decode_base64(encoded: &[u8]) -> Result<Vec<u8>> {
    let mut decoded = Vec::with_capacity(encoded.len() / 4 * 3);
    let chunks = encoded.len() / 4;

    for (index, chunk) in encoded.as_chunks::<4>().0.iter().enumerate() {
        let is_last = index + 1 == chunks;
        let a = b64_value(chunk[0]).ok_or(AppError::Io)?;
        let b = b64_value(chunk[1]).ok_or(AppError::Io)?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err(AppError::Io);
            }
            let high = a << 2;
            let low = b >> 4;
            decoded.push(high | low);
        } else {
            let c = b64_value(chunk[2]).ok_or(AppError::Io)?;
            if chunk[3] == b'=' {
                if !is_last || (c & 0x03) != 0 {
                    return Err(AppError::Io);
                }
                let first = a << 2;
                let second = b >> 4;
                decoded.push(first | second);
                let high = (b & 0x0f) << 4;
                let low = c >> 2;
                decoded.push(high | low);
            } else {
                let d = b64_value(chunk[3]).ok_or(AppError::Io)?;
                let first = a << 2;
                let second = b >> 4;
                decoded.push(first | second);
                let high = (b & 0x0f) << 4;
                let middle = c >> 2;
                decoded.push(high | middle);
                let high = (c & 0x03) << 6;
                decoded.push(high | d);
            }
        }
    }

    if decoded.is_empty() {
        return Err(AppError::Io);
    }

    Ok(decoded)
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
