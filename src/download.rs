//! Safe download target derivation, preflight checks, body copying, and
//! non-overwriting atomic commit.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use reqwest::header::CONTENT_LENGTH;
use tempfile::NamedTempFile;
use url::Url;

use crate::error::{AppError, Result};
use crate::transport::TransportResponse;
use crate::validate::is_safe_download_segment;

const DEFAULT_FILENAME: &str = "download.bin";
const COPY_BUFFER_SIZE: usize = 64 * 1024;

/// Derive the download filename from the URL's final path segment without
/// percent-decoding, falling back to `download.bin` when it is unsafe.
pub fn derived_filename(url: &Url) -> String {
    let segment = url.path().rsplit('/').next().unwrap_or_default();
    if is_safe_download_segment(segment) {
        segment.to_owned()
    } else {
        DEFAULT_FILENAME.to_owned()
    }
}

/// Resolve the requested target path and verify, before any request is sent,
/// that it does not exist and that its parent directory exists.
pub fn preflight_target(url: &Url, output: Option<&Path>) -> Result<PathBuf> {
    let target = match output {
        Some(path) => {
            if path.as_os_str().is_empty() || path == Path::new("-") {
                return Err(AppError::Usage);
            }
            path.to_path_buf()
        }
        None => PathBuf::from(derived_filename(url)),
    };

    ensure_target_available(&target)?;
    Ok(target)
}

/// Stream a successful 2xx response body into a temporary file in the target
/// directory, verify Content-Length, flush, and commit without overwriting.
pub fn save_response(response: &mut TransportResponse, target: &Path) -> Result<()> {
    AppError::status_result(response.status(), true)?;

    let declared_length = content_length(response)?;
    let parent = parent_directory(target);
    let mut temporary = NamedTempFile::new_in(parent)?;

    let mut buffer = vec![0_u8; COPY_BUFFER_SIZE];
    let mut written = 0_u64;

    loop {
        let count = response.read_body(&mut buffer)?;
        if count == 0 {
            break;
        }

        written = written
            .checked_add(count as u64)
            .ok_or(AppError::Transport)?;

        if declared_length.is_some_and(|expected| written > expected) {
            return Err(AppError::Transport);
        }

        temporary.as_file_mut().write_all(&buffer[..count])?;
    }

    if declared_length.is_some_and(|expected| written != expected) {
        return Err(AppError::Transport);
    }

    temporary.as_file_mut().flush()?;
    temporary
        .persist_noclobber(target)
        .map_err(|_| AppError::Io)?;
    Ok(())
}

fn ensure_target_available(target: &Path) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(_) => return Err(AppError::Io),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(AppError::Io),
    }

    let parent = parent_directory(target);
    match fs::metadata(parent) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        _ => Err(AppError::Io),
    }
}

fn parent_directory(target: &Path) -> &Path {
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn content_length(response: &TransportResponse) -> Result<Option<u64>> {
    let mut expected: Option<u64> = None;

    for value in response.headers().get_all(CONTENT_LENGTH) {
        let text = value.to_str().map_err(|_| AppError::Transport)?.trim();

        if text.is_empty() || !text.as_bytes().iter().all(u8::is_ascii_digit) {
            return Err(AppError::Transport);
        }

        let length = text.parse::<u64>().map_err(|_| AppError::Transport)?;

        if expected.is_some_and(|previous| previous != length) {
            return Err(AppError::Transport);
        }
        expected = Some(length);
    }

    Ok(expected)
}
