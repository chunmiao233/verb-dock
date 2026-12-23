//! Explicit same-origin session loading, validation, cookie state, and atomic persistence.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use tempfile::NamedTempFile;
use url::Url;

use crate::cookie::{self, CookieEntry, CookieJar};
use crate::error::{AppError, Result};
use crate::validate::{checked_header_value, session_header_name};

pub const MAX_SESSION_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct Session {
    path: PathBuf,
    origin: String,
    is_https: bool,
    headers: BTreeMap<String, String>,
    cookies: CookieJar,
}

fn origin_for_url(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn ensure_no_manual_cookie(name: &str) -> Result<()> {
    if name.eq_ignore_ascii_case("cookie") {
        Err(AppError::Usage)
    } else {
        Ok(())
    }
}

impl Session {
    pub fn open(path: &Path, expected_origin: &str) -> Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(AppError::Usage);
        }
        let path = path.to_path_buf();
        let is_https = expected_origin.starts_with("https://");

        let (headers, cookies) = match regular_metadata(&path)? {
            None => {
                ensure_parent_directory(&path)?;
                (BTreeMap::new(), BTreeMap::new())
            }
            Some(metadata) => {
                if metadata.len() > MAX_SESSION_BYTES as u64 {
                    return Err(AppError::Session);
                }
                let bytes = read_session_bytes(&path)?;
                parse_session(&bytes, expected_origin, is_https)?
            }
        };

        Ok(Self {
            path,
            origin: expected_origin.to_owned(),
            is_https,
            headers,
            cookies,
        })
    }

    pub fn open_for_url(path: &Path, url: &Url) -> Result<Self> {
        let origin = origin_for_url(url);
        Self::open(path, &origin)
    }

    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    pub fn cookies(&self) -> &CookieJar {
        &self.cookies
    }

    pub fn record_explicit_header(&mut self, name: &str, value: &str) -> Result<()> {
        ensure_no_manual_cookie(name)?;
        if let Some(canonical) = session_header_name(name) {
            let value = checked_header_value(value).ok_or(AppError::Usage)?;
            self.headers.insert(canonical.to_owned(), value.to_owned());
        }
        Ok(())
    }

    pub fn apply_set_cookie(&mut self, request_path: &str, raw: impl AsRef<[u8]>) -> bool {
        cookie::apply_set_cookie(&mut self.cookies, request_path, self.is_https, raw.as_ref())
    }

    pub fn apply_response_cookies<I, B>(&mut self, request_path: &str, values: I) -> usize
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        let mut accepted = 0;
        for value in values {
            if self.apply_set_cookie(request_path, value.as_ref()) {
                accepted += 1;
            }
        }
        accepted
    }

    pub fn commit(&self) -> Result<()> {
        self.commit_with(|temporary, path| match temporary.persist(path) {
            Ok(_) => Ok(()),
            Err(error) => Err(error.file),
        })
    }

    pub(crate) fn commit_with<F>(&self, replace: F) -> Result<()>
    where
        F: FnOnce(NamedTempFile, &Path) -> std::result::Result<(), NamedTempFile>,
    {
        let bytes = self.encode()?;
        let _metadata = regular_metadata(&self.path)?;
        commit_session_bytes(&self.path, &bytes, replace)
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let mut header_values = Map::new();
        for (name, value) in &self.headers {
            header_values.insert(name.clone(), Value::String(value.clone()));
        }

        let mut cookie_values = Map::new();
        for (name, entry) in &self.cookies {
            let mut cookie_object = Map::new();
            cookie_object.insert("value".to_owned(), Value::String(entry.value.clone()));
            cookie_object.insert("secure".to_owned(), Value::Bool(entry.secure));
            cookie_values.insert(name.clone(), Value::Object(cookie_object));
        }

        let mut root = Map::new();
        root.insert("version".to_owned(), Value::from(1u64));
        root.insert("origin".to_owned(), Value::String(self.origin.clone()));
        root.insert("headers".to_owned(), Value::Object(header_values));
        root.insert("cookies".to_owned(), Value::Object(cookie_values));

        let bytes = serde_json::to_vec(&Value::Object(root)).map_err(|_| AppError::Session)?;
        if bytes.len() > MAX_SESSION_BYTES {
            return Err(AppError::Session);
        }
        Ok(bytes)
    }
}

fn commit_session_bytes<F>(path: &Path, bytes: &[u8], replace: F) -> Result<()>
where
    F: FnOnce(NamedTempFile, &Path) -> std::result::Result<(), NamedTempFile>,
{
    let parent = parent_directory(path);
    let mut temporary = tempfile::Builder::new()
        .prefix(".verb-dock-session-")
        .tempfile_in(parent)
        .map_err(|_| AppError::Io)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| AppError::Io)?;
    }

    temporary.write_all(bytes).map_err(|_| AppError::Io)?;
    temporary.flush().map_err(|_| AppError::Io)?;
    replace(temporary, path).map_err(|_| AppError::Io)
}

fn regular_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                Err(AppError::Session)
            } else {
                Ok(Some(metadata))
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(AppError::Io),
    }
}

fn read_session_bytes(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| AppError::Io)?;
    let metadata = file.metadata().map_err(|_| AppError::Io)?;
    if !metadata.is_file() {
        return Err(AppError::Session);
    }
    if metadata.len() > MAX_SESSION_BYTES as u64 {
        return Err(AppError::Session);
    }

    let limit = MAX_SESSION_BYTES + 1;
    let mut limited = file.take(limit as u64);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|_| AppError::Io)?;
    if bytes.len() > MAX_SESSION_BYTES {
        return Err(AppError::Session);
    }
    Ok(bytes)
}

fn parse_session(
    bytes: &[u8],
    expected_origin: &str,
    is_https: bool,
) -> Result<(BTreeMap<String, String>, CookieJar)> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| AppError::Session)?;
    let object = value.as_object().ok_or(AppError::Session)?;
    if object.len() != 4 {
        return Err(AppError::Session);
    }

    if object.get("version").and_then(Value::as_u64) != Some(1) {
        return Err(AppError::Session);
    }

    let origin = object
        .get("origin")
        .and_then(Value::as_str)
        .ok_or(AppError::Session)?;
    if origin != expected_origin {
        return Err(AppError::Session);
    }

    let header_object = object
        .get("headers")
        .and_then(Value::as_object)
        .ok_or(AppError::Session)?;
    let mut headers = BTreeMap::new();
    for (name, raw_value) in header_object {
        let raw_value = raw_value.as_str().ok_or(AppError::Session)?;
        let canonical = session_header_name(name).ok_or(AppError::Session)?;
        if canonical != name.as_str() {
            return Err(AppError::Session);
        }
        let value = checked_header_value(raw_value).ok_or(AppError::Session)?;
        headers.insert(canonical.to_owned(), value.to_owned());
    }

    let cookie_object = object
        .get("cookies")
        .and_then(Value::as_object)
        .ok_or(AppError::Session)?;
    let mut cookies = CookieJar::new();
    for (name, raw_entry) in cookie_object {
        let entry = raw_entry.as_object().ok_or(AppError::Session)?;
        if entry.len() != 2 || !entry.contains_key("value") || !entry.contains_key("secure") {
            return Err(AppError::Session);
        }
        let value = entry
            .get("value")
            .and_then(Value::as_str)
            .ok_or(AppError::Session)?;
        let secure = entry
            .get("secure")
            .and_then(Value::as_bool)
            .ok_or(AppError::Session)?;
        if !cookie::is_stored_cookie_valid(name, value, secure, is_https) {
            return Err(AppError::Session);
        }
        cookies.insert(
            name.clone(),
            CookieEntry {
                value: value.to_owned(),
                secure,
            },
        );
    }

    Ok((headers, cookies))
}

fn ensure_parent_directory(path: &Path) -> Result<()> {
    let parent = parent_directory(path);
    match fs::metadata(parent) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        _ => Err(AppError::Io),
    }
}

fn parent_directory(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}
