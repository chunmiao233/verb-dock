//! Request validation, URL normalization, body selection, and construction of a
//! transport-ready request snapshot.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Read};

use serde_json::{Map, Value};
use url::{Host, Url};

use crate::address::parse_url;
use crate::cli::{BasicCredentials, HttpMethod, RawCommand};
use crate::cookie::{self, CookieJar};
use crate::error::{AppError, Result};
use crate::item::{self, ItemValue};
use crate::validate::{checked_header_value, is_redacted_header, session_header_name};

pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

const USER_AGENT: &str = "verb-dock/0.1.0";
const JSON_ACCEPT: &str = "application/json, */*;q=0.5";
const PLAIN_ACCEPT: &str = "*/*";

#[derive(Clone, Default, PartialEq, Eq)]
pub struct SessionLayer {
    pub headers: BTreeMap<String, String>,
    pub cookies: CookieJar,
}

pub struct PreparedRequest {
    method: HttpMethod,
    url: Url,
    target: String,
    host: String,
    headers: BTreeMap<String, String>,
    basic_auth: Option<BasicCredentials>,
    body: Option<Vec<u8>>,
    session_updates: BTreeMap<String, String>,
}

impl PreparedRequest {
    pub fn method(&self) -> HttpMethod {
        self.method
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }

    pub fn basic_auth(&self) -> Option<(&str, &str)> {
        self.basic_auth
            .as_ref()
            .map(|credentials| (credentials.username.as_str(), credentials.password.as_str()))
    }

    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }

    pub fn session_updates(&self) -> &BTreeMap<String, String> {
        &self.session_updates
    }

    pub fn request_line(&self) -> String {
        let method = self.method.as_str();
        let target = self.target();
        format!("{method} {target} HTTP/1.1")
    }

    pub fn display_headers(&self) -> Vec<(String, String)> {
        let mut displayed = self.headers.clone();
        displayed.insert("host".to_owned(), self.host().to_owned());

        if let Some(body) = &self.body {
            displayed.insert("content-length".to_owned(), body.len().to_string());
        }

        if self.basic_auth.is_some() {
            displayed.insert("authorization".to_owned(), String::new());
        }

        displayed
            .into_iter()
            .map(|(name, value)| {
                let value = if is_redacted_header(&name) {
                    "[redacted]".to_owned()
                } else {
                    value
                };
                (name, value)
            })
            .collect()
    }
}

pub struct RequestPlan {
    explicit_method: Option<HttpMethod>,
    url: Url,
    headers: BTreeMap<String, String>,
    session_updates: BTreeMap<String, String>,
    known_body: Option<Vec<u8>>,
    json: bool,
    auth: Option<BasicCredentials>,
    ignore_stdin: bool,
    session_active: bool,
    download: bool,
}

impl RequestPlan {
    pub fn from_command(command: &RawCommand) -> Result<Self> {
        let mut url = parse_url(&command.url)?;
        if command.options.ca_file.is_some() && url.scheme() != "https" {
            return Err(AppError::Usage);
        }

        let mut headers = BTreeMap::new();
        let mut session_updates = BTreeMap::new();
        let mut fields = Map::new();

        for raw_item in &command.items {
            let parsed = item::parse_item(raw_item)?;
            match parsed.value {
                ItemValue::Header(value) => {
                    let name = parsed.key.to_ascii_lowercase();
                    if session_header_name(&name).is_some() {
                        session_updates.insert(name.clone(), value.to_owned());
                    }
                    headers.insert(name, value.to_owned());
                }
                ItemValue::Query(value) => {
                    url.query_pairs_mut().append_pair(parsed.key, value);
                }
                ItemValue::Text(value) => {
                    fields.insert(parsed.key.to_owned(), Value::String(value.to_owned()));
                }
                ItemValue::Json(value) => {
                    fields.insert(parsed.key.to_owned(), value);
                }
            }
        }

        let has_body_fields = !fields.is_empty();
        if command.options.raw.is_some() && has_body_fields {
            return Err(AppError::Usage);
        }

        if command.method == Some(HttpMethod::Head)
            && (command.options.raw.is_some() || has_body_fields)
        {
            return Err(AppError::Usage);
        }

        if command.options.download
            && (command
                .method
                .is_some_and(|method| method != HttpMethod::Get)
                || command.options.raw.is_some()
                || has_body_fields)
        {
            return Err(AppError::Usage);
        }

        if command.options.session.is_some() && headers.contains_key("cookie") {
            return Err(AppError::Usage);
        }

        if command.options.auth.is_some() && headers.contains_key("authorization") {
            return Err(AppError::Usage);
        }

        let known_body = if let Some(raw) = &command.options.raw {
            let bytes = raw.as_bytes().to_vec();
            ensure_body_size(bytes.len())?;
            Some(bytes)
        } else if !fields.is_empty() {
            let serialized =
                serde_json::to_vec(&Value::Object(fields)).map_err(|_| AppError::Usage)?;
            ensure_body_size(serialized.len())?;
            Some(serialized)
        } else {
            None
        };

        Ok(Self {
            explicit_method: command.method,
            url,
            headers,
            session_updates,
            known_body,
            json: command.options.json,
            auth: command.options.auth.clone(),
            ignore_stdin: command.options.ignore_stdin,
            session_active: command.options.session.is_some(),
            download: command.options.download,
        })
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    fn validate_session(&self, session: &SessionLayer) -> Result<()> {
        if !self.session_active {
            return Ok(());
        }

        for (name, value) in &session.headers {
            if session_header_name(name) != Some(name.as_str()) {
                return Err(AppError::Session);
            }
            if checked_header_value(value).is_none() {
                return Err(AppError::Session);
            }
        }

        let is_https = self.url.scheme() == "https";
        for (name, cookie) in &session.cookies {
            if !cookie::is_stored_cookie_valid(name, &cookie.value, cookie.secure, is_https) {
                return Err(AppError::Session);
            }
        }

        Ok(())
    }

    pub fn prepare(self, session: &SessionLayer) -> Result<PreparedRequest> {
        self.validate_session(session)?;
        let stdin = read_process_stdin(self.ignore_stdin)?;
        self.finish_validated(session, stdin)
    }

    #[cfg(test)]
    fn finish(self, session: &SessionLayer, stdin: Option<Vec<u8>>) -> Result<PreparedRequest> {
        self.validate_session(session)?;
        self.finish_validated(session, stdin)
    }

    fn finish_validated(
        self,
        session: &SessionLayer,
        stdin: Option<Vec<u8>>,
    ) -> Result<PreparedRequest> {
        let stdin = if self.ignore_stdin { None } else { stdin };
        let stdin_body = match stdin {
            Some(bytes) if !bytes.is_empty() => {
                ensure_body_size(bytes.len())?;
                Some(bytes)
            }
            _ => None,
        };

        if self.known_body.is_some() && stdin_body.is_some() {
            return Err(AppError::Usage);
        }

        let has_source = self.known_body.is_some() || stdin_body.is_some();
        let default_method = if has_source {
            HttpMethod::Post
        } else {
            HttpMethod::Get
        };
        let method = self.explicit_method.unwrap_or(default_method);

        if method == HttpMethod::Head && stdin_body.is_some() {
            return Err(AppError::Usage);
        }
        if self.download && stdin_body.is_some() {
            return Err(AppError::Usage);
        }

        let body = if let Some(body) = self.known_body {
            Some(body)
        } else if let Some(body) = stdin_body {
            Some(body)
        } else if matches!(
            method,
            HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch
        ) {
            Some(Vec::new())
        } else {
            None
        };

        let json_defaults = has_source || self.json;
        let mut merged = BTreeMap::new();

        if json_defaults {
            merged.insert("accept".to_owned(), JSON_ACCEPT.to_owned());
            merged.insert("content-type".to_owned(), "application/json".to_owned());
        } else {
            merged.insert("accept".to_owned(), PLAIN_ACCEPT.to_owned());
        }
        merged.insert("accept-encoding".to_owned(), "identity".to_owned());
        merged.insert("user-agent".to_owned(), USER_AGENT.to_owned());

        if self.session_active {
            for (name, value) in &session.headers {
                merged.insert(name.clone(), value.clone());
            }
            let is_https = self.url.scheme() == "https";
            if let Some(cookie) = cookie::cookie_header_value(&session.cookies, is_https) {
                merged.insert("cookie".to_owned(), cookie);
            }
        }

        for (name, value) in self.headers {
            merged.insert(name, value);
        }

        let host = format_host_header(&self.url);
        let target = request_target(&self.url);
        let session_updates = if self.session_active {
            self.session_updates
        } else {
            BTreeMap::new()
        };

        Ok(PreparedRequest {
            method,
            url: self.url,
            target,
            host,
            headers: merged,
            basic_auth: self.auth,
            body,
            session_updates,
        })
    }
}

#[cfg(test)]
pub fn build_request_with_stdin(
    command: &RawCommand,
    session: &SessionLayer,
    stdin: Option<Vec<u8>>,
) -> Result<PreparedRequest> {
    RequestPlan::from_command(command)?.finish(session, stdin)
}

fn ensure_body_size(length: usize) -> Result<()> {
    if length > MAX_BODY_BYTES {
        Err(AppError::Usage)
    } else {
        Ok(())
    }
}

fn read_process_stdin(ignore: bool) -> Result<Option<Vec<u8>>> {
    if ignore || io::stdin().is_terminal() {
        return Ok(None);
    }

    let stdin = io::stdin();
    let lock = stdin.lock();
    let mut limited = lock.take((MAX_BODY_BYTES + 1) as u64);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|_| AppError::Io)?;

    ensure_body_size(bytes.len())?;
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

fn format_host_header(url: &Url) -> String {
    let mut host = match url.host() {
        Some(Host::Domain(domain)) => domain.to_owned(),
        Some(Host::Ipv4(address)) => address.to_string(),
        Some(Host::Ipv6(address)) => format!("[{address}]"),
        None => String::new(),
    };

    if let Some(port) = url.port() {
        host.push(':');
        host.push_str(&port.to_string());
    }

    host
}

fn request_target(url: &Url) -> String {
    let mut target = url.path().to_owned();
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    target
}
