//! Frozen single-request HTTP/1.1 transport and response body reader.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, Instant};

use reqwest::blocking::{Client, Response as ReqwestResponse};
use reqwest::header::{CONTENT_LENGTH, HeaderMap, TRANSFER_ENCODING};

use crate::cli::HttpMethod;
use crate::error::{AppError, Result};
use crate::request::PreparedRequest;
use crate::tls;

pub struct TransportResponse {
    status: u16,
    version: &'static str,
    headers: HeaderMap,
    header_lines: Vec<(String, Vec<u8>)>,
    body: ResponseBody,
    _client: Client,
}

impl TransportResponse {
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn version(&self) -> &'static str {
        self.version
    }

    pub fn reason(&self) -> Option<&'static str> {
        reqwest::StatusCode::from_u16(self.status)
            .ok()
            .and_then(|status| status.canonical_reason())
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn header_lines(&self) -> &[(String, Vec<u8>)] {
        &self.header_lines
    }

    pub fn read_body(&mut self, buffer: &mut [u8]) -> Result<usize> {
        self.body
            .read(buffer)
            .map_err(|error| AppError::from_transport_io(&error))
    }

    fn from_reqwest(
        method: HttpMethod,
        response: ReqwestResponse,
        deadline: Instant,
        client: Client,
    ) -> Result<Self> {
        let status = response.status().as_u16();
        if !(200..=599).contains(&status) {
            return Err(AppError::Transport);
        }

        let version = version_label(response.version());
        let headers = response.headers().clone();
        let header_lines = sorted_header_lines(&headers);
        let declared_length = parse_declared_length(&headers);
        let has_transfer_encoding = headers.contains_key(TRANSFER_ENCODING);

        let body_expected = method != HttpMethod::Head && !matches!(status, 204 | 304);
        let remaining = if body_expected && !has_transfer_encoding {
            declared_length
        } else {
            None
        };

        let body = if body_expected {
            ResponseBody::new(Some(response), remaining, deadline)
        } else {
            ResponseBody::new(None, None, deadline)
        };

        Ok(Self {
            status,
            version,
            headers,
            header_lines,
            body,
            _client: client,
        })
    }
}

pub fn send(
    request: &PreparedRequest,
    timeout: Duration,
    ca_file: Option<&Path>,
) -> Result<TransportResponse> {
    let client = build_client(timeout, ca_file)?;
    let method = reqwest::Method::from_bytes(request.method().as_str().as_bytes())
        .map_err(|_| AppError::Usage)?;
    let mut builder = client.request(method, request.url().clone());

    for (name, value) in request.headers() {
        builder = builder.header(name.as_str(), value.as_str());
    }

    if let Some((username, password)) = request.basic_auth() {
        builder = builder.basic_auth(username, Some(password));
    }

    if let Some(body) = request.body() {
        builder = builder.body(body.to_vec());
    }

    let deadline = Instant::now() + timeout;
    let response = builder.send().map_err(AppError::from)?;

    TransportResponse::from_reqwest(request.method(), response, deadline, client)
}

fn build_client(timeout: Duration, ca_file: Option<&Path>) -> Result<Client> {
    let builder = Client::builder()
        .http1_only()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(timeout);

    let builder = tls::configure_tls(builder, ca_file)?;
    builder.build().map_err(AppError::from)
}

struct ResponseBody {
    response: Option<ReqwestResponse>,
    remaining: Option<u64>,
    finished: bool,
    deadline: Instant,
}

impl ResponseBody {
    fn new(response: Option<ReqwestResponse>, remaining: Option<u64>, deadline: Instant) -> Self {
        let finished = response.is_none() || remaining == Some(0);

        Self {
            response: if finished { None } else { response },
            remaining,
            finished,
            deadline,
        }
    }
}

impl Read for ResponseBody {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }

        if self.finished || self.remaining == Some(0) {
            self.finished = true;
            self.response = None;
            return Ok(0);
        }

        if Instant::now() >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response read timed out",
            ));
        }

        let result = match self.response.as_mut() {
            Some(response) => response.read(buffer),
            None => {
                self.finished = true;
                if self.remaining.is_some_and(|remaining| remaining > 0) {
                    return Err(incomplete_body_error());
                }
                return Ok(0);
            }
        };

        match result {
            Ok(0) => {
                self.finished = true;
                self.response = None;

                if self.remaining.is_some_and(|remaining| remaining > 0) {
                    Err(incomplete_body_error())
                } else {
                    Ok(0)
                }
            }
            Ok(count) => {
                let mut overrun = false;
                let mut completed = false;

                if let Some(remaining) = self.remaining.as_mut() {
                    let count_u64 = count as u64;

                    if count_u64 > *remaining {
                        overrun = true;
                    } else {
                        *remaining -= count_u64;
                        completed = *remaining == 0;
                    }
                }

                if overrun {
                    self.finished = true;
                    self.response = None;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "response body exceeded content-length",
                    ));
                }

                if completed {
                    self.finished = true;
                    self.response = None;
                }

                Ok(count)
            }
            Err(error) => Err(error),
        }
    }
}

fn incomplete_body_error() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete response body")
}

fn sorted_header_lines(headers: &HeaderMap) -> Vec<(String, Vec<u8>)> {
    let mut grouped: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for (name, value) in headers {
        grouped
            .entry(name.as_str().to_owned())
            .or_default()
            .push(value.as_bytes().to_vec());
    }

    let mut lines = Vec::new();
    for (name, values) in grouped {
        for value in values {
            lines.push((name.clone(), value));
        }
    }
    lines
}

fn parse_declared_length(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(CONTENT_LENGTH)?;
    let text = value.to_str().ok()?.trim();

    if text.is_empty() || !text.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }

    text.parse::<u64>().ok()
}

fn version_label(version: reqwest::Version) -> &'static str {
    if version == reqwest::Version::HTTP_10 {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    }
}
