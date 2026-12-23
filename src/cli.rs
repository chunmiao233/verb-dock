//! Command-line parsing and raw command configuration.
//!
//! This module only inspects argv. It never reads stdin, opens files, or accesses
//! the network.

use std::ffi::OsStr;
use std::fmt;
use std::path::PathBuf;

use crate::address;
use crate::error::{AppError, Result};
use crate::validate::{arg_utf8, is_valid_file_arg, parse_basic_auth};

pub const VERSION_TEXT: &str = "verb-dock 0.1.0\n";
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

pub const HELP_TEXT: &str = concat!(
    "verb-dock 0.1.0\n",
    "\n",
    "Usage:\n",
    "  verb-dock [OPTIONS] [METHOD] URL [ITEM ...]\n",
    "  verb-dock --help\n",
    "  verb-dock --version\n",
    "\n",
    "Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\n",
    "\n",
    "Options:\n",
    "      --help                 Show this help and exit\n",
    "  -V, --version              Print the version and exit\n",
    "  -j, --json                 Use JSON request defaults\n",
    "      --raw TEXT             Send TEXT as the literal request body\n",
    "      --ignore-stdin         Do not read redirected stdin\n",
    "  -a, --auth USER:PASS       Use Basic authentication credentials\n",
    "  -A, --auth-type basic      Select the Basic authentication type\n",
    "      --session FILE         Load and save explicit session state in FILE\n",
    "  -h, --headers              Show response headers only\n",
    "  -b, --body                 Show response body only\n",
    "  -v, --verbose              Show request and response headers and bodies\n",
    "      --pretty MODE          Set pretty mode: all, format, or none\n",
    "      --offline              Print the request without sending it\n",
    "      --check-status         Exit 3, 4, or 5 for HTTP 3xx, 4xx, or 5xx\n",
    "      --timeout SEC          Set timeout in seconds (1-600; default 30)\n",
    "      --ca-file FILE         Trust FILE as the HTTPS CA certificate\n",
    "  -d, --download             Download a successful GET response\n",
    "  -o, --output FILE          Write a download to FILE\n",
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl HttpMethod {
    pub fn from_token(token: &str) -> Option<Self> {
        if token.eq_ignore_ascii_case("GET") {
            Some(Self::Get)
        } else if token.eq_ignore_ascii_case("HEAD") {
            Some(Self::Head)
        } else if token.eq_ignore_ascii_case("POST") {
            Some(Self::Post)
        } else if token.eq_ignore_ascii_case("PUT") {
            Some(Self::Put)
        } else if token.eq_ignore_ascii_case("PATCH") {
            Some(Self::Patch)
        } else if token.eq_ignore_ascii_case("DELETE") {
            Some(Self::Delete)
        } else if token.eq_ignore_ascii_case("OPTIONS") {
            Some(Self::Options)
        } else {
            None
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Options => "OPTIONS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrettyMode {
    All,
    Format,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputMode {
    #[default]
    Default,
    Headers,
    Body,
    Verbose,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BasicCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for BasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BasicCredentials")
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub json: bool,
    pub raw: Option<String>,
    pub ignore_stdin: bool,
    pub auth: Option<BasicCredentials>,
    pub session: Option<PathBuf>,
    pub output_mode: OutputMode,
    pub pretty: Option<PrettyMode>,
    pub offline: bool,
    pub check_status: bool,
    pub timeout_secs: u64,
    pub ca_file: Option<PathBuf>,
    pub download: bool,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCommand {
    pub method: Option<HttpMethod>,
    pub url: String,
    pub items: Vec<String>,
    pub options: Options,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    Help,
    Version,
    Run(Box<RawCommand>),
}

/// Parse the arguments following argv[0].
pub fn parse_args<I, S>(args: I) -> Result<Invocation>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut arguments = Vec::new();
    for argument in args {
        let value = arg_utf8(argument.as_ref()).ok_or(AppError::Usage)?;
        arguments.push(value.to_owned());
    }
    parse_owned_args(arguments)
}

/// Parse the process arguments, skipping argv[0].
pub fn parse_env() -> Result<Invocation> {
    parse_args(std::env::args_os().skip(1))
}

fn parse_owned_args(arguments: Vec<String>) -> Result<Invocation> {
    if arguments.len() == 1 {
        match arguments[0].as_str() {
            "--help" => return Ok(Invocation::Help),
            "--version" | "-V" => return Ok(Invocation::Version),
            _ => {}
        }
    }

    let mut builder = Builder::default();
    let mut positionals = Vec::new();
    let mut positional_only = false;
    let mut index = 0;

    while index < arguments.len() {
        let token = arguments[index].as_str();

        if positional_only {
            push_positional(&mut positionals, token)?;
            index += 1;
            continue;
        }

        if token == "--" {
            positional_only = true;
            index += 1;
            continue;
        }

        if token == "--help" || token == "--version" || token == "-V" {
            return Err(AppError::Usage);
        }

        if let Some(rest) = token.strip_prefix("--") {
            let (name, inline_value) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (rest, None),
            };

            match name {
                "json" => {
                    reject_inline_value(inline_value)?;
                    builder.set_json()?;
                    index += 1;
                }
                "ignore-stdin" => {
                    reject_inline_value(inline_value)?;
                    builder.set_ignore_stdin()?;
                    index += 1;
                }
                "headers" => {
                    reject_inline_value(inline_value)?;
                    builder.set_output_mode(OutputMode::Headers)?;
                    index += 1;
                }
                "body" => {
                    reject_inline_value(inline_value)?;
                    builder.set_output_mode(OutputMode::Body)?;
                    index += 1;
                }
                "verbose" => {
                    reject_inline_value(inline_value)?;
                    builder.set_output_mode(OutputMode::Verbose)?;
                    index += 1;
                }
                "offline" => {
                    reject_inline_value(inline_value)?;
                    builder.set_offline()?;
                    index += 1;
                }
                "check-status" => {
                    reject_inline_value(inline_value)?;
                    builder.set_check_status()?;
                    index += 1;
                }
                "download" => {
                    reject_inline_value(inline_value)?;
                    builder.set_download()?;
                    index += 1;
                }
                "raw" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_raw(value)?;
                }
                "auth" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_auth(value)?;
                }
                "auth-type" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_auth_type(value)?;
                }
                "session" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_session(value)?;
                }
                "pretty" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_pretty(value)?;
                }
                "timeout" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_timeout(value)?;
                }
                "ca-file" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_ca_file(value)?;
                }
                "output" => {
                    let value = read_long_value(inline_value, &arguments, &mut index)?;
                    builder.set_output_file(value)?;
                }
                "help" | "version" => return Err(AppError::Usage),
                _ => return Err(AppError::Usage),
            }
            continue;
        }

        if token.len() > 1 && token.starts_with('-') {
            match token {
                "-j" => {
                    builder.set_json()?;
                    index += 1;
                }
                "-h" => {
                    builder.set_output_mode(OutputMode::Headers)?;
                    index += 1;
                }
                "-b" => {
                    builder.set_output_mode(OutputMode::Body)?;
                    index += 1;
                }
                "-v" => {
                    builder.set_output_mode(OutputMode::Verbose)?;
                    index += 1;
                }
                "-d" => {
                    builder.set_download()?;
                    index += 1;
                }
                "-a" => {
                    let value = read_short_value(&arguments, &mut index)?;
                    builder.set_auth(value)?;
                }
                "-A" => {
                    let value = read_short_value(&arguments, &mut index)?;
                    builder.set_auth_type(value)?;
                }
                "-o" => {
                    let value = read_short_value(&arguments, &mut index)?;
                    builder.set_output_file(value)?;
                }
                _ => return Err(AppError::Usage),
            }
            continue;
        }

        push_positional(&mut positionals, token)?;
        index += 1;
    }

    let command = builder.finish(positionals)?;
    Ok(Invocation::Run(Box::new(command)))
}

fn push_positional(positionals: &mut Vec<String>, token: &str) -> Result<()> {
    if token.is_empty() || token == "-" {
        return Err(AppError::Usage);
    }
    positionals.push(token.to_owned());
    Ok(())
}

fn reject_inline_value(value: Option<&str>) -> Result<()> {
    if value.is_some() {
        Err(AppError::Usage)
    } else {
        Ok(())
    }
}

fn read_long_value(
    inline: Option<&str>,
    arguments: &[String],
    index: &mut usize,
) -> Result<String> {
    if let Some(value) = inline {
        *index += 1;
        Ok(value.to_owned())
    } else {
        let value = arguments.get(*index + 1).cloned().ok_or(AppError::Usage)?;
        *index += 2;
        Ok(value)
    }
}

fn read_short_value(arguments: &[String], index: &mut usize) -> Result<String> {
    let value = arguments.get(*index + 1).cloned().ok_or(AppError::Usage)?;
    *index += 2;
    Ok(value)
}

#[derive(Default)]
struct Builder {
    json: bool,
    raw: Option<String>,
    ignore_stdin: bool,
    auth: Option<BasicCredentials>,
    auth_type_seen: bool,
    session: Option<PathBuf>,
    output_mode: OutputMode,
    pretty: Option<PrettyMode>,
    offline: bool,
    check_status: bool,
    timeout: Option<u64>,
    ca_file: Option<PathBuf>,
    download: bool,
    output: Option<PathBuf>,
}

impl Builder {
    fn set_json(&mut self) -> Result<()> {
        if self.json {
            return Err(AppError::Usage);
        }
        self.json = true;
        Ok(())
    }

    fn set_raw(&mut self, value: String) -> Result<()> {
        if self.raw.is_some() {
            return Err(AppError::Usage);
        }
        self.raw = Some(value);
        Ok(())
    }

    fn set_ignore_stdin(&mut self) -> Result<()> {
        if self.ignore_stdin {
            return Err(AppError::Usage);
        }
        self.ignore_stdin = true;
        Ok(())
    }

    fn set_auth(&mut self, value: String) -> Result<()> {
        if self.auth.is_some() {
            return Err(AppError::Usage);
        }
        let (username, password) = parse_basic_auth(&value).ok_or(AppError::Usage)?;
        self.auth = Some(BasicCredentials {
            username: username.to_owned(),
            password: password.to_owned(),
        });
        Ok(())
    }

    fn set_auth_type(&mut self, value: String) -> Result<()> {
        if self.auth_type_seen || value != "basic" {
            return Err(AppError::Usage);
        }
        self.auth_type_seen = true;
        Ok(())
    }

    fn set_session(&mut self, value: String) -> Result<()> {
        if self.session.is_some() || !is_valid_file_arg(&value) {
            return Err(AppError::Usage);
        }
        self.session = Some(PathBuf::from(value));
        Ok(())
    }

    fn set_output_mode(&mut self, mode: OutputMode) -> Result<()> {
        if self.output_mode != OutputMode::Default {
            return Err(AppError::Usage);
        }
        self.output_mode = mode;
        Ok(())
    }

    fn set_pretty(&mut self, value: String) -> Result<()> {
        if self.pretty.is_some() {
            return Err(AppError::Usage);
        }
        let mode = match value.as_str() {
            "all" => PrettyMode::All,
            "format" => PrettyMode::Format,
            "none" => PrettyMode::None,
            _ => return Err(AppError::Usage),
        };
        self.pretty = Some(mode);
        Ok(())
    }

    fn set_offline(&mut self) -> Result<()> {
        if self.offline {
            return Err(AppError::Usage);
        }
        self.offline = true;
        Ok(())
    }

    fn set_check_status(&mut self) -> Result<()> {
        if self.check_status {
            return Err(AppError::Usage);
        }
        self.check_status = true;
        Ok(())
    }

    fn set_timeout(&mut self, value: String) -> Result<()> {
        if self.timeout.is_some()
            || value.is_empty()
            || !value.as_bytes().iter().all(u8::is_ascii_digit)
        {
            return Err(AppError::Usage);
        }
        let seconds = value.parse::<u64>().map_err(|_| AppError::Usage)?;
        if !(1..=600).contains(&seconds) {
            return Err(AppError::Usage);
        }
        self.timeout = Some(seconds);
        Ok(())
    }

    fn set_ca_file(&mut self, value: String) -> Result<()> {
        if self.ca_file.is_some() || !is_valid_file_arg(&value) {
            return Err(AppError::Usage);
        }
        self.ca_file = Some(PathBuf::from(value));
        Ok(())
    }

    fn set_download(&mut self) -> Result<()> {
        if self.download {
            return Err(AppError::Usage);
        }
        self.download = true;
        Ok(())
    }

    fn set_output_file(&mut self, value: String) -> Result<()> {
        if self.output.is_some() || !is_valid_file_arg(&value) {
            return Err(AppError::Usage);
        }
        self.output = Some(PathBuf::from(value));
        Ok(())
    }

    fn finish(self, positionals: Vec<String>) -> Result<RawCommand> {
        if self.output.is_some() && !self.download {
            return Err(AppError::Usage);
        }

        if self.auth_type_seen && self.auth.is_none() {
            return Err(AppError::Usage);
        }

        if self.download
            && (self.output_mode != OutputMode::Default
                || self.json
                || self.pretty.is_some()
                || self.offline
                || self.session.is_some())
        {
            return Err(AppError::Usage);
        }

        if self.offline
            && (self.output_mode != OutputMode::Default
                || self.session.is_some()
                || self.download
                || self.ca_file.is_some()
                || self.timeout.is_some()
                || self.check_status)
        {
            return Err(AppError::Usage);
        }

        let (method, url, items) = split_positionals(positionals)?;
        let timeout_secs = self.timeout.unwrap_or(DEFAULT_TIMEOUT_SECS);

        Ok(RawCommand {
            method,
            url,
            items,
            options: Options {
                json: self.json,
                raw: self.raw,
                ignore_stdin: self.ignore_stdin,
                auth: self.auth,
                session: self.session,
                output_mode: self.output_mode,
                pretty: self.pretty,
                offline: self.offline,
                check_status: self.check_status,
                timeout_secs,
                ca_file: self.ca_file,
                download: self.download,
                output: self.output,
            },
        })
    }
}

fn split_positionals(
    positionals: Vec<String>,
) -> Result<(Option<HttpMethod>, String, Vec<String>)> {
    if positionals.is_empty() {
        return Err(AppError::Usage);
    }

    let first = positionals[0].as_str();

    if let Some(method) = HttpMethod::from_token(first) {
        if positionals.len() < 2 {
            return Err(AppError::Usage);
        }
        let url = positionals[1].clone();
        let items = positionals[2..].to_vec();
        return Ok((Some(method), url, items));
    }

    if is_ascii_letters(first)
        && positionals.len() >= 2
        && (address::starts_http_scheme(&positionals[1])
            || address::looks_like_address(&positionals[1]))
    {
        return Err(AppError::Usage);
    }

    let url = positionals[0].clone();
    let items = positionals[1..].to_vec();
    Ok((None, url, items))
}

fn is_ascii_letters(value: &str) -> bool {
    !value.is_empty() && value.as_bytes().iter().all(u8::is_ascii_alphabetic)
}
