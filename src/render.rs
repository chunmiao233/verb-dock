//! Output selection, header/body rendering, redaction, and terminal-safe
//! byte output.

use std::io::{self, IsTerminal, Write};

use reqwest::header::CONTENT_TYPE;

use crate::cli::PrettyMode;
use crate::error::{AppError, Result};
use crate::json_fmt::{self, MAX_PRETTY_BYTES};
use crate::request::PreparedRequest;
use crate::transport::TransportResponse;
use crate::validate::{is_redacted_header, push_header_value};

const BINARY_PLACEHOLDER: &[u8] = b"[binary omitted]\n";
const BODY_SEPARATOR: &[u8] = b"\n";
const REDACTED_VALUE: &[u8] = b"[redacted]";
const SGR_BOLD: &[u8] = b"\x1b[1m";
const SGR_HEADER: &[u8] = b"\x1b[36m";
const SGR_RESET: &[u8] = b"\x1b[0m";
const READ_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputSelection {
    Default,
    Headers,
    Body,
    Verbose,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderConfig {
    pub selection: OutputSelection,
    pub explicit_pretty: Option<PrettyMode>,
    pub stdout_is_terminal: bool,
    pub no_color: bool,
}

impl RenderConfig {
    pub fn detect(selection: OutputSelection, explicit_pretty: Option<PrettyMode>) -> Self {
        let stdout_is_terminal = io::stdout().is_terminal();
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        Self {
            selection,
            explicit_pretty,
            stdout_is_terminal,
            no_color,
        }
    }

    pub fn resolve_pretty(&self) -> PrettyMode {
        if let Some(mode) = self.explicit_pretty {
            return mode;
        }
        if !self.stdout_is_terminal {
            return PrettyMode::None;
        }
        if self.no_color {
            PrettyMode::Format
        } else {
            PrettyMode::All
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveOutput {
    Headers,
    Body,
    Both,
    Verbose,
    Offline,
}

fn active_output(config: &RenderConfig) -> ActiveOutput {
    match config.selection {
        OutputSelection::Default => {
            if config.stdout_is_terminal {
                ActiveOutput::Both
            } else {
                ActiveOutput::Body
            }
        }
        OutputSelection::Headers => ActiveOutput::Headers,
        OutputSelection::Body => ActiveOutput::Body,
        OutputSelection::Verbose => ActiveOutput::Verbose,
        OutputSelection::Offline => ActiveOutput::Offline,
    }
}

pub fn render_offline(request: &PreparedRequest, config: &RenderConfig) -> Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    render_offline_to(request, config, &mut lock)
}

pub fn render_offline_to<W: Write>(
    request: &PreparedRequest,
    config: &RenderConfig,
    writer: &mut W,
) -> Result<()> {
    let pretty = config.resolve_pretty();
    let mut sink = Sink::new(writer);
    write_request_message(&mut sink, request, config, pretty)?;
    sink.flush()
}

pub fn render_response(
    request: &PreparedRequest,
    response: &mut TransportResponse,
    config: &RenderConfig,
) -> Result<()> {
    let stdout = io::stdout();
    let mut lock = stdout.lock();
    render_response_to(request, response, config, &mut lock)
}

pub fn render_response_to<W: Write>(
    request: &PreparedRequest,
    response: &mut TransportResponse,
    config: &RenderConfig,
    writer: &mut W,
) -> Result<()> {
    let active = active_output(config);
    if active == ActiveOutput::Offline {
        return Err(AppError::Usage);
    }

    let pretty = config.resolve_pretty();
    let color = pretty == PrettyMode::All;
    let include_headers = matches!(
        active,
        ActiveOutput::Headers | ActiveOutput::Both | ActiveOutput::Verbose
    );
    let include_body = matches!(
        active,
        ActiveOutput::Body | ActiveOutput::Both | ActiveOutput::Verbose
    );

    let mut sink = Sink::new(writer);

    if active == ActiveOutput::Verbose {
        write_request_message(&mut sink, request, config, pretty)?;
        sink.ensure_two_line_feeds()?;
    }

    if include_headers {
        write_response_headers(&mut sink, response, color)?;
    }

    if include_body {
        write_response_body(response, &mut sink, config, pretty, include_headers)?;
    }

    sink.flush()
}

fn write_request_message<W: Write>(
    sink: &mut Sink<'_, W>,
    request: &PreparedRequest,
    config: &RenderConfig,
    pretty: PrettyMode,
) -> Result<()> {
    let color = pretty == PrettyMode::All;
    let request_line = request.request_line();
    write_message_line(sink, request_line.as_bytes(), color)?;

    for (name, value) in request.display_headers() {
        write_header_line(sink, &name, value.as_bytes(), color)?;
    }

    if let Some(body) = request.body()
        && !body.is_empty()
    {
        let content_type = request.headers().get("content-type").map(String::as_str);
        write_memory_body(sink, body, content_type, config, pretty)?;
    }

    Ok(())
}

fn write_response_headers<W: Write>(
    sink: &mut Sink<'_, W>,
    response: &TransportResponse,
    color: bool,
) -> Result<()> {
    let version = response.version();
    let status = response.status();
    let mut status_line = format!("{version} {status}");
    if let Some(reason) = response.reason() {
        status_line.push(' ');
        status_line.push_str(reason);
    }
    write_message_line(sink, status_line.as_bytes(), color)?;

    for (name, value) in response.header_lines() {
        write_header_line(sink, name, value, color)?;
    }

    Ok(())
}

fn write_message_line<W: Write>(sink: &mut Sink<'_, W>, line: &[u8], color: bool) -> Result<()> {
    if color {
        sink.write_all(SGR_BOLD)?;
        sink.write_all(line)?;
        sink.write_all(SGR_RESET)?;
    } else {
        sink.write_all(line)?;
    }
    sink.write_all(b"\n")
}

fn write_header_line<W: Write>(
    sink: &mut Sink<'_, W>,
    name: &str,
    value: &[u8],
    color: bool,
) -> Result<()> {
    if color {
        sink.write_all(SGR_HEADER)?;
        sink.write_all(name.as_bytes())?;
        sink.write_all(SGR_RESET)?;
    } else {
        sink.write_all(name.as_bytes())?;
    }

    sink.write_all(b": ")?;
    if is_redacted_header(name) {
        sink.write_all(REDACTED_VALUE)?;
    } else {
        let mut escaped = Vec::with_capacity(value.len());
        push_header_value(&mut escaped, value);
        sink.write_all(&escaped)?;
    }
    sink.write_all(b"\n")
}

fn media_type(value: &str) -> &str {
    let length = value.len();
    let end = value.find(';').unwrap_or(length);
    value[..end].trim_matches(&[' ', '\t'][..])
}

fn is_octet_stream(value: &str) -> bool {
    media_type(value).eq_ignore_ascii_case("application/octet-stream")
}

fn write_memory_body<W: Write>(
    sink: &mut Sink<'_, W>,
    body: &[u8],
    content_type: Option<&str>,
    config: &RenderConfig,
    pretty: PrettyMode,
) -> Result<()> {
    if config.stdout_is_terminal && content_type.is_some_and(is_octet_stream) {
        sink.write_all(BODY_SEPARATOR)?;
        sink.write_all(BINARY_PLACEHOLDER)?;
        return Ok(());
    }

    if pretty != PrettyMode::None
        && json_fmt::is_json_content_type(content_type)
        && let Some(formatted) = json_fmt::format_json(body, pretty == PrettyMode::All)
    {
        sink.write_all(BODY_SEPARATOR)?;
        return sink.write_all(&formatted);
    }

    sink.write_all(BODY_SEPARATOR)?;
    sink.write_all(body)
}

fn write_response_body<W: Write>(
    response: &mut TransportResponse,
    sink: &mut Sink<'_, W>,
    config: &RenderConfig,
    pretty: PrettyMode,
    with_separator: bool,
) -> Result<()> {
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    let is_json = json_fmt::is_json_content_type(content_type);
    let is_binary = content_type.is_some_and(is_octet_stream);

    if config.stdout_is_terminal && is_binary {
        return drain_and_omit_binary(response, sink, with_separator);
    }

    if pretty == PrettyMode::None || !is_json {
        return stream_response_body(response, sink, with_separator);
    }

    write_buffered_json(response, sink, with_separator, pretty == PrettyMode::All)
}

fn drain_and_omit_binary<W: Write>(
    response: &mut TransportResponse,
    sink: &mut Sink<'_, W>,
    with_separator: bool,
) -> Result<()> {
    let mut nonempty = false;
    let mut buffer = vec![0_u8; READ_CHUNK];

    loop {
        let count = response.read_body(&mut buffer)?;
        if count == 0 {
            break;
        }
        nonempty = true;
    }

    if !nonempty {
        return Ok(());
    }

    if with_separator {
        sink.write_all(BODY_SEPARATOR)?;
    }
    sink.write_all(BINARY_PLACEHOLDER)
}

fn stream_response_body<W: Write>(
    response: &mut TransportResponse,
    sink: &mut Sink<'_, W>,
    with_separator: bool,
) -> Result<()> {
    let mut started = false;
    let mut buffer = vec![0_u8; READ_CHUNK];

    loop {
        let count = response.read_body(&mut buffer)?;
        if count == 0 {
            break;
        }

        if !started {
            if with_separator {
                sink.write_all(BODY_SEPARATOR)?;
            }
            started = true;
        }

        sink.write_all(&buffer[..count])?;
    }

    Ok(())
}

fn write_buffered_json<W: Write>(
    response: &mut TransportResponse,
    sink: &mut Sink<'_, W>,
    with_separator: bool,
    color: bool,
) -> Result<()> {
    let capacity = MAX_PRETTY_BYTES + 1;
    let mut body = Vec::new();
    let mut buffer = vec![0_u8; READ_CHUNK];

    while body.len() < capacity {
        let want = (capacity - body.len()).min(READ_CHUNK);
        let count = response.read_body(&mut buffer[..want])?;
        if count == 0 {
            break;
        }
        body.extend_from_slice(&buffer[..count]);
    }

    if body.len() > MAX_PRETTY_BYTES {
        if with_separator {
            sink.write_all(BODY_SEPARATOR)?;
        }
        sink.write_all(&body)?;
        return copy_body_chunks(response, sink);
    }

    if body.is_empty() {
        return Ok(());
    }

    let formatted = json_fmt::format_json(&body, color);
    let bytes = formatted.as_deref().unwrap_or(&body);
    if with_separator {
        sink.write_all(BODY_SEPARATOR)?;
    }
    sink.write_all(bytes)
}

fn copy_body_chunks<W: Write>(
    response: &mut TransportResponse,
    sink: &mut Sink<'_, W>,
) -> Result<()> {
    let mut buffer = vec![0_u8; READ_CHUNK];

    loop {
        let count = response.read_body(&mut buffer)?;
        if count == 0 {
            break;
        }
        sink.write_all(&buffer[..count])?;
    }

    Ok(())
}

struct Sink<'writer, W: Write> {
    writer: &'writer mut W,
    trailing_line_feeds: u8,
}

impl<'writer, W: Write> Sink<'writer, W> {
    fn new(writer: &'writer mut W) -> Self {
        Self {
            writer,
            trailing_line_feeds: 0,
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }

        self.writer.write_all(bytes).map_err(|_| AppError::Io)?;

        match bytes.iter().rposition(|byte| *byte != b'\n') {
            Some(index) => {
                let tail = (bytes.len() - index - 1).min(2);
                self.trailing_line_feeds = tail as u8;
            }
            None => {
                let total = usize::from(self.trailing_line_feeds).saturating_add(bytes.len());
                self.trailing_line_feeds = total.min(2) as u8;
            }
        }

        Ok(())
    }

    fn ensure_two_line_feeds(&mut self) -> Result<()> {
        match self.trailing_line_feeds {
            0 => self.write_all(b"\n\n"),
            1 => self.write_all(b"\n"),
            _ => Ok(()),
        }
    }

    fn flush(&mut self) -> Result<()> {
        self.writer.flush().map_err(|_| AppError::Io)
    }
}
