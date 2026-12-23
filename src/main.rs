//! Entry point orchestrating validation, session state, transport, rendering,
//! downloads, and fixed exit-code mapping.

mod address;
mod cli;
mod cookie;
mod download;
mod error;
mod item;
mod json_fmt;
mod render;
mod request;
mod session;
mod tls;
mod transport;
mod validate;

use std::io::{self, Write};
use std::time::Duration;

use reqwest::header::{HeaderValue, SET_COOKIE};

use crate::cli::{Invocation, Options, OutputMode};
use crate::error::{AppError, Result};
use crate::render::{OutputSelection, RenderConfig};
use crate::request::{PreparedRequest, RequestPlan, SessionLayer};
use crate::session::Session;
use crate::transport::TransportResponse;

fn main() {
    tls::install_ring_provider();

    if let Err(error) = run() {
        error.emit_stderr();
        std::process::exit(i32::from(error.exit_code()));
    }
}

fn run() -> Result<()> {
    match cli::parse_env()? {
        Invocation::Help => write_stdout(cli::HELP_TEXT.as_bytes()),
        Invocation::Version => write_stdout(cli::VERSION_TEXT.as_bytes()),
        Invocation::Run(command) => run_command(&command),
    }
}

fn run_command(command: &cli::RawCommand) -> Result<()> {
    let plan = RequestPlan::from_command(command)?;

    let mut session = match &command.options.session {
        Some(path) => Some(Session::open_for_url(path, plan.url())?),
        None => None,
    };

    let session_layer = to_session_layer(session.as_ref());
    let request = plan.prepare(&session_layer)?;

    if command.options.offline {
        let config = render_config(&command.options);
        return render::render_offline(&request, &config);
    }

    let download_target = if command.options.download {
        Some(download::preflight_target(
            request.url(),
            command.options.output.as_deref(),
        )?)
    } else {
        None
    };

    let mut response = transport::send(
        &request,
        Duration::from_secs(command.options.timeout_secs),
        command.options.ca_file.as_deref(),
    )?;

    if let Some(target) = download_target {
        return download::save_response(&mut response, &target);
    }

    let config = render_config(&command.options);
    render::render_response(&request, &mut response, &config)?;

    let status = response.status();
    if (200..=299).contains(&status)
        && let Some(session) = session.as_mut()
    {
        commit_session(session, &request, &response)?;
    }

    AppError::status_result(status, command.options.check_status)
}

fn write_stdout(bytes: &[u8]) -> Result<()> {
    let stdout = io::stdout();
    let mut writer = stdout.lock();
    writer.write_all(bytes).map_err(|_| AppError::Io)?;
    writer.flush().map_err(|_| AppError::Io)
}

fn to_session_layer(session: Option<&Session>) -> SessionLayer {
    match session {
        Some(session) => SessionLayer {
            headers: session.headers().clone(),
            cookies: session.cookies().clone(),
        },
        None => SessionLayer::default(),
    }
}

fn render_config(options: &Options) -> RenderConfig {
    let selection = if options.offline {
        OutputSelection::Offline
    } else {
        match options.output_mode {
            OutputMode::Default => OutputSelection::Default,
            OutputMode::Headers => OutputSelection::Headers,
            OutputMode::Body => OutputSelection::Body,
            OutputMode::Verbose => OutputSelection::Verbose,
        }
    };

    RenderConfig::detect(selection, options.pretty)
}

fn commit_session(
    session: &mut Session,
    request: &PreparedRequest,
    response: &TransportResponse,
) -> Result<()> {
    for (name, value) in request.session_updates() {
        session.record_explicit_header(name, value)?;
    }

    session.apply_response_cookies(
        request.url().path(),
        response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(HeaderValue::as_bytes),
    );

    session.commit()
}

#[cfg(test)]
mod tests;
