//! Fixed error classification, exit codes, and stderr rendering.

use std::fmt;
use std::io::{self, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppError {
    Usage,
    Io,
    Session,
    Transport,
    Timeout,
    Http(u16),
}

pub type Result<T> = std::result::Result<T, AppError>;

impl AppError {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Usage | Self::Io | Self::Session | Self::Transport => 1,
            Self::Timeout => 2,
            Self::Http(code) => match code {
                300..=399 => 3,
                400..=499 => 4,
                500..=599 => 5,
                _ => 1,
            },
        }
    }

    pub fn status_result(code: u16, check_status: bool) -> Result<()> {
        if !(200..=599).contains(&code) {
            return Err(Self::Transport);
        }
        if check_status && code >= 300 {
            return Err(Self::Http(code));
        }
        Ok(())
    }

    pub fn from_transport_io(error: &io::Error) -> Self {
        if error.kind() == io::ErrorKind::TimedOut || timeout_in_chain(error) {
            Self::Timeout
        } else {
            Self::Transport
        }
    }

    pub fn write_stderr<W: Write + ?Sized>(&self, writer: &mut W) -> io::Result<()> {
        writeln!(writer, "verb-dock: {self}")
    }

    pub fn emit_stderr(&self) {
        let stderr = io::stderr();
        let mut writer = stderr.lock();
        let _ = self.write_stderr(&mut writer);
    }
}

fn timeout_in_chain(error: &io::Error) -> bool {
    if let Some(inner) = error.get_ref() {
        error_is_timeout(inner)
    } else {
        false
    }
}

fn error_is_timeout(error: &(dyn std::error::Error + 'static)) -> bool {
    let direct = error
        .downcast_ref::<io::Error>()
        .is_some_and(|io| io.kind() == io::ErrorKind::TimedOut)
        || error
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_timeout);
    direct || error.source().is_some_and(error_is_timeout)
}

impl From<io::Error> for AppError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

impl From<reqwest::Error> for AppError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else {
            Self::Transport
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => f.write_str("usage"),
            Self::Io => f.write_str("io"),
            Self::Session => f.write_str("session"),
            Self::Transport => f.write_str("transport"),
            Self::Timeout => f.write_str("timeout"),
            Self::Http(code) => write!(f, "http {code}"),
        }
    }
}

impl std::error::Error for AppError {}
