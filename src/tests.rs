use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value;
use url::Url;

use crate::address;
use crate::cli::{self, HttpMethod, Invocation, PrettyMode as RenderPretty, RawCommand};
use crate::cookie::{self, CookieAction, CookieEntry, CookieJar};
use crate::download;
use crate::error::{AppError, Result as AppResult};
use crate::json_fmt;
use crate::render::{self, OutputSelection, RenderConfig};
use crate::request::{MAX_BODY_BYTES, PreparedRequest, SessionLayer, build_request_with_stdin};
use crate::session::{MAX_SESSION_BYTES, Session};
use crate::transport;
use crate::validate;

const URL: &str = "http://127.0.0.1/e";
const ORIGIN: &str = "http://localhost:8080";
const J: &[u8] = b"{\"z\":2,\"a\":true}";
const H: &[u8] = b"HTTP/1.1 200 OK\ncontent-length: 16\ncontent-type: application/json\n";
const F: &[u8] = b"{\n  \"a\": true,\n  \"z\": 2\n}\n";

fn parse_command<I, S>(args: I) -> AppResult<RawCommand>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    match cli::parse_args(args.into_iter().map(Into::<OsString>::into))? {
        Invocation::Run(command) => Ok(*command),
        Invocation::Help | Invocation::Version => Err(AppError::Usage),
    }
}

fn prepare_command<I, S>(args: I, stdin: Option<Vec<u8>>) -> AppResult<PreparedRequest>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let command = parse_command(args)?;
    build_request_with_stdin(&command, &SessionLayer::default(), stdin)
}

#[test]
fn error_exit_codes_and_stderr_are_fixed() {
    assert_eq!(AppError::Usage.exit_code(), 1);
    assert_eq!(AppError::Io.exit_code(), 1);
    assert_eq!(AppError::Session.exit_code(), 1);
    assert_eq!(AppError::Transport.exit_code(), 1);
    assert_eq!(AppError::Timeout.exit_code(), 2);
    assert_eq!(AppError::Http(300).exit_code(), 3);
    assert_eq!(AppError::Http(399).exit_code(), 3);
    assert_eq!(AppError::Http(400).exit_code(), 4);
    assert_eq!(AppError::Http(499).exit_code(), 4);
    assert_eq!(AppError::Http(500).exit_code(), 5);
    assert_eq!(AppError::Http(599).exit_code(), 5);

    assert_eq!(AppError::Usage.to_string(), "usage");
    assert_eq!(AppError::Http(404).to_string(), "http 404");

    let mut rendered = Vec::new();
    AppError::Http(404).write_stderr(&mut rendered).unwrap();
    assert_eq!(rendered.as_slice(), &b"verb-dock: http 404\n"[..]);

    rendered.clear();
    AppError::Timeout.write_stderr(&mut rendered).unwrap();
    assert_eq!(rendered.as_slice(), &b"verb-dock: timeout\n"[..]);
}

#[test]
fn status_and_transport_classification_are_exact() {
    assert!(AppError::status_result(200, true).is_ok());
    assert!(AppError::status_result(204, true).is_ok());
    assert!(AppError::status_result(302, false).is_ok());
    assert!(AppError::status_result(404, false).is_ok());
    assert_eq!(
        AppError::status_result(302, true).err(),
        Some(AppError::Http(302))
    );
    assert_eq!(
        AppError::status_result(404, true).err(),
        Some(AppError::Http(404))
    );
    assert_eq!(
        AppError::status_result(503, true).err(),
        Some(AppError::Http(503))
    );
    assert_eq!(
        AppError::status_result(199, false).err(),
        Some(AppError::Transport)
    );
    assert_eq!(
        AppError::status_result(600, false).err(),
        Some(AppError::Transport)
    );

    let timed_out = io::Error::new(io::ErrorKind::TimedOut, "timed out");
    assert_eq!(AppError::from_transport_io(&timed_out), AppError::Timeout);

    let nested = io::Error::other(io::Error::new(io::ErrorKind::TimedOut, "nested"));
    assert_eq!(AppError::from_transport_io(&nested), AppError::Timeout);

    let broken = io::Error::new(io::ErrorKind::BrokenPipe, "closed");
    assert_eq!(AppError::from_transport_io(&broken), AppError::Transport);
}

#[test]
fn cli_rejects_unknown_duplicate_and_conflicting_usage() {
    assert_eq!(
        parse_command(std::iter::empty::<OsString>()).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--body", "-h", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        prepare_command(["--raw", "x", URL, "k=v"], None).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--session", "s.json", "-d", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        prepare_command(["HEAD", URL, "k=v"], None).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--timeout", "0", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(parse_command(["TRACE", URL]).err(), Some(AppError::Usage));
    assert_eq!(
        parse_command(["-A", "digest", "-a", "x:y", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--follow", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--proxy", "x", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--verify=no", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--offline", "--check-status", URL]).err(),
        Some(AppError::Usage)
    );
}

#[test]
fn method_url_detection_excludes_valid_items_but_rejects_unknown_method() {
    assert!(!address::looks_like_address("q==one"));
    assert!(!address::looks_like_address("name=Ada"));
    assert!(!address::looks_like_address("X-Num:123"));
    assert!(address::looks_like_address(":8080"));
    assert!(address::looks_like_address("http://127.0.0.1/"));

    let query = prepare_command(["--offline", "localhost", "q==one"], None).unwrap();
    assert_eq!(query.method(), HttpMethod::Get);
    assert_eq!(query.host(), "localhost");
    assert_eq!(query.target(), "/?q=one");
    assert!(query.body().is_none());

    let text = prepare_command(["--offline", "localhost", "name=Ada"], None).unwrap();
    assert_eq!(text.method(), HttpMethod::Post);
    assert_eq!(text.body(), Some(&b"{\"name\":\"Ada\"}"[..]));

    let header = prepare_command(["--offline", "localhost", "X-Num:123"], None).unwrap();
    assert_eq!(header.method(), HttpMethod::Get);
    assert_eq!(
        header.headers().get("x-num").map(String::as_str),
        Some("123")
    );

    assert_eq!(
        parse_command(["--offline", "TRACE", "http://127.0.0.1/"]).err(),
        Some(AppError::Usage)
    );
}

#[test]
fn file_operators_are_rejected_and_other_at_signs_stay_literal() {
    for item in ["X-Test:@f", "a=@f", "a:=@f", "q==@f"] {
        assert_eq!(
            prepare_command([URL, item], None).err(),
            Some(AppError::Usage),
            "{item}"
        );
    }

    let header = prepare_command([URL, "X-Test:a@b"], None).unwrap();
    assert_eq!(
        header.headers().get("x-test").map(String::as_str),
        Some("a@b")
    );

    let body = prepare_command([URL, "a=x@y", "q==x@y"], None).unwrap();
    // query_pairs_mut uses form-urlencoded serialization: '@' becomes "%40".
    assert_eq!(body.target(), "/e?q=x%40y");
    assert_eq!(body.body(), Some(&b"{\"a\":\"x@y\"}"[..]));

    let json = prepare_command([URL, "a:=\"x@y\""], None).unwrap();
    assert_eq!(json.body(), Some(&b"{\"a\":\"x@y\"}"[..]));
}

#[test]
fn request_header_injection_is_rejected_and_response_bytes_are_escaped() {
    let injected = "X-Test:ok\r\nX-Evil:yes";
    assert_eq!(
        prepare_command([URL, injected], None).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        prepare_command([URL, "Host:fake"], None).err(),
        Some(AppError::Usage)
    );

    assert_eq!(validate::checked_header_value("a\r\nb"), None);
    assert_eq!(validate::checked_header_value("a\tb"), None);
    assert_eq!(validate::checked_header_value("  ok  "), Some("ok"));

    let mut escaped = Vec::new();
    validate::push_header_value(&mut escaped, b"a\t\r\x00\x7f\x80");
    assert_eq!(escaped.as_slice(), &b"a\\x09\\x0D\\x00\\x7F\\x80"[..]);
}

#[test]
fn basic_auth_accepts_empty_password_and_colons_but_rejects_bare_scheme() {
    let empty_password = prepare_command(["--auth", "alice:", URL], None).unwrap();
    assert_eq!(empty_password.basic_auth(), Some(("alice", "")));

    let displayed = empty_password.display_headers();
    let authorization = displayed
        .iter()
        .find(|(name, _)| name.as_str() == "authorization")
        .map(|(_, value)| value.as_str());
    assert_eq!(authorization, Some("[redacted]"));

    let colon_password = prepare_command(["-A", "basic", "-a", "alice:p:w", URL], None).unwrap();
    assert_eq!(colon_password.basic_auth(), Some(("alice", "p:w")));

    assert_eq!(
        parse_command(["-a", "basic", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        parse_command(["--auth-type", "basic", URL]).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        prepare_command(["-a", "alice:pw", URL, "Authorization:Bearer demo"], None).err(),
        Some(AppError::Usage)
    );
}

#[test]
fn ipv6_host_and_duplicate_items_follow_last_wins_rules() {
    let request = prepare_command(
        [
            "http://[::1]:8080/x",
            "a=1",
            "a:=2",
            "X-T:1",
            "x-t:2",
            "q==one",
            "q==two",
        ],
        None,
    )
    .unwrap();

    assert_eq!(request.method(), HttpMethod::Post);
    assert_eq!(request.host(), "[::1]:8080");
    assert_eq!(request.target(), "/x?q=one&q=two");
    assert_eq!(request.headers().get("x-t").map(String::as_str), Some("2"));
    assert_eq!(request.body(), Some(&b"{\"a\":2}"[..]));

    assert_eq!(
        prepare_command(["http://::1/"], None).err(),
        Some(AppError::Usage)
    );
}

#[test]
fn body_size_and_source_conflicts_are_enforced() {
    let command = parse_command([URL]).unwrap();

    {
        let exact = vec![b'x'; MAX_BODY_BYTES];
        let request =
            build_request_with_stdin(&command, &SessionLayer::default(), Some(exact)).unwrap();
        assert_eq!(request.body().map(<[u8]>::len), Some(MAX_BODY_BYTES));
    }

    let over = vec![b'x'; MAX_BODY_BYTES + 1];
    assert_eq!(
        build_request_with_stdin(&command, &SessionLayer::default(), Some(over)).err(),
        Some(AppError::Usage)
    );

    let oversized_raw = "x".repeat(MAX_BODY_BYTES + 1);
    assert_eq!(
        prepare_command(["--raw".to_owned(), oversized_raw, URL.to_owned()], None).err(),
        Some(AppError::Usage)
    );

    let ignore = parse_command(["--ignore-stdin", URL]).unwrap();
    let ignored =
        build_request_with_stdin(&ignore, &SessionLayer::default(), Some(vec![b'x'])).unwrap();
    assert_eq!(ignored.method(), HttpMethod::Get);
    assert!(ignored.body().is_none());

    let fields = parse_command([URL, "a=b"]).unwrap();
    assert_eq!(
        build_request_with_stdin(&fields, &SessionLayer::default(), Some(vec![b'x'])).err(),
        Some(AppError::Usage)
    );

    let head = parse_command(["HEAD", URL]).unwrap();
    assert_eq!(
        build_request_with_stdin(&head, &SessionLayer::default(), Some(vec![b'x'])).err(),
        Some(AppError::Usage)
    );

    let download = parse_command(["--download", URL]).unwrap();
    assert_eq!(
        build_request_with_stdin(&download, &SessionLayer::default(), Some(vec![b'x'])).err(),
        Some(AppError::Usage)
    );
}

#[test]
fn json_formatting_highlighting_and_media_types_are_strict() {
    assert_eq!(json_fmt::format_json(J, false), Some(F.to_vec()));
    assert_eq!(json_fmt::format_json(J, true), Some(colored_f()));
    assert!(json_fmt::format_json(b"{bad", false).is_none());
    assert!(json_fmt::format_json(b"{bad", true).is_none());

    let input = br#"{"s":"a\"b\\c","t":false,"n":null,"num":12.5}"#;
    let pretty = json_fmt::pretty_json(input).unwrap();
    let colored = json_fmt::format_json(input, true).unwrap();
    assert_eq!(strip_ansi(&colored), pretty);

    let escaped_string = br#""a\"b\\c""#;
    let mut wrapped = b"\x1b[32m".to_vec();
    wrapped.extend_from_slice(escaped_string);
    wrapped.extend_from_slice(b"\x1b[0m");
    assert!(
        colored
            .windows(wrapped.len())
            .any(|window| window == wrapped.as_slice())
    );

    assert!(json_fmt::is_json_media_type("application/json"));
    assert!(json_fmt::is_json_media_type(
        "APPLICATION/JSON; charset=utf-8"
    ));
    assert!(json_fmt::is_json_media_type("application/problem+json"));
    assert!(json_fmt::is_json_media_type(
        "application/vnd.api+json ; charset=utf-8"
    ));
    assert!(!json_fmt::is_json_media_type("application/+json"));
    assert!(!json_fmt::is_json_media_type("text/json"));
    assert!(!json_fmt::is_json_media_type("application/jsonx"));
    assert!(!json_fmt::is_json_media_type("application/x-json"));
    assert!(!json_fmt::is_json_content_type(None));
}

#[test]
fn json_pretty_limit_is_four_mebibytes() {
    let exact = json_string_body(json_fmt::MAX_PRETTY_BYTES);
    assert_eq!(exact.len(), json_fmt::MAX_PRETTY_BYTES);
    assert!(json_fmt::pretty_json(exact.as_slice()).is_some());

    let over = json_string_body(json_fmt::MAX_PRETTY_BYTES + 1);
    assert_eq!(over.len(), json_fmt::MAX_PRETTY_BYTES + 1);
    assert!(json_fmt::pretty_json(over.as_slice()).is_none());
}

#[test]
fn cookie_filter_accepts_only_the_safe_root_subset() {
    let accepted = cookie::parse_set_cookie("/", false, b"sid=abc; Path=/; HttpOnly").unwrap();
    assert_eq!(accepted.name, "sid");
    assert_eq!(
        accepted.action,
        CookieAction::Store(CookieEntry {
            value: "abc".to_owned(),
            secure: false,
        })
    );

    let rejected: &[&[u8]] = &[
        b"bad=1; Domain=example.test; Path=/",
        b"bad=1; Expires=Wed, 21 Oct 2030 07:28:00 GMT; Path=/",
        b"bad=1; Max-Age=1; Path=/",
        b"bad=1; Max-Age=-1; Path=/",
        b"skip=x; Path=/p",
        b"bad=1; Path=/; Unknown=1",
        b"bad=1; Path=/; Path=/",
        b"bad=1; Path=/; SameSite=Bad",
        b"bad=1; Secure; Path=/",
        b"bad=a b; Path=/",
        b"bad=1; Path=/; Secure=1",
    ];
    for &raw in rejected {
        assert!(cookie::parse_set_cookie("/", false, raw).is_none());
    }

    assert!(cookie::parse_set_cookie("/", true, b"__Host-x=1; Secure; Path=/").is_none());
    assert!(cookie::parse_set_cookie("/", true, b"__Secure-x=1; Secure; Path=/").is_none());

    assert!(cookie::parse_set_cookie("/", false, b"plain=1").is_some());
    assert!(cookie::parse_set_cookie("/foo", false, b"plain=1").is_some());
    assert!(cookie::parse_set_cookie("/foo/", false, b"plain=1").is_none());
    assert!(cookie::parse_set_cookie("/foo/bar", false, b"plain=1").is_none());
    assert!(cookie::parse_set_cookie("/foo/bar", false, b"plain=1; Path=/").is_some());

    let secure = cookie::parse_set_cookie("/", true, b"sec=s; Secure; Path=/").unwrap();
    assert_eq!(
        secure.action,
        CookieAction::Store(CookieEntry {
            value: "s".to_owned(),
            secure: true,
        })
    );

    let empty = cookie::parse_set_cookie("/", false, b"gone=; Path=/").unwrap();
    assert_eq!(empty.action, CookieAction::Delete);

    let expired = cookie::parse_set_cookie("/", false, b"gone=x; Max-Age=0; Path=/").unwrap();
    assert_eq!(expired.action, CookieAction::Delete);

    let same_site = cookie::parse_set_cookie("/", false, b"a=1; Path=/; SameSite=lax; HttpOnly");
    assert!(same_site.is_some());

    let allowed_value = cookie::parse_set_cookie("/", false, b"tok=aZ0._~+/=-; Path=/");
    assert!(allowed_value.is_some());
}

#[test]
fn cookie_jar_orders_names_and_applies_secure_rules() {
    let mut jar = CookieJar::new();

    assert!(cookie::apply_set_cookie(
        &mut jar,
        "/",
        false,
        b"b=2; Path=/"
    ));
    assert!(cookie::apply_set_cookie(
        &mut jar,
        "/",
        false,
        b"a=1; Path=/"
    ));
    assert_eq!(
        cookie::cookie_header_value(&jar, false).as_deref(),
        Some("a=1; b=2")
    );

    assert!(!cookie::apply_set_cookie(
        &mut jar,
        "/",
        false,
        b"s=3; Secure; Path=/"
    ));
    assert!(cookie::apply_set_cookie(
        &mut jar,
        "/",
        true,
        b"s=3; Secure; Path=/"
    ));
    assert_eq!(
        cookie::cookie_header_value(&jar, false).as_deref(),
        Some("a=1; b=2")
    );
    assert_eq!(
        cookie::cookie_header_value(&jar, true).as_deref(),
        Some("a=1; b=2; s=3")
    );

    assert!(cookie::apply_set_cookie(
        &mut jar,
        "/",
        false,
        b"b=9; Path=/"
    ));
    assert!(cookie::apply_set_cookie(
        &mut jar,
        "/",
        false,
        b"a=; Path=/"
    ));
    assert_eq!(
        cookie::cookie_header_value(&jar, false).as_deref(),
        Some("b=9")
    );

    assert!(cookie::apply_set_cookie(
        &mut jar,
        "/",
        true,
        b"s=x; Max-Age=0; Secure; Path=/"
    ));
    assert_eq!(
        cookie::cookie_header_value(&jar, true).as_deref(),
        Some("b=9")
    );
}

fn session_document(version: u64, origin: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "version": version,
        "origin": origin,
        "headers": {},
        "cookies": {}
    }))
    .unwrap()
}

#[test]
fn session_rejects_invalid_version_origin_types_and_size() {
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path();

    let version_path = base.join("version.json");
    fs::write(&version_path, session_document(2, ORIGIN)).unwrap();
    assert_eq!(
        Session::open(&version_path, ORIGIN).err(),
        Some(AppError::Session)
    );

    let origin_path = base.join("origin.json");
    fs::write(&origin_path, session_document(1, ORIGIN)).unwrap();
    assert_eq!(
        Session::open(&origin_path, "http://localhost:8081").err(),
        Some(AppError::Session)
    );

    let malformed_path = base.join("malformed.json");
    fs::write(&malformed_path, b"{").unwrap();
    assert_eq!(
        Session::open(&malformed_path, ORIGIN).err(),
        Some(AppError::Session)
    );

    let extra_path = base.join("extra.json");
    fs::write(
        &extra_path,
        br#"{"version":1,"origin":"http://localhost:8080","headers":{},"cookies":{},"extra":true}"#,
    )
    .unwrap();
    assert_eq!(
        Session::open(&extra_path, ORIGIN).err(),
        Some(AppError::Session)
    );

    let header_path = base.join("header.json");
    fs::write(
        &header_path,
        br#"{"version":1,"origin":"http://localhost:8080","headers":{"X-Team":"blue"},"cookies":{}}"#,
    )
    .unwrap();
    assert_eq!(
        Session::open(&header_path, ORIGIN).err(),
        Some(AppError::Session)
    );

    let secure_path = base.join("secure.json");
    fs::write(
        &secure_path,
        br#"{"version":1,"origin":"http://localhost:8080","headers":{},"cookies":{"sid":{"value":"abc","secure":true}}}"#,
    )
    .unwrap();
    assert_eq!(
        Session::open(&secure_path, ORIGIN).err(),
        Some(AppError::Session)
    );

    let valid = session_document(1, ORIGIN);
    let size_path = base.join("size.json");

    let mut exact = valid.clone();
    exact.resize(MAX_SESSION_BYTES, b' ');
    fs::write(&size_path, &exact).unwrap();
    assert!(Session::open(&size_path, ORIGIN).is_ok());

    let mut over = valid;
    over.resize(MAX_SESSION_BYTES + 1, b' ');
    fs::write(&size_path, &over).unwrap();
    assert_eq!(
        Session::open(&size_path, ORIGIN).err(),
        Some(AppError::Session)
    );
}

#[test]
fn session_roundtrip_updates_and_file_shape_are_exact() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("session.json");

    let mut session = Session::open(&path, ORIGIN).unwrap();
    assert!(session.apply_set_cookie("/", b"sid=abc; Path=/; HttpOnly"));
    assert!(!session.apply_set_cookie("/", b"skip=x; Path=/p"));
    assert!(!session.apply_set_cookie("/", b"sec=s; Secure; Path=/"));

    session.record_explicit_header("X-Team", "blue").unwrap();
    session
        .record_explicit_header("X-Api-Key", "secret")
        .unwrap();
    assert_eq!(
        session.record_explicit_header("Cookie", "a=1").err(),
        Some(AppError::Usage)
    );
    session.commit().unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let bytes = fs::read(&path).unwrap();
    let saved: Value = serde_json::from_slice(&bytes).unwrap();
    let object = saved.as_object().unwrap();
    assert_eq!(object.len(), 4);
    assert_eq!(object.get("version").and_then(Value::as_u64), Some(1));
    assert_eq!(object.get("origin").and_then(Value::as_str), Some(ORIGIN));

    let headers = object.get("headers").and_then(Value::as_object).unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(headers.get("x-team").and_then(Value::as_str), Some("blue"));

    let cookies = object.get("cookies").and_then(Value::as_object).unwrap();
    assert_eq!(cookies.len(), 1);
    let sid = cookies.get("sid").and_then(Value::as_object).unwrap();
    assert_eq!(sid.len(), 2);
    assert_eq!(sid.get("value").and_then(Value::as_str), Some("abc"));
    assert_eq!(sid.get("secure").and_then(Value::as_bool), Some(false));

    let mut reopened = Session::open(&path, ORIGIN).unwrap();
    assert_eq!(
        reopened.headers().get("x-team").map(String::as_str),
        Some("blue")
    );
    assert_eq!(
        cookie::cookie_header_value(reopened.cookies(), false).as_deref(),
        Some("sid=abc")
    );

    reopened.record_explicit_header("X-Team", "red").unwrap();
    reopened.commit().unwrap();

    let third = Session::open(&path, ORIGIN).unwrap();
    assert_eq!(
        third.headers().get("x-team").map(String::as_str),
        Some("red")
    );
    assert_eq!(
        cookie::cookie_header_value(third.cookies(), false).as_deref(),
        Some("sid=abc")
    );
}

#[test]
fn session_atomic_commit_failures_preserve_old_file() {
    let directory = tempfile::tempdir().unwrap();
    let work = directory.path().join("work");
    fs::create_dir(&work).unwrap();
    let path = work.join("session.json");

    let mut initial = Session::open(&path, ORIGIN).unwrap();
    initial.record_explicit_header("X-Team", "blue").unwrap();
    initial.commit().unwrap();
    let old = fs::read(&path).unwrap();

    let mut oversized = Session::open(&path, ORIGIN).unwrap();
    let too_large = "a".repeat(MAX_SESSION_BYTES);
    oversized
        .record_explicit_header("X-Team", &too_large)
        .unwrap();
    assert_eq!(oversized.commit().err(), Some(AppError::Session));
    assert_eq!(fs::read(&path).unwrap(), old);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 1);

    let replacement_failure = Session::open(&path, ORIGIN).unwrap();
    let backup = work.join("old-session.json");
    assert_eq!(
        replacement_failure
            .commit_with(|temporary, target| {
                fs::rename(target, &backup).unwrap();
                fs::create_dir(target).unwrap();
                let result = temporary.persist(target);
                fs::remove_dir(target).unwrap();
                fs::rename(&backup, target).unwrap();
                match result {
                    Ok(_) => panic!("persist unexpectedly replaced a directory"),
                    Err(error) => Err(error.file),
                }
            })
            .err(),
        Some(AppError::Io)
    );
    assert_eq!(fs::read(&path).unwrap(), old);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 1);

    let pending = Session::open(&path, ORIGIN).unwrap();
    let moved = directory.path().join("moved");
    fs::rename(&work, &moved).unwrap();
    assert_eq!(pending.commit().err(), Some(AppError::Io));
    fs::rename(&moved, &work).unwrap();

    assert_eq!(fs::read(&path).unwrap(), old);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn session_rejects_symlink_files() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().unwrap();
    let real = directory.path().join("real.json");
    let link = directory.path().join("link.json");

    fs::write(&real, session_document(1, ORIGIN)).unwrap();
    symlink(&real, &link).unwrap();

    assert_eq!(Session::open(&link, ORIGIN).err(), Some(AppError::Session));
}

#[test]
fn download_name_falls_back_without_server_control() {
    let cases = [
        ("http://example.test/file.bin?x=1", "file.bin"),
        ("http://example.test/dir/", "download.bin"),
        ("http://example.test", "download.bin"),
        ("http://example.test/.hidden", "download.bin"),
        ("http://example.test/a.", "download.bin"),
        ("http://example.test/CON", "download.bin"),
        ("http://example.test/con.txt", "download.bin"),
        ("http://example.test/COM1", "download.bin"),
        ("http://example.test/LPT9.log", "download.bin"),
        ("http://example.test/nul", "download.bin"),
        ("http://example.test/aux", "download.bin"),
        ("http://example.test/_ok-1.bin", "_ok-1.bin"),
        ("http://example.test/a%20b", "download.bin"),
        ("http://example.test/caf\u{00e9}", "download.bin"),
    ];

    for (raw, expected) in cases {
        let url = Url::parse(raw).unwrap();
        assert_eq!(download::derived_filename(&url), expected, "{raw}");
    }

    let exactly_120 = format!("a{}", "b".repeat(119));
    let too_long = format!("a{}", "b".repeat(120));
    assert_eq!(
        download::derived_filename(
            &Url::parse(&format!("http://example.test/{exactly_120}")).unwrap()
        ),
        exactly_120
    );
    assert_eq!(
        download::derived_filename(
            &Url::parse(&format!("http://example.test/{too_long}")).unwrap()
        ),
        "download.bin"
    );
}

#[test]
fn download_preflight_rejects_existing_missing_parent_and_invalid_output() {
    let directory = tempfile::tempdir().unwrap();
    let url = Url::parse("http://example.test/file.bin").unwrap();

    let existing = directory.path().join("keep");
    fs::write(&existing, b"old").unwrap();
    assert_eq!(
        download::preflight_target(&url, Some(&existing)).err(),
        Some(AppError::Io)
    );
    assert_eq!(fs::read(&existing).unwrap(), b"old");

    let missing_parent = directory.path().join("missing").join("out.dat");
    assert_eq!(
        download::preflight_target(&url, Some(&missing_parent)).err(),
        Some(AppError::Io)
    );

    let valid = directory.path().join("new.dat");
    assert_eq!(
        download::preflight_target(&url, Some(&valid)).unwrap(),
        valid
    );

    assert_eq!(
        download::preflight_target(&url, Some(Path::new("-"))).err(),
        Some(AppError::Usage)
    );
    assert_eq!(
        download::preflight_target(&url, Some(Path::new(""))).err(),
        Some(AppError::Usage)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link = directory.path().join("dangling-link");
        symlink(directory.path().join("absent"), &link).unwrap();
        assert_eq!(
            download::preflight_target(&url, Some(&link)).err(),
            Some(AppError::Io)
        );
    }
}

struct FailingWriter {
    remaining: usize,
}

impl Write for FailingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "output closed"));
        }
        let count = self.remaining.min(buffer.len());
        self.remaining -= count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn interrupted_output_returns_io_without_rollback_magic() {
    let request = prepare_command([URL, "a=b"], None).unwrap();
    let config = RenderConfig {
        selection: OutputSelection::Offline,
        explicit_pretty: Some(RenderPretty::None),
        stdout_is_terminal: false,
        no_color: false,
    };
    let mut writer = FailingWriter { remaining: 12 };

    assert_eq!(
        render::render_offline_to(&request, &config, &mut writer).err(),
        Some(AppError::Io)
    );
}

#[test]
fn offline_rendering_redacts_only_the_declared_header_values() {
    let request = prepare_command(
        [
            URL,
            "Authorization:Bearer topsecret",
            "Cookie:sid=sekret",
            "X-Api-Key:secret-key",
        ],
        None,
    )
    .unwrap();

    assert_eq!(
        request.headers().get("authorization").map(String::as_str),
        Some("Bearer topsecret")
    );

    let config = RenderConfig {
        selection: OutputSelection::Offline,
        explicit_pretty: Some(RenderPretty::None),
        stdout_is_terminal: false,
        no_color: false,
    };
    let mut output = Vec::new();
    render::render_offline_to(&request, &config, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();

    assert!(text.starts_with("GET /e HTTP/1.1\n"));
    assert!(text.contains("authorization: [redacted]\n"));
    assert!(text.contains("cookie: [redacted]\n"));
    assert!(text.contains("x-api-key: [redacted]\n"));
    assert!(!text.contains("topsecret"));
    assert!(!text.contains("sekret"));
    assert!(!text.contains("secret-key"));
}

fn colored_h() -> Vec<u8> {
    let mut output = Vec::new();
    output.extend_from_slice(b"\x1b[1mHTTP/1.1 200 OK\x1b[0m\n");
    output.extend_from_slice(b"\x1b[36mcontent-length\x1b[0m: 16\n");
    output.extend_from_slice(b"\x1b[36mcontent-type\x1b[0m: application/json\n");
    output
}

fn colored_f() -> Vec<u8> {
    b"{\n  \x1b[36m\"a\"\x1b[0m: \x1b[35mtrue\x1b[0m,\n  \x1b[36m\"z\"\x1b[0m: \x1b[33m2\x1b[0m\n}\n"
        .to_vec()
}

fn strip_ansi(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;

    while index < input.len() {
        if input[index] == 0x1b && input.get(index + 1) == Some(&b'[') {
            let mut end = index + 2;
            while end < input.len() && (input[end].is_ascii_digit() || input[end] == b';') {
                end += 1;
            }
            if input.get(end) == Some(&b'm') {
                index = end + 1;
                continue;
            }
        }

        output.push(input[index]);
        index += 1;
    }

    output
}

#[test]
fn tty_and_no_color_matrix_matches_the_output_contract() {
    let mut colored_expected = colored_h();
    colored_expected.push(b'\n');
    colored_expected.extend_from_slice(&colored_f());

    let mut formatted_expected = H.to_vec();
    formatted_expected.push(b'\n');
    formatted_expected.extend_from_slice(F);

    assert_eq!(strip_ansi(&colored_expected), formatted_expected);

    let cases = [
        (true, false, colored_expected.clone()),
        (true, true, formatted_expected.clone()),
        (false, false, J.to_vec()),
        (false, true, J.to_vec()),
    ];

    for (terminal, no_color, expected) in cases {
        let actual = render_default_json(terminal, no_color, None);
        assert_eq!(actual, expected, "terminal={terminal} no_color={no_color}");
    }

    assert_eq!(
        render_default_json(true, true, Some(RenderPretty::All)),
        colored_expected
    );
}

#[test]
fn terminal_binary_is_omitted_and_nonterminal_is_raw() {
    let bytes = [0x00, 0xFF, 0x0A, 0x41];

    let terminal_config = RenderConfig {
        selection: OutputSelection::Body,
        explicit_pretty: None,
        stdout_is_terminal: true,
        no_color: false,
    };
    let terminal = execute_and_render(
        ok_response("application/octet-stream", &bytes),
        "/bin",
        &terminal_config,
    );
    assert_eq!(terminal.as_slice(), &b"[binary omitted]\n"[..]);

    let pipe_config = RenderConfig {
        selection: OutputSelection::Body,
        explicit_pretty: None,
        stdout_is_terminal: false,
        no_color: false,
    };
    let piped = execute_and_render(
        ok_response("application/octet-stream", &bytes),
        "/bin",
        &pipe_config,
    );
    assert_eq!(piped.as_slice(), &bytes[..]);
}

#[test]
fn response_headers_redact_secrets_and_escape_nonprintable_bytes() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nSet-Cookie: sid=topsecret\r\nX-Tab: a\tb\r\n\r\nok".to_vec();
    let config = RenderConfig {
        selection: OutputSelection::Headers,
        explicit_pretty: None,
        stdout_is_terminal: false,
        no_color: false,
    };

    let output = execute_and_render(response, "/h", &config);
    let expected =
        b"HTTP/1.1 200 OK\ncontent-length: 2\ncontent-type: text/plain\nset-cookie: [redacted]\nx-tab: a\\x09b\n";
    assert_eq!(output.as_slice(), &expected[..]);
}

#[test]
fn rendered_json_respects_the_four_mebibyte_boundary() {
    let config = RenderConfig {
        selection: OutputSelection::Body,
        explicit_pretty: Some(RenderPretty::Format),
        stdout_is_terminal: false,
        no_color: false,
    };

    {
        let exact = json_string_body(json_fmt::MAX_PRETTY_BYTES);
        let response = ok_response("application/json", &exact);
        let output = execute_and_render(response, "/large", &config);
        let mut expected = exact;
        expected.push(b'\n');
        assert_eq!(output, expected);
    }

    {
        let over = json_string_body(json_fmt::MAX_PRETTY_BYTES + 1);
        let response = ok_response("application/json", &over);
        let output = execute_and_render(response, "/large", &config);
        assert_eq!(output, over);
    }
}

fn json_string_body(length: usize) -> Vec<u8> {
    let mut body = Vec::with_capacity(length);
    body.push(b'"');
    body.resize(length - 1, b'a');
    body.push(b'"');
    body
}

fn ok_response(content_type: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nContent-Type: {content_type}\r\n\r\n"
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

fn execute_and_render(response_bytes: Vec<u8>, path: &str, config: &RenderConfig) -> Vec<u8> {
    let server = TestServer::spawn(response_bytes);
    let port = server.port();
    let url = format!("http://127.0.0.1:{port}{path}");
    let request = prepare_command([url], None).unwrap();
    let mut transport_response = transport::send(&request, Duration::from_secs(5), None).unwrap();
    let mut output = Vec::new();
    render::render_response_to(&request, &mut transport_response, config, &mut output).unwrap();
    server.join();
    output
}

fn render_default_json(terminal: bool, no_color: bool, explicit: Option<RenderPretty>) -> Vec<u8> {
    let config = RenderConfig {
        selection: OutputSelection::Default,
        explicit_pretty: explicit,
        stdout_is_terminal: terminal,
        no_color,
    };
    execute_and_render(ok_response("application/json", J), "/j", &config)
}

struct TestServer {
    port: u16,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn spawn(response: Vec<u8>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "timed out waiting for test client"
                        );
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("accept failed: {error}"),
                }
            };

            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();

            let mut request_headers = Vec::new();
            let mut buffer = [0_u8; 1024];
            loop {
                let count = stream.read(&mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                request_headers.extend_from_slice(&buffer[..count]);
                if request_headers
                    .windows(4)
                    .any(|window| window == b"\r\n\r\n")
                {
                    break;
                }
                assert!(
                    request_headers.len() <= 64 * 1024,
                    "request headers too large"
                );
            }

            stream.write_all(&response).unwrap();
            stream.flush().unwrap();
        });

        Self {
            port,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn join(mut self) {
        self.handle.take().unwrap().join().unwrap();
    }
}
