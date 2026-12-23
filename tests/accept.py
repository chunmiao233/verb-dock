#!/usr/bin/env python3
"""Loopback acceptance harness for verb-dock."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable


J = b'{"z":2,"a":true}'
H = b"HTTP/1.1 200 OK\ncontent-length: 16\ncontent-type: application/json\n"
F = b'{\n  "a": true,\n  "z": 2\n}\n'
OK = b"ok"
BAD_JSON = b"{bad"
LARGE = b" " * (4 * 1024 * 1024) + b"{}"
BIN_DATA = bytes.fromhex("00ff0a41")
JSON_ACCEPT = "application/json, */*;q=0.5"

Q = (
    b"POST /a HTTP/1.1\n"
    b"accept: application/json, */*;q=0.5\n"
    b"accept-encoding: identity\n"
    b"content-length: 7\n"
    b"content-type: application/json\n"
    b"host: localhost:8080\n"
    b"user-agent: verb-dock/0.1.0\n"
    b"x-team: blue\n"
    b"\n"
    b'{"k":1}'
)

COLOR_F = (
    b"{\n"
    b'  \x1b[36m"a"\x1b[0m: \x1b[35mtrue\x1b[0m,\n'
    b'  \x1b[36m"z"\x1b[0m: \x1b[33m2\x1b[0m\n'
    b"}\n"
)

COLOR_H = (
    b"\x1b[1mHTTP/1.1 200 OK\x1b[0m\n"
    b"\x1b[36mcontent-length\x1b[0m: 16\n"
    b"\x1b[36mcontent-type\x1b[0m: application/json\n"
)

PROXY_ENV_NAMES = {
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "socks_proxy",
    "ftp_proxy",
}


class CaseFailure(Exception):
    pass


@dataclass
class RequestRecord:
    method: str
    target: str
    version: str
    headers: list[tuple[str, str]]
    body: bytes
    tls: bool


class Recorder:
    def __init__(self) -> None:
        self._records: list[RequestRecord] = []
        self._lock = threading.Lock()

    def clear(self) -> None:
        with self._lock:
            self._records.clear()

    def add(self, record: RequestRecord) -> None:
        with self._lock:
            self._records.append(record)

    def mark(self) -> int:
        with self._lock:
            return len(self._records)

    def since(self, mark: int) -> list[RequestRecord]:
        with self._lock:
            return list(self._records[mark:])

    def snapshot(self) -> list[RequestRecord]:
        with self._lock:
            return list(self._records)


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        recorder: Recorder,
        is_tls: bool,
    ) -> None:
        super().__init__(server_address, handler)
        self.recorder = recorder
        self.is_tls = is_tls

    def handle_error(self, request, client_address) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (OSError, EOFError)):
            return
        super().handle_error(request, client_address)


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return

    def _read_request_body(self) -> bytes:
        transfer_encoding = self.headers.get("Transfer-Encoding", "")
        if "chunked" in transfer_encoding.lower():
            parts: list[bytes] = []
            while True:
                line = self.rfile.readline(65537)
                if not line:
                    break
                size_text = line.split(b";", 1)[0].strip()
                size = int(size_text or b"0", 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65537)
                        if trailer in (b"", b"\r\n", b"\n"):
                            break
                    break
                parts.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(parts)

        content_length = self.headers.get("Content-Length")
        if content_length is None:
            return b""
        length = int(content_length)
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _respond(
        self,
        status: int,
        body: bytes = b"",
        content_type: str | None = "text/plain",
        extra_headers: list[tuple[str, str]] | None = None,
        send_length: bool = True,
    ) -> None:
        self.send_response_only(status)
        if send_length:
            self.send_header("Content-Length", str(len(body)))
        if content_type is not None:
            self.send_header("Content-Type", content_type)
        for name, value in extra_headers or []:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)
        self.wfile.flush()

    def _dispatch(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/slow":
            time.sleep(3.0)

        if path == "/j":
            self._respond(200, J, "application/json")
            return

        if path == "/bad":
            self._respond(200, BAD_JSON, "application/json")
            return

        if path == "/large":
            self._respond(200, LARGE, "application/json")
            return

        if path == "/set":
            self._respond(
                200,
                OK,
                "text/plain",
                [
                    ("Set-Cookie", "sid=abc; Path=/; HttpOnly"),
                    ("Set-Cookie", "skip=x; Path=/p"),
                    ("Set-Cookie", "sec=s; Secure; Path=/"),
                ],
            )
            return

        if path == "/del":
            self._respond(
                200,
                OK,
                "text/plain",
                [("Set-Cookie", "sid=gone; Max-Age=0; Path=/")],
            )
            return

        if path in ("/file.bin", "/dir/"):
            self._respond(
                200,
                BIN_DATA,
                "application/octet-stream",
                [("Content-Disposition", 'attachment; filename="other.bin"')],
            )
            return

        if path == "/cut":
            self.send_response_only(200)
            self.send_header("Content-Length", "9")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(b"abc")
                self.wfile.flush()
            self.close_connection = True
            return

        if path == "/302":
            self._respond(302, b"302", "text/plain", [("Location", "/j")])
            return

        if path == "/404":
            self._respond(404, b"404", "text/plain")
            return

        if path == "/503":
            self._respond(503, b"503", "text/plain")
            return

        if path == "/204":
            self._respond(204, b"", None, None, send_length=False)
            return

        self._respond(200, OK, "text/plain")

    def _handle(self) -> None:
        body = self._read_request_body()
        record = RequestRecord(
            method=self.command,
            target=self.path,
            version=self.request_version,
            headers=[(str(k), str(v)) for k, v in self.headers.items()],
            body=body,
            tls=bool(getattr(self.server, "is_tls", False)),
        )
        self.server.recorder.add(record)
        try:
            self._dispatch()
        except OSError:
            pass

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_PATCH(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def do_OPTIONS(self) -> None:
        self._handle()


@contextmanager
def unlistened_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    # Close before yielding: holding a bound-but-not-listening socket makes
    # macOS drop SYNs (connect hangs to timeout) instead of refusing them.
    # A fully closed port refuses immediately on every platform.
    sock.close()
    yield port


def brief(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        text = repr(raw[:120])
        if len(raw) > 120:
            text += "..."
        return f"{text} (len={len(raw)})"
    text = repr(value)
    if len(text) > 300:
        text = text[:300] + "..."
    return text


def eq(actual, expected, what: str) -> None:
    if actual != expected:
        raise CaseFailure(
            f"{what}: expected {brief(expected)}, got {brief(actual)}"
        )


def need(condition: bool, message: str) -> None:
    if not condition:
        raise CaseFailure(message)


def hv(record: RequestRecord, name: str) -> list[str]:
    lowered = name.lower()
    return [value for key, value in record.headers if key.lower() == lowered]


def expect_header(record: RequestRecord, name: str, value: str) -> None:
    eq(hv(record, name), [value], f"header {name}")


def expect_no_header(record: RequestRecord, name: str) -> None:
    eq(hv(record, name), [], f"absent header {name}")


def expect_body(record: RequestRecord, expected: bytes) -> None:
    eq(record.body, expected, "request body")


def single_record(
    records: list[RequestRecord],
    method: str,
    target: str,
    host: str | None = None,
) -> RequestRecord:
    eq(len(records), 1, "request count")
    record = records[0]
    eq(record.method, method.upper(), "request method")
    eq(record.target, target, "request target")
    eq(record.version.upper(), "HTTP/1.1", "request HTTP version")
    if host is not None:
        eq(hv(record, "host"), [host], "Host header")
    return record


def no_records(records: list[RequestRecord]) -> None:
    eq(len(records), 0, "request count")


@dataclass
class CmdResult:
    code: int
    stdout: bytes
    stderr: bytes
    argv: list[str]


def expect_ok(result: CmdResult, stdout: bytes | None = None) -> None:
    eq(result.code, 0, "exit code")
    eq(result.stderr, b"", "stderr")
    if stdout is not None:
        eq(result.stdout, stdout, "stdout")


def expect_error(
    result: CmdResult,
    code: int,
    classification: str,
    stdout: bytes = b"",
) -> None:
    eq(result.code, code, "exit code")
    eq(result.stdout, stdout, "stdout")
    eq(
        result.stderr,
        f"verb-dock: {classification}\n".encode("ascii"),
        "stderr",
    )


class Harness:
    def __init__(
        self,
        binary: Path,
        http_port: int,
        https_port: int,
        recorder: Recorder,
        ca_path: Path,
    ) -> None:
        self.binary = binary
        self.http_port = http_port
        self.https_port = https_port
        self.recorder = recorder
        self.ca_path = ca_path
        self.U = f"http://127.0.0.1:{http_port}"
        self.T = f"https://127.0.0.1:{https_port}"

    def expand(self, template: str) -> list[str]:
        mapping = {
            "U": self.U,
            "P": str(self.http_port),
            "T": self.T,
            "CA": str(self.ca_path),
        }
        pattern = re.compile(r"\$(U|P|T|CA)")
        tokens = shlex.split(template, comments=False, posix=True)
        return [
            pattern.sub(lambda match: mapping[match.group(1)], token)
            for token in tokens
        ]

    def base_env(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in list(env.keys()):
            lowered = key.lower()
            if lowered in PROXY_ENV_NAMES or lowered == "no_color":
                env.pop(key, None)
        return env


class CaseContext:
    def __init__(self, case_id: str, harness: Harness) -> None:
        self.case_id = case_id
        self.h = harness
        self.tmp_obj = tempfile.TemporaryDirectory(
            prefix=f"verb-dock-{case_id}-"
        )
        self.tmpdir = Path(self.tmp_obj.name)
        self.start = time.monotonic()
        self.codes: list[int] = []

    def cleanup(self) -> None:
        self.tmp_obj.cleanup()

    def remaining(self) -> float:
        remaining = 10.0 - (time.monotonic() - self.start)
        if remaining <= 0:
            raise CaseFailure("watchdog timeout")
        return remaining

    def run_cmd(
        self,
        template: str,
        *,
        cwd: Path | str | None = None,
        stdin: bytes | None = None,
        stdin_open: bool = False,
        env_extra: dict[str, str] | None = None,
        record: bool = True,
    ) -> CmdResult:
        if stdin is not None and stdin_open:
            raise CaseFailure("internal stdin mode conflict")

        argv = [str(self.h.binary)] + self.h.expand(template)
        run_cwd = self.tmpdir if cwd is None else Path(cwd)
        env = self.h.base_env()
        if env_extra:
            env.update(env_extra)
        timeout = self.remaining()

        if stdin_open:
            with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
                proc = subprocess.Popen(
                    argv,
                    cwd=str(run_cwd),
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=out_file,
                    stderr=err_file,
                )
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
                    if proc.stdin is not None:
                        try:
                            proc.stdin.close()
                        except Exception:
                            pass
                    raise CaseFailure("watchdog timeout")

                if proc.stdin is not None:
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass

                out_file.seek(0)
                err_file.seek(0)
                stdout = out_file.read()
                stderr = err_file.read()
                code = int(proc.returncode)
        else:
            try:
                if stdin is None:
                    completed = subprocess.run(
                        argv,
                        cwd=str(run_cwd),
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=timeout,
                        check=False,
                    )
                else:
                    completed = subprocess.run(
                        argv,
                        cwd=str(run_cwd),
                        env=env,
                        input=stdin,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=timeout,
                        check=False,
                    )
            except subprocess.TimeoutExpired:
                raise CaseFailure("watchdog timeout")
            stdout = completed.stdout
            stderr = completed.stderr
            code = int(completed.returncode)

        if record:
            self.codes.append(code)

        return CmdResult(code=code, stdout=stdout, stderr=stderr, argv=argv)

    def assert_entries(
        self,
        expected: tuple[str, ...],
        directory: Path | None = None,
    ) -> None:
        target = self.tmpdir if directory is None else Path(directory)
        if not target.exists():
            raise CaseFailure(f"missing directory {target}")
        actual = sorted(path.name for path in target.iterdir())
        eq(actual, sorted(expected), f"directory entries in {target.name or '.'}")


def invoke(c: CaseContext, template: str, **kwargs) -> tuple[CmdResult, list[RequestRecord]]:
    mark = c.h.recorder.mark()
    result = c.run_cmd(template, **kwargs)
    return result, c.h.recorder.since(mark)


def host_http(h: Harness) -> str:
    return f"127.0.0.1:{h.http_port}"


def host_tls(h: Harness) -> str:
    return f"127.0.0.1:{h.https_port}"


def case_R01(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, ":$P/j")
    expect_ok(result, J)
    record = single_record(records, "GET", "/j", f"localhost:{h.http_port}")
    expect_body(record, b"")
    expect_no_header(record, "content-type")
    expect_header(record, "accept", "*/*")
    expect_header(record, "accept-encoding", "identity")
    expect_header(record, "user-agent", "verb-dock/0.1.0")
    c.assert_entries(())


def case_R02(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "localhost:$P X-Trace:a:b q==one")
    expect_ok(result, OK)
    record = single_record(records, "GET", "/?q=one", f"localhost:{h.http_port}")
    expect_body(record, b"")
    expect_header(record, "x-trace", "a:b")
    expect_no_header(record, "content-type")
    c.assert_entries(())


def case_R03(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "$U/e?x=1 'q==a b' q==+ e==")
    expect_ok(result, OK)
    record = single_record(
        records,
        "GET",
        "/e?x=1&q=a+b&q=%2B&e=",
        host_http(h),
    )
    expect_body(record, b"")
    c.assert_entries(())


def case_R04(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(
        c,
        "$U/e n=01 ok:=true 'v:=[1,null]' s= a=b=c",
    )
    expect_ok(result, OK)
    expected_body = b'{"a":"b=c","n":"01","ok":true,"s":"","v":[1,null]}'
    record = single_record(records, "POST", "/e", host_http(h))
    expect_body(record, expected_body)
    expect_header(record, "content-type", "application/json")
    expect_header(record, "accept", JSON_ACCEPT)
    expect_header(record, "content-length", str(len(expected_body)))
    c.assert_entries(())


def case_R05(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(
        c,
        "patch $U/e a=1 a:=2 X-T:1 x-t:2 Accept:text/plain",
    )
    expect_ok(result, OK)
    record = single_record(records, "PATCH", "/e", host_http(h))
    expect_body(record, b'{"a":2}')
    expect_header(record, "x-t", "2")
    expect_header(record, "accept", "text/plain")
    expect_header(record, "content-type", "application/json")
    c.assert_entries(())


def case_R06(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(
        c,
        "PUT $U/e Content-Type:text/plain --raw 'a=b'",
    )
    expect_ok(result, OK)
    record = single_record(records, "PUT", "/e", host_http(h))
    expect_body(record, b"a=b")
    expect_header(record, "content-type", "text/plain")
    expect_header(record, "accept", JSON_ACCEPT)
    c.assert_entries(())


def case_R07(c: CaseContext) -> None:
    h = c.h
    payload = bytes.fromhex("000aff")
    result, records = invoke(c, "$U/e", stdin=payload)
    expect_ok(result, OK)
    record = single_record(records, "POST", "/e", host_http(h))
    expect_body(record, payload)
    expect_header(record, "content-type", "application/json")
    expect_header(record, "accept", JSON_ACCEPT)
    c.assert_entries(())


def case_R08(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "--ignore-stdin $U/e", stdin=b"x")
    expect_ok(result, OK)
    record = single_record(records, "GET", "/e", host_http(h))
    expect_body(record, b"")
    expect_no_header(record, "content-type")
    expect_header(record, "accept", "*/*")
    c.assert_entries(())


def case_R09(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "POST $U/e -j")
    expect_ok(result, OK)
    record = single_record(records, "POST", "/e", host_http(h))
    expect_body(record, b"")
    expect_header(record, "content-type", "application/json")
    expect_header(record, "accept", JSON_ACCEPT)
    c.assert_entries(())


def case_R10(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "HEAD $U/j -h")
    expect_ok(result, H)
    record = single_record(records, "HEAD", "/j", host_http(h))
    expect_body(record, b"")
    expect_no_header(record, "content-type")
    expect_header(record, "accept", "*/*")
    c.assert_entries(())


def case_R11(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(c, "DELETE $U/e id=7")
    expect_ok(result, OK)
    record = single_record(records, "DELETE", "/e", host_http(h))
    expect_body(record, b'{"id":"7"}')
    expect_header(record, "content-type", "application/json")

    result, records = invoke(c, "OPTIONS $U/e")
    expect_ok(result, OK)
    record = single_record(records, "OPTIONS", "/e", host_http(h))
    expect_body(record, b"")
    expect_no_header(record, "content-type")
    expect_header(record, "accept", "*/*")

    result, records = invoke(c, "GET $U/e x=1")
    expect_ok(result, OK)
    record = single_record(records, "GET", "/e", host_http(h))
    expect_body(record, b'{"x":"1"}')
    expect_header(record, "content-type", "application/json")

    c.assert_entries(())


def case_R12(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(
        c,
        "--auth-type basic --auth alice:pw $U/e",
    )
    expect_ok(result, OK)
    record = single_record(records, "GET", "/e", host_http(h))
    expect_header(record, "authorization", "Basic YWxpY2U6cHc=")
    expect_body(record, b"")
    c.assert_entries(())


def case_R13(c: CaseContext) -> None:
    checks = [
        ("--offline :/a q==1", "/a?q=1", "localhost"),
        ("--offline :", "/", "localhost"),
        ("--offline :8080", "/", "localhost:8080"),
    ]
    for template, target, host in checks:
        result, records = invoke(c, template)
        expect_ok(result)
        no_records(records)
        first = b"GET " + target.encode("ascii") + b" HTTP/1.1\n"
        need(
            result.stdout.startswith(first),
            f"offline first line for {template!r}",
        )
        lines = result.stdout.split(b"\n")
        need(
            b"host: " + host.encode("ascii") in lines,
            f"offline host line for {template!r}",
        )
    c.assert_entries(())


def case_R14(c: CaseContext) -> None:
    result, records = invoke(
        c,
        "--offline POST :8080/a X-Team:blue k:=1",
    )
    expect_ok(result, Q)
    no_records(records)
    c.assert_entries(())


def case_R15(c: CaseContext) -> None:
    h = c.h
    with unlistened_port() as port:
        proxy = f"http://127.0.0.1:{port}"
        result, records = invoke(
            c,
            "$U/e",
            env_extra={
                "HTTP_PROXY": proxy,
                "http_proxy": proxy,
                "ALL_PROXY": proxy,
            },
        )
    expect_ok(result, OK)
    record = single_record(records, "GET", "/e", host_http(h))
    expect_body(record, b"")
    c.assert_entries(())


def case_O01(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(c, "--headers $U/j")
    expect_ok(result, H)
    single_record(records, "GET", "/j", host_http(h))

    result, records = invoke(c, "--body $U/j")
    expect_ok(result, J)
    single_record(records, "GET", "/j", host_http(h))

    c.assert_entries(())


def case_O02(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(c, "--pretty=format $U/j")
    expect_ok(result, F)
    single_record(records, "GET", "/j", host_http(h))

    result, records = invoke(c, "--pretty=none $U/j")
    expect_ok(result, J)
    single_record(records, "GET", "/j", host_http(h))

    c.assert_entries(())


def case_O03(c: CaseContext) -> None:
    h = c.h
    expected = (
        b"GET /j HTTP/1.1\n"
        b"accept: */*\n"
        b"accept-encoding: identity\n"
        b"authorization: [redacted]\n"
        + f"host: 127.0.0.1:{h.http_port}\n".encode("ascii")
        + b"user-agent: verb-dock/0.1.0\n\n"
        + H
        + b"\n"
        + J
    )
    result, records = invoke(
        c,
        "-v --pretty=none -a alice:pw $U/j",
    )
    expect_ok(result, expected)
    record = single_record(records, "GET", "/j", host_http(h))
    expect_header(record, "authorization", "Basic YWxpY2U6cHc=")

    blob = result.stdout + result.stderr
    need(b"alice" not in blob, "secret username leaked in output")
    need(b"pw" not in blob, "secret password leaked in output")
    need(
        b"YWxpY2U6cHc=" not in blob,
        "encoded basic credential leaked in output",
    )
    c.assert_entries(())


def case_O04(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "--pretty=all $U/j")
    expect_ok(result, COLOR_F)
    single_record(records, "GET", "/j", host_http(h))
    c.assert_entries(())


def case_O05(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(c, "--pretty=format $U/bad")
    expect_ok(result, BAD_JSON)
    single_record(records, "GET", "/bad", host_http(h))

    result, records = invoke(c, "--pretty=all $U/large")
    expect_ok(result, LARGE)
    single_record(records, "GET", "/large", host_http(h))

    result, records = invoke(c, "$U/204")
    expect_ok(result, b"")
    single_record(records, "GET", "/204", host_http(h))

    c.assert_entries(())


def case_O06(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "-h --pretty=all $U/j")
    expect_ok(result, COLOR_H)
    single_record(records, "GET", "/j", host_http(h))
    c.assert_entries(())


def case_O07(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "--body $U/file.bin")
    expect_ok(result, BIN_DATA)
    single_record(records, "GET", "/file.bin", host_http(h))
    c.assert_entries(())


def read_session_json(c: CaseContext, name: str):
    text = (c.tmpdir / name).read_text(encoding="utf-8")
    return json.loads(text)


def prep_s01(c: CaseContext, record: bool) -> None:
    h = c.h
    result, records = invoke(
        c,
        "--session s.json -a alice:pw $U/set X-Team:blue X-Api-Key:secret",
        record=record,
    )
    expect_ok(result, OK)
    req = single_record(records, "GET", "/set", host_http(h))
    expect_header(req, "authorization", "Basic YWxpY2U6cHc=")
    expect_header(req, "x-team", "blue")
    expect_header(req, "x-api-key", "secret")

    data = read_session_json(c, "s.json")
    expected = {
        "version": 1,
        "origin": h.U,
        "headers": {"x-team": "blue"},
        "cookies": {"sid": {"value": "abc", "secure": False}},
    }
    eq(data, expected, "session file content")

    path = c.tmpdir / "s.json"
    if os.name != "nt":
        eq(stat.S_IMODE(path.stat().st_mode), 0o600, "session file mode")

    c.assert_entries(("s.json",))


def case_S01(c: CaseContext) -> None:
    prep_s01(c, True)


def case_S02(c: CaseContext) -> None:
    h = c.h
    prep_s01(c, False)

    result, records = invoke(c, "--session s.json $U/e")
    expect_ok(result, OK)
    req = single_record(records, "GET", "/e", host_http(h))
    expect_header(req, "cookie", "sid=abc")
    expect_header(req, "x-team", "blue")
    expect_no_header(req, "authorization")
    expect_no_header(req, "x-api-key")
    c.assert_entries(("s.json",))


def s03_step(c: CaseContext, record: bool) -> None:
    h = c.h
    result, records = invoke(
        c,
        "--session s.json $U/e X-Team:red",
        record=record,
    )
    expect_ok(result, OK)
    req = single_record(records, "GET", "/e", host_http(h))
    expect_header(req, "x-team", "red")
    expect_header(req, "cookie", "sid=abc")

    data = read_session_json(c, "s.json")
    eq(data["headers"], {"x-team": "red"}, "updated session headers")
    eq(
        data["cookies"],
        {"sid": {"value": "abc", "secure": False}},
        "session cookies",
    )


def case_S03(c: CaseContext) -> None:
    prep_s01(c, False)
    s03_step(c, True)
    c.assert_entries(("s.json",))


def case_S04(c: CaseContext) -> None:
    h = c.h
    prep_s01(c, False)
    session_path = c.tmpdir / "s.json"
    before = session_path.read_bytes()

    result, records = invoke(
        c,
        "--session s.json $U/404 X-Team:green",
    )
    expect_ok(result, b"404")
    req = single_record(records, "GET", "/404", host_http(h))
    expect_header(req, "x-team", "green")
    expect_header(req, "cookie", "sid=abc")

    eq(session_path.read_bytes(), before, "session file unchanged on 404")
    c.assert_entries(("s.json",))


def case_S05(c: CaseContext) -> None:
    h = c.h
    prep_s01(c, False)
    s03_step(c, False)

    result, records = invoke(c, "--session s.json $U/del")
    expect_ok(result, OK)
    first = single_record(records, "GET", "/del", host_http(h))
    expect_header(first, "cookie", "sid=abc")
    expect_header(first, "x-team", "red")

    result, records = invoke(c, "--session s.json $U/e")
    expect_ok(result, OK)
    second = single_record(records, "GET", "/e", host_http(h))
    expect_no_header(second, "cookie")
    expect_header(second, "x-team", "red")

    data = read_session_json(c, "s.json")
    eq(data["headers"], {"x-team": "red"}, "final session headers")
    eq(data["cookies"], {}, "final session cookies")
    c.assert_entries(("s.json",))


def case_S06(c: CaseContext) -> None:
    prep_s01(c, False)
    session_path = c.tmpdir / "s.json"
    before = session_path.read_bytes()

    result, records = invoke(c, "--session s.json :$P/e")
    expect_error(result, 1, "session")
    no_records(records)
    eq(session_path.read_bytes(), before, "session file unchanged on origin mismatch")
    c.assert_entries(("s.json",))


def case_S07(c: CaseContext) -> None:
    session_path = c.tmpdir / "s.json"
    session_path.write_bytes(b"{")

    result, records = invoke(c, "--session s.json $U/e")
    expect_error(result, 1, "session")
    no_records(records)
    eq(session_path.read_bytes(), b"{", "invalid session file unchanged")
    c.assert_entries(("s.json",))


def case_S08(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(
        c,
        "--ca-file $CA --session t.json $T/set",
    )
    expect_ok(result, OK)
    first = single_record(records, "GET", "/set", host_tls(h))
    need(first.tls, "first S08 request was not HTTPS")

    result, records = invoke(
        c,
        "--ca-file $CA --session t.json $T/e",
    )
    expect_ok(result, OK)
    second = single_record(records, "GET", "/e", host_tls(h))
    need(second.tls, "second S08 request was not HTTPS")
    expect_header(second, "cookie", "sec=s; sid=abc")

    data = read_session_json(c, "t.json")
    expected = {
        "version": 1,
        "origin": h.T,
        "headers": {},
        "cookies": {
            "sid": {"value": "abc", "secure": False},
            "sec": {"value": "s", "secure": True},
        },
    }
    eq(data, expected, "HTTPS session file content")
    c.assert_entries(("t.json",))


def case_D01(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "-d -o out.dat $U/file.bin")
    expect_ok(result, b"")
    single_record(records, "GET", "/file.bin", host_http(h))
    c.assert_entries(("out.dat",))
    eq((c.tmpdir / "out.dat").read_bytes(), BIN_DATA, "download bytes")


def case_D02(c: CaseContext) -> None:
    h = c.h
    sub1 = c.tmpdir / "sub1"
    sub2 = c.tmpdir / "sub2"
    sub1.mkdir()
    sub2.mkdir()

    result, records = invoke(
        c,
        "--download $U/file.bin?x=1",
        cwd=sub1,
    )
    expect_ok(result, b"")
    single_record(records, "GET", "/file.bin?x=1", host_http(h))
    c.assert_entries(("file.bin",), directory=sub1)
    eq((sub1 / "file.bin").read_bytes(), BIN_DATA, "first D02 bytes")

    result, records = invoke(c, "-d $U/dir/", cwd=sub2)
    expect_ok(result, b"")
    single_record(records, "GET", "/dir/", host_http(h))
    c.assert_entries(("download.bin",), directory=sub2)
    eq((sub2 / "download.bin").read_bytes(), BIN_DATA, "second D02 bytes")

    c.assert_entries(("sub1", "sub2"))


def case_D03(c: CaseContext) -> None:
    keep = c.tmpdir / "keep"
    keep.write_bytes(b"old")

    result, records = invoke(c, "-d -o keep $U/file.bin")
    expect_error(result, 1, "io")
    no_records(records)
    eq(keep.read_bytes(), b"old", "existing target preserved")
    c.assert_entries(("keep",))


def case_D04(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(c, "-d -o x $U/404")
    expect_error(result, 4, "http 404")
    single_record(records, "GET", "/404", host_http(h))
    c.assert_entries(())

    result, records = invoke(c, "-d -o x $U/302")
    expect_error(result, 3, "http 302")
    single_record(records, "GET", "/302", host_http(h))
    c.assert_entries(())


def case_D05(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "-d -o x $U/cut")
    expect_error(result, 1, "transport")
    single_record(records, "GET", "/cut", host_http(h))
    c.assert_entries(())


def case_D06(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "-d -o empty $U/204")
    expect_ok(result, b"")
    single_record(records, "GET", "/204", host_http(h))
    c.assert_entries(("empty",))
    eq((c.tmpdir / "empty").read_bytes(), b"", "204 download is empty")


def case_E01(c: CaseContext) -> None:
    h = c.h
    for code in (404, 503, 302):
        result, records = invoke(c, f"$U/{code}")
        body = str(code).encode("ascii")
        expect_ok(result, body)
        single_record(records, "GET", f"/{code}", host_http(h))
    c.assert_entries(())


def case_E02(c: CaseContext) -> None:
    h = c.h
    cases = [(404, 4), (503, 5), (302, 3)]
    for code, expected_exit in cases:
        result, records = invoke(c, f"--check-status $U/{code}")
        body = str(code).encode("ascii")
        expect_error(
            result,
            expected_exit,
            f"http {code}",
            stdout=body,
        )
        single_record(records, "GET", f"/{code}", host_http(h))
    c.assert_entries(())


def case_E03(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(c, "--timeout 1 $U/slow")
    expect_error(result, 2, "timeout")
    single_record(records, "GET", "/slow", host_http(h))
    c.assert_entries(())


def case_E04(c: CaseContext) -> None:
    h = c.h

    result, records = invoke(c, "--ca-file $CA $T/j")
    expect_ok(result, J)
    req = single_record(records, "GET", "/j", host_tls(h))
    need(req.tls, "trusted HTTPS request was not TLS")

    result, records = invoke(c, "$T/j")
    expect_error(result, 1, "transport")
    no_records(records)
    c.assert_entries(())


def case_E05(c: CaseContext) -> None:
    h = c.h
    result, records = invoke(
        c,
        f"--ca-file $CA https://localhost:{h.https_port}/j",
    )
    expect_error(result, 1, "transport")
    no_records(records)
    c.assert_entries(())


def case_E06(c: CaseContext) -> None:
    with unlistened_port() as port:
        result, records = invoke(c, f"http://127.0.0.1:{port}/")
    expect_error(result, 1, "transport")
    no_records(records)
    c.assert_entries(())


def case_E07(c: CaseContext) -> None:
    commands = [
        "$U/e bad:=oops",
        "$U/e =x",
        "$U/e a:=",
        "$U/e x=@f",
        "$U/e Host:fake",
    ]
    for command in commands:
        result, records = invoke(c, command)
        expect_error(result, 1, "usage")
        no_records(records)
    c.assert_entries(())


def case_E08(c: CaseContext) -> None:
    commands = [
        ("--body -h $U/e", None),
        ("--session s -d $U/e", None),
        ("--raw x $U/e k=v", None),
        ("HEAD $U/e k=v", None),
        ("$U/e k=v", b"x"),
    ]
    for command, stdin_data in commands:
        result, records = invoke(c, command, stdin=stdin_data)
        expect_error(result, 1, "usage")
        no_records(records)
    c.assert_entries(())


def case_E09(c: CaseContext) -> None:
    commands = [
        "-A digest -a x:y $U/e",
        "-a basic $U/e",
        "--follow $U/e",
        "--proxy x $U/e",
        "--verify=no $U/e",
    ]
    for command in commands:
        result, records = invoke(c, command)
        expect_error(result, 1, "usage")
        no_records(records)
    c.assert_entries(())


def case_E10(c: CaseContext) -> None:
    commands = [
        "",
        "TRACE $U/e",
        "ftp://127.0.0.1/",
        ":65536/x",
        "/x",
        "--timeout 0 $U/e",
    ]
    for command in commands:
        result, records = invoke(c, command)
        expect_error(result, 1, "usage")
        no_records(records)
    c.assert_entries(())


def case_E11(c: CaseContext) -> None:
    help_result, help_records = invoke(c, "--help", stdin_open=True)
    expect_ok(help_result)
    no_records(help_records)
    need(len(help_result.stdout) > 0, "help output is empty")
    need(b"usage" in help_result.stdout.lower(), "help lacks English usage text")

    help_options = (
        b"--help",
        b"--version",
        b"-V",
        b"--json",
        b"-j",
        b"--raw",
        b"--ignore-stdin",
        b"--auth",
        b"-a",
        b"--auth-type",
        b"-A",
        b"--session",
        b"--headers",
        b"-h",
        b"--body",
        b"-b",
        b"--verbose",
        b"-v",
        b"--pretty",
        b"--offline",
        b"--check-status",
        b"--timeout",
        b"--ca-file",
        b"--download",
        b"-d",
        b"--output",
        b"-o",
    )
    for option in help_options:
        need(option in help_result.stdout, f"help omits option {option!r}")

    version_result, version_records = invoke(c, "--version", stdin_open=True)
    expect_ok(version_result, b"verb-dock 0.1.0\n")
    no_records(version_records)
    c.assert_entries(())


def case_E12(c: CaseContext) -> None:
    with unlistened_port() as port:
        result, records = invoke(
            c,
            f"--offline http://127.0.0.1:{port}/j",
        )
    expect_ok(result)
    no_records(records)
    need(
        result.stdout.startswith(b"GET /j HTTP/1.1\n"),
        "offline preview first line mismatch",
    )
    c.assert_entries(())


CASES: dict[str, Callable[[CaseContext], None]] = {
    "R01": case_R01,
    "R02": case_R02,
    "R03": case_R03,
    "R04": case_R04,
    "R05": case_R05,
    "R06": case_R06,
    "R07": case_R07,
    "R08": case_R08,
    "R09": case_R09,
    "R10": case_R10,
    "R11": case_R11,
    "R12": case_R12,
    "R13": case_R13,
    "R14": case_R14,
    "R15": case_R15,
    "O01": case_O01,
    "O02": case_O02,
    "O03": case_O03,
    "O04": case_O04,
    "O05": case_O05,
    "O06": case_O06,
    "O07": case_O07,
    "S01": case_S01,
    "S02": case_S02,
    "S03": case_S03,
    "S04": case_S04,
    "S05": case_S05,
    "S06": case_S06,
    "S07": case_S07,
    "S08": case_S08,
    "D01": case_D01,
    "D02": case_D02,
    "D03": case_D03,
    "D04": case_D04,
    "D05": case_D05,
    "D06": case_D06,
    "E01": case_E01,
    "E02": case_E02,
    "E03": case_E03,
    "E04": case_E04,
    "E05": case_E05,
    "E06": case_E06,
    "E07": case_E07,
    "E08": case_E08,
    "E09": case_E09,
    "E10": case_E10,
    "E11": case_E11,
    "E12": case_E12,
}

CASE_ORDER = [
    "R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08",
    "R09", "R10", "R11", "R12", "R13", "R14", "R15",
    "O01", "O02", "O03", "O04", "O05", "O06", "O07",
    "S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08",
    "D01", "D02", "D03", "D04", "D05", "D06",
    "E01", "E02", "E03", "E04", "E05", "E06", "E07", "E08",
    "E09", "E10", "E11", "E12",
]


def run_case(
    case_id: str,
    harness: Harness,
    function: Callable[[CaseContext], None],
) -> bool:
    harness.recorder.clear()
    context = CaseContext(case_id, harness)
    failure: str | None = None
    try:
        function(context)
    except CaseFailure as exc:
        failure = str(exc)
    except Exception as exc:
        failure = f"internal error {type(exc).__name__}: {exc}"
    finally:
        try:
            context.cleanup()
        except Exception as exc:
            if failure is None:
                failure = f"cleanup error {type(exc).__name__}: {exc}"

    code_text = (
        ",".join(str(code) for code in context.codes)
        if context.codes
        else "-"
    )
    if failure is None:
        print(f"{case_id} {code_text} PASS", flush=True)
        return True

    single_line = " ".join(failure.splitlines())
    print(f"{case_id} {code_text} FAIL: {single_line}", flush=True)
    return False


def resolve_binary(raw: str) -> Path:
    path = Path(raw)
    if os.name == "nt" and path.suffix.lower() != ".exe":
        exe_path = Path(str(path) + ".exe")
        if exe_path.exists():
            path = exe_path
    return path.resolve()


def stop_servers(
    servers: list[FixtureServer],
    threads: list[threading.Thread],
) -> None:
    for server in servers:
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
    for thread in threads:
        thread.join(timeout=1.0)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run verb-dock loopback acceptance cases."
    )
    parser.add_argument(
        "--bin",
        default="target/release/verb-dock",
        help="path to the verb-dock executable",
    )
    parser.add_argument(
        "--case",
        action="append",
        dest="case_ids",
        metavar="ID",
        help="run one case ID (may be repeated)",
    )
    args = parser.parse_args()

    binary = resolve_binary(args.bin)
    if not binary.is_file():
        print(f"verb-dock binary not found: {binary}", file=sys.stderr)
        return 1

    if args.case_ids:
        selected = [case_id.upper() for case_id in args.case_ids]
        unknown = [case_id for case_id in selected if case_id not in CASES]
        if unknown:
            print(
                "unknown case ID(s): " + ", ".join(unknown),
                file=sys.stderr,
            )
            return 2
    else:
        selected = list(CASE_ORDER)

    repo_tests = Path(__file__).resolve().parent
    fixtures = repo_tests / "fixtures"
    ca_path = (fixtures / "ca-cert.pem").resolve()
    cert_path = (fixtures / "server-cert.pem").resolve()
    key_path = (fixtures / "server-key.pem").resolve()

    for path in (ca_path, cert_path, key_path):
        if not path.is_file():
            print(f"fixture not found: {path}", file=sys.stderr)
            return 1

    recorder = Recorder()
    servers: list[FixtureServer] = []
    threads: list[threading.Thread] = []

    try:
        http_server = FixtureServer(
            ("127.0.0.1", 0),
            FixtureHandler,
            recorder,
            False,
        )
        servers.append(http_server)
        http_port = http_server.server_address[1]

        https_server = FixtureServer(
            ("127.0.0.1", 0),
            FixtureHandler,
            recorder,
            True,
        )
        servers.append(https_server)
        https_port = https_server.server_address[1]

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(
            certfile=str(cert_path),
            keyfile=str(key_path),
        )
        https_server.socket = context.wrap_socket(
            https_server.socket,
            server_side=True,
        )

        for server in servers:
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.05},
                daemon=True,
            )
            thread.start()
            threads.append(thread)
    except Exception as exc:
        for server in servers:
            try:
                server.server_close()
            except Exception:
                pass
        print(f"fixture startup failed: {exc}", file=sys.stderr)
        return 1

    harness = Harness(
        binary=binary,
        http_port=http_port,
        https_port=https_port,
        recorder=recorder,
        ca_path=ca_path,
    )

    all_ok = True
    try:
        for case_id in selected:
            if not run_case(case_id, harness, CASES[case_id]):
                all_ok = False
    finally:
        stop_servers(servers, threads)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
