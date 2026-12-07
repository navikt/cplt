#!/usr/bin/env python3
"""Run the chained CONNECT TLS fixture against one or more release binaries."""

from concurrent.futures import ThreadPoolExecutor
from http.client import parse_headers
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile, gettempdir
import time


HOST = "cplt-smoke.githubcopilot.com"
TOKEN = "gho_SyntheticChainedTlsFixture1234567890"
# Large enough for the baseline ClientHello, small enough to drop the hybrid one.
MAX_CLIENT_HELLO = 1024


def make_origin_context(directory):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)

    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=cplt smoke origin CA",
            "-keyout", "ca.key", "-out", "ca.pem")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", f"/CN={HOST}", "-keyout", "origin.key", "-out", "origin.csr")
    (directory / "origin.ext").write_text(f"subjectAltName=DNS:{HOST}\n")
    openssl("x509", "-req", "-in", "origin.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "origin.ext", "-out", "origin.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / "origin.pem", directory / "origin.key")
    return context


def serve_origin(listener, context, limit_hello):
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(15)
        with connection.makefile("rb", buffering=0) as request:
            if request.readline() != f"CONNECT {HOST}:443 HTTP/1.1\r\n".encode():
                raise RuntimeError("local upstream did not receive the expected CONNECT")
            parse_headers(request)
        connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if limit_hello:
            deadline = time.monotonic() + 5
            while len(header := connection.recv(5, socket.MSG_PEEK)) < 5:
                if not header or time.monotonic() >= deadline:
                    raise RuntimeError("local upstream did not receive a TLS record header")
                time.sleep(0.01)
            if header[0] != 22:
                raise RuntimeError("expected a TLS handshake record after CONNECT")
            size = int.from_bytes(header[3:], "big")
            if size > MAX_CLIENT_HELLO:
                print(f"Local upstream dropped an oversized ClientHello ({size} bytes).", flush=True)
                return None
        with context.wrap_socket(connection, server_side=True) as tls:
            with tls.makefile("rb") as request:
                line = request.readline()
                auth = parse_headers(request).get_all("Authorization")
            if line != b"GET /user HTTP/1.1\r\n" or auth != [f"Bearer {TOKEN}"]:
                raise RuntimeError("local origin did not receive the restored synthetic token")
            tls.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return tls.version()


def smoke(binaries, root, certs):
    home = root / "home"
    home.mkdir()
    project = root / "project"
    project.mkdir()
    context = make_origin_context(certs)
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "NO_COLOR": "1",
        "SSL_CERT_FILE": str(certs / "ca.pem"),
        "GH_TOKEN": TOKEN,
    }
    for name, relative in {
        "CONFIG_HOME": ".config",
        "CACHE_HOME": ".cache",
        "DATA_HOME": ".local/share",
        "STATE_HOME": ".local/state",
        "RUNTIME_DIR": "run",
        "CONFIG_DIRS": "config-dirs",
        "DATA_DIRS": "data-dirs",
    }.items():
        path = home / relative
        path.mkdir(mode=0o700, parents=True)
        env[f"XDG_{name}"] = str(path)
    config = Path(env["XDG_CONFIG_HOME"]) / "cplt" / "config.toml"
    config.parent.mkdir()
    env["CPLT_CONFIG"] = str(config)
    if sys.platform == "darwin":
        # A cold xcrun lookup can run xcodebuild under Rosetta. Populate its
        # cache natively first, in the same temp directory cplt hands xcrun.
        env["TMPDIR"] = gettempdir()
        subprocess.run(["/usr/bin/xcrun", "--find", "git"], cwd=project, env=env,
                       stdin=subprocess.DEVNULL, check=True, timeout=30)

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as executor:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(30)
        config.write_text(f'''\
[sandbox]
pass_env = ["GH_TOKEN"]

[proxy]
enabled = true
forced = true
inject_github_token = true
allow_private_domains = ["{HOST}"]
upstream = "http://127.0.0.1:{listener.getsockname()[1]}"
''')
        # Run the candidate with and without the simulated middlebox. Then
        # replace it with the baseline under the same config and restriction.
        cases = [(binaries[0], False, False)]
        if len(binaries) == 2:
            cases.extend([(binaries[0], True, True), (binaries[1], True, False)])
        for binary in dict.fromkeys(binaries):
            subprocess.run([binary, "--version"], cwd=project, env=env, check=True, timeout=15)
        for binary, limit_hello, expect_drop in cases:
            # The fixture supplies its own project and has no interactive input.
            command = [binary, "--project-dir", project, "exec", "--", "/bin/sh", "-eu", "-c", f'''
printf '%s\\n' "$GH_TOKEN"
exec /usr/bin/curl -q --fail --silent --show-error --max-time 15 --http1.1 \\
    --proxy "$HTTPS_PROXY" --noproxy '' --cacert "$SSL_CERT_FILE" \\
    --header "Authorization: Bearer $GH_TOKEN" --output /dev/null \\
    --write-out '%{{http_code}}\\n' https://{HOST}/user
''']
            with TemporaryFile(mode="w+t") as output, subprocess.Popen(
                command, cwd=project, env=env, stdin=subprocess.DEVNULL, stdout=output
            ) as child:
                origin = executor.submit(serve_origin, listener, context, limit_hello)
                try:
                    status = child.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    try:
                        if sys.platform == "darwin":
                            subprocess.run(["/usr/bin/sample", str(child.pid), "1", "10", "-file", "/dev/stdout"],
                                           check=False, timeout=10)
                    finally:
                        child.kill()
                    raise
                output.seek(0)
                lines = output.read().splitlines()
            if not expect_drop and status != 0:
                raise subprocess.CalledProcessError(status, command)
            version = origin.result()
            if (len(lines) != 2 or lines[0] == TOKEN
                    or not re.fullmatch(r"gho_[A-Za-z0-9]+", lines[0])
                    or len(lines[0]) != len(TOKEN)):
                raise RuntimeError("child did not receive only a placeholder")
            if expect_drop:
                if version or status == 0 or lines[1] != "000":
                    raise RuntimeError("oversized ClientHello did not fail closed")
                print("Child saw only a placeholder and the HTTPS request failed closed.", flush=True)
            else:
                if not version or lines[1] != "204":
                    raise RuntimeError("local HTTPS request did not succeed")
                print(f"Child saw only a placeholder; local origin got the synthetic token ({version}, HTTP 204).",
                      flush=True)


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit("usage: smoke-release-tls.py FIXTURE_PARENT CPLT [BASELINE_CPLT]")
    addresses = {entry[4][0] for entry in socket.getaddrinfo(HOST, 443)}
    if addresses != {"127.0.0.1"}:
        sys.exit(f"{HOST} must resolve only to the fixture's IPv4 loopback address")
    parent = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory(prefix="cplt-artifact-", dir=parent) as scratch:
        root = Path(scratch)
        certs = root / "certs"
        certs.mkdir(mode=0o700)
        smoke([Path(arg).resolve(strict=True) for arg in sys.argv[2:]], root, certs)
