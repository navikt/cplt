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
from tempfile import TemporaryDirectory


HOST = "api.github.com"
TOKEN = "gho_SyntheticChainedTlsFixture1234567890"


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


def serve_origin(listener, context):
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(15)
        with connection.makefile("rb", buffering=0) as request:
            if request.readline() != f"CONNECT {HOST}:443 HTTP/1.1\r\n".encode():
                raise RuntimeError("local upstream did not receive the expected CONNECT")
            parse_headers(request)
        connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        with context.wrap_socket(connection, server_side=True) as tls:
            with tls.makefile("rb") as request:
                line = request.readline()
                auth = parse_headers(request).get_all("Authorization")
            if line != b"GET /user HTTP/1.1\r\n" or auth != [f"Bearer {TOKEN}"]:
                raise RuntimeError("local origin did not receive the restored synthetic token")
            tls.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return tls.version()


def smoke(binaries, root):
    home = root / "home"
    home.mkdir()
    project = root / "project"
    project.mkdir()
    certs = root / "certs"
    certs.mkdir()
    context = make_origin_context(certs)
    config = root / "cplt.toml"
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "NO_COLOR": "1",
        "CPLT_CONFIG": str(config),
        "SSL_CERT_FILE": str(certs / "ca.pem"),
        "GH_TOKEN": TOKEN,
    }
    for name in ("CONFIG_HOME", "CACHE_HOME", "DATA_HOME", "STATE_HOME", "RUNTIME_DIR",
                 "CONFIG_DIRS", "DATA_DIRS"):
        path = home / name.lower()
        path.mkdir(mode=0o700)
        env[f"XDG_{name}"] = str(path)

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
        for binary in binaries:
            subprocess.run([binary, "--version"], cwd=project, env=env, check=True, timeout=15)
            origin = executor.submit(serve_origin, listener, context)
            child = subprocess.run([binary, "exec", "--", "/bin/sh", "-eu", "-c", f'''
printf '%s\\n' "$GH_TOKEN"
exec /usr/bin/curl -q --fail --silent --show-error --max-time 15 --http1.1 \\
    --proxy "$HTTPS_PROXY" --noproxy '' --cacert "$SSL_CERT_FILE" \\
    --header "Authorization: Bearer $GH_TOKEN" --output /dev/null \\
    --write-out '%{{http_code}}\\n' https://{HOST}/user
'''], cwd=project, env=env, stdout=subprocess.PIPE, text=True, check=True, timeout=45)
            version = origin.result()
            lines = child.stdout.splitlines()
            if (len(lines) != 2 or lines[1] != "204" or lines[0] == TOKEN
                    or not re.fullmatch(r"gho_[A-Za-z0-9]+", lines[0])
                    or len(lines[0]) != len(TOKEN)):
                raise RuntimeError("child did not receive only a placeholder and HTTP 204")
            print(f"Child saw only a placeholder; local origin got the synthetic token ({version}, HTTP 204).",
                  flush=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: smoke-release-tls.py CPLT [BASELINE_CPLT]")
    with TemporaryDirectory(prefix="cplt-artifact-") as scratch:
        smoke([Path(arg).resolve(strict=True) for arg in sys.argv[1:]], Path(scratch).resolve())
