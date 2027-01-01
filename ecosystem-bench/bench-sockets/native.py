"""Fixtures and command lines for native socket benchmark servers."""

from pathlib import Path
import os
import signal
import subprocess


def prepare(root):
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    www = root / "www"
    www.mkdir(exist_ok=True)
    for name, size in (("small", 400), ("small.bin", 400), ("response.bin", 400),
                       ("up", 400), ("up.bin", 400), ("down", 500000), ("down.bin", 500000)):
        (www / name).write_bytes(b"a" * size)
    for name in ("long", "long.bin"):
        with (www / name).open("wb") as output:
            output.truncate(268435456)
    (root / "mime.types").write_text("application/octet-stream bin\n")
    (root / "upload-500k").write_bytes(b"a" * 500000)
    (root / "upload-16m").write_bytes(b"a" * (16 * 1024 * 1024))
    (root / "upload-200").write_bytes(b"a" * 200)
    (root / "logs").mkdir(exist_ok=True)
    (root / "client-body").mkdir(exist_ok=True)
    cert = root / "cert.pem"
    key = root / "key.pem"
    ca = root / "ca.pem"
    ca_key = root / "ca-key.pem"
    csr = root / "server.csr"
    extensions = root / "server.ext"
    extensions.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    quiet = {"check": True, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key),
                    "-out", str(ca), "-days", "1", "-subj", "/CN=socket benchmark CA",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign"], **quiet)
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(csr), "-subj", "/CN=localhost"], **quiet)
    subprocess.run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
                    "-CAcreateserial", "-days", "1", "-extfile", str(extensions), "-out", str(cert)], **quiet)
    conf = root / "openssl.cnf"
    conf.write_text("""openssl_conf = init
[init]
ssl_conf = ssl_config
[ssl_config]
system_default = tls_defaults
[tls_defaults]
MinProtocol = TLSv1.3
MaxProtocol = TLSv1.3
Ciphersuites = TLS_AES_128_GCM_SHA256
""")
    return {"root": root, "www": www, "cert": cert, "key": key, "ca": ca, "openssl_conf": conf}


def nginx_fixture_id(case, mode="literal", body_mode="buffered"):
    if mode not in ("file", "literal") or body_mode not in ("file", "buffered"):
        raise ValueError("invalid nginx fixture mode")
    if case.get("protocol") != "h2" or case.get("tls"):
        return None
    method = case.get("method", "GET")
    path = case.get("path", "/small")
    if method == "GET" and path == "/small":
        return f"nginx-h2c-small-{mode}-v1"
    if method == "GET" and path == "/down":
        return f"nginx-h2c-down-{body_mode}-v1"
    if method == "POST" and path in ("/up", "/small"):
        response_mode = "literal" if body_mode == "buffered" else "file"
        return f"nginx-h2c-{path[1:]}-post-{response_mode}-v1"
    return None


def nginx_config(fixture, port, protocol, tls, output):
    root = str(fixture["root"])
    ssl = " ssl" if tls else ""
    http2 = "http2 on;" if protocol == "h2" else ""
    mode = fixture.get("nginx_small_mode", "literal")
    body_mode = fixture.get("nginx_body_mode", "buffered")
    identity = nginx_fixture_id({"protocol": protocol, "tls": tls}, mode, body_mode)
    small_get = ''
    if identity == "nginx-h2c-small-literal-v1":
        small_get = '            if ($request_method = GET) { return 200 "' + "a" * 400 + '"; }\n'
    body_locations = ""
    if protocol == "h2" and not tls and body_mode == "buffered":
        body_locations = ('        location = /down { sendfile off; }\n'
                          '        location = /response.bin { internal; return 200 "' + "a" * 400 + '"; }\n')
    tls_options = ""
    if tls:
        tls_options = f"""
        ssl_certificate {fixture['cert']};
        ssl_certificate_key {fixture['key']};
        ssl_protocols TLSv1.3;
        ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256;
        ssl_session_cache off;
        ssl_session_tickets off;
        """
    config = f"""daemon off;
worker_processes 2;
pid {root}/nginx.pid;
error_log {root}/nginx-error.log warn;
events {{ worker_connections 4096; }}
http {{
    access_log off;
    default_type application/octet-stream;
    sendfile on;
    keepalive_timeout 120s;
    keepalive_requests 10000000;
    client_max_body_size 20m;
    client_body_buffer_size 20m;
    recursive_error_pages on;
    client_body_temp_path {root}/client-body;
    server {{
        listen 127.0.0.1:{port}{ssl};
        {http2}
        {tls_options}
        root {fixture['www']};
        location = /_sink {{ internal; return 204; }}
{body_locations}        location = /up {{
            mirror /_sink;
            mirror_request_body on;
            error_page 405 =200 /response.bin;
        }}
        location = /up16m {{
            mirror /_sink;
            mirror_request_body on;
            error_page 405 =200 /response.bin;
        }}
        location = /small {{
            error_page 418 = @small_post;
            if ($request_method = POST) {{ return 418; }}
{small_get}        }}
        location @small_post {{
            mirror /_sink;
            mirror_request_body on;
            error_page 405 =200 /response.bin;
        }}
    }}
}}
"""
    output.write_text(config)
    return output


def server_command(name, binary, port, case, fixture):
    protocol = case["protocol"]
    tls = case["tls"]
    if name == "nginx":
        config = nginx_config(fixture, port, protocol, tls, fixture["root"] / "nginx.conf")
        return [str(binary), "-e", "stderr", "-c", str(config), "-p", str(fixture["root"]) + "/"]
    if name == "nghttpd":
        command = [str(binary), "-a127.0.0.1", "-n2", "-m1000", "-d", str(fixture["www"]),
                   "--mime-types-file", str(fixture["root"] / "mime.types")]
        if not tls:
            command.append("--no-tls")
        command.append(str(port))
        if tls:
            command.extend([str(fixture["key"]), str(fixture["cert"])])
        return command
    cert = str(fixture["cert"]) if tls else "-"
    key = str(fixture["key"]) if tls else "-"
    return [str(binary), str(port), protocol, cert, key]


def path_for(name, path):
    return path + ".bin" if name == "nghttpd" else path


def environment(fixture):
    env = os.environ.copy()
    env["OPENSSL_CONF"] = str(fixture["openssl_conf"])
    return env


def stop_server(proc):
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
