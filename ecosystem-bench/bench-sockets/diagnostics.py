"""Build and invoke isolated syscall and instruction profiles."""

import gzip
import json
import subprocess
from pathlib import Path

import native
import run


def uri(case, port, name, path):
    scheme = "https" if case["tls"] else "http"
    return f"{scheme}://127.0.0.1:{port}{native.path_for(name, path)}"


def load_args(h2load, name, case, fixture, port, count):
    argv = [str(h2load), f'-c{case["connections"]}', f'-m{case["streams"]}',
            "-t1", f"-n{count}", "-N10s"]
    if case["protocol"] == "h1":
        argv.append("--h1")
    if case["tls"]:
        argv.append("--tls13-ciphers=TLS_AES_128_GCM_SHA256")
    if case["method"] == "POST":
        data = "upload-200" if case["request_bytes"] == 200 else "upload-500k"
        argv += ["-d", str(fixture["root"] / data)]
    argv.append(uri(case, port, name, case["path"]))
    return argv


def mixed_uris(name, case, port, fixture):
    long_url = uri(case, port, name, "/long")
    small_url = uri(case, port, name, "/small")
    path = fixture["root"] / f"profile-uris-{name}-{port}.txt"
    with path.open("w") as stream:
        stream.write((long_url + "\n") * 4)
        stream.write((small_url + "\n") * 300000)
    return path


def config(metric, name, family, binary, case, fixture, cpus, h2load, port):
    count = max(200, case["concurrency"], 2 * case["connections"] * case["streams"])
    value = {"metric": metric, "role": "server" if family == "server" else "client",
             "contender": name, "family": family, "port": port if family == "server" else None,
             "target_cpus": cpus["server"] if family == "server" else cpus["load"],
             "load_cpus": cpus["load"] if family == "server" else cpus["server"],
             "env": {"OPENSSL_CONF": str(fixture["openssl_conf"]), "SSL_CERT_FILE": str(fixture["ca"])},
             "expected_completed": count, "timeout_seconds": 240,
             "warmup_command": [], "load_command": []}
    if family == "server":
        value["command"] = native.server_command(name, binary, port, case, fixture)
        warm = {**case, "path": "/small", "method": "GET", "request_bytes": 0,
                "response_bytes": 400, "connections": 1, "streams": 1}
        value["warmup_command"] = load_args(h2load, name, warm, fixture, port, 200)
        if case["row"] == "8b":
            value["setup_command"] = ["/usr/bin/python3", str(Path(__file__).with_name("idle.py").resolve()),
                                      "--port", str(port), "--protocol", case["protocol"], "--count", "1000"]
            value["setup_ready_prefix"] = "READY "
        if case["row"] == "8c":
            log = fixture["root"] / f"profile-mixed-{name}-{metric}-{port}.tsv"
            uris = mixed_uris(name, case, port, fixture)
            value["load_command"] = [str(h2load), "-c1", "-m5", "-t1", "-D5s", "-N10s",
                                     "-i", str(uris), f"--log-file={log}"]
            value["expected_completed"] = None
            proof = fixture["root"] / f"profile-proof-{name}-{metric}-{port}.json"
            value["mixed"] = {"link_mbit": 100, "duration_seconds": 5, "preflight_path": str(proof)}
            value["preflight_command"] = ["/usr/bin/python3", str(Path(__file__).with_name("verify-mixed.py").resolve()),
                                          "--port", str(port)]
            if name == "nghttpd":
                value["preflight_command"] += ["--suffix", ".bin"]
        else:
            value["load_command"] = load_args(h2load, name, case, fixture, port, count)
    else:
        ca = str(fixture["ca"]) if case["tls"] else "-"
        value["command"] = [str(binary), uri(case, port, "nginx", case["path"]), case["protocol"], case["method"],
                            str(case["concurrency"]), str(case["workers"]), str(count), "0", ca]
    return value


def invoke(metric, name, family, binary, case, fixture, cpus, h2load, port, raw):
    output = (raw / f"profile-{metric}-{name}").resolve()
    config_path = (raw / f"profile-{metric}-{name}-config.json").resolve()
    script = Path(__file__).with_name("profile.py").resolve()
    if not script.is_file():
        return {"contender": name, "family": family, "status": "unavailable", "reason": "profiler unavailable"}
    value = config(metric, name, family, binary, case, fixture, cpus, h2load, port)
    config_path.write_text(json.dumps(value, indent=2) + "\n")
    try:
        result = subprocess.run(["/usr/bin/python3", str(script), "--config", str(config_path),
                                 "--out", str(output)], capture_output=True, text=True, timeout=300,
                                preexec_fn=run.affinity(cpus["allowed"]))
        (raw / f"profile-{metric}-{name}-launcher.json").write_text(json.dumps(
            {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}, indent=2) + "\n")
        result_file = output / "result.json"
        if not result_file.is_file():
            return {"contender": name, "family": family, "status": "failed", "reason": "profiler emitted no result"}
        parsed = json.loads(result_file.read_text())
        retained = []
        for name in parsed.get("raw", []):
            path = output / name
            if path.is_file() and (path.suffix == ".tsv" or path.stat().st_size > 1_000_000):
                compressed = path.with_name(path.name + ".gz")
                with path.open("rb") as source, gzip.open(compressed, "wb") as target:
                    while chunk := source.read(1024 * 1024):
                        target.write(chunk)
                path.unlink()
                name = compressed.name
            retained.append(name)
        parsed["raw"] = retained
        result_file.write_text(json.dumps(parsed, indent=2) + "\n")
        artifact_dir = raw / output.name
        parsed["raw"] = [str(artifact_dir / name) for name in retained]
        parsed["artifact_dir"] = str(artifact_dir)
        return parsed
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return {"contender": name, "family": family, "status": "failed", "reason": repr(exc)}
