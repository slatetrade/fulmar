"""Build and invoke isolated syscall and instruction profiles."""

import gzip
import json
import subprocess
from pathlib import Path

import cases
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
    elif case["tls"]:
        argv.append("--alpn-list=h2")
    else:
        argv.append("--no-tls-proto=h2c")
    if case["tls"]:
        argv.append("--tls13-ciphers=TLS_AES_128_GCM_SHA256")
    if case["method"] == "POST":
        data = ("upload-200" if case["request_bytes"] == 200 else
                "upload-16m" if case["request_bytes"] == 16 * 1024 * 1024 else "upload-500k")
        argv += ["-d", str(fixture["root"] / data)]
    argv.append(uri(case, port, name, case["path"]))
    return argv


def mixed_uris(name, case, port, fixture):
    long_url = uri(case, port, name, "/long")
    small_url = uri(case, port, name, "/small")
    path = fixture["root"] / f"profile-uris-{name}-{port}.txt"
    with path.open("w") as stream:
        stream.write((long_url + "\n") * cases.MIXED_LONG_STREAMS)
        stream.write((small_url + "\n") * cases.MIXED_SMALL_URIS)
    return path


def config(metric, name, family, binary, case, fixture, cpus, h2load, port, tc_stats=None):
    count = (4 if case["request_bytes"] >= 16 * 1024 * 1024 else
             max(200, case["concurrency"], 2 * case["connections"] * case["streams"]))
    value = {"metric": metric, "role": "server" if family == "server" else "client",
             "contender": name, "family": family, "port": port if family == "server" else None,
             "target_cpus": cpus["server"] if family == "server" else cpus["load"],
             "load_cpus": cpus["load"] if family == "server" else cpus["server"],
             "env": {"OPENSSL_CONF": str(fixture["openssl_conf"]), "SSL_CERT_FILE": str(fixture["ca"])},
             "expected_protocol": ("http/1.1" if case["protocol"] == "h1" else
                                   ("h2" if case["tls"] else "h2c")),
             "expected_completed": count,
             "timeout_seconds": 120 if case["row"] == "8b" else 90 if case["row"] in ("8c", "8d") else 60,
             "warmup_command": [], "load_command": []}
    if family == "server":
        value["command"] = native.server_command(name, binary, port, case, fixture)
        warm = {**case, "path": "/small", "method": "GET", "request_bytes": 0,
                "response_bytes": 400, "connections": 1, "streams": 1}
        value["warmup_command"] = load_args(h2load, name, warm, fixture, port, 200)
        if case["row"] == "8c":
            value["warmup_command"][1:1] = ["-w16", "-W20"]
        if case["row"] == "8b":
            value["setup_command"] = ["/usr/bin/python3", str(Path(__file__).with_name("idle.py").resolve()),
                                      "--port", str(port), "--protocol", case["protocol"], "--count", "1000"]
            value["setup_ready_prefix"] = "READY "
        if case["row"] == "8c":
            interval = cases.mixed_duration(case)
            log = fixture["root"] / f"profile-mixed-{name}-{metric}-{port}.tsv"
            uris = mixed_uris(name, case, port, fixture)
            if tc_stats is None:
                raise ValueError("mixed profiling requires a traffic-control output path")
            value["load_command"] = ["/usr/bin/python3", str(Path(__file__).with_name("tc-load.py").resolve()),
                                     "--stats", str(tc_stats), "--port", str(port), "--", str(h2load),
                                     "-c1", "-m5", "-t1", f"-D{interval}s", "-N10s", "-w16", "-W20", "--no-tls-proto=h2c",
                                     "-i", str(uris), f"--log-file={log}"]
            value["expected_completed"] = None
            proof = fixture["root"] / f"profile-proof-{name}-{metric}-{port}.json"
            value["mixed"] = {"link_mbit": 100, "duration_seconds": interval, "preflight_path": str(proof)}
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


def retain_artifacts(output, parsed):
    retained = []
    renamed = {}
    for name in parsed.get("raw", []):
        if name in renamed:
            retained.append(renamed[name])
            continue
        path = output / name
        kept = name
        if path.is_file() and (path.suffix == ".tsv" or path.stat().st_size > 1_000_000):
            compressed = path.with_name(path.name + ".gz")
            with path.open("rb") as source, gzip.open(compressed, "wb") as target:
                while chunk := source.read(1024 * 1024):
                    target.write(chunk)
            path.unlink()
            kept = compressed.name
        renamed[name] = kept
        retained.append(kept)
    for source in parsed.get("callgrind_sources", []):
        if isinstance(source, dict) and source.get("path") in renamed:
            source["path"] = renamed[source["path"]]
    parsed["raw"] = retained
    return retained


def invoke(metric, name, family, binary, case, fixture, cpus, h2load, port, raw):
    output = (raw / f"profile-{metric}-{name}").resolve()
    config_path = (raw / f"profile-{metric}-{name}-config.json").resolve()
    script = Path(__file__).with_name("profile.py").resolve()
    if not script.is_file():
        return {"contender": name, "family": family, "status": "unavailable", "reason": "profiler unavailable"}
    tc_stats = output / "tc-load.json" if case["row"] == "8c" and family == "server" else None
    value = config(metric, name, family, binary, case, fixture, cpus, h2load, port, tc_stats)
    config_path.write_text(json.dumps(value, indent=2) + "\n")
    try:
        proc = subprocess.Popen(["/usr/bin/python3", str(script), "--config", str(config_path),
                                 "--out", str(output)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, preexec_fn=run.affinity(cpus["allowed"]))
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=value["timeout_seconds"] + 20)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.terminate()
            try:
                stdout, stderr = proc.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()
        (raw / f"profile-{metric}-{name}-launcher.json").write_text(json.dumps(
            {"returncode": proc.returncode, "timed_out": timed_out, "stdout": stdout, "stderr": stderr}, indent=2) + "\n")
        result_file = output / "result.json"
        if not result_file.is_file():
            return {"contender": name, "family": family, "status": "failed", "reason": "profiler emitted no result"}
        parsed = json.loads(result_file.read_text())
        if tc_stats is not None and tc_stats.is_file():
            parsed["traffic_control"] = json.loads(tc_stats.read_text())
            parsed.setdefault("raw", []).append(tc_stats.name)
        if timed_out:
            parsed.update(status="failed", reason="profiler exceeded its time limit")
        retained = retain_artifacts(output, parsed)
        result_file.write_text(json.dumps(parsed, indent=2) + "\n")
        artifact_dir = raw / output.name
        parsed["raw"] = [str(artifact_dir / name) for name in retained]
        parsed["artifact_dir"] = str(artifact_dir)
        return parsed
    except (OSError, ValueError) as exc:
        return {"contender": name, "family": family, "status": "failed", "reason": repr(exc)}
