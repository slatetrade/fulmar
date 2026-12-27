"""Small checks for suite 8 selection, diagnostics and artifact validation."""

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import re
from pathlib import Path
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

import cases
import diagnostics
import full
import native
import nginx_ab
import profile as socket_profile
import provenance
import report
import run
import traffic


class Harness(unittest.TestCase):
    def test_matrix_and_worker_series(self):
        entries = cases.cases()
        self.assertEqual(len(entries), 65)
        self.assertEqual(len(cases.plan("suite8")["include"]), 126)
        self.assertLess(len(cases.plan("suite8")["include"]), 256)
        self.assertEqual(len(cases.select(entries, "8a-h2-tls-c32-m100")), 1)
        for protocol in ("h1", "h2"):
            for tls in (False, True):
                series = [entry for entry in entries if entry["row"] == "8f"
                          and entry["protocol"] == protocol and entry["tls"] == tls]
                self.assertEqual({entry["workers"] for entry in series}, set(range(1, 9)))
                self.assertEqual(len({cases.group(entry) for entry in series}), 1)

    def test_each_client_family_rotates(self):
        entries = [(name, "async", None) for name in ("fulmar", "hyper", "reqwest", "curl")]
        entries += [(name, "blocking", None) for name in ("fulmar-blocking", "ureq", "curl-blocking")]
        sequences = [full.rotated_order(entries, number) for number in range(1, 6)]
        for family in ("async", "blocking"):
            orders = [tuple(item[0] for item in order if item[1] == family) for order in sequences]
            self.assertGreater(len(set(orders)), 1)
        self.assertNotEqual(sequences[0][0][1], sequences[1][0][1])

    def test_profile_boundary_and_cpu_resolution(self):
        self.assertFalse(full.needs_profile(95, 100))
        self.assertTrue(full.needs_profile(95.001, 100))
        self.assertTrue(full.needs_profile(100, 100))
        self.assertTrue(full.needs_profile(105, 100))
        before = {"1": {"user_ticks": 10, "sys_ticks": 5, "start_ticks": 1}}
        after = {"1": {"user_ticks": 12, "sys_ticks": 6, "start_ticks": 1}}
        self.assertEqual(full.cpu_delta(before, after),
                         (2_000_000_000 // full.TICK, 1_000_000_000 // full.TICK))
        with self.assertRaises(RuntimeError):
            full.cpu_delta(before, {**after, "2": after["1"]})
        self.assertFalse(full.valid_sample({"errors": 1, "elapsed_ns": 1_000_000_000,
                                            "user_ns": 1_000_000_000, "sys_ns": 0})[0])

    def test_h2load_protocol_is_checked(self):
        for case, protocol in [({"protocol": "h1", "tls": False}, "http/1.1"),
                               ({"protocol": "h2", "tls": False}, "h2c"),
                               ({"protocol": "h2", "tls": True}, "h2")]:
            self.assertEqual(full.verify_protocol(f"Application protocol: {protocol}\n", case), protocol)
            with self.assertRaises(ValueError):
                full.verify_protocol("Application protocol: wrong\n", case)

    def test_nghttpd_post_and_unsupported_protocols(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nghttpd").touch()
            h2 = next(c for c in cases.cases() if c["id"] == "8d-h2-plain-post")
            _, active, omissions = full.contenders_for(h2, root)
            self.assertIn("nghttpd", [entry[0] for entry in active])
            self.assertNotIn("nghttpd", [entry["contender"] for entry in omissions])
            h1 = next(c for c in cases.cases() if c["id"] == "8d-h1-plain-post")
            _, active, omissions = full.contenders_for(h1, root)
            self.assertNotIn("nghttpd", [entry[0] for entry in active])
            self.assertIn("nghttpd", [entry["contender"] for entry in omissions])

    def test_profiler_configs(self):
        root = Path("/tmp/fixture")
        fixture = {key: root / key for key in ("root", "www", "cert", "key", "ca", "openssl_conf")}
        fixture["root"] = root
        cpus = {"allowed": [0, 1], "server": [0], "load": [1]}
        by_id = {entry["id"]: entry for entry in cases.cases()}
        h2 = by_id["8a-h2-tls-c32-m100"]
        config = diagnostics.config("strace", "fulmar", "server", root / "server", h2, fixture,
                                    cpus, root / "h2load", 12345)
        self.assertGreaterEqual(config["expected_completed"], 2 * 32 * 100)
        self.assertEqual(config["target_cpus"], [0])
        self.assertEqual(config["load_cpus"], [1])
        idle = by_id["8b-h2-plain"]
        config = diagnostics.config("strace", "fulmar", "server", root / "server", idle, fixture,
                                    cpus, root / "h2load", 12345)
        self.assertEqual(config["setup_command"][-2:], ["--count", "1000"])

    def test_mixed_windows_and_egress_counters(self):
        root = Path("/tmp/fixture")
        fixture = {key: root / key for key in ("www", "cert", "key", "ca", "openssl_conf")}
        fixture["root"] = root
        cpus = {"allowed": [0, 1], "server": [0], "load": [1]}
        case = next(c for c in cases.cases() if c["id"] == "8c-h2-plain")
        with patch.object(diagnostics, "mixed_uris", return_value=root / "uris"):
            cfg = diagnostics.config("strace", "fulmar", "server", root / "server", case,
                                     fixture, cpus, root / "h2load", 12345, root / "stats.json")
        self.assertIn("-w16", cfg["load_command"])
        self.assertIn("-W20", cfg["load_command"])
        self.assertIn("-w16", cfg["warmup_command"])
        self.assertIn("-W20", cfg["warmup_command"])
        socket_profile.validate_config(cfg)
        qdisc = """qdisc prio 1: root refcnt 2 bands 2
qdisc tbf 20: parent 1:2 rate 100Mbit burst 256Kb
 Sent 1234 bytes 12 pkt (dropped 2, overlimits 3 requeues 4)
 backlog 5Kb 6p requeues 7
"""
        counters = traffic.tbf_counters(qdisc)
        self.assertEqual((counters["sent_bytes"], counters["dropped"], counters["backlog_packets"],
                          counters["requeues"], counters["backlog_requeues"]), (1234, 2, 6, 4, 7))
        port_filter = "filter protocol ip pref 10 u32 flowid 1:2 match 30390000/ffff0000 at nexthdr+0"
        with patch.object(traffic, "command", side_effect=[qdisc, "classes", port_filter]):
            self.assertEqual(traffic.snapshot(12345)["tbf"], counters)
        with patch.object(traffic, "command", side_effect=[qdisc, "classes", port_filter.replace("flowid", "classid")]):
            self.assertEqual(traffic.snapshot(12345)["tbf"], counters)
        older = qdisc.replace("12 pkt", "12 pkts").replace("overlimits 3 requeues 4", "overlimits 3")
        self.assertEqual(traffic.tbf_counters(older)["requeues"], 7)
        with patch.object(traffic, "command", side_effect=[qdisc, "classes", port_filter]):
            with self.assertRaises(ValueError):
                traffic.snapshot(12346)

    def test_shaper_filters_only_server_source_port(self):
        calls = []
        def fake(argv):
            calls.append(argv)
            if argv[:4] == ["tc", "qdisc", "show", "dev"]:
                return "qdisc noqueue 0: root refcnt 2\n"
            if argv[:4] == ["tc", "-s", "qdisc", "show"]:
                return "qdisc prio 1: root bands 2\nqdisc tbf 20: parent 1:2 rate 100Mbit\n"
            return ""
        with tempfile.TemporaryDirectory() as tmp, patch.object(traffic, "command", side_effect=fake):
            with self.assertRaisesRegex(RuntimeError, "test stop"):
                with traffic.Shaper(Path(tmp) / "setup.json") as shaper:
                    with shaper.port(12345) as evidence:
                        self.assertEqual(evidence["direction"], "server-to-client")
                        self.assertEqual(evidence["burst_bytes"], 262144)
                        self.assertEqual(evidence["limit_bytes"], 1048576)
                        raise RuntimeError("test stop")
        root = next(call for call in calls if "priomap" in call)
        self.assertEqual(root[root.index("priomap") + 1:], ["0"] * 16)
        filt = next(call for call in calls if "sport" in call)
        self.assertEqual(filt[filt.index("sport") + 1:filt.index("sport") + 3], ["12345", "0xffff"])
        self.assertTrue(any(call[:7] == ["sudo", "-n", "tc", "qdisc", "del", "dev", "lo"] for call in calls))
        self.assertTrue(any(call[:7] == ["sudo", "-n", "tc", "filter", "del", "dev", "lo"] for call in calls))

    def test_mixed_wrapper_records_counters_and_drops(self):
        spec = importlib.util.spec_from_file_location("tc_load", Path(__file__).with_name("tc-load.py"))
        tc_load = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tc_load)
        before = {"tbf": {"sent_bytes": 10, "dropped": 0}}
        after = {"tbf": {"sent_bytes": 2010, "dropped": 0}}
        output = "traffic: 2KB (2048) total, 100B (100) headers (space savings 0%), 1KB (1000) data\n"
        result = SimpleNamespace(returncode=0, stdout=output, stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            stats = Path(tmp) / "tc.json"
            argv = ["tc-load.py", "--stats", str(stats), "--port", "12345", "--", "h2load", "-w16", "-W20"]
            with patch("sys.argv", argv), patch.object(traffic, "snapshot", side_effect=[before, after]), \
                 patch.object(tc_load.subprocess, "run", return_value=result), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tc_load.main(), 0)
            record = json.loads(stats.read_text())
            self.assertEqual((record["data_bytes"], record["shaped_bytes"], record["drops_delta"]), (1000, 2000, 0))
            after["tbf"]["dropped"] = 1
            with patch("sys.argv", argv), patch.object(traffic, "snapshot", side_effect=[before, after]), \
                 patch.object(tc_load.subprocess, "run", return_value=result), contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(tc_load.main(), 1)
            self.assertEqual(json.loads(stats.read_text())["drops_delta"], 1)

    def test_h2c_nginx_literal_is_only_after_post_route(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = {key: root / key for key in ("www", "cert", "key", "ca", "openssl_conf")}
            fixture["root"] = root
            original = native.nginx_config({**fixture, "nginx_small_mode": "file"}, 12345, "h2", False,
                                           root / "old.conf").read_text()
            revised = native.nginx_config(fixture, 12345, "h2", False, root / "new.conf").read_text()
            directive = '            if ($request_method = GET) { return 200 "' + "a" * 400 + '"; }\n'
            self.assertEqual(revised.replace(directive, ""), original)
            small = revised.split("location = /small {", 1)[1].split("location @small_post", 1)[0]
            self.assertLess(small.index("$request_method = POST"), small.index("$request_method = GET"))
            match = re.search(r'return 200 "(a+)";', small)
            self.assertIsNotNone(match)
            self.assertEqual(match.group(1), "a" * 400)
            for protocol, tls in (("h1", False), ("h1", True), ("h2", True)):
                other = native.nginx_config(fixture, 12345, protocol, tls, root / "other.conf").read_text()
                self.assertNotIn(directive, other)

    def test_literal_validation_checks_status_headers_and_body(self):
        case = next(c for c in cases.cases() if c["id"] == "8a-h2-plain-c1-m1")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = {"root": root, "openssl_conf": root / "openssl.cnf"}
            data = {"version_status": "2 200", "content_type": "application/octet-stream",
                    "content_length": "400", "body": b"a" * 400}
            def fake_command(argv, **kwargs):
                out = kwargs["out"]
                out.with_suffix(".body").write_bytes(data["body"])
                out.with_suffix(".headers").write_text("HTTP/2 200\ncontent-type: " + data["content_type"]
                    + "\ncontent-length: " + data["content_length"] + "\nserver: nginx\n\n")
                return SimpleNamespace(stdout=data["version_status"])
            with patch.object(full, "command", side_effect=fake_command):
                proof = full.validate("nginx", case, 12345, fixture, root / "proof.json", [1], keep_body=True)
                self.assertEqual(proof["nginx_fixture_id"], "nginx-h2c-small-literal-v1")
                self.assertEqual(proof["additional_fields"], [["server", "nginx"]])
                self.assertEqual(Path(proof["body_file"]).read_bytes(), b"a" * 400)
                for field, bad in (("version_status", "1.1 200"), ("content_type", "text/plain"),
                                   ("content_length", "399"), ("body", b"a" * 399 + b"b")):
                    original = data[field]
                    data[field] = bad
                    with self.assertRaises(ValueError):
                        full.validate("nginx", case, 12345, fixture, root / "proof.json", [1], keep_body=True)
                    data[field] = original

    def test_mixed_preflight_windows_and_header_evidence(self):
        event_module = ModuleType("h2.events")
        class ResponseReceived:
            def __init__(self, sid, length):
                self.stream_id = sid
                self.headers = [(":status", "200"), ("content-type", "application/octet-stream"),
                                ("content-length", str(length)), ("server", "nginx")]
        class DataReceived:
            def __init__(self, sid, data):
                self.stream_id, self.data, self.flow_controlled_length = sid, data, len(data)
        class StreamEnded:
            def __init__(self, sid): self.stream_id = sid
        event_module.ResponseReceived = ResponseReceived
        event_module.DataReceived = DataReceived
        event_module.StreamEnded = StreamEnded
        observed = {"window": [], "ack": [], "headers": []}
        class Connection:
            def __init__(self, config): pass
            def initiate_connection(self): pass
            def increment_flow_control_window(self, n): observed["window"].append(n)
            def send_headers(self, sid, headers, end_stream): observed["headers"].append(sid)
            def data_to_send(self): return b"out"
            def acknowledge_received_data(self, n, sid): observed["ack"].append((sid, n))
            def receive_data(self, data):
                events = [ResponseReceived(sid, 268435456) for sid in (1, 3, 5, 7)]
                events += [ResponseReceived(9, 400)]
                events += [DataReceived(sid, b"\0") for sid in (1, 3, 5, 7)]
                return events + [DataReceived(9, b"a" * 400), StreamEnded(9)]
        class Socket:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def sendall(self, data): pass
            def recv(self, n): return b"in"
        h2 = ModuleType("h2")
        h2.__path__ = []
        h2.config = ModuleType("h2.config")
        h2.config.H2Configuration = lambda **kwargs: object()
        h2.connection = ModuleType("h2.connection")
        h2.connection.H2Connection = Connection
        h2.events = event_module
        modules = {"h2": h2, "h2.config": h2.config, "h2.connection": h2.connection, "h2.events": h2.events}
        with patch.dict("sys.modules", modules):
            spec = importlib.util.spec_from_file_location("mixed_probe", Path(__file__).with_name("verify-mixed.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            printed = io.StringIO()
            with patch("sys.argv", ["verify-mixed.py", "--port", "12345"]), \
                 patch.object(module.socket, "create_connection", return_value=Socket()), \
                 contextlib.redirect_stdout(printed):
                module.main()
        proof = json.loads(printed.getvalue())
        self.assertEqual(observed["window"], [1048575 - 65535])
        self.assertEqual(observed["headers"], [1, 3, 5, 7, 9])
        self.assertEqual(observed["ack"], [(9, 400)])
        self.assertEqual(proof["http_version"], "2")
        self.assertEqual(proof["small_content_length"], 400)
        self.assertEqual(proof["small_additional_fields"], [["server", "nginx"]])

    def test_h2c_nginx_fixture_identity_and_rerun_groups(self):
        selected = cases.select(cases.cases(), "8a-h2-plain,8b-h2,8c,8e-h2-plain,8f-h2-plain")
        self.assertEqual(len(selected), 17)
        self.assertEqual(len(cases.plan("8a-h2-plain,8b-h2,8c,8e-h2-plain,8f-h2-plain")["include"]), 36)
        for case in selected:
            evidence = full.case_evidence(case)
            if case["method"] == "GET":
                self.assertEqual(evidence["nginx_fixture_id"], "nginx-h2c-small-literal-v1")
                self.assertNotEqual(report.case_identity(evidence), report.case_identity(case))
            else:
                self.assertNotIn("nginx_fixture_id", evidence)
        old_id = native.nginx_fixture_id({"protocol": "h2", "tls": False}, "file")
        new_id = native.nginx_fixture_id({"protocol": "h2", "tls": False}, "literal")
        self.assertNotEqual(old_id, new_id)
        self.assertIsNone(native.nginx_fixture_id({"protocol": "h2", "tls": True}))

    def test_callgrind_retention_updates_compressed_path_not_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = b"x" * 1_000_001
            (root / "callgrind.42.1").write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            data = {"raw": ["callgrind.42.1"],
                    "callgrind_sources": [{"path": "callgrind.42.1", "sha256": digest, "totals_ir": 123}]}
            retained = diagnostics.retain_artifacts(root, data)
            self.assertEqual(retained, ["callgrind.42.1.gz"])
            self.assertEqual(data["callgrind_sources"][0]["path"], "callgrind.42.1.gz")
            self.assertEqual(data["callgrind_sources"][0]["sha256"], digest)
            self.assertEqual(data["callgrind_sources"][0]["totals_ir"], 123)
            with gzip.open(root / retained[0], "rb") as stream:
                self.assertEqual(stream.read(), content)

    def test_unranked_nginx_control_does_not_choose_by_timing(self):
        self.assertEqual(nginx_ab.h2load_duration_ns("finished in 2.54s, 25.2 req/s"), 2_540_000_000)
        self.assertEqual(nginx_ab.h2load_duration_ns("finished in 12.3ms, 25.2 req/s"), 12_300_000)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = {"root": root, "openssl_conf": root / "openssl.cnf"}
            cpus = {"server": [0], "load": [1]}
            @contextlib.contextmanager
            def fake_server(name, binary, case, variant, cpus, log):
                yield None, (11 if variant["nginx_small_mode"] == "file" else 12), ["nginx"]
            def fake_validate(name, case, port, variant, out, cpus, keep_body=False):
                self.assertTrue(keep_body)
                return {"nginx_fixture_id": native.nginx_fixture_id(case, variant["nginx_small_mode"])}
            def fake_command(argv, **kwargs):
                duration = "1s" if ":11/" in argv[-1] else "20ms"
                return SimpleNamespace(stdout=f"Application protocol: h2c\nfinished in {duration}, 1 req/s\n")
            with patch.object(full, "server", side_effect=fake_server), \
                 patch.object(full, "validate", side_effect=fake_validate), \
                 patch.object(full, "command", side_effect=fake_command), \
                 patch.object(run, "parse_load", side_effect=lambda text, n: n):
                result = nginx_ab.run_control(root / "nginx", root / "h2load", fixture, cpus, root / "out")
            self.assertFalse(result["ranked"])
            self.assertEqual([(x["connections"], x["requested"], x["mode"]) for x in result["samples"]],
                             [(1,64,"file"), (1,64,"literal"), (32,2000,"file"), (32,2000,"literal")])
            self.assertEqual([x["status"] for x in result["samples"]], ["ok", "ok", "ok", "ok"])
            self.assertEqual([x["h2load_elapsed_ns"] for x in result["samples"]],
                             [1_000_000_000, 20_000_000, 1_000_000_000, 20_000_000])

    def test_diagnostic_mixed_runs_saturated_and_fixed(self):
        spec = importlib.util.spec_from_file_location("diagnostic_trial", Path(__file__).with_name("diagnostic-trial.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        case = next(c for c in cases.cases() if c["id"] == "8c-h2-plain")
        sample = {"errors": 0, "elapsed_ns": 5_000_000_000, "user_ns": 100_000_000,
                  "sys_ns": 100_000_000, "rps": 300.0}
        shaping = object()
        with tempfile.TemporaryDirectory() as tmp, patch.object(full, "mixed_sample", return_value=({}, sample, {})) as call:
            records = module.mixed_timing_checks(Path("server"), Path("h2load"), case, {}, {}, Path(tmp), shaping)
            self.assertEqual([entry["status"] for entry in records], ["ok", "ok"])
            self.assertEqual([args.args[6] for args in call.call_args_list], [None, 100])
            self.assertTrue(all(args.args[8] is shaping for args in call.call_args_list))
            self.assertFalse(json.loads((Path(tmp) / "mixed-timing.json").read_text())["ranked"])

    def test_mixed_profile_installs_port_filter(self):
        observed = []
        class Shaper:
            @contextlib.contextmanager
            def port(self, number):
                observed.append(number)
                yield {"server_port": number, "direction": "server-to-client"}
        case = next(c for c in cases.cases() if c["id"] == "8c-h2-plain")
        with patch.object(run, "free_port", return_value=12345), \
             patch.object(diagnostics, "invoke", return_value={"status": "ok"}):
            result = full.run_profile("strace", ("fulmar", "server", Path("server")), case, {}, {},
                                      Path("raw"), Path("h2load"), Path("nginx"), Shaper())
        self.assertEqual(observed, [12345])
        self.assertEqual(result["shaping"]["direction"], "server-to-client")

    def test_reuse_rejects_changed_sources_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            required = ("server-fulmar", "server-hyper", "client-fulmar", "client-hyper", "nginx")
            for name in required:
                artifact = root / f"sockets-ubuntu-24.04--{name}"
                (artifact / "bin").mkdir(parents=True)
                (artifact / "provenance").mkdir()
                binary = artifact / "bin" / name
                binary.write_bytes(name.encode())
                digest = hashlib.sha256(binary.read_bytes()).hexdigest()
                (artifact / "provenance" / "binaries.sha256").write_text(f"{digest}  {name}\n")
                metadata = {"program": name, "source_fingerprint": "one", "branch": "bench/branch",
                            "repository": "owner/repo", "runner_arch": "X64", "rustc": "rustc"}
                (artifact / "provenance" / "build.json").write_text(json.dumps(metadata))
            with patch.object(provenance, "fingerprint", return_value="one"):
                self.assertEqual(set(provenance.verify(root, "ubuntu-24.04", "bench/branch", "owner/repo", "rustc")), set(required))
                (root / "sockets-ubuntu-24.04--nginx" / "bin" / "nginx").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    provenance.verify(root, "ubuntu-24.04", "bench/branch", "owner/repo", "rustc")
            with patch.object(provenance, "fingerprint", return_value="different"):
                with self.assertRaises(ValueError):
                    provenance.verify(root, "ubuntu-24.04", "bench/branch", "owner/repo", "rustc")


if __name__ == "__main__":
    unittest.main()
