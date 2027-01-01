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
        self.assertEqual(len(entries), 69)
        self.assertEqual(len(cases.plan("suite8")["include"]), 150)
        self.assertLess(len(cases.plan("suite8")["include"]), 256)
        self.assertEqual(len(cases.select(entries, "8a-h2-tls-c32-m100")), 1)
        self.assertEqual({entry["id"] for entry in cases.select(entries, "8b")},
                         {"8b-h1-plain", "8b-h2-plain"})
        steady = cases.select(entries, "8b-steady")
        self.assertEqual({entry["id"] for entry in steady},
                         {"8b-steady-h1-plain", "8b-steady-h1-tls",
                          "8b-steady-h2-plain", "8b-steady-h2-tls"})
        self.assertEqual(len(cases.plan("8b-steady")["include"]), 24)
        for entry in steady:
            self.assertEqual(entry["idle_connections"], 4000)
            self.assertEqual(entry["arrival_rate"], 200)
            self.assertEqual(entry["settle_seconds"], 2)
        for protocol in ("h1", "h2"):
            for tls in (False, True):
                series = [entry for entry in entries if entry["row"] == "8f"
                          and entry["protocol"] == protocol and entry["tls"] == tls]
                self.assertEqual({entry["workers"] for entry in series}, set(range(1, 9)))
                self.assertEqual(len({cases.group(entry) for entry in series}), 1)

    def test_steady_idle_contenders_and_nginx_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("server-fulmar", "server-hyper", "server-actix", "server-ntex",
                         "server-monoio", "nginx", "nghttpd"):
                (root / name).touch()
            by_id = {entry["id"]: entry for entry in cases.cases()}
            _, h1_active, _ = full.contenders_for(by_id["8b-steady-h1-tls"], root)
            self.assertEqual({item[0] for item in h1_active},
                             {"fulmar", "hyper", "actix", "ntex", "nginx", "monoio"})
            _, h2_active, _ = full.contenders_for(by_id["8b-steady-h2-plain"], root)
            self.assertEqual({item[0] for item in h2_active},
                             {"fulmar", "hyper", "actix", "ntex", "nginx", "nghttpd"})
            fixture = {key: root / key for key in ("root", "www", "cert", "key", "ca", "openssl_conf")}
            fixture["root"] = root
            cfg = native.nginx_config(fixture, 8080, "h2", False, root / "nginx.conf")
            self.assertIn("worker_connections 8192;", cfg.read_text())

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
        self.assertEqual(case["interval_seconds"], 16)
        self.assertEqual(cases.MIXED_MAX_STARTED, 300004)
        self.assertLess(16 * 100 * 1_000_000 + cases.MIXED_BURST_BYTES * 8,
                        cases.MIXED_LONG_BYTES * 8)
        self.assertEqual(cases.mixed_duration(case), 16)
        self.assertEqual(cases.mixed_duration({k: v for k, v in case.items() if k != "interval_seconds"}), 5)
        self.assertEqual(cases.mixed_duration({**case, "interval_seconds": 21}), 21)
        for invalid in (None, 0, True, "16", 22):
            with self.subTest(interval=invalid), self.assertRaises(ValueError):
                cases.mixed_duration({**case, "interval_seconds": invalid})
        with patch.object(diagnostics, "mixed_uris", return_value=root / "uris"):
            cfg = diagnostics.config("strace", "fulmar", "server", root / "server", case,
                                     fixture, cpus, root / "h2load", 12345, root / "stats.json")
            legacy = diagnostics.config("callgrind", "fulmar", "server", root / "server",
                                        {k: v for k, v in case.items() if k != "interval_seconds"},
                                        fixture, cpus, root / "h2load", 12345, root / "stats.json")
        self.assertIn("-D16s", cfg["load_command"])
        self.assertEqual(cfg["mixed"]["duration_seconds"], 16)
        self.assertIn("-D5s", legacy["load_command"])
        self.assertEqual(legacy["mixed"]["duration_seconds"], 5)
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
                 patch.object(tc_load.subprocess, "run", return_value=result) as load, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(tc_load.main(), 0)
                self.assertEqual(load.call_args.kwargs["timeout"], 30)
            record = json.loads(stats.read_text())
            self.assertEqual((record["data_bytes"], record["shaped_bytes"], record["drops_delta"]), (1000, 2000, 0))
            after["tbf"]["dropped"] = 1
            with patch("sys.argv", argv), patch.object(traffic, "snapshot", side_effect=[before, after]), \
                 patch.object(tc_load.subprocess, "run", return_value=result), contextlib.redirect_stdout(io.StringIO()), \
                 contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(tc_load.main(), 1)
            self.assertEqual(json.loads(stats.read_text())["drops_delta"], 1)

    def test_mixed_timing_and_counting_use_declared_interval(self):
        case = next(c for c in cases.cases() if c["id"] == "8c-h2-plain")
        proof = {"long_stream_bytes": {"1": 1, "3": 1, "5": 1, "7": 1},
                 "long_ended": False, "small_status": 200, "small_body_bytes": 400}
        observed = []
        started = [24]

        @contextlib.contextmanager
        def fake_server(*args, **kwargs):
            yield SimpleNamespace(pid=42), 12345, []

        class Shaper:
            @contextlib.contextmanager
            def port(self, port):
                yield {"rate_mbit": 100, "kind": "tbf", "burst_bytes": cases.MIXED_BURST_BYTES}

        def fake_command(argv, **kwargs):
            if str(argv[1]).endswith("verify-mixed.py"):
                return SimpleNamespace(stdout=json.dumps(proof))
            observed.append((argv, kwargs))
            stats = Path(argv[argv.index("--stats") + 1])
            stats.write_text(json.dumps({"drops_delta": 0, "elapsed_ns": 16_000_000_000,
                                         "data_bytes": 9000}))
            logfile = next(arg.split("=", 1)[1] for arg in argv if arg.startswith("--log-file="))
            Path(logfile).write_text("1 200 42\n" * 20)
            return SimpleNamespace(stdout=(f"Application protocol: h2c\nrequests: 20 total, {started[0]} started, "
                                           "20 done, 20 succeeded, 0 failed\n"
                                           "traffic: 9KB (9000) total, 1KB (1000) headers "
                                           "(space savings 0%), 9KB (9000) data\n"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = {"root": root, "openssl_conf": root / "openssl.cnf"}
            cpus = {"server": [0], "load": [1]}
            with patch.object(cases, "MIXED_SMALL_URIS", 20), patch.object(cases, "MIXED_MAX_STARTED", 24), \
                 patch.object(full, "server", side_effect=fake_server), patch.object(full, "command", side_effect=fake_command), \
                 patch.object(full, "cpu_snapshot", return_value={}), patch.object(full, "cpu_delta", return_value=(100, 100)), \
                 patch.object(full, "read_count", side_effect=[5, 7, 11]):
                for index, (counting, rate) in enumerate(((False, None), (False, 7), (True, None))):
                    _, sample, evidence = full.mixed_sample("fulmar", root / "server", case, fixture, cpus,
                                                            root / f"round-{index}.json", rate, root / "h2load",
                                                            Shaper(), counting=counting)
                    argv, kwargs = observed[-1]
                    self.assertIn("-D16s", argv)
                    self.assertIn("-w16", argv)
                    self.assertIn("-W20", argv)
                    self.assertEqual(kwargs["timeout"], 40)
                    self.assertEqual(sample["interval_seconds"], 16)
                    self.assertEqual(evidence["interval_seconds"], 16)
                    self.assertEqual(evidence["shaping"]["drops_delta"], 0)
                    self.assertEqual(evidence["flow_control"], {"stream_window_bytes": 65535,
                                                                 "connection_window_bytes": 1048575})
                    self.assertEqual("--rps=7" in argv, rate is not None)
                    if counting:
                        self.assertEqual(sample["allocation_evidence"]["allocations"], 4)
                uris = (root / "mixed-fulmar.txt").read_text().splitlines()
                self.assertEqual(len(uris), 24)
                self.assertTrue(all(uri.endswith("/long") for uri in uris[:4]))
                self.assertTrue(all(uri.endswith("/small") for uri in uris[4:]))
                started[0] = 25
                with self.assertRaisesRegex(ValueError, "exceeds the URI list"):
                    full.mixed_sample("fulmar", root / "server", case, fixture, cpus, root / "overflow.json",
                                      None, root / "h2load", Shaper())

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

    def test_h2_upload_waits_for_end_stream_and_checks_reply(self):
        event_module = ModuleType("h2.events")
        class ResponseReceived:
            stream_id = 1
            headers = [(":status", "200"), ("content-type", "application/octet-stream"),
                       ("content-length", "400"), ("server", "nginx")]
        class InformationalResponseReceived:
            stream_id = 1
        class DataReceived:
            stream_id, data, flow_controlled_length = 1, b"a" * 400, 400
        class StreamEnded:
            stream_id = 1
        class StreamReset: pass
        class ConnectionTerminated: pass
        for cls in (ResponseReceived, InformationalResponseReceived, DataReceived, StreamEnded,
                    StreamReset, ConnectionTerminated):
            setattr(event_module, cls.__name__, cls)
        observed = {"chunks": [], "headers": []}
        class Connection:
            max_outbound_frame_size = 16384
            def __init__(self, config): self.credit = 65535
            def initiate_connection(self): pass
            def send_headers(self, sid, headers, end_stream):
                observed["headers"].append((sid, headers, end_stream))
            def data_to_send(self): return b"out"
            def local_flow_control_window(self, sid): return self.credit
            def send_data(self, sid, data, end_stream):
                self.credit -= len(data)
                observed["chunks"].append((bytes(data), end_stream))
            def acknowledge_received_data(self, n, sid): pass
            def receive_data(self, data):
                if data == b"credit":
                    self.credit += 65535
                    return []
                return [ResponseReceived(), DataReceived(), StreamEnded()]
        class Socket:
            def __init__(self, length, early=False):
                self.length, self.early, self.first_hold, self.second_hold = length, early, False, False
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def settimeout(self, timeout): pass
            def sendall(self, data): pass
            def recv(self, n):
                if self.early: return b"reply"
                if not self.first_hold:
                    self.first_hold = True
                    raise TimeoutError()
                if sum(len(chunk) for chunk, _ in observed["chunks"]) < self.length - 1:
                    return b"credit"
                if not self.second_hold:
                    self.second_hold = True
                    raise TimeoutError()
                return b"reply"
        h2 = ModuleType("h2")
        h2.__path__ = []
        h2.config = ModuleType("h2.config")
        h2.config.H2Configuration = lambda **kwargs: object()
        h2.connection = ModuleType("h2.connection")
        h2.connection.H2Connection = Connection
        h2.events = event_module
        modules = {"h2": h2, "h2.config": h2.config, "h2.connection": h2.connection, "h2.events": h2.events}
        with patch.dict("sys.modules", modules):
            spec = importlib.util.spec_from_file_location("upload_probe", Path(__file__).with_name("verify-upload.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            for path, length in (("/up", 500000), ("/small", 200)):
                observed["chunks"].clear()
                with patch.object(module.socket, "create_connection", return_value=Socket(length)), \
                     patch.object(module.select, "select", return_value=([], [], [])):
                    proof = module.verify(12345, path, length)
                self.assertEqual(proof["sent_bytes"], length)
                self.assertEqual(proof["hold_intervals"], 2)
                self.assertFalse(proof["early_response"])
                self.assertTrue(proof["body_verified"])
                self.assertEqual(proof["additional_fields"], [("server", "nginx")])
                self.assertEqual(sum(len(chunk) for chunk, _ in observed["chunks"]), length)
                self.assertTrue(all(chunk == b"a" * len(chunk) for chunk, _ in observed["chunks"]))
                self.assertTrue(observed["chunks"][-1][1])
                self.assertTrue(all(not end for _, end in observed["chunks"][:-1]))
            observed["chunks"].clear()
            with patch.object(module.socket, "create_connection", return_value=Socket(500000, early=True)), \
                 patch.object(module.select, "select", return_value=([], [], [])):
                with self.assertRaisesRegex(RuntimeError, "before upload END_STREAM"):
                    module.verify(12345, "/up", 500000)
            self.assertFalse(any(end for _, end in observed["chunks"]))

    def test_h2c_nginx_body_routes_are_scoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = {key: root / key for key in ("www", "cert", "key", "ca", "openssl_conf")}
            fixture["root"] = root
            old = native.nginx_config({**fixture, "nginx_body_mode": "file"}, 12345, "h2", False,
                                      root / "old.conf").read_text()
            new = native.nginx_config(fixture, 12345, "h2", False, root / "new.conf").read_text()
            down = "        location = /down { sendfile off; }\n"
            response = '        location = /response.bin { internal; return 200 "' + "a" * 400 + '"; }\n'
            self.assertIn(down, new)
            self.assertIn(response, new)
            self.assertEqual(new.replace(down, "").replace(response, ""), old)
            self.assertIn("mirror_request_body on;", new.split("location = /up {", 1)[1].split("}", 1)[0])
            self.assertIn("mirror_request_body on;", new.split("location @small_post {", 1)[1].split("}", 1)[0])
            for protocol, tls in (("h1", False), ("h1", True), ("h2", True)):
                other = native.nginx_config(fixture, 12345, protocol, tls, root / "other.conf").read_text()
                self.assertNotIn(down, other)
                self.assertNotIn(response, other)

    def test_h2c_body_fixture_identity_and_saturated_bound(self):
        by_id = {case["id"]: case for case in cases.cases()}
        for method in ("get", "post"):
            case = by_id[f"8d-h2-plain-{method}"]
            new = full.case_evidence(case)
            old_id = native.nginx_fixture_id(case, body_mode="file")
            self.assertNotEqual(new["nginx_fixture_id"], old_id)
            self.assertNotEqual(report.case_identity(new), report.case_identity(case))
            self.assertEqual(full.saturated_count(case, 40, 1000.1, 24.36), 487)
            self.assertEqual(full.saturated_count(case, 40, 100, 24), 100)
            self.assertEqual(full.saturated_count(case, 40, 20, 1), 40)
        self.assertEqual(full.saturated_count(by_id["8d-h2-tls-get"], 40, 1000.1, 24.36), 1001)
        self.assertEqual(full.saturated_count(by_id["8d-h1-plain-post"], 40, 1000.1, 24.36), 1001)
        small_post = by_id["8e-h2-plain-post-c20"]
        self.assertEqual(full.case_evidence(small_post)["nginx_fixture_id"], "nginx-h2c-small-post-literal-v1")

    def test_h2c_body_count_is_fixed_across_rounds(self):
        case = next(c for c in cases.cases() if c["id"] == "8d-h2-plain-post")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = SimpleNamespace(out=root / "out", raw=root / "raw", binaries=root, rounds=5)
            active = [("fulmar", "server", root / "server-fulmar"), ("hyper", "server", root / "server-hyper")]
            def sample(name, binary, case, fixture, cpus, out, requests, rate, h2load):
                rps = 1000.1 if name == "fulmar" else 24.36
                value = {"rps": rps, "errors": 0, "elapsed_ns": 1_000_000_000,
                         "user_ns": 100_000_000, "sys_ns": 100_000_000,
                         "cpu_ns_per_exchange": 1.0, "requested": requests, "completed": requests,
                         "rate_per_connection": rate, "idle_evidence": None}
                return {"status": 200}, value
            with patch.object(full, "contenders_for", return_value=(["fulmar", "hyper"], active, [])), \
                 patch.object(full, "server_sample", side_effect=sample), patch.object(full, "diagnose"):
                result = full.case_run(case, args, {}, {}, {}, root / "h2load", None)
            saturated = [entry for entry in result["rounds"] if entry["mode"] == "saturated"]
            fixed = [entry for entry in result["rounds"] if entry["mode"] == "fixed"]
            self.assertEqual(len(saturated), 10)
            self.assertEqual({entry["requested"] for entry in saturated}, {487})
            self.assertEqual(len(fixed), 10)
            self.assertEqual({entry["requested"] for entry in fixed}, {200})
            self.assertTrue(all(entry["valid"] for entry in result["rounds"]))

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
                self.assertEqual(evidence["nginx_fixture_id"], "nginx-h2c-small-post-literal-v1")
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
                mode = variant.get("nginx_small_mode", variant.get("nginx_body_mode"))
                yield None, (11 if mode == "file" else 12), ["nginx"]
            def fake_validate(name, case, port, variant, out, cpus, keep_body=False):
                self.assertTrue(keep_body)
                return {"nginx_fixture_id": native.nginx_fixture_id(case, variant.get("nginx_small_mode", "literal"),
                                                                      variant.get("nginx_body_mode", "buffered"))}
            commands = []
            def fake_command(argv, **kwargs):
                commands.append(argv)
                duration = "1s" if ":11/" in argv[-1] else "20ms"
                return SimpleNamespace(stdout=f"Application protocol: h2c\nfinished in {duration}, 1 req/s\n")
            with patch.object(full, "server", side_effect=fake_server), \
                 patch.object(full, "validate", side_effect=fake_validate), \
                 patch.object(full, "command", side_effect=fake_command), \
                 patch.object(run, "parse_load", side_effect=lambda text, n: n):
                result = nginx_ab.run_control(root / "nginx", root / "h2load", fixture, cpus, root / "out")
            self.assertFalse(result["ranked"])
            self.assertEqual([(x["row"], x["method"], x["connections"], x["requested"], x["mode"]) for x in result["samples"]],
                             [("8a","GET",1,64,"file"), ("8a","GET",1,64,"literal"),
                              ("8a","GET",32,2000,"file"), ("8a","GET",32,2000,"literal"),
                              ("8d","GET",1,40,"file"), ("8d","GET",1,40,"buffered"),
                              ("8d","POST",1,40,"file"), ("8d","POST",1,40,"buffered")])
            self.assertEqual([x["status"] for x in result["samples"]], ["ok"] * 8)
            self.assertEqual([x["h2load_elapsed_ns"] for x in result["samples"]],
                             [1_000_000_000, 20_000_000] * 4)
            self.assertEqual(["-d" in argv for argv in commands], [False] * 6 + [True] * 2)
            self.assertTrue(all("-n40" in argv for argv in commands[4:]))
            self.assertEqual([(x["request_bytes"], x["response_bytes"]) for x in result["samples"][4:]],
                             [(0, 500000), (0, 500000), (500000, 400), (500000, 400)])

    def test_diagnostic_checks_both_nginx_upload_paths(self):
        spec = importlib.util.spec_from_file_location("diagnostic_upload", Path(__file__).with_name("diagnostic-trial.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        seen = []
        @contextlib.contextmanager
        def fake_server(name, binary, case, fixture, cpus, log):
            yield None, 12345, ["nginx"]
        def fake_command(argv, **kwargs):
            path = argv[argv.index("--path") + 1]
            length = int(argv[argv.index("--bytes") + 1])
            seen.append((path, length))
            kwargs["out"].write_text("{}\n")
            return SimpleNamespace(stdout=json.dumps({"path": path, "sent_bytes": length,
                                                       "early_response": False, "status": 200}))
        with tempfile.TemporaryDirectory() as tmp, patch.object(full, "server", side_effect=fake_server), \
             patch.object(full, "command", side_effect=fake_command):
            result = module.nginx_upload_checks(Path("nginx"), {}, {"server": [0], "load": [1]}, Path(tmp))
            self.assertEqual(result["status"], "ok")
            self.assertEqual(seen, [("/up", 500000), ("/small", 200)])
            self.assertEqual([entry["proof"]["sent_bytes"] for entry in result["checks"]], [500000, 200])
            self.assertTrue((Path(tmp) / "up.proof.json").is_file())
            self.assertTrue((Path(tmp) / "small.proof.json").is_file())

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
