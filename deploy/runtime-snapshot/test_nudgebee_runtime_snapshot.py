import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

HELPER_PATH = Path(__file__).with_name("nudgebee-runtime-snapshot.py")
SPEC = importlib.util.spec_from_file_location("nudgebee_runtime_snapshot", HELPER_PATH)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def stat_fixture(ppid=77, start_ticks=123456):
    tail = ["S", str(ppid), "1", "1", "0", "-1", "0", "0", "0", "0",
            "0", "10", "20", "0", "0", "20", "0", "1", "0", str(start_ticks)]
    return "4242 (worker (with spaces)) " + " ".join(tail)


class RuntimeSnapshotHelperV2Tests(unittest.TestCase):
    def setUp(self):
        helper._DEADLINE = None
        helper._PKG_DETAIL_CACHE.clear()
        helper._DPKG_READY = None

    def test_parse_stat_handles_spaces_and_parentheses_in_comm(self):
        self.assertEqual((77, 123456), helper.parse_stat(stat_fixture()))
        self.assertEqual((None, None), helper.parse_stat("malformed"))

    def test_entrypoint_table_and_planted_secret_never_appears(self):
        secret = "PLANTED-SECRET-ARGUMENT-DO-NOT-EMIT"
        cases = [
            ("/usr/bin/python3.12",
             ["/usr/bin/python3", "/opt/payments/server.py", "--api-key", secret],
             {"kind": "script", "value": "/opt/payments/server.py", "path": "/opt/payments/server.py"}),
            ("/usr/bin/python3.12",
             ["/usr/bin/python3", "-m", "payments.worker", "--token", secret],
             {"kind": "module", "value": "payments.worker"}),
            ("/usr/bin/python3.12",
             ["/usr/bin/python3", "-c", "print('" + secret + "')"],
             None),
            ("/usr/bin/java",
             ["/usr/bin/java", "-Dapi.token=" + secret, "-jar", "/srv/payments.jar",
              "--password", secret],
             {"kind": "jar", "value": "/srv/payments.jar", "path": "/srv/payments.jar"}),
            ("/usr/bin/java",
             ["/usr/bin/java", "-cp", "/opt/classes", "com.example.Payments",
              "--password", secret],
             {"kind": "main_class", "value": "com.example.Payments"}),
            ("/usr/bin/node",
             ["/usr/bin/node", "/opt/payments/server.js", "--token", secret],
             {"kind": "script", "value": "/opt/payments/server.js", "path": "/opt/payments/server.js"}),
            ("/usr/bin/bash",
             ["/usr/bin/bash", "/opt/payments/start.sh", secret],
             {"kind": "script", "value": "/opt/payments/start.sh", "path": "/opt/payments/start.sh"}),
            ("/usr/share/dotnet/dotnet",
             ["/usr/bin/dotnet", "--additional-deps", secret + ".dll", "/opt/payments/app.dll",
              "--token", secret],
             {"kind": "assembly", "value": "/opt/payments/app.dll", "path": "/opt/payments/app.dll"}),
            # Unknown options fail closed; their value must not be reinterpreted as the script.
            ("/usr/bin/node",
             ["/usr/bin/node", "--unknown-option", secret, "/opt/payments/server.js"],
             None),
        ]
        for exe, argv, expected in cases:
            with self.subTest(exe=exe, argv=argv[:3]):
                got = helper.derive_entrypoint(exe, argv, "/")
                self.assertEqual(expected, got)
                output = json.dumps({"entrypoint": got}, sort_keys=True)
                self.assertNotIn(secret, output)

    def test_execstart_reports_only_executable_path(self):
        secret = "PLANTED-SECRET-EXECSTART-ARG"
        systemd_output = (
            "LoadState=loaded\n"
            "FragmentPath=/etc/systemd/system/payments.service\n"
            "DropInPaths=/etc/systemd/system/payments.service.d/override.conf\n"
            "ExecStart={ path=/usr/bin/python3 ; argv[0]=/usr/bin/python3 "
            "/opt/payments/server.py --token " + secret + " ; ignore_errors=no }\n"
            "WorkingDirectory=/opt/payments\nUser=payments\nType=simple\nDescription=Payments API\n"
        )
        with mock.patch.object(helper, "run", return_value=(0, systemd_output)), \
             mock.patch.object(helper, "owner_for", return_value={
                 "ownership_status": "unowned", "owners": []
             }):
            result = helper.describe_unit("payments.service")
        self.assertEqual("/usr/bin/python3", result["exec_path"])
        self.assertNotIn(secret, json.dumps(result))

    def test_eight_field_dpkg_owner_format_and_success_cache(self):
        calls = []
        eight_fields = "demo:amd64\t1:2.3-4\tamd64\tdemo-source\t1:2.3-4\tutils\toptional\tyes\n"

        def fake_run(args):
            calls.append(list(args))
            if args[:3] == ["dpkg-query", "-S", "--"]:
                return 0, f"demo:amd64: {args[-1]}\n"
            if args[:2] == ["dpkg-query", "-W"]:
                return 0, eight_fields
            return 127, ""

        with mock.patch.object(helper, "run", side_effect=fake_run):
            first = helper.owner_for("/usr/bin/demo-a")
            second = helper.owner_for("/usr/bin/demo-b")

        self.assertEqual("resolved", first["ownership_status"])
        self.assertEqual("resolved", second["ownership_status"])
        owner = first["owners"][0]
        self.assertEqual("DEB", owner["pkg_type"])
        self.assertEqual("demo:amd64", owner["name"])
        self.assertEqual("utils", owner["section"])
        self.assertEqual("optional", owner["priority"])
        self.assertTrue(owner["essential"])
        detail_calls = [c for c in calls if c[:2] == ["dpkg-query", "-W"]]
        self.assertEqual(1, len(detail_calls), "successful package detail lookup should be cached")

    def test_foreign_root_comparison(self):
        host_root = (8, 101)
        container_root = (0, 4026533001)
        self.assertFalse(helper.is_foreign_root(host_root, host_root))
        self.assertTrue(helper.is_foreign_root(host_root, container_root))
        self.assertFalse(helper.is_foreign_root(None, container_root))
        self.assertFalse(helper.is_foreign_root(host_root, None))

    def test_file_time_budget_marks_unprocessed_tail_unavailable(self):
        files = {
            "/usr/bin/a": {"executable"},
            "/usr/lib/libb.so": {"shared_library"},
            "/usr/lib/libc.so": {"shared_library"},
        }
        summary = {"ownership_resolved": 0, "ownership_unowned": 0, "ownership_unresolved": 0,
                   "unique_files_seen": 0}
        limitations = []
        helper._DEADLINE = helper.time.monotonic() - 1
        with mock.patch.object(helper, "owner_for") as owner_for:
            rows = helper.collect_file_ownership(files, summary, limitations)
        owner_for.assert_not_called()
        self.assertEqual(3, len(rows))
        self.assertTrue(all(row["ownership_status"] == "unavailable" for row in rows))
        self.assertEqual(3, summary["ownership_unresolved"])
        self.assertIn("time_budget_exceeded", limitations)

    def test_size_guard_drops_only_optional_evidence_and_reserializes(self):
        old_limit = helper.MAX_PAYLOAD_BYTES
        helper.MAX_PAYLOAD_BYTES = 1800
        try:
            summary = {"processes_denied": 0, "processes_vanished_during_scan": 0,
                       "maps_read_failures": 0, "ownership_unresolved": 0}
            limitations = []
            payload = {
                "schema_version": 1,
                "helper_version": 2,
                "coverage": "complete",
                "processes": [{
                    "pid": 7,
                    "cwd": "/opt/" + "c" * 700,
                    "entrypoint": {"kind": "script", "value": "/opt/" + "e" * 700 + ".py"},
                    "executable_path": "/usr/bin/python3",
                }],
                "files": [],
                "units": {"payments.service": {"description": "u" * 1000}},
                "summary": summary,
                "limitations": limitations,
            }
            encoded = helper.serialize_snapshot(payload, summary, limitations)
            decoded = json.loads(encoded)
            self.assertLessEqual(len(encoded.encode("utf-8")), helper.MAX_PAYLOAD_BYTES)
            self.assertNotIn("units", decoded)
            self.assertNotIn("cwd", decoded["processes"][0])
            self.assertNotIn("entrypoint", decoded["processes"][0])
            self.assertIn("optional_evidence_dropped_for_size", decoded["limitations"])
            self.assertEqual("partial", decoded["coverage"])
        finally:
            helper.MAX_PAYLOAD_BYTES = old_limit

    def test_core_payload_still_over_limit_fails_closed(self):
        old_limit = helper.MAX_PAYLOAD_BYTES
        helper.MAX_PAYLOAD_BYTES = 100
        try:
            summary = {"processes_denied": 0, "processes_vanished_during_scan": 0,
                       "maps_read_failures": 0, "ownership_unresolved": 0}
            payload = {"processes": [], "files": ["core-data-" * 30], "units": {},
                       "limitations": [], "coverage": "complete"}
            with self.assertRaises(helper.PayloadTooLargeError):
                helper.serialize_snapshot(payload, summary, payload["limitations"])
        finally:
            helper.MAX_PAYLOAD_BYTES = old_limit

    def test_unit_collection_deduplicates_and_counts_results(self):
        processes = [
            {"systemd_unit": "payments.service"},
            {"systemd_unit": "payments.service"},
            {"systemd_unit": "worker.service"},
            {"systemd_unit": None},
        ]
        summary = {"units_described": 0, "units_unavailable": 0}
        limitations = []
        with mock.patch.object(helper, "describe_unit", side_effect=[
            {"exec_path": "/usr/bin/python3"}, None
        ]) as describe:
            units = helper.collect_unit_descriptions(processes, summary, limitations)
        self.assertEqual(2, describe.call_count)
        self.assertEqual({"payments.service": {"exec_path": "/usr/bin/python3"}}, units)
        self.assertEqual(1, summary["units_described"])
        self.assertEqual(1, summary["units_unavailable"])

    def test_main_marks_foreign_root_and_never_reads_its_maps_or_files(self):
        class Entry:
            name = "4242"
        class Scan:
            def __iter__(self):
                return iter([Entry()])
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc, tb):
                return False

        from io import StringIO
        import builtins

        real_open = builtins.open
        def fake_open(path, *args, **kwargs):
            if path == "/proc/sys/kernel/random/boot_id":
                return StringIO("test-boot-id")
            if path == "/proc/4242/comm":
                return StringIO("container-app\\n")
            if path == "/proc/4242/cgroup":
                return StringIO("0::/system.slice/container-app.service\\n")
            if path == "/proc/4242/maps":
                raise AssertionError("foreign-root maps must not be read")
            return real_open(path, *args, **kwargs)

        def fake_readlink(path):
            if path == "/proc/4242/exe":
                return "/usr/bin/container-app"
            raise AssertionError(path)

        output = []
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(helper.os, "scandir", return_value=Scan()))
            root_id = stack.enter_context(mock.patch.object(
                helper, "root_identity", side_effect=[(8, 1), (0, 2)]
            ))
            stack.enter_context(mock.patch.object(helper.os, "readlink", side_effect=fake_readlink))
            stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
            stack.enter_context(mock.patch.object(helper, "describe_unit", return_value=None))
            process_evidence = stack.enter_context(mock.patch.object(helper, "process_evidence"))
            stack.enter_context(mock.patch.object(helper, "over_budget", return_value=False))
            mock_sys = stack.enter_context(mock.patch.object(helper, "sys"))
            stack.enter_context(mock.patch("builtins.print", side_effect=lambda value: output.append(value)))
            mock_sys.argv = ["nudgebee-runtime-snapshot"]
            from io import StringIO as IOStringIO
            mock_sys.stderr = IOStringIO()
            result = helper.main()

        self.assertEqual(0, result)
        root_id.assert_any_call(1)
        root_id.assert_any_call(4242)
        process_evidence.assert_not_called()
        payload = json.loads(output[0])
        self.assertEqual(2, payload["helper_version"])
        self.assertTrue(payload["processes"][0]["foreign_root"])
        self.assertEqual([], payload["files"])
        self.assertEqual(1, payload["summary"]["foreign_root_processes"])
        self.assertEqual(0, payload["summary"]["processes_denied"])

    def test_coverage_rule_does_not_use_optional_evidence_counters(self):
        summary = {
            "processes_denied": 0, "processes_vanished_during_scan": 0,
            "maps_read_failures": 0, "ownership_unresolved": 0,
            "foreign_root_processes": 9, "entrypoints_derived": 0,
            "units_unavailable": 12,
        }
        self.assertEqual("complete", helper.calculate_coverage(summary, []))
        self.assertEqual("partial", helper.calculate_coverage(summary, ["time_budget_exceeded"]))
class CollectorHardeningTests(unittest.TestCase):

    def setUp(self):
        helper._DEADLINE = None
        helper._PKG_DETAIL_CACHE.clear()
        helper._DPKG_READY = None

    def test_kernel_thread_flag_with_parentheses_in_comm(self):
        self.assertTrue(
            helper.stat_is_kernel_thread(
                "123 (worker with (nested) parens) S 1 1 1 0 0 2097152 0 0"
            )
        )

        self.assertFalse(
            helper.stat_is_kernel_thread(
                "123 (nginx worker) S 1 1 1 0 0 4194304 0 0"
            )
        )

        self.assertFalse(
            helper.stat_is_kernel_thread("not a proc stat record")
        )

    def test_dpkg_status_one_is_unowned_only_when_database_is_ready(self):

        with mock.patch.object(helper, "run", return_value=(1, "")), \
             mock.patch.object(helper, "dpkg_database_ready", return_value=True):

            self.assertEqual(
                "unowned",
                helper.owner_for("/opt/x.so")["ownership_status"]
            )

        with mock.patch.object(helper, "run", return_value=(1, "")), \
             mock.patch.object(helper, "dpkg_database_ready", return_value=False):

            self.assertEqual(
                "unavailable",
                helper.owner_for("/opt/x.so")["ownership_status"]
            )

    def test_dpkg_status_two_is_error_and_127_is_unavailable(self):

        with mock.patch.object(helper, "run", return_value=(2, "db error")):
            self.assertEqual(
                "error",
                helper.owner_for("/opt/x.so")["ownership_status"]
            )

        with mock.patch.object(helper, "run", return_value=(127, "")):
            self.assertEqual(
                "unavailable",
                helper.owner_for("/opt/x.so")["ownership_status"]
            )

    def test_partial_owner_detail_failure_is_not_reported_resolved(self):

        detail = (
            "pkg-a\t1.0\tamd64\tpkg-a\t1.0\tlibs\toptional\t\n"
        )

        outputs = iter([
            (0, "pkg-a, pkg-b: /opt/lib.so\n"),
            (0, detail),
            (2, "db error")
        ])

        with mock.patch.object(
            helper,
            "run",
            side_effect=lambda _args: next(outputs)
        ):
            result = helper.owner_for("/opt/lib.so")

        self.assertEqual("error", result["ownership_status"])
        self.assertEqual(1, len(result["owners"]))

    def test_preflight_requires_dpkg_to_resolve_itself_and_is_cached(self):

        with mock.patch.object(
            helper,
            "run",
            return_value=(0, "dpkg: /usr/bin/dpkg-query\n")
        ) as run:

            self.assertTrue(helper.dpkg_database_ready())

            # Second call should use the cached result.
            helper.dpkg_database_ready()

        self.assertEqual(1, run.call_count)

        helper._DPKG_READY = None

        with mock.patch.object(helper, "run", return_value=(1, "")):
            self.assertFalse(helper.dpkg_database_ready())

if __name__ == "__main__":
    unittest.main(verbosity=2)

