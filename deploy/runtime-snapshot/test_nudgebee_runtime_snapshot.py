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
        self.assertEqual(3, payload["helper_version"])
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


DETAIL = "{name}\t1.0\tamd64\t{name}\t1.0\tlibs\toptional\t\n"


class FakeDpkg:
    """Records dpkg-query calls and answers them like dpkg-query would."""

    def __init__(self, owners, search_rc=None, detail_rc=0, ready=True, extra_search=""):
        self.owners = owners            # {path: [package, ...]}
        self.search_rc = search_rc      # force -S exit status
        self.detail_rc = detail_rc
        self.ready = ready
        self.extra_search = extra_search
        self.calls = []

    def __call__(self, args):
        self.calls.append(list(args))
        if args == ["dpkg-query", "-S", "--", "/usr/bin/dpkg-query"]:
            return (0, "dpkg: /usr/bin/dpkg-query\n") if self.ready else (1, "")
        if args[:3] == ["dpkg-query", "-S", "--"]:
            out, missing = [self.extra_search] if self.extra_search else [], False
            for pattern in args[3:]:
                path = pattern.replace("\\", "") if "\\" in pattern else pattern
                if path in self.owners:
                    out.append(", ".join(self.owners[path]) + ": " + path)
                else:
                    missing = True
            rc = self.search_rc if self.search_rc is not None else (1 if missing else 0)
            return rc, "\n".join(out) + ("\n" if out else "")
        if args[:2] == ["dpkg-query", "-W"]:
            if self.detail_rc not in (0, 1):
                return self.detail_rc, ""
            return self.detail_rc, "".join(DETAIL.format(name=n) for n in args[3:])
        return 127, ""

    def search_calls(self):
        return [c for c in self.calls if c[:3] == ["dpkg-query", "-S", "--"]
                and c != ["dpkg-query", "-S", "--", "/usr/bin/dpkg-query"]]

    def detail_calls(self):
        return [c for c in self.calls if c[:2] == ["dpkg-query", "-W"]]


class OwnershipBatchingTests(unittest.TestCase):
    def setUp(self):
        helper._DEADLINE = None
        helper._PKG_DETAIL_CACHE.clear()
        helper._DPKG_READY = None

    def test_chunks_respect_path_count_and_argument_bytes(self):
        paths = [f"/usr/lib/lib{i:04d}.so" for i in range(600)]
        _, chunks = helper.ownership_queries(paths)
        self.assertEqual([256, 256, 88], [len(c) for c in chunks])
        self.assertEqual(paths, [p for c in chunks for p in c])

        long_paths = ["/opt/" + str(i) + "x" * 20000 for i in range(5)]
        _, chunks = helper.ownership_queries(long_paths)
        for chunk in chunks:
            self.assertLessEqual(sum(len(p.encode()) + 1 for p in chunk), helper.DPKG_BATCH_MAX_ARG_BYTES)
        self.assertEqual([3, 2], [len(c) for c in chunks])

        oversized = "/opt/" + "y" * (helper.DPKG_BATCH_MAX_ARG_BYTES + 10)
        _, chunks = helper.ownership_queries(["/usr/bin/a", oversized, "/usr/bin/b"])
        self.assertIn([oversized], chunks, "an oversized path is still queried, alone")

    def test_one_search_and_one_detail_call_map_mixed_found_and_missing_paths(self):
        fake = FakeDpkg({"/usr/bin/a": ["pkg-a"], "/usr/lib/libb.so": ["pkg-b", "pkg-a"]})
        files = {"/usr/bin/a": {"executable"}, "/usr/lib/libb.so": {"shared_library"},
                 "/opt/local/libc.so": {"shared_library"}}
        summary = {"ownership_resolved": 0, "ownership_unowned": 0, "ownership_unresolved": 0,
                   "unique_files_seen": 0}
        limitations = []
        with mock.patch.object(helper, "run", side_effect=fake):
            rows = {r["path"]: r for r in helper.collect_file_ownership(files, summary, limitations)}
        self.assertEqual(1, len(fake.search_calls()))
        self.assertEqual(1, len(fake.detail_calls()))
        self.assertEqual(["pkg-a", "pkg-b"], fake.detail_calls()[0][3:])
        self.assertEqual("resolved", rows["/usr/bin/a"]["ownership_status"])
        self.assertEqual(["pkg-b", "pkg-a"], [o["name"] for o in rows["/usr/lib/libb.so"]["owners"]])
        self.assertEqual("unowned", rows["/opt/local/libc.so"]["ownership_status"])
        self.assertEqual(["shared_library"], rows["/opt/local/libc.so"]["roles"])
        self.assertEqual((2, 1, 0, 3), (summary["ownership_resolved"], summary["ownership_unowned"],
                                        summary["ownership_unresolved"], summary["unique_files_seen"]))
        self.assertEqual([], limitations)

    def test_missing_path_is_unavailable_when_database_is_not_ready(self):
        fake = FakeDpkg({"/usr/bin/a": ["pkg-a"]}, ready=False)
        with mock.patch.object(helper, "run", side_effect=fake):
            rows = helper.resolve_ownership(["/usr/bin/a", "/opt/x.so"], [])
        self.assertEqual("resolved", rows["/usr/bin/a"]["ownership_status"])
        self.assertEqual("unavailable", rows["/opt/x.so"]["ownership_status"])

    def test_exit_two_fails_whole_chunk_and_127_makes_it_unavailable(self):
        for rc, expected in ((2, "error"), (127, "unavailable")):
            with self.subTest(rc=rc):
                helper._PKG_DETAIL_CACHE.clear()
                fake = FakeDpkg({"/usr/bin/a": ["pkg-a"]}, search_rc=rc)
                with mock.patch.object(helper, "run", side_effect=fake):
                    rows = helper.resolve_ownership(["/usr/bin/a", "/usr/bin/b"], [])
                self.assertEqual({expected}, {r["ownership_status"] for r in rows.values()})
                self.assertEqual([], fake.detail_calls())

    def test_success_without_an_owner_line_is_an_error_not_unowned(self):
        fake = FakeDpkg({"/usr/bin/a": ["pkg-a"]}, search_rc=0)
        with mock.patch.object(helper, "run", side_effect=fake):
            rows = helper.resolve_ownership(["/usr/bin/a", "/usr/bin/b"], [])
        self.assertEqual("resolved", rows["/usr/bin/a"]["ownership_status"])
        self.assertEqual("error", rows["/usr/bin/b"]["ownership_status"])

    def test_glob_character_paths_are_escaped_and_queried_alone(self):
        glob_paths = ["/opt/app/lib[1].so", "/opt/app/*star.so", "/opt/app/q?.so", "/opt/app/back\\slash.so"]
        fake = FakeDpkg({glob_paths[0]: ["pkg-g"], "/usr/bin/a": ["pkg-a"]})
        with mock.patch.object(helper, "run", side_effect=fake):
            rows = helper.resolve_ownership(["/usr/bin/a"] + glob_paths, [])
        searches = fake.search_calls()
        self.assertEqual(5, len(searches))
        self.assertIn(["dpkg-query", "-S", "--", "/opt/app/lib\\[1].so"], searches)
        self.assertIn(["dpkg-query", "-S", "--", "/opt/app/\\*star.so"], searches)
        self.assertIn(["dpkg-query", "-S", "--", "/opt/app/q\\?.so"], searches)
        self.assertIn(["dpkg-query", "-S", "--", "/opt/app/back\\\\slash.so"], searches)
        self.assertIn(["dpkg-query", "-S", "--", "/usr/bin/a"], searches)
        self.assertEqual("resolved", rows[glob_paths[0]]["ownership_status"])
        self.assertEqual("unowned", rows[glob_paths[1]]["ownership_status"])

    def test_owner_line_for_a_different_path_is_never_attributed(self):
        # Should a pattern ever match another file, that file's owner line must
        # not become this path's owner.
        fake = FakeDpkg({}, search_rc=0, extra_search="other-pkg: /opt/app/lib1.so")
        with mock.patch.object(helper, "run", side_effect=fake):
            row = helper.owner_for("/opt/app/lib[1].so")
        self.assertEqual("error", row["ownership_status"])
        self.assertEqual([], row["owners"])

    def test_diversion_lines_are_not_package_names(self):
        out = ("diversion by dash from: /bin/sh\n"
               "diversion by dash to: /bin/sh.distrib\n"
               "local diversion from: /usr/bin/x\n"
               "dash: /bin/sh\n")
        self.assertEqual(({"/bin/sh": ["dash"]}, {"/bin/sh", "/bin/sh.distrib", "/usr/bin/x"}),
                         helper.parse_dpkg_search_output(out))
        calls = []

        def fake_run(args):
            calls.append(args)
            if args[:2] == ["dpkg-query", "-S"]:
                return 0, out
            return 0, DETAIL.format(name="dash")

        with mock.patch.object(helper, "run", side_effect=fake_run):
            row = helper.owner_for("/bin/sh")
        self.assertEqual("resolved", row["ownership_status"])
        self.assertEqual(["dash"], [o["name"] for o in row["owners"]])
        self.assertEqual([["dpkg-query", "-W", helper._DPKG_DETAIL_FORMAT, "dash"]],
                         [c for c in calls if c[:2] == ["dpkg-query", "-W"]])

    def test_diverted_path_without_owner_is_unowned_whatever_else_is_in_the_batch(self):
        # Real dpkg 1.23.7 output for a usr-is-merged diversion no package owns:
        # only diversion lines, exit status 0.
        diverted = "/lib/x86_64-linux-gnu/libhistory.so.8.2"
        diversion = ("diversion by libreadline8t64 from: " + diverted + "\n"
                     "diversion by libreadline8t64 to: " + diverted + ".usr-is-merged\n")
        for others, rc in (([], 0), (["/usr/bin/a"], 0), (["/opt/missing.so"], 1)):
            with self.subTest(others=others):
                helper._PKG_DETAIL_CACHE.clear()
                helper._DPKG_READY = None
                fake = FakeDpkg({"/usr/bin/a": ["pkg-a"]}, search_rc=rc, extra_search=diversion.rstrip("\n"))
                with mock.patch.object(helper, "run", side_effect=fake):
                    rows = helper.resolve_ownership([diverted] + others, [])
                self.assertEqual("unowned", rows[diverted]["ownership_status"])
                self.assertEqual([], [c for c in fake.detail_calls() if "libreadline8t64" in " ".join(c)])

        helper._DPKG_READY = None
        fake = FakeDpkg({}, search_rc=0, extra_search=diversion.rstrip("\n"), ready=False)
        with mock.patch.object(helper, "run", side_effect=fake):
            self.assertEqual("unavailable", helper.owner_for(diverted)["ownership_status"])

    def test_batched_detail_falls_back_per_package_for_missing_names(self):
        def fake_run(args):
            if args[:2] == ["dpkg-query", "-W"] and len(args) > 4:
                return 1, DETAIL.format(name="pkg-a")      # pkg-b not returned
            if args[:2] == ["dpkg-query", "-W"]:
                return 0, DETAIL.format(name=args[3])
            return 127, ""

        with mock.patch.object(helper, "run", side_effect=fake_run) as run:
            result = helper.package_owners(["pkg-a", "pkg-b"])
        self.assertEqual({"pkg-a": "ok", "pkg-b": "ok"}, {k: v[0] for k, v in result.items()})
        self.assertEqual(2, run.call_count)

        helper._PKG_DETAIL_CACHE.clear()
        with mock.patch.object(helper, "run", return_value=(127, "")) as run:
            result = helper.package_owners(["pkg-a", "pkg-b"])
        self.assertEqual({"unavailable"}, {v[0] for v in result.values()})
        self.assertEqual(1, run.call_count, "a timed-out batch must not be retried per package")

    def test_deleted_and_newline_paths_are_not_queried(self):
        with mock.patch.object(helper, "run") as run:
            rows = helper.resolve_ownership(["/usr/lib/liba.so (deleted)", "/opt/a\nb.so"], [])
        run.assert_not_called()
        self.assertTrue(rows["/usr/lib/liba.so (deleted)"]["deleted"])
        self.assertEqual({"unavailable"}, {r["ownership_status"] for r in rows.values()})

    def test_unit_fragment_ownership_is_batched(self):
        processes = [{"systemd_unit": "a.service"}, {"systemd_unit": "b.service"}]
        described = {
            "a.service": {"fragment_path": "/lib/systemd/system/a.service",
                          "_fragment_lookup_path": "/usr/lib/systemd/system/a.service"},
            "b.service": {"fragment_path": "/etc/systemd/system/b.service",
                          "_fragment_lookup_path": "/etc/systemd/system/b.service"},
        }
        fake = FakeDpkg({"/usr/lib/systemd/system/a.service": ["pkg-a"]})
        summary = {"units_described": 0, "units_unavailable": 0}
        with mock.patch.object(helper, "describe_unit", side_effect=lambda u, **kw: dict(described[u])), \
             mock.patch.object(helper, "run", side_effect=fake):
            units = helper.collect_unit_descriptions(processes, summary, [])
        self.assertEqual(1, len(fake.search_calls()))
        self.assertEqual("resolved", units["a.service"]["fragment_ownership_status"])
        self.assertEqual("unowned", units["b.service"]["fragment_ownership_status"])
        self.assertNotIn("_fragment_lookup_path", json.dumps(units))


class PhaseBudgetTests(unittest.TestCase):
    def setUp(self):
        helper._DEADLINE = None
        helper._PKG_DETAIL_CACHE.clear()
        helper._DPKG_READY = None

    def tearDown(self):
        helper._DEADLINE = None

    def test_phase_deadlines_reserve_unit_time(self):
        scan, ownership, final = helper.phase_deadlines(1000.0)
        self.assertEqual(1000.0 + helper.TIME_BUDGET_SECONDS, final)
        self.assertEqual(final - helper.UNIT_DESCRIPTION_RESERVE_SECONDS, ownership)
        self.assertEqual(min(1000.0 + helper.PROCESS_SCAN_BUDGET_SECONDS, ownership), scan)
        self.assertLessEqual(scan, ownership)

    def test_call_timeout_is_capped_by_phase_deadline(self):
        self.assertEqual(20, helper.call_timeout())
        with mock.patch.object(helper.time, "monotonic", return_value=100.0):
            helper._DEADLINE = 105.0
            self.assertEqual(5.0, helper.call_timeout())
            helper._DEADLINE = 500.0
            self.assertEqual(20.0, helper.call_timeout())
            helper._DEADLINE = 99.0
            self.assertEqual(1.0, helper.call_timeout())
        helper._DEADLINE = None
        with mock.patch.object(helper.subprocess, "run",
                               side_effect=helper.subprocess.TimeoutExpired("dpkg-query", 20)) as sp:
            self.assertEqual((127, ""), helper.run(["dpkg-query", "-S", "--", "/x"]))
        self.assertEqual(20, sp.call_args.kwargs["timeout"])

    def test_unit_budget_exhaustion_leaves_fragment_ownership_unavailable(self):
        processes = [{"systemd_unit": "a.service"}]
        summary = {"units_described": 0, "units_unavailable": 0}
        limitations = []
        clock = {"now": 0.0}

        def describe(unit, **kw):
            clock["now"] = 50.0   # describing the unit used up the phase
            return {"fragment_path": "/etc/systemd/system/a.service",
                    "_fragment_lookup_path": "/etc/systemd/system/a.service"}

        helper._DEADLINE = 10.0
        with mock.patch.object(helper.time, "monotonic", side_effect=lambda: clock["now"]), \
             mock.patch.object(helper, "describe_unit", side_effect=describe), \
             mock.patch.object(helper, "run") as run:
            units = helper.collect_unit_descriptions(processes, summary, limitations)
        run.assert_not_called()
        self.assertEqual("unavailable", units["a.service"]["fragment_ownership_status"])
        self.assertIn("time_budget_exceeded", limitations)
        self.assertEqual(1, summary["units_described"])

    def test_ownership_exhaustion_does_not_consume_unit_reserve(self):
        """End to end through main(): file ownership overruns its phase, yet the
        unit phase starts with its reserved budget and describes the unit."""
        class Entry:
            name = "4242"

        class Scan:
            def __iter__(self):
                return iter([Entry()])

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        from contextlib import ExitStack
        from io import StringIO
        import builtins

        real_open = builtins.open
        files = {
            "/proc/sys/kernel/random/boot_id": "boot",
            "/proc/4242/comm": "payments\n",
            "/proc/4242/cgroup": "0::/system.slice/payments.service\n",
            "/proc/4242/maps": ("7f00-7f01 r-xp 0 08:01 1 /usr/lib/libz.so\n"
                                "7f02-7f03 r-xp 0 08:01 2 /opt/app/lib[1].so\n"),
        }

        def fake_open(path, *args, **kwargs):
            if path in files:
                return StringIO(files[path])
            return real_open(path, *args, **kwargs)

        clock = {"now": 1000.0}
        ownership_calls = []

        def fake_chunk(chunk):
            ownership_calls.append(list(chunk))
            # The first ownership call runs past the ownership deadline.
            clock["now"] = 1000.0 + helper.TIME_BUDGET_SECONDS - helper.UNIT_DESCRIPTION_RESERVE_SECONDS + 1
            return {p: helper.ownership_row(p, "unowned") for p in chunk}

        described = []

        def fake_describe(unit, **kw):
            described.append((unit, clock["now"]))
            return {"type": "simple"}

        output = []
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper.time, "monotonic", side_effect=lambda: clock["now"]))
            stack.enter_context(mock.patch.object(helper.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(helper.os, "scandir", return_value=Scan()))
            stack.enter_context(mock.patch.object(helper, "root_identity", return_value=(8, 1)))
            stack.enter_context(mock.patch.object(helper.os, "readlink", return_value="/usr/bin/payments"))
            stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
            stack.enter_context(mock.patch.object(helper, "process_evidence", return_value={}))
            stack.enter_context(mock.patch.object(helper, "resolve_ownership_chunk", side_effect=fake_chunk))
            stack.enter_context(mock.patch.object(helper, "describe_unit", side_effect=fake_describe))
            mock_sys = stack.enter_context(mock.patch.object(helper, "sys"))
            stack.enter_context(mock.patch("builtins.print", side_effect=lambda value: output.append(value)))
            mock_sys.argv = ["nudgebee-runtime-snapshot"]
            mock_sys.stderr = StringIO()
            self.assertEqual(0, helper.main())

        payload = json.loads(output[0])
        self.assertEqual(1, len(ownership_calls), "the second chunk must not start after the deadline")
        self.assertEqual(["payments.service"], [u for u, _ in described])
        self.assertEqual({"payments.service": {"type": "simple"}}, payload["units"])
        self.assertEqual(1, payload["summary"]["units_described"])
        statuses = {r["path"]: r["ownership_status"] for r in payload["files"]}
        self.assertEqual(3, len(statuses))
        self.assertEqual(1, list(statuses.values()).count("unowned"))
        self.assertEqual(2, list(statuses.values()).count("unavailable"))
        self.assertIn("time_budget_exceeded", payload["limitations"])
        self.assertEqual("partial", payload["coverage"])
        self.assertEqual(3, payload["helper_version"])
        self.assertEqual(1, payload["schema_version"])


USER_SLICE = "/user.slice/user-{uid}.slice/user@{uid}.service"


class SystemdUnitDetectionTests(unittest.TestCase):
    def setUp(self):
        helper._DEADLINE = None
        helper._PKG_DETAIL_CACHE.clear()
        helper._DPKG_READY = None

    def test_systemd_unit_keeps_existing_behaviour(self):
        cases = [
            (["/system.slice/nginx.service"], "nginx.service"),
            (["/system.slice/docker.service/payload"], "docker.service"),
            ([USER_SLICE.format(uid=1000) + "/app.slice/example.service"], "user@1000.service"),
            ([USER_SLICE.format(uid=1000) + "/init.scope"], "user@1000.service"),
            (["/user.slice/user-1000.slice/session-3.scope"], None),
            (["/init.scope"], None),
            (["/system.slice/a.service/b.service"], "a.service"),
            # cgroup v1: first line with a .service wins
            (["/", "/system.slice", "/system.slice/cron.service"], "cron.service"),
            ([], None),
        ]
        for cgroups, expected in cases:
            with self.subTest(cgroups=cgroups):
                self.assertEqual(expected, helper.systemd_unit(cgroups))

    def test_system_service_gets_no_user_fields(self):
        self.assertEqual({}, helper.systemd_user_evidence(["/system.slice/nginx.service"]))
        self.assertEqual({}, helper.systemd_user_evidence(["/system.slice/cron.service", "/system.slice"]))

    def test_recognised_user_services(self):
        cases = [
            (USER_SLICE.format(uid=1000) + "/example.service", "example.service"),
            (USER_SLICE.format(uid=1000) + "/app.slice/example.service", "example.service"),
            (USER_SLICE.format(uid=1000) + "/app.slice/app-gnome.slice/dbus-broker.service", "dbus-broker.service"),
            (USER_SLICE.format(uid=1000) + "/session.slice/pipewire.service", "pipewire.service"),
        ]
        for path, unit in cases:
            with self.subTest(path=path):
                self.assertEqual({"systemd_user_unit": unit, "systemd_user_manager": "user@1000.service"},
                                 helper.systemd_user_evidence([path]))
                self.assertEqual("user@1000.service", helper.systemd_unit([path]))

    def test_user_manager_init_scope_and_session_scopes_attribute_nothing(self):
        for path in (USER_SLICE.format(uid=1000) + "/init.scope",
                     USER_SLICE.format(uid=1000) + "/app.slice/app-firefox-1234.scope",
                     "/user.slice/user-1000.slice/session-3.scope",
                     "/user.slice/user-1000.slice"):
            with self.subTest(path=path):
                self.assertEqual({}, helper.systemd_user_evidence([path]))

    def test_nested_and_ambiguous_paths_attribute_nothing(self):
        ambiguous = [
            "/system.slice/a.service/b.service",
            USER_SLICE.format(uid=1000) + "/app.slice/a.service/b.service",
            USER_SLICE.format(uid=1000) + "/example.service/payload",
            USER_SLICE.format(uid=1000) + "/odd/example.service",
            "/system.slice/container.service" + USER_SLICE.format(uid=1000) + "/x.service",
        ]
        for path in ambiguous:
            with self.subTest(path=path):
                self.assertEqual({"systemd_unit_ambiguous": True}, helper.systemd_user_evidence([path]))
        # Two cgroup lines that disagree are ambiguous too.
        self.assertEqual({"systemd_unit_ambiguous": True}, helper.systemd_user_evidence([
            USER_SLICE.format(uid=1000) + "/a.service", USER_SLICE.format(uid=1000) + "/b.service"]))
        # Agreeing duplicate lines (cgroup v1 hierarchies) are not.
        path = USER_SLICE.format(uid=1000) + "/a.service"
        self.assertEqual("a.service", helper.systemd_user_evidence([path, path])["systemd_user_unit"])

    def test_same_named_service_for_two_users_stays_distinct(self):
        processes = [
            dict(helper.systemd_user_evidence([USER_SLICE.format(uid=uid) + "/app.slice/sync.service"]))
            for uid in (1000, 1001, 1001)
        ]
        self.assertEqual(["user@1000.service", "user@1001.service", "user@1001.service"],
                         [p["systemd_user_manager"] for p in processes])
        self.assertEqual({"sync.service"}, {p["systemd_user_unit"] for p in processes})
        self.assertEqual(2, helper.count_user_units(processes))
        self.assertEqual(0, helper.count_user_units([{"systemd_unit": "nginx.service"},
                                                     {"systemd_unit_ambiguous": True}]))

    def test_main_reports_user_units_without_systemctl_user(self):
        class Entry:
            def __init__(self, name):
                self.name = name

        class Scan:
            def __iter__(self):
                return iter([Entry("101"), Entry("202"), Entry("303"), Entry("404")])

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        from contextlib import ExitStack
        from io import StringIO
        import builtins

        cgroups = {
            "101": "0::/system.slice/nginx.service\n",
            "202": "0::" + USER_SLICE.format(uid=1000) + "/app.slice/sync.service\n",
            "303": "0::" + USER_SLICE.format(uid=1001) + "/app.slice/sync.service\n",
            "404": "0::/system.slice/a.service/b.service\n",
        }
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path == "/proc/sys/kernel/random/boot_id":
                return StringIO("boot")
            parts = path.split("/")
            if len(parts) == 4 and parts[1] == "proc" and parts[2] in cgroups:
                pid, leaf = parts[2], parts[3]
                if leaf == "comm":
                    return StringIO("proc" + pid + "\n")
                if leaf == "cgroup":
                    return StringIO(cgroups[pid])
                if leaf == "maps":
                    return StringIO("")
            return real_open(path, *args, **kwargs)

        calls = []

        def fake_run(args):
            calls.append(list(args))
            return 127, ""

        output = []
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(helper.os, "scandir", return_value=Scan()))
            stack.enter_context(mock.patch.object(helper, "root_identity", return_value=(8, 1)))
            stack.enter_context(mock.patch.object(helper.os, "readlink",
                                                  side_effect=lambda p: "/usr/bin/" + p.split("/")[2]))
            stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
            stack.enter_context(mock.patch.object(helper, "process_evidence", return_value={}))
            stack.enter_context(mock.patch.object(helper, "run", side_effect=fake_run))
            mock_sys = stack.enter_context(mock.patch.object(helper, "sys"))
            stack.enter_context(mock.patch("builtins.print", side_effect=lambda value: output.append(value)))
            mock_sys.argv = ["nudgebee-runtime-snapshot"]
            mock_sys.stderr = StringIO()
            self.assertEqual(0, helper.main())

        payload = json.loads(output[0])
        by_pid = {p["pid"]: p for p in payload["processes"]}
        self.assertEqual("nginx.service", by_pid[101]["systemd_unit"])
        self.assertNotIn("systemd_user_unit", by_pid[101])
        self.assertNotIn("systemd_unit_ambiguous", by_pid[101])
        for pid, manager in ((202, "user@1000.service"), (303, "user@1001.service")):
            self.assertEqual(manager, by_pid[pid]["systemd_unit"], "systemd_unit keeps its meaning")
            self.assertEqual(manager, by_pid[pid]["systemd_user_manager"])
            self.assertEqual("sync.service", by_pid[pid]["systemd_user_unit"])
        self.assertTrue(by_pid[404]["systemd_unit_ambiguous"])
        self.assertEqual("a.service", by_pid[404]["systemd_unit"])
        self.assertNotIn("systemd_user_unit", by_pid[404])
        self.assertEqual(2, payload["summary"]["user_units_not_described"])
        self.assertEqual(1, payload["schema_version"])
        self.assertEqual(3, payload["helper_version"])

        systemctl = [c for c in calls if c and c[0] == "systemctl"]
        self.assertTrue(systemctl, "system units are still described")
        self.assertFalse([c for c in calls if "--user" in c], "systemctl --user must never run")
        self.assertEqual({"a.service", "nginx.service", "user@1000.service", "user@1001.service"},
                         {c[-1] for c in systemctl})
        # B1 path still used: one batched dpkg -S for the four executables.
        searches = [c for c in calls if c[:3] == ["dpkg-query", "-S", "--"]]
        self.assertEqual([["dpkg-query", "-S", "--", "/usr/bin/101", "/usr/bin/202",
                           "/usr/bin/303", "/usr/bin/404"]], searches)

    def test_user_unit_counter_does_not_affect_coverage(self):
        summary = {"processes_denied": 0, "processes_vanished_during_scan": 0,
                   "maps_read_failures": 0, "ownership_unresolved": 0,
                   "user_units_not_described": 7}
        self.assertEqual("complete", helper.calculate_coverage(summary, []))


PROC_NET_HEADER = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
                   "retrnsmt   uid  timeout inode\n")


def proc_net_line(local, remote, state, inode, sl=0):
    return (f"  {sl}: {local} {remote} {state} 00000000:00000000 00:00000000 "
            f"00000000     0        0 {inode} 1 0000000000000000 100 0 0 10 0\n")


def encode_v4(address, port):
    raw = __import__("ipaddress").IPv4Address(address).packed
    return "%08X:%04X" % (int.from_bytes(raw, __import__("sys").byteorder), port)


def encode_v6(address, port):
    raw = __import__("ipaddress").IPv6Address(address).packed
    words = "".join("%08X" % int.from_bytes(raw[i:i + 4], __import__("sys").byteorder)
                    for i in range(0, 16, 4))
    return "%s:%04X" % (words, port)


class FakeProc:
    """A /proc-shaped tree in a temporary directory."""

    def __init__(self, testcase):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        testcase.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        os.makedirs(os.path.join(self.root, "net"))

    def table(self, name, lines):
        with open(os.path.join(self.root, "net", name), "w") as f:
            f.write(PROC_NET_HEADER + "".join(lines))

    def process(self, pid, start_ticks, sockets=(), other_fds=0, stat=True):
        base = os.path.join(self.root, str(pid))
        os.makedirs(os.path.join(base, "fd"))
        if stat:
            with open(os.path.join(base, "stat"), "w") as f:
                f.write(stat_fixture(start_ticks=start_ticks))
        fd = 3
        for inode in sockets:
            os.symlink(f"socket:[{inode}]", os.path.join(base, "fd", str(fd)))
            fd += 1
        for _ in range(other_fds):
            os.symlink("/dev/null", os.path.join(base, "fd", str(fd)))
            fd += 1


import os  # noqa: E402  (used by FakeProc)


class ListenerParsingTests(unittest.TestCase):
    def test_decodes_kernel_little_endian_addresses(self):
        cases = [
            ("ipv4", "0100007F:0277", ("127.0.0.1", 631)),
            ("ipv4", "00000000:0016", ("0.0.0.0", 22)),
            ("ipv4", "0500000A:1538", ("10.0.0.5", 5432)),
            ("ipv6", "00000000000000000000000001000000:0050", ("::1", 80)),
            ("ipv6", "00000000000000000000000000000000:01BB", ("::", 443)),
            ("ipv6", "0000000000000000FFFF00000A01A8C0:1F90", ("::ffff:192.168.1.10", 8080)),
            ("ipv6", "B80D0120000000000000000010000000:0035", ("2001:db8::10", 53)),
        ]
        with mock.patch.object(helper.sys, "byteorder", "little"):
            for family, text, expected in cases:
                with self.subTest(text=text):
                    self.assertEqual(expected, helper.decode_proc_net_address(text, family))
        with mock.patch.object(helper.sys, "byteorder", "big"):
            self.assertEqual(("127.0.0.1", 631), helper.decode_proc_net_address("7F000001:0277", "ipv4"))
        for bad in ("0100007F", "0100007F:27", "01007F:0277", "ZZ00007F:0277"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                helper.decode_proc_net_address(bad, "ipv4")

    def test_tcp_keeps_only_listen_state(self):
        text = PROC_NET_HEADER + "".join([
            proc_net_line(encode_v4("0.0.0.0", 22), encode_v4("0.0.0.0", 0), "0A", 1001),
            proc_net_line(encode_v4("127.0.0.1", 5432), encode_v4("0.0.0.0", 0), "0A", 1002),
            proc_net_line(encode_v4("10.0.0.5", 22), encode_v4("10.0.0.9", 51000), "01", 1003),
            proc_net_line(encode_v4("10.0.0.5", 22), encode_v4("10.0.0.9", 51001), "06", 0),
            "   9: garbage\n",
        ])
        items, rejected = helper.parse_proc_net_table(text, "tcp", "ipv4")
        self.assertEqual(1, rejected)
        self.assertEqual([("0.0.0.0", 22, 1001), ("127.0.0.1", 5432, 1002)],
                         [(i["local_address"], i["local_port"], i["socket_inode"]) for i in items])
        self.assertEqual({"listen"}, {i["state"] for i in items})
        self.assertEqual({("tcp", "ipv4")}, {(i["protocol"], i["family"]) for i in items})

    def test_udp_keeps_only_unconnected_sockets(self):
        text = PROC_NET_HEADER + "".join([
            proc_net_line(encode_v6("::", 5353), encode_v6("::", 0), "07", 2001),
            proc_net_line(encode_v6("::1", 323), encode_v6("::", 0), "07", 2002),
            proc_net_line(encode_v6("2001:db8::10", 40000), encode_v6("2001:db8::53", 53), "01", 2003),
            proc_net_line(encode_v6("2001:db8::10", 40001), encode_v6("2001:db8::53", 53), "07", 2004),
            proc_net_line(encode_v6("::ffff:10.0.0.5", 161), encode_v6("::", 0), "07", 2005),
        ])
        items, rejected = helper.parse_proc_net_table(text, "udp", "ipv6")
        self.assertEqual(0, rejected)
        self.assertEqual([("::", 5353), ("::1", 323), ("::ffff:10.0.0.5", 161)],
                         [(i["local_address"], i["local_port"]) for i in items])
        self.assertEqual({"unconnected"}, {i["state"] for i in items})


class ListenerCollectionTests(unittest.TestCase):
    def setUp(self):
        helper._DEADLINE = None
        self.proc = FakeProc(self)

    def tearDown(self):
        helper._DEADLINE = None

    def standard_tree(self):
        self.proc.table("tcp", [
            proc_net_line(encode_v4("0.0.0.0", 22), encode_v4("0.0.0.0", 0), "0A", 1001),
            proc_net_line(encode_v4("0.0.0.0", 80), encode_v4("0.0.0.0", 0), "0A", 1002),
            proc_net_line(encode_v4("127.0.0.1", 9000), encode_v4("0.0.0.0", 0), "0A", 1003),
            proc_net_line(encode_v4("10.0.0.5", 8443), encode_v4("0.0.0.0", 0), "0A", 1004),
        ])
        self.proc.table("tcp6", [
            proc_net_line(encode_v6("::", 22), encode_v6("::", 0), "0A", 1005)])
        self.proc.table("udp", [
            proc_net_line(encode_v4("0.0.0.0", 68), encode_v4("0.0.0.0", 0), "07", 1006)])
        self.proc.table("udp6", [])
        self.proc.process(1, 1, sockets=[1001, 1005])          # socket-activated sshd
        self.proc.process(200, 5000, sockets=[1002], other_fds=3)
        self.proc.process(201, 5001, sockets=[1002])          # prefork worker shares the socket
        self.proc.process(300, 7000, sockets=[1003])          # foreign root (container)
        self.proc.process(400, 8000, other_fds=2)             # no sockets

    def foreign_of(self, pid):
        return pid == 300

    def by_port(self, listeners):
        return {(i["protocol"], i["family"], i["local_port"]): i for i in listeners["items"]}

    def test_attributes_holders_including_pid1_shared_and_foreign_root(self):
        self.standard_tree()
        listeners = helper.collect_listeners(self.proc.root, self.foreign_of)
        self.assertEqual("complete", listeners["status"])
        self.assertEqual([], listeners["limitations"])
        self.assertEqual("helper_network_namespace", listeners["scope"])
        items = self.by_port(listeners)
        self.assertEqual([{"pid": 1, "start_ticks": 1, "foreign_root": False}],
                         items[("tcp", "ipv4", 22)]["holders"])
        self.assertEqual([1], [h["pid"] for h in items[("tcp", "ipv6", 22)]["holders"]])
        self.assertEqual([(200, 5000), (201, 5001)],
                         [(h["pid"], h["start_ticks"]) for h in items[("tcp", "ipv4", 80)]["holders"]])
        self.assertEqual([{"pid": 300, "start_ticks": 7000, "foreign_root": True}],
                         items[("tcp", "ipv4", 9000)]["holders"])
        self.assertEqual("127.0.0.1", items[("tcp", "ipv4", 9000)]["local_address"])
        self.assertEqual([], items[("tcp", "ipv4", 8443)]["holders"], "unattributed, not dropped")
        self.assertEqual("10.0.0.5", items[("tcp", "ipv4", 8443)]["local_address"])
        self.assertEqual("unconnected", items[("udp", "ipv4", 68)]["state"])
        self.assertEqual([], items[("udp", "ipv4", 68)]["holders"])
        summary = listeners["summary"]
        self.assertEqual((6, 6, 4, 2), (summary["sockets_seen"], summary["sockets_reported"],
                                        summary["sockets_attributed"], summary["sockets_unattributed"]))
        self.assertEqual(5, summary["processes_fd_scanned"])
        self.assertEqual(0, summary["processes_fd_denied"] + summary["processes_fd_vanished"])

    def test_unknown_root_comparison_omits_foreign_root(self):
        self.standard_tree()
        listeners = helper.collect_listeners(self.proc.root)
        holder = self.by_port(listeners)[("tcp", "ipv4", 9000)]["holders"][0]
        self.assertNotIn("foreign_root", holder)

    def test_permission_denied_and_vanished_processes(self):
        self.standard_tree()
        self.proc.process(500, 9000, sockets=[1004], stat=False)   # vanished: no stat
        real_scandir = os.scandir
        denied_dir = os.path.join(self.proc.root, "200", "fd")

        def scandir(path):
            if path == denied_dir:
                raise PermissionError(path)
            return real_scandir(path)

        with mock.patch.object(helper.os, "scandir", side_effect=scandir):
            listeners = helper.collect_listeners(self.proc.root, self.foreign_of)
        self.assertEqual("partial", listeners["status"])
        self.assertIn("process_fd_denied", listeners["limitations"])
        self.assertEqual(1, listeners["summary"]["processes_fd_denied"])
        self.assertEqual(1, listeners["summary"]["processes_fd_vanished"])
        items = self.by_port(listeners)
        self.assertEqual([201], [h["pid"] for h in items[("tcp", "ipv4", 80)]["holders"]])
        self.assertEqual([], items[("tcp", "ipv4", 8443)]["holders"])

    def test_pid_reused_during_fd_scan_contributes_no_holder(self):
        self.standard_tree()
        real = helper._read_start_ticks
        seen = {}

        def start_ticks(root, pid):
            if pid == 300:
                seen[pid] = seen.get(pid, 0) + 1
                return 7000 if seen[pid] == 1 else 7999
            return real(root, pid)

        with mock.patch.object(helper, "_read_start_ticks", side_effect=start_ticks):
            listeners = helper.collect_listeners(self.proc.root, self.foreign_of)
        self.assertEqual([], self.by_port(listeners)[("tcp", "ipv4", 9000)]["holders"])
        self.assertEqual(1, listeners["summary"]["processes_fd_vanished"])

    def test_listener_and_holder_caps(self):
        self.standard_tree()
        self.proc.process(202, 5002, sockets=[1002])
        with mock.patch.object(helper, "MAX_LISTENERS", 4), \
             mock.patch.object(helper, "MAX_HOLDERS_PER_LISTENER", 2):
            listeners = helper.collect_listeners(self.proc.root, self.foreign_of)
        self.assertEqual("partial", listeners["status"])
        self.assertEqual(["listener_cap_reached", "holder_cap_reached"], listeners["limitations"])
        summary = listeners["summary"]
        self.assertEqual(6, summary["sockets_seen"])
        self.assertEqual(4, summary["sockets_reported"])
        self.assertEqual(2, summary["listeners_dropped_cap"])
        self.assertEqual({"tcp"}, {i["protocol"] for i in listeners["items"]}, "UDP is dropped first")
        port80 = self.by_port(listeners)[("tcp", "ipv4", 80)]
        self.assertEqual([200, 201], [h["pid"] for h in port80["holders"]], "lowest PIDs kept")
        self.assertEqual(1, summary["holders_dropped_cap"])

    def test_fd_cap_stops_reading_a_process(self):
        self.proc.table("tcp", [proc_net_line(encode_v4("0.0.0.0", 80), encode_v4("0.0.0.0", 0), "0A", 1002)])
        self.proc.process(200, 5000, sockets=[1002], other_fds=10)
        reads = []
        real_readlink = os.readlink

        def readlink(path):
            reads.append(path)
            return real_readlink(path)

        with mock.patch.object(helper, "MAX_FDS_PER_PROCESS", 4), \
             mock.patch.object(helper.os, "readlink", side_effect=readlink):
            listeners = helper.collect_listeners(self.proc.root)
        self.assertEqual(4, len(reads))
        self.assertEqual(1, listeners["summary"]["processes_fd_cap_reached"])
        self.assertEqual("partial", listeners["status"])

    def test_time_budget_exhaustion_keeps_unattributed_items(self):
        self.standard_tree()
        helper._DEADLINE = helper.time.monotonic() - 1
        listeners = helper.collect_listeners(self.proc.root, self.foreign_of)
        self.assertEqual("partial", listeners["status"])
        self.assertIn("time_budget_exceeded", listeners["limitations"])
        self.assertEqual(6, len(listeners["items"]))
        self.assertEqual([[]] * 6, [i["holders"] for i in listeners["items"]])
        self.assertEqual(0, listeners["summary"]["processes_fd_scanned"])

    def test_missing_tables_make_collection_partial_or_unavailable(self):
        self.proc.table("tcp", [proc_net_line(encode_v4("0.0.0.0", 22), encode_v4("0.0.0.0", 0), "0A", 1001)])
        listeners = helper.collect_listeners(self.proc.root)
        self.assertEqual("partial", listeners["status"])
        self.assertEqual(["proc_net_unavailable:tcp6", "proc_net_unavailable:udp",
                          "proc_net_unavailable:udp6"], listeners["limitations"])
        self.assertEqual(1, len(listeners["items"]))

        empty = FakeProc(self)
        listeners = helper.collect_listeners(empty.root)
        self.assertEqual("unavailable", listeners["status"])
        self.assertEqual([], listeners["items"])
        self.assertEqual(4, len(listeners["limitations"]))

    def test_empty_but_readable_tables_are_a_complete_empty_set(self):
        for name in ("tcp", "tcp6", "udp", "udp6"):
            self.proc.table(name, [])
        listeners = helper.collect_listeners(self.proc.root)
        self.assertEqual(("complete", []), (listeners["status"], listeners["items"]))

    def test_rejected_lines_make_collection_partial(self):
        self.proc.table("tcp", ["   0: not-an-address 00000000:0000 0A x x x x x 1\n"])
        for name in ("tcp6", "udp", "udp6"):
            self.proc.table(name, [])
        listeners = helper.collect_listeners(self.proc.root)
        self.assertEqual("partial", listeners["status"])
        self.assertIn("proc_net_lines_rejected", listeners["limitations"])
        self.assertEqual(1, listeners["summary"]["lines_rejected"])

    def test_unexpected_failure_is_unavailable_not_fatal(self):
        with mock.patch.object(helper, "collect_listeners", side_effect=RuntimeError("boom")):
            listeners = helper.collect_listeners_safely(lambda pid: None)
        self.assertEqual("unavailable", listeners["status"])
        self.assertEqual(["listener_collection_failed"], listeners["limitations"])
        self.assertEqual([], listeners["items"])


class ListenerPayloadTests(unittest.TestCase):
    def payload(self, listener_items):
        summary = {"processes_denied": 0, "processes_vanished_during_scan": 0,
                   "maps_read_failures": 0, "ownership_unresolved": 0}
        limitations = []
        return summary, limitations, {
            "schema_version": 1, "helper_version": 3, "coverage": "complete",
            "processes": [{"pid": 7, "cwd": "/opt/" + "c" * 300, "executable_path": "/usr/bin/x"}],
            "files": [], "units": {"a.service": {"description": "u" * 300}},
            "summary": summary, "limitations": limitations,
            "listeners": {"status": "complete", "scope": "helper_network_namespace",
                          "limitations": [], "summary": {"sockets_reported": len(listener_items)},
                          "items": listener_items},
        }

    def items(self, count):
        return [{"protocol": "tcp", "family": "ipv4", "local_address": "0.0.0.0",
                 "local_port": 1000 + i, "state": "listen", "socket_inode": 5000 + i,
                 "holders": [{"pid": 10 + i, "start_ticks": 1, "foreign_root": False}]}
                for i in range(count)]

    def test_units_and_cwd_are_dropped_before_listener_items(self):
        summary, limitations, payload = self.payload(self.items(3))
        size_without_optional = len(json.dumps(payload)) - 300 - 300
        old = helper.MAX_PAYLOAD_BYTES
        helper.MAX_PAYLOAD_BYTES = size_without_optional
        try:
            decoded = json.loads(helper.serialize_snapshot(payload, summary, limitations))
        finally:
            helper.MAX_PAYLOAD_BYTES = old
        self.assertNotIn("units", decoded)
        self.assertNotIn("cwd", decoded["processes"][0])
        self.assertEqual(3, len(decoded["listeners"]["items"]), "listener items kept while they fit")
        self.assertEqual("complete", decoded["listeners"]["status"])

    def test_listener_items_dropped_last_keep_status_and_summary(self):
        summary, limitations, payload = self.payload(self.items(200))
        old = helper.MAX_PAYLOAD_BYTES
        helper.MAX_PAYLOAD_BYTES = 2000
        try:
            decoded = json.loads(helper.serialize_snapshot(payload, summary, limitations))
        finally:
            helper.MAX_PAYLOAD_BYTES = old
        listeners = decoded["listeners"]
        self.assertNotIn("items", listeners, "dropped items must not read as an empty set")
        self.assertEqual("partial", listeners["status"])
        self.assertIn("items_dropped_for_size", listeners["limitations"])
        self.assertEqual(200, listeners["summary"]["items_dropped_for_size"])
        self.assertEqual(200, listeners["summary"]["sockets_reported"])
        self.assertIn("optional_evidence_dropped_for_size", decoded["limitations"])
        self.assertEqual("partial", decoded["coverage"])
        self.assertEqual(7, decoded["processes"][0]["pid"], "core evidence kept")

    def test_core_payload_still_fails_closed_with_listeners(self):
        summary, limitations, payload = self.payload(self.items(2))
        payload["files"] = ["core-" * 200]
        old = helper.MAX_PAYLOAD_BYTES
        helper.MAX_PAYLOAD_BYTES = 500
        try:
            with self.assertRaises(helper.PayloadTooLargeError):
                helper.serialize_snapshot(payload, summary, limitations)
        finally:
            helper.MAX_PAYLOAD_BYTES = old


class ListenerMainTests(unittest.TestCase):
    """main() end to end with listener evidence; /proc is faked by path."""

    def setUp(self):
        helper._DEADLINE = None
        helper._PKG_DETAIL_CACHE.clear()
        helper._DPKG_READY = None

    def run_main(self, net_tables):
        from contextlib import ExitStack
        from io import StringIO
        import builtins

        class Entry:
            def __init__(self, name):
                self.name = name

        class Dir:
            def __init__(self, names):
                self.names = names

            def __iter__(self):
                return iter([Entry(n) for n in self.names])

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        texts = {
            "/proc/sys/kernel/random/boot_id": "boot",
            "/proc/4242/comm": "container-app\n",
            "/proc/4242/cgroup": "0::/system.slice/container-app.service\n",
            "/proc/4242/stat": stat_fixture(start_ticks=31337),
            "/proc/1/stat": stat_fixture(start_ticks=1),
            "/proc/1/comm": "systemd\n",
            "/proc/1/cgroup": "0::/init.scope\n",
            "/proc/1/maps": "",
        }
        texts.update({"/proc/net/" + name: PROC_NET_HEADER + "".join(lines)
                      for name, lines in net_tables.items()})
        real_open = builtins.open

        def fake_open(path, *args, **kwargs):
            if path in texts:
                return StringIO(texts[path])
            if str(path).startswith("/proc/"):
                raise FileNotFoundError(path)
            return real_open(path, *args, **kwargs)

        dirs = {"/proc": ["1", "4242"], "/proc/1/fd": ["3"], "/proc/4242/fd": ["4"]}
        links = {"/proc/1/exe": "/usr/lib/systemd/systemd", "/proc/4242/exe": "/usr/bin/container-app",
                 "/proc/1/fd/3": "socket:[777]", "/proc/4242/fd/4": "socket:[555]"}

        def fake_scandir(path):
            if path in dirs:
                return Dir(dirs[path])
            raise FileNotFoundError(path)

        def fake_readlink(path):
            if path in links:
                return links[path]
            raise FileNotFoundError(path)

        output = []
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(helper.os, "scandir", side_effect=fake_scandir))
            stack.enter_context(mock.patch.object(helper.os, "readlink", side_effect=fake_readlink))
            stack.enter_context(mock.patch("builtins.open", side_effect=fake_open))
            stack.enter_context(mock.patch.object(
                helper, "root_identity", side_effect=lambda pid: (8, 1) if pid == 1 else (0, 2)))
            stack.enter_context(mock.patch.object(helper, "process_evidence", return_value={}))
            stack.enter_context(mock.patch.object(helper, "run", return_value=(127, "")))
            mock_sys = stack.enter_context(mock.patch.object(helper, "sys"))
            stack.enter_context(mock.patch("builtins.print", side_effect=lambda value: output.append(value)))
            mock_sys.argv = ["nudgebee-runtime-snapshot"]
            mock_sys.stderr = StringIO()
            mock_sys.byteorder = __import__("sys").byteorder
            self.assertEqual(0, helper.main())
        return json.loads(output[0])

    def test_foreign_root_listener_is_reported_without_host_attribution(self):
        payload = self.run_main({
            "tcp": [proc_net_line(encode_v4("0.0.0.0", 8080), encode_v4("0.0.0.0", 0), "0A", 555),
                    proc_net_line(encode_v4("0.0.0.0", 22), encode_v4("0.0.0.0", 0), "0A", 777)],
            "tcp6": [], "udp": [], "udp6": []})
        self.assertEqual((1, 3), (payload["schema_version"], payload["helper_version"]))
        listeners = payload["listeners"]
        self.assertEqual("complete", listeners["status"])
        by_port = {i["local_port"]: i for i in listeners["items"]}
        self.assertEqual([{"pid": 4242, "start_ticks": 31337, "foreign_root": True}], by_port[8080]["holders"])
        self.assertEqual([{"pid": 1, "start_ticks": 1, "foreign_root": False}], by_port[22]["holders"])
        process = {p["pid"]: p for p in payload["processes"]}[4242]
        self.assertTrue(process["foreign_root"])
        self.assertEqual("container-app.service", process["systemd_unit"])
        self.assertNotIn("/usr/bin/container-app", [f["path"] for f in payload["files"]],
                         "a foreign-root holder gets no host package file")

    def test_old_style_output_is_unchanged_when_listeners_are_unavailable(self):
        payload = self.run_main({})
        self.assertEqual({"schema_version", "helper_version", "observed_at", "boot_id", "coverage",
                          "processes", "files", "units", "summary", "limitations", "listeners"},
                         set(payload))
        self.assertEqual("unavailable", payload["listeners"]["status"])
        self.assertEqual([], payload["listeners"]["items"])
        # Listener gaps never change the package-evidence coverage or limitations.
        self.assertFalse([l for l in payload["limitations"] if "proc_net" in l or "listener" in l])
        self.assertEqual(2, payload["summary"]["processes_collected"])
        self.assertNotIn("sockets_seen", payload["summary"])

if __name__ == "__main__":
    unittest.main(verbosity=2)

