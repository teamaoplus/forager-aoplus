	#!/usr/bin/python3
"""Read-only Debian/Ubuntu process and package ownership snapshot for Nudgebee.

Helper version 2 adds bounded, derived identity evidence for application
mapping: process parent/user/working directory, an interpreter entrypoint
(script, jar, module, main class), systemd unit descriptions and package
section/priority. Helper version 3 adds the optional top-level "listeners"
object: listening TCP and unconnected UDP sockets of the helper's network
namespace, read from /proc/net and attributed to holder PIDs through
/proc/<pid>/fd. It never reports raw command lines, arguments or
environment, and it never writes anything.
"""
import datetime
import ipaddress
import json
import os
import pwd
import re
import subprocess
import sys
import time

HELPER_VERSION = 3
MAX_FIELD = 512                 # longest single string reported from the VM
MAX_UNITS = 256                 # systemd units described per snapshot
MAX_PAYLOAD_BYTES = 900000      # stay below Forager's default 1 MB output cap
TIME_BUDGET_SECONDS = 150       # Nudgebee kills the helper at 180 s
# The total budget is split into phases so that one slow phase cannot starve
# the next: the process scan may use at most PROCESS_SCAN_BUDGET_SECONDS, and
# package ownership must stop UNIT_DESCRIPTION_RESERVE_SECONDS before the
# end, so unit descriptions always keep that much time (plus anything the
# earlier phases left unused).
PROCESS_SCAN_BUDGET_SECONDS = 60
UNIT_DESCRIPTION_RESERVE_SECONDS = 30
SUBPROCESS_TIMEOUT_SECONDS = 20     # per call, never beyond the current phase deadline
DPKG_BATCH_MAX_PATHS = 256          # paths per dpkg-query -S call
DPKG_BATCH_MAX_ARG_BYTES = 64 * 1024
# Listener collection runs between the process scan and package ownership,
# with its own budget capped at the ownership deadline, so it can never use
# the unit-description reserve.
LISTENER_BUDGET_SECONDS = 15
MAX_LISTENERS = 1024                # listener records per snapshot
MAX_HOLDERS_PER_LISTENER = 32       # holder PIDs reported per socket
MAX_FDS_PER_PROCESS = 65536         # /proc/<pid>/fd entries inspected per process
_DEADLINE = None                    # deadline of the phase currently running


# Linux PF_KTHREAD flag from include/linux/sched.h. Kernel threads do not
# expose a normal /proc/<pid>/exe link and are intentionally excluded from
# the user-space process inventory.
PF_KTHREAD = 0x00200000


def stat_is_kernel_thread(stat_text):
    """Return whether a /proc/<pid>/stat record has PF_KTHREAD set.

    The comm field is parenthesized and can contain spaces and parentheses.
    Parse fields after its final closing parenthesis; flags is field 9 overall,
    which is index 6 in this tail (field 3, state, is index 0).
    """
    try:
        fields = stat_text[stat_text.rindex(")") + 2:].split()
        return bool(int(fields[6]) & PF_KTHREAD)
    except (ValueError, IndexError):
        return False


def is_kernel_thread(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as f:
            return stat_is_kernel_thread(f.read())
    except OSError:
        # The process may have exited between the failed exe lookup and this
        # check. In that case it remains a genuine vanished-during-scan event.
        return False


def clip(value, limit=MAX_FIELD):
    return value if len(value) <= limit else value[:limit]


def over_budget():
    return _DEADLINE is not None and time.monotonic() > _DEADLINE


def parse_stat(stat_text):
    """Return (ppid, start_ticks) from a /proc/<pid>/stat record, else (None, None).

    comm may contain spaces and parentheses, so fields are parsed after the
    LAST ')'. In that tail, index 0 is field 3 (state): ppid is index 1 and
    starttime (field 22) is index 19.
    """
    try:
        fields = stat_text[stat_text.rindex(")") + 2:].split()
        return int(fields[1]), int(fields[19])
    except (ValueError, IndexError):
        return None, None


def parse_status_uid(status_text):
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            try:
                return int(parts[1])
            except (IndexError, ValueError):
                return None
    return None


_USER_CACHE = {}


def user_name(uid):
    if uid not in _USER_CACHE:
        try:
            _USER_CACHE[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            _USER_CACHE[uid] = ""
    return _USER_CACHE[uid]


def root_identity(pid):
    """(device, inode) of the process's root directory.

    A process in a container or chroot sees a different root filesystem, so
    paths in its /proc/<pid>/maps are not host paths. Systemd-hardened services
    often have a private mount namespace but share the host root, so comparing
    mount namespaces would wrongly flag them; the root directory is the right test.
    """
    try:
        st = os.stat(f"/proc/{pid}/root")
        return (st.st_dev, st.st_ino)
    except OSError:
        return None


def is_foreign_root(init_root, process_root):
    return init_root is not None and process_root is not None and init_root != process_root


_SCRIPT_EXT = (".py", ".js", ".mjs", ".cjs", ".sh", ".php", ".rb", ".pl", ".jar", ".dll")
_PATHLIKE = re.compile(r"^[\w@%+=:,./~-]+$")
_CLASSLIKE = re.compile(r"^[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)*$")
_MODULELIKE = re.compile(r"^[A-Za-z_][\w$]*(\.[A-Za-z_][\w$]*)*(/[A-Za-z_][\w$.]*)?$")


def _valid_entry(kind, value):
    if not value or len(value) > MAX_FIELD:
        return False
    if kind in ("script", "jar", "assembly"):
        return bool(_PATHLIKE.match(value)) and ("/" in value or value.endswith(_SCRIPT_EXT))
    if kind == "main_class":
        return bool(_CLASSLIKE.match(value))
    if kind == "module":
        return bool(_MODULELIKE.match(value))
    return False



def _entry_python(args):
    value_options = {"-W", "-X", "-Q"}
    flags = {"-B", "-E", "-I", "-O", "-OO", "-s", "-S", "-u", "-v",
             "-q", "-x", "-P"}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-m" and i + 1 < len(args):
            return ("module", args[i + 1])
        if arg.startswith("-m") and len(arg) > 2 and not arg.startswith("--"):
            return ("module", arg[2:])
        if arg == "-c" or (arg.startswith("-c") and len(arg) > 2 and not arg.startswith("--")):
            return None
        if arg == "--":
            return ("script", args[i + 1]) if i + 1 < len(args) else None
        if arg in value_options:
            i += 2
            continue
        if arg.startswith(("-W", "-X", "-Q")) and len(arg) > 2:
            i += 1
            continue
        if arg in flags:
            i += 1
            continue
        if arg.startswith("-"):
            return None
        return ("script", arg)
    return None


_JAVA_VALUE_OPTS = {"-cp", "-classpath", "--class-path", "-p", "--module-path",
                    "--add-modules", "--add-opens", "--add-exports", "--add-reads",
                    "--upgrade-module-path", "--limit-modules", "--patch-module"}



def _entry_java(args):
    value_options = _JAVA_VALUE_OPTS
    no_value = {"-ea", "-enableassertions", "-da", "-disableassertions",
                "-esa", "-enablesystemassertions", "-dsa",
                "-disablesystemassertions", "-server", "-client",
                "-showversion", "-version", "-X"}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-jar" and i + 1 < len(args):
            return ("jar", args[i + 1])
        if arg in ("-m", "--module") and i + 1 < len(args):
            return ("module", args[i + 1])
        if arg.startswith("--module="):
            return ("module", arg.split("=", 1)[1])
        if arg in value_options:
            i += 2
            continue
        if arg in no_value or arg.startswith(("-D", "-X", "-verbose:")):
            i += 1
            continue
        if arg.startswith("-"):
            return None
        return ("main_class", arg)
    return None



def _entry_node(args):
    value_options = {"-r", "--require", "--import", "--loader",
                     "--experimental-loader", "--conditions", "--inspect-port",
                     "--title", "--input-type", "--env-file",
                     "--env-file-if-exists", "--watch-path"}
    flags = {"--watch", "--test", "--check", "--eval", "--print",
             "--no-warnings", "--trace-warnings", "--enable-source-maps",
             "--experimental-strip-types", "--inspect", "--inspect-brk"}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-e", "--eval", "-p", "--print"):
            return None
        if arg == "--":
            return ("script", args[i + 1]) if i + 1 < len(args) else None
        if arg in value_options:
            i += 2
            continue
        if any(arg.startswith(option + "=") for option in value_options):
            i += 1
            continue
        if arg in flags or arg.startswith("--inspect="):
            i += 1
            continue
        if arg.startswith("-"):
            return None
        return ("script", arg)
    return None



def _entry_shell(args):
    flags = {"-s", "-i", "-l", "-e", "-u", "-v", "-x"}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-c", "--command"):
            return None
        if arg in ("-o", "+o"):
            i += 2
            continue
        if arg in flags:
            i += 1
            continue
        if arg.startswith("-") or arg.startswith("+"):
            return None
        return ("script", arg)
    return None



def _entry_first_script(value_opts, inline_opts, flags=()):
    def derive(args):
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in inline_opts:
                return None
            if arg in value_opts:
                i += 2
                continue
            if arg in flags:
                i += 1
                continue
            if arg.startswith("-"):
                return None
            return ("script", arg)
        return None
    return derive


def _entry_dotnet(args):
    value_options = {
        "--additional-deps", "--depsfile", "--runtimeconfig", "--fx-version",
        "--roll-forward", "--roll-forward-on-no-candidate-fx",
        "--additionalprobingpath", "--configfile", "--diagnostics-output",
        "--startup-hook", "--hostfxr-path",
    }
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            return ("assembly", args[i + 1]) if i + 1 < len(args) else None
        if arg == "exec":
            i += 1
            continue
        if arg in value_options:
            i += 2
            continue
        if any(arg.startswith(option + "=") for option in value_options):
            i += 1
            continue
        if arg.startswith("-"):
            return None
        if arg.endswith(".dll"):
            return ("assembly", arg)
        return None
    return None


def _entry_php(args):
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-r", "-R", "-B", "-E"):
            return None
        if arg == "-f" and i + 1 < len(args):
            return ("script", args[i + 1])
        if arg in ("-d", "-c"):
            i += 2
            continue
        if arg == "-n":
            i += 1
            continue
        if arg.startswith("-"):
            return None
        return ("script", arg)
    return None


_INTERPRETERS = (
    (re.compile(r"^python[0-9.]*$"), _entry_python),
    (re.compile(r"^java$"), _entry_java),
    (re.compile(r"^(node|nodejs)$"), _entry_node),
    (re.compile(r"^(bash|sh|dash|zsh|ksh)$"), _entry_shell),
    (re.compile(r"^php[0-9.]*$"), _entry_php),
    (re.compile(r"^ruby[0-9.]*$"), _entry_first_script({"-r", "-I", "-C"}, {"-e"}, {"-w", "-W", "-v", "-E", "-U", "-S", "-s", "-x"})),
    (re.compile(r"^perl[0-9.]*$"), _entry_first_script({"-I", "-M", "-m"}, {"-e", "-E"}, {"-T", "-t", "-w", "-W", "-X", "-n", "-p", "-a", "-F", "-l", "-0", "-s"})),
    (re.compile(r"^dotnet$"), _entry_dotnet),
)


def derive_entrypoint(exe_path, argv, cwd):
    """Derive a bounded entrypoint identity from an interpreter command line.

    Only the program NAMED on the command line is returned (script, jar,
    module, main class). Options, arguments and anything that is not shaped
    like a path or identifier are discarded, so secrets passed as arguments
    cannot leak. Returns None when nothing reliable can be derived.
    """
    base = os.path.basename(exe_path.replace(" (deleted)", ""))
    derive = None
    for pattern, fn in _INTERPRETERS:
        if pattern.match(base):
            derive = fn
            break
    if derive is None or not argv:
        return None
    # Processes may rewrite argv[0] (setproctitle); then argv[1:] is not an
    # argument vector and nothing can be derived reliably.
    first = os.path.basename(argv[0].split(" ", 1)[0])
    if not pattern.match(first):
        return None
    found = derive(argv[1:])
    if not found:
        return None
    kind, value = found
    if not _valid_entry(kind, value):
        return None
    path = ""
    if kind in ("script", "jar", "assembly"):
        if value.startswith("/"):
            path = os.path.normpath(value)
        elif cwd and cwd.startswith("/"):
            path = os.path.normpath(os.path.join(cwd, value))
    entry = {"kind": kind, "value": clip(value)}
    if path:
        entry["path"] = clip(path)
    return entry


def read_cmdline(pid):
    with open(f"/proc/{pid}/cmdline", "rb") as f:
        raw = f.read(8192)
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part][:64]


def process_evidence(pid, exe):
    """Additive per-process identity evidence. Never raises: a field that cannot
    be read is simply absent, and the caller's coverage counters are untouched."""
    base = f"/proc/{pid}"
    out = {}
    try:
        with open(base + "/stat", encoding="ascii", errors="replace") as f:
            ppid, start_ticks = parse_stat(f.read())
        if ppid is not None:
            out["ppid"] = ppid
            out["start_ticks"] = start_ticks
    except OSError:
        pass
    try:
        with open(base + "/status", encoding="utf-8", errors="replace") as f:
            uid = parse_status_uid(f.read())
        if uid is not None:
            out["uid"] = uid
            name = user_name(uid)
            if name:
                out["user"] = clip(name)
    except OSError:
        pass
    cwd = ""
    try:
        cwd = os.readlink(base + "/cwd")
        out["cwd"] = clip(cwd)
    except OSError:
        pass
    try:
        entry = derive_entrypoint(exe, read_cmdline(pid), cwd)
        if entry:
            out["entrypoint"] = entry
    except (OSError, ValueError):
        pass
    return out


def phase_deadlines(start):
    """(process_scan, ownership, final) monotonic deadlines for a run started at start."""
    final = start + TIME_BUDGET_SECONDS
    ownership = final - UNIT_DESCRIPTION_RESERVE_SECONDS
    return min(start + PROCESS_SCAN_BUDGET_SECONDS, ownership), ownership, final


def call_timeout():
    """Seconds one subprocess may run: SUBPROCESS_TIMEOUT_SECONDS, cut to what is
    left of the current phase (never below one second; callers check the budget
    before starting a call)."""
    if _DEADLINE is None:
        return SUBPROCESS_TIMEOUT_SECONDS
    remaining = _DEADLINE - time.monotonic()
    return max(1.0, min(float(SUBPROCESS_TIMEOUT_SECONDS), remaining))


def run(args):
    try:
        p = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=call_timeout(), check=False)
        return p.returncode, p.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def systemd_unit(cgroups):
    for path in cgroups:
        m = re.search(r"(?:^|/)([^/]+\.service)(?:$|/)", path)
        if m:
            return m.group(1)
    return None


_USER_MANAGER = re.compile(r"user@\d+\.service")


def _cgroup_user_unit(path):
    """Interpret one cgroup path: None (no service in it), "ambiguous", or a
    (user_manager, user_unit) tuple -- user_unit is None when the path is the
    user manager itself or a scope under it (init.scope, app-*.scope).

    A user service is recognised only in the exact systemd layout
    user@<uid>.service/(<slice>/)*<name>.service, with the service as the last
    segment. Any other nesting -- a .service inside another .service, a
    non-slice segment between the manager and the service, or sub-cgroups
    below the user service -- is ambiguous and attributes nothing.
    """
    segments = [seg for seg in path.split("/") if seg]
    services = [i for i, seg in enumerate(segments) if seg.endswith(".service")]
    if not services:
        return None
    first = services[0]
    if not _USER_MANAGER.fullmatch(segments[first]):
        return "ambiguous" if len(services) > 1 else None
    manager = segments[first]
    if len(services) == 1:
        return (manager, None)
    if len(services) > 2:
        return "ambiguous"
    unit = services[1]
    if unit != len(segments) - 1:
        return "ambiguous"
    if not all(seg.endswith(".slice") for seg in segments[first + 1:unit]):
        return "ambiguous"
    return (manager, segments[unit])


def systemd_user_evidence(cgroups):
    """Optional process fields for systemd user services, from cgroup paths.

    systemd_unit keeps its meaning (the first .service, user@<uid>.service for
    a user service); these fields are additive. When the cgroup lines disagree
    or the layout is not the recognised one, only systemd_unit_ambiguous is
    reported.
    """
    seen = set()
    for path in cgroups:
        found = _cgroup_user_unit(path)
        if found is not None:
            seen.add(found)
    if not seen:
        return {}
    if "ambiguous" in seen or len(seen) > 1:
        return {"systemd_unit_ambiguous": True}
    manager, unit = seen.pop()
    if unit is None:
        return {}
    return {"systemd_user_unit": clip(unit), "systemd_user_manager": clip(manager)}


def count_user_units(processes):
    """Distinct (user manager, user unit) pairs observed. None is described:
    that would need `systemctl --user` inside each user's manager, which the
    helper deliberately never does."""
    return len({(p["systemd_user_manager"], p["systemd_user_unit"]) for p in processes
                if p.get("systemd_user_unit") and p.get("systemd_user_manager")})


_UNIT_PROPS = ("LoadState", "FragmentPath", "DropInPaths", "ExecStart",
               "WorkingDirectory", "User", "Type", "Description")


def parse_systemctl_show(text):
    props = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            props[key] = value
    return props


def describe_unit(unit, resolve_ownership=True):
    """Facts about one systemd unit from `systemctl show`, or None.

    ExecStart is reported as the executable PATH only; its argument vector is
    never kept. Ownership describes the unit file itself, resolved through
    realpath so merged-/usr aliases (/lib vs /usr/lib) match dpkg's records.
    With resolve_ownership=False the path to look up is left in the internal
    "_fragment_lookup_path" key, so the caller can batch the lookups.
    """
    args = ["systemctl", "show", "--no-pager"]
    for prop in _UNIT_PROPS:
        args += ["-p", prop]
    rc, out = run(args + [unit])
    if rc != 0:
        return None
    props = parse_systemctl_show(out)
    if props.get("LoadState") not in (None, "loaded"):
        return None
    info = {}
    fragment = props.get("FragmentPath", "")
    if fragment:
        info["fragment_path"] = clip(fragment)
        real = os.path.realpath(fragment)
        if real != fragment:
            info["fragment_real_path"] = clip(real)
        if resolve_ownership:
            apply_fragment_ownership(info, owner_for(real))
        else:
            info["_fragment_lookup_path"] = real
    drop_ins = [clip(p) for p in props.get("DropInPaths", "").split() if p][:16]
    if drop_ins:
        info["drop_in_paths"] = drop_ins
    match = re.search(r"\bpath=([^ ;]+)", props.get("ExecStart", ""))
    if match:
        info["exec_path"] = clip(match.group(1))
    for key, field in (("WorkingDirectory", "working_directory"), ("User", "user"),
                       ("Type", "type"), ("Description", "description")):
        if props.get(key):
            info[field] = clip(props[key])
    return info


def apply_fragment_ownership(info, row):
    info["fragment_ownership_status"] = row["ownership_status"]
    if row["owners"]:
        info["fragment_owners"] = row["owners"]


_DPKG_READY = None


def dpkg_database_ready():
    """Whether dpkg-query can answer a lookup it must know the answer to.

    `dpkg-query -S` exits 1 with "no path found" both for a path no package
    owns and when the dpkg database is missing or unreadable (verified on
    dpkg 1.22.6). Exit status alone therefore cannot prove a path is unowned,
    so before reporting that, confirm the database resolves dpkg-query itself.
    Checked once per run.
    """
    global _DPKG_READY
    if _DPKG_READY is None:
        rc, out = run(["dpkg-query", "-S", "--", "/usr/bin/dpkg-query"])
        _DPKG_READY = rc == 0 and out.startswith("dpkg: ")
    return _DPKG_READY


_PKG_DETAIL_CACHE = {}
_DPKG_DETAIL_FORMAT = ("-f=${binary:Package}\t${Version}\t${Architecture}\t${source:Package}"
                       "\t${source:Version}\t${Section}\t${Priority}\t${Essential}\n")


def parse_package_detail(line):
    """Owner record from one _DPKG_DETAIL_FORMAT line, or None if malformed."""
    fields = line.rstrip("\n").split("\t")
    if len(fields) != 8 or not fields[0]:
        return None
    name, version, arch, source_name, source_version, section, priority, essential = fields
    # Nudgebee's existing DEB inventory parser keeps the epoch inline in
    # Version and leaves the separate vm_package epoch column NULL. Mirror
    # that exact identity convention for runtime ownership.
    owner = {"pkg_type": "DEB", "name": name, "version": version, "arch": arch,
             "epoch": None, "source_name": source_name or name,
             "source_version": source_version or version}
    if section:
        owner["section"] = section
    if priority:
        owner["priority"] = priority
    if essential.strip().lower() == "yes":
        owner["essential"] = True
    return owner


def package_owner(package):
    """Owner record for one package, from dpkg-query -W. Returns (status, owner)
    where status is "ok", "unavailable" or "error". Successful lookups are cached
    because the same package owns many files; failures are never cached."""
    cached = _PKG_DETAIL_CACHE.get(package)
    if cached is not None:
        return "ok", dict(cached)
    rc, detail = run(["dpkg-query", "-W", _DPKG_DETAIL_FORMAT, package])
    if rc == 127:
        return "unavailable", None
    if rc != 0:
        return "error", None
    owner = parse_package_detail(detail)
    if owner is None:
        return "error", None
    _PKG_DETAIL_CACHE[package] = owner
    return "ok", dict(owner)


def package_owners(packages):
    """{package: (status, owner)} with one batched dpkg-query -W for the
    packages not already cached.

    Batch output lines are keyed by ${binary:Package}, the same name form
    dpkg-query -S reports. Any package the batch did not return (name form
    differs, malformed line, failed call) falls back to the single-package
    lookup, so the batch can only save calls, never change an answer -- except
    a timed-out or missing dpkg-query (127), which marks the rest unavailable
    rather than repeating the wait once per package.
    """
    result = {}
    missing = [p for p in packages if p not in _PKG_DETAIL_CACHE]
    if missing:
        rc, out = run(["dpkg-query", "-W", _DPKG_DETAIL_FORMAT] + missing)
        if rc == 127:
            for package in missing:
                result[package] = ("unavailable", None)
        elif rc in (0, 1):
            # 1 = some pattern matched nothing; the lines printed are still valid.
            for line in out.splitlines():
                owner = parse_package_detail(line)
                if owner is not None:
                    _PKG_DETAIL_CACHE[owner["name"]] = owner
    for package in packages:
        if package not in result:
            result[package] = package_owner(package)
    return result


_GLOB_CHARS = frozenset("*?[\\")


def ownership_row(path, status, owners=None):
    return {"path": path, "roles": [], "deleted": path.endswith(" (deleted)"),
            "ownership_status": status, "owners": owners or []}


def dpkg_search_pattern(path):
    """dpkg-query -S treats an argument containing * ? [ or \\ as a glob
    pattern; backslash-escape those characters so it matches only this path."""
    if not any(c in _GLOB_CHARS for c in path):
        return path
    return "".join("\\" + c if c in _GLOB_CHARS else c for c in path)


def parse_dpkg_search_output(text):
    """({path: [package, ...]}, {diverted path, ...}) from dpkg-query -S output.

    Owner lines are "pkg-a, pkg-b: /path". Diversion lines ("diversion by
    PKG from: /path", "diversion by PKG to: /path", "local diversion from: /path")
    describe dpkg-divert state, not ownership: they are never read as package
    names, only their path is recorded. Any line whose package field is not a
    list of package names is skipped.
    """
    owned, diverted = {}, set()
    for line in text.splitlines():
        if line.startswith("diversion by ") or line.startswith("local diversion "):
            if ": " in line:
                diverted.add(line.split(": ", 1)[1])
            continue
        if ": " not in line:
            continue
        package_field, path = line.split(": ", 1)
        packages = package_field.split(", ")
        if not path or any(not p or " " in p for p in packages):
            continue
        names = owned.setdefault(path, [])
        for package in packages:
            if package not in names:
                names.append(package)
    return owned, diverted


def ownership_queries(paths):
    """Plan the dpkg-query -S calls for paths: (immediate_rows, chunks).

    Deleted mappings are intentionally unresolved: dpkg owns the current
    pathname, which may not be the inode still mapped by the process. A path
    containing a newline cannot be matched back from dpkg's line output. Paths
    with glob characters are queried alone, so an escaping mistake could never
    attribute another path's owner. The rest are batched by count and bytes.
    """
    immediate, single, batchable = {}, [], []
    for path in paths:
        if path in immediate:
            continue
        if path.endswith(" (deleted)") or "\n" in path:
            immediate[path] = ownership_row(path, "unavailable")
        elif any(c in _GLOB_CHARS for c in path):
            single.append(path)
        else:
            batchable.append(path)
    chunks = [[path] for path in dict.fromkeys(single)]
    chunk, size = [], 0
    for path in dict.fromkeys(batchable):
        length = len(path.encode("utf-8", "surrogateescape")) + 1
        if chunk and (len(chunk) >= DPKG_BATCH_MAX_PATHS or size + length > DPKG_BATCH_MAX_ARG_BYTES):
            chunks.append(chunk)
            chunk, size = [], 0
        chunk.append(path)
        size += length
    if chunk:
        chunks.append(chunk)
    return immediate, chunks


def resolve_ownership_chunk(chunk):
    """{path: row} for one dpkg-query -S call over the paths in chunk."""
    rc, out = run(["dpkg-query", "-S", "--"] + [dpkg_search_pattern(p) for p in chunk])
    if rc == 127:
        return {path: ownership_row(path, "unavailable") for path in chunk}
    if rc not in (0, 1):
        # Exit status 2 is fatal/unrecoverable (for example, a dpkg database
        # error); never turn it into a known-unowned result.
        return {path: ownership_row(path, "error") for path in chunk}
    owned, diverted = parse_dpkg_search_output(out)
    details = package_owners(sorted({pkg for path in chunk for pkg in owned.get(path, [])}))
    rows = {}
    for path in chunk:
        packages = owned.get(path)
        if not packages:
            if rc == 1 or path in diverted:
                # dpkg-query documents exit status 1 for a query that found
                # nothing for at least one argument. For an exact path with no
                # owner line that is a positive observation (the path is not
                # owned by a package) -- but only if the database is readable.
                # A diverted path with no owner line is the same observation:
                # dpkg prints its diversion and then every owner, and exits 0
                # (verified on dpkg 1.23.7), so it must not depend on whether
                # another path in the same call was missing.
                status = "unowned" if dpkg_database_ready() else "unavailable"
            else:
                # Success, yet no owner line for this path: not an observation.
                status = "error"
            rows[path] = ownership_row(path, status)
            continue
        owners = []
        detail_error = False
        detail_unavailable = False
        for package in packages:
            state, owner = details[package]
            if state == "unavailable":
                detail_unavailable = True
            elif state == "error":
                detail_error = True
            else:
                owners.append(owner)
        if detail_unavailable:
            status = "unavailable"
        elif detail_error or not owners:
            # A partially failed detail lookup cannot safely be called resolved,
            # even when another package owner was returned successfully.
            status = "error"
        else:
            status = "resolved"
        rows[path] = ownership_row(path, status, owners)
    return rows


def resolve_ownership(paths, limitations):
    """{path: row} for every path, using as few dpkg-query calls as possible.
    Chunks not started before the current phase deadline are "unavailable"."""
    rows, chunks = ownership_queries(paths)
    for index, chunk in enumerate(chunks):
        if over_budget():
            add_limitation(limitations, "time_budget_exceeded")
            for pending in chunks[index:]:
                for path in pending:
                    rows[path] = ownership_row(path, "unavailable")
            break
        rows.update(resolve_ownership_chunk(chunk))
    return rows


def owner_for(path):
    return resolve_ownership([path], [])[path]


def add_limitation(limitations, name):
    if name not in limitations:
        limitations.append(name)


def calculate_coverage(summary, limitations):
    # Keep the pre-v2 rule exactly: optional evidence counters do not enter it.
    return "complete" if not any(summary[k] for k in (
        "processes_denied", "processes_vanished_during_scan", "maps_read_failures",
        "ownership_unresolved")) and not limitations else "partial"


def collect_file_ownership(files, summary, limitations):
    """Resolve file ownership until the deadline; mark the unprocessed tail unavailable."""
    file_rows = []
    paths = sorted(files)
    rows = resolve_ownership(paths, limitations)
    for path in paths:
        row = rows[path]
        row["roles"] = sorted(files[path])
        file_rows.append(row)
        status = row["ownership_status"]
        if status == "resolved":
            summary["ownership_resolved"] += 1
        elif status == "unowned":
            # A known-unowned path is a positive observation, not an uncertainty.
            summary["ownership_unowned"] += 1
        else:
            summary["ownership_unresolved"] += 1

    summary["unique_files_seen"] = len(file_rows)
    return file_rows


def collect_unit_descriptions(processes, summary, limitations):
    """Describe distinct observed systemd units, respecting both unit and time caps."""
    units = {}
    unit_names = sorted({p.get("systemd_unit") for p in processes if p.get("systemd_unit")})
    for index, unit_name in enumerate(unit_names):
        if index >= MAX_UNITS:
            summary["units_unavailable"] += len(unit_names) - index
            break
        if over_budget():
            add_limitation(limitations, "time_budget_exceeded")
            summary["units_unavailable"] += len(unit_names) - index
            break
        description = describe_unit(unit_name, resolve_ownership=False)
        if description is None:
            summary["units_unavailable"] += 1
        else:
            units[unit_name] = description
            summary["units_described"] += 1
    lookups = sorted({d["_fragment_lookup_path"] for d in units.values()
                      if d.get("_fragment_lookup_path")})
    rows = resolve_ownership(lookups, limitations) if lookups else {}
    for description in units.values():
        path = description.pop("_fragment_lookup_path", None)
        if path:
            apply_fragment_ownership(description, rows[path])
    return units


# --- Listening sockets (helper version 3) --------------------------------

# (file under /proc/net, protocol, family)
_PROC_NET_TABLES = (("tcp", "tcp", "ipv4"), ("tcp6", "tcp", "ipv6"),
                    ("udp", "udp", "ipv4"), ("udp6", "udp", "ipv6"))
_TCP_LISTEN = "0A"          # TCP_LISTEN in include/net/tcp_states.h
_UDP_UNCONNECTED = "07"     # TCP_CLOSE: a UDP socket with no connected peer


def decode_proc_net_address(text, family):
    """(address, port) from a /proc/net/{tcp,udp}[6] "ADDR:PORT" field.

    The kernel prints the address as 32-bit words in host byte order (%08X of
    a network-order value) and the port already in host order. IPv4-mapped
    IPv6 addresses are written ::ffff:a.b.c.d explicitly, because str() of
    them differs between Python versions.
    """
    hex_address, hex_port = text.split(":")
    width = 8 if family == "ipv4" else 32
    if len(hex_address) != width or len(hex_port) != 4:
        raise ValueError("unexpected address width")
    raw = b"".join(int(hex_address[i:i + 8], 16).to_bytes(4, sys.byteorder)
                   for i in range(0, width, 8))
    port = int(hex_port, 16)
    if family == "ipv4":
        return str(ipaddress.IPv4Address(raw)), port
    address = ipaddress.IPv6Address(raw)
    if address.ipv4_mapped is not None:
        return "::ffff:" + str(address.ipv4_mapped), port
    return address.compressed, port


def parse_proc_net_table(text, protocol, family):
    """(items, rejected_line_count) for the sockets of one /proc/net table that
    are TCP LISTEN or UDP unconnected (unspecified remote address and port)."""
    items, rejected = [], 0
    for line in text.splitlines()[1:]:
        fields = line.split()
        if not fields:
            continue
        try:
            if len(fields) < 10:
                raise ValueError("short line")
            state = fields[3].upper()
            if protocol == "tcp":
                if state != _TCP_LISTEN:
                    continue
                label = "listen"
            else:
                if state != _UDP_UNCONNECTED:
                    continue
                remote_address, remote_port = decode_proc_net_address(fields[2], family)
                if remote_port != 0 or not ipaddress.ip_address(remote_address).is_unspecified:
                    continue
                label = "unconnected"
            address, port = decode_proc_net_address(fields[1], family)
            inode = int(fields[9])
        except (ValueError, IndexError):
            rejected += 1
            continue
        items.append({"protocol": protocol, "family": family, "local_address": address,
                      "local_port": port, "state": label, "socket_inode": inode})
    return items, rejected


def read_listening_sockets(proc_root, summary, limitations):
    """(items, tables_read) from /proc/net, sorted and capped at MAX_LISTENERS.
    TCP sorts before UDP, so the cap drops UDP records first."""
    items, tables_read = [], 0
    for name, protocol, family in _PROC_NET_TABLES:
        try:
            with open(os.path.join(proc_root, "net", name), encoding="ascii", errors="replace") as f:
                text = f.read()
        except OSError:
            # Missing (for example IPv6 disabled) or unreadable: either way the
            # sockets of this table were not observed.
            add_limitation(limitations, "proc_net_unavailable:" + name)
            continue
        tables_read += 1
        found, rejected = parse_proc_net_table(text, protocol, family)
        items.extend(found)
        summary["lines_rejected"] += rejected
    if summary["lines_rejected"]:
        add_limitation(limitations, "proc_net_lines_rejected")
    items.sort(key=lambda i: (i["protocol"], i["family"], i["local_port"],
                              i["local_address"], i["socket_inode"]))
    summary["sockets_seen"] = len(items)
    if len(items) > MAX_LISTENERS:
        summary["listeners_dropped_cap"] = len(items) - MAX_LISTENERS
        add_limitation(limitations, "listener_cap_reached")
        items = items[:MAX_LISTENERS]
    return items, tables_read


def _read_start_ticks(proc_root, pid):
    try:
        with open(os.path.join(proc_root, str(pid), "stat"), encoding="ascii", errors="replace") as f:
            return parse_stat(f.read())[1]
    except OSError:
        return None


def find_socket_holders(inodes, proc_root, foreign_of, summary, limitations):
    """{inode: [holder, ...]} for the wanted socket inodes, from /proc/<pid>/fd.

    start_ticks is read before and after a process's descriptors; a process
    that vanished or whose PID was reused in between contributes no holder.
    foreign_of(pid) returns True/False when the root comparison is possible,
    else None (the holder then carries no foreign_root field).
    """
    holders = {}
    if not inodes:
        return holders
    try:
        with os.scandir(proc_root) as entries:
            pids = sorted(int(e.name) for e in entries if e.name.isdigit())
    except OSError:
        add_limitation(limitations, "proc_scan_unavailable")
        return holders
    for pid in pids:
        if over_budget():
            add_limitation(limitations, "time_budget_exceeded")
            break
        start_ticks = _read_start_ticks(proc_root, pid)
        if start_ticks is None:
            summary["processes_fd_vanished"] += 1
            continue
        found, inspected, denied, truncated = set(), 0, False, False
        fd_dir = os.path.join(proc_root, str(pid), "fd")
        try:
            with os.scandir(fd_dir) as fds:
                for fd in fds:
                    inspected += 1
                    if inspected > MAX_FDS_PER_PROCESS:
                        truncated = True
                        break
                    if inspected % 1024 == 0 and over_budget():
                        truncated = True
                        add_limitation(limitations, "time_budget_exceeded")
                        break
                    try:
                        target = os.readlink(os.path.join(fd_dir, fd.name))
                    except FileNotFoundError:
                        continue            # descriptor closed while reading
                    except PermissionError:
                        denied = True
                        continue
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target.endswith("]"):
                        try:
                            inode = int(target[8:-1])
                        except ValueError:
                            continue
                        if inode in inodes:
                            found.add(inode)
        except FileNotFoundError:
            summary["processes_fd_vanished"] += 1
            continue
        except PermissionError:
            summary["processes_fd_denied"] += 1
            add_limitation(limitations, "process_fd_denied")
            continue
        except OSError:
            summary["processes_fd_denied"] += 1
            add_limitation(limitations, "process_fd_denied")
            continue
        summary["processes_fd_scanned"] += 1
        if denied:
            summary["processes_fd_denied"] += 1
            add_limitation(limitations, "process_fd_denied")
        if inspected > MAX_FDS_PER_PROCESS:
            summary["processes_fd_cap_reached"] += 1
            add_limitation(limitations, "process_fd_cap_reached")
        if not found:
            continue
        if _read_start_ticks(proc_root, pid) != start_ticks:
            summary["processes_fd_vanished"] += 1   # exited or PID reused mid-read
            continue
        holder = {"pid": pid, "start_ticks": start_ticks}
        foreign = foreign_of(pid)
        if foreign is not None:
            holder["foreign_root"] = bool(foreign)
        for inode in found:
            holders.setdefault(inode, []).append(holder)
        if truncated and over_budget():
            break
    return holders


def _listener_summary():
    return {"sockets_seen": 0, "sockets_reported": 0, "sockets_attributed": 0,
            "sockets_unattributed": 0, "listeners_dropped_cap": 0,
            "holders_dropped_cap": 0, "lines_rejected": 0, "processes_fd_scanned": 0,
            "processes_fd_denied": 0, "processes_fd_vanished": 0,
            "processes_fd_cap_reached": 0}


def collect_listeners(proc_root="/proc", foreign_of=lambda pid: None):
    """The top-level "listeners" object.

    status is "unavailable" when no /proc/net table could be read, "partial"
    when any limitation applies, else "complete". An item without holders is
    a socket whose holder was not identified, never a socket without one.
    Only the helper's own network namespace is examined (scope).
    """
    summary, limitations = _listener_summary(), []
    items, tables_read = read_listening_sockets(proc_root, summary, limitations)
    if tables_read == 0:
        return {"status": "unavailable", "scope": "helper_network_namespace",
                "limitations": limitations, "summary": summary, "items": []}
    wanted = {i["socket_inode"] for i in items if i["socket_inode"] > 0}
    holders = find_socket_holders(wanted, proc_root, foreign_of, summary, limitations)
    for item in items:
        found = sorted(holders.get(item["socket_inode"], []), key=lambda h: h["pid"])
        if len(found) > MAX_HOLDERS_PER_LISTENER:
            summary["holders_dropped_cap"] += len(found) - MAX_HOLDERS_PER_LISTENER
            add_limitation(limitations, "holder_cap_reached")
            found = found[:MAX_HOLDERS_PER_LISTENER]
        item["holders"] = [dict(h) for h in found]
        summary["sockets_attributed" if found else "sockets_unattributed"] += 1
    summary["sockets_reported"] = len(items)
    return {"status": "partial" if limitations else "complete",
            "scope": "helper_network_namespace", "limitations": limitations,
            "summary": summary, "items": items}


def collect_listeners_safely(foreign_of):
    """collect_listeners, but never let listener evidence break the snapshot."""
    try:
        return collect_listeners("/proc", foreign_of)
    except Exception:  # noqa: BLE001 - optional evidence must fail closed to "unavailable"
        return {"status": "unavailable", "scope": "helper_network_namespace",
                "limitations": ["listener_collection_failed"],
                "summary": _listener_summary(), "items": []}


class PayloadTooLargeError(RuntimeError):
    pass


def serialize_snapshot(payload, summary, limitations):
    """Serialize under the output cap, dropping only optional evidence: unit
    descriptions with cwd/entrypoint first, then listener items."""
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        payload.pop("units", None)
        for process in payload.get("processes", []):
            process.pop("cwd", None)
            process.pop("entrypoint", None)
        add_limitation(limitations, "optional_evidence_dropped_for_size")
        payload["limitations"] = list(limitations)
        payload["coverage"] = calculate_coverage(summary, limitations)
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    listeners = payload.get("listeners")
    if len(encoded) > MAX_PAYLOAD_BYTES and isinstance(listeners, dict) and listeners.get("items"):
        # Then listener items, keeping status and summary; the missing items are
        # flagged, so this can never read as an empty listener set.
        listeners["summary"]["items_dropped_for_size"] = len(listeners.pop("items"))
        add_limitation(listeners.setdefault("limitations", []), "items_dropped_for_size")
        if listeners.get("status") == "complete":
            listeners["status"] = "partial"
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        raise PayloadTooLargeError(
            f"runtime snapshot core payload is {len(encoded)} bytes; "
            f"maximum is {MAX_PAYLOAD_BYTES}"
        )
    return encoded.decode("utf-8")


def main():
    global _DEADLINE
    scan_deadline, ownership_deadline, final_deadline = phase_deadlines(time.monotonic())
    _DEADLINE = scan_deadline

    if len(sys.argv) != 1:
        print("this helper accepts no arguments", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print("runtime snapshot helper must be run as root", file=sys.stderr)
        return 1

    processes, files = [], {}
    summary = {
        "processes_seen": 0,
        "processes_collected": 0,
        "processes_denied": 0,
        "processes_vanished_during_scan": 0,
        "kernel_threads_skipped": 0,
        "foreign_root_processes": 0,
        "entrypoints_derived": 0,
        "units_described": 0,
        "units_unavailable": 0,
        "user_units_not_described": 0,
        "maps_read_failures": 0,
        "unique_files_seen": 0,
        "ownership_resolved": 0,
        "ownership_unowned": 0,
        "ownership_unresolved": 0,
    }
    limitations = []

    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            boot_id = f.read().strip()
    except OSError:
        boot_id = None
        add_limitation(limitations, "boot_id_unavailable")

    # Capture PID 1's root exactly once; compare root identity, not mount namespace,
    # because systemd services may have private mount namespaces but share host root.
    # Capture PID 1's root exactly once; compare root identity, not mount namespace,
    # because systemd services may have private mount namespaces but share host root.
    init_root = root_identity(1)

    # If PID 1's root cannot be read, fall back to the helper's own host root.
    # The helper runs on the host, so "/" provides a valid host-root baseline.
    if init_root is None:
        try:
            st = os.stat("/")
            init_root = (st.st_dev, st.st_ino)
        except OSError:
            pass

    # If both checks fail, retain the limitation and avoid unsafe attribution.
    if init_root is None:
        add_limitation(limitations, "pid1_root_identity_unavailable")
    try:
        proc_entries = os.scandir("/proc")
        with proc_entries:
            for entry in proc_entries:
                if not entry.name.isdigit():
                    continue
                if over_budget():
                    add_limitation(limitations, "time_budget_exceeded")
                    break

                summary["processes_seen"] += 1
                pid = int(entry.name)
                base = f"/proc/{pid}"
                try:
                    with open(base + "/comm", encoding="utf-8", errors="replace") as f:
                        name = f.read().strip()
                    exe = os.readlink(base + "/exe")
                    with open(base + "/cgroup", encoding="utf-8", errors="replace") as f:
                        cgroups = [line.rstrip("\n").split(":", 2)[-1] for line in f]

                    process = {
                        "pid": pid,
                        "name": clip(name),
                        "executable_path": clip(exe),
                        "cgroup_paths": [clip(p) for p in cgroups[:64]],
                        "systemd_unit": systemd_unit(cgroups),
                        "mapped_library_paths": [],
                    }
                    process.update(systemd_user_evidence(cgroups))

                    process_root = init_root if pid == 1 else root_identity(pid)
                    foreign = is_foreign_root(init_root, process_root)
                    if foreign:
                        process["foreign_root"] = True
                        summary["foreign_root_processes"] += 1
                        # Never query maps or add executable/library paths from
                        # another root filesystem to the host package inventory.
                        processes.append(process)
                        summary["processes_collected"] += 1
                        continue

                    if init_root is None or process_root is None:
                        # Without both sides of the comparison, a process cannot
                        # safely be attributed to the host root. Keep the process
                        # record, but omit its executable and mapped-library paths.
                        add_limitation(limitations, "process_root_identity_unavailable")
                        processes.append(process)
                        summary["processes_collected"] += 1
                        continue

                    evidence = process_evidence(pid, exe)
                    process.update(evidence)
                    if "entrypoint" in evidence:
                        summary["entrypoints_derived"] += 1

                    if over_budget():
                        # Preserve the process and its optional identity evidence,
                        # but do not begin another potentially large maps read.
                        add_limitation(limitations, "time_budget_exceeded")
                        processes.append(process)
                        summary["processes_collected"] += 1
                        continue

                    libs = set()
                    with open(base + "/maps", encoding="utf-8", errors="replace") as f:
                        for line in f:
                            parts = line.rstrip("\n").split(None, 5)
                            if len(parts) < 6 or not parts[5].startswith("/"):
                                continue
                            path = parts[5]
                            if ".so" in path:
                                libs.add(path)

                    process["mapped_library_paths"] = [clip(path) for path in sorted(libs)]
                    processes.append(process)
                    files.setdefault(exe, set()).add("executable")
                    for library in libs:
                        files.setdefault(library, set()).add("shared_library")
                    summary["processes_collected"] += 1

                except FileNotFoundError:
                    # Kernel threads have no /proc/<pid>/exe; they are not
                    # userland evidence and are intentionally not a coverage gap.
                    if is_kernel_thread(pid):
                        summary["kernel_threads_skipped"] += 1
                    else:
                        summary["processes_vanished_during_scan"] += 1
                except PermissionError:
                    summary["processes_denied"] += 1
                except OSError:
                    summary["maps_read_failures"] += 1
    except OSError:
        add_limitation(limitations, "proc_scan_unavailable")

    # Listeners right after the process scan, so holder PIDs and start_ticks
    # still match the process records.
    _DEADLINE = min(time.monotonic() + LISTENER_BUDGET_SECONDS, ownership_deadline)

    def foreign_of(pid):
        if init_root is None:
            return None
        process_root = init_root if pid == 1 else root_identity(pid)
        if process_root is None:
            return None
        return is_foreign_root(init_root, process_root)

    listeners = collect_listeners_safely(foreign_of)

    _DEADLINE = ownership_deadline
    file_rows = collect_file_ownership(files, summary, limitations)
    _DEADLINE = final_deadline
    units = collect_unit_descriptions(processes, summary, limitations)
    summary["user_units_not_described"] = count_user_units(processes)

    payload = {
        "schema_version": 1,
        "helper_version": HELPER_VERSION,
        "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "boot_id": boot_id,
        "coverage": calculate_coverage(summary, limitations),
        "processes": processes,
        "files": file_rows,
        "units": units,
        "summary": summary,
        "limitations": limitations,
        "listeners": listeners,
    }
    try:
        output = serialize_snapshot(payload, summary, limitations)
    except PayloadTooLargeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(output)
    return 0

if __name__ == "__main__":
    sys.exit(main())

