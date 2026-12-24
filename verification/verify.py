#!/usr/bin/env python3
"""Select and execute isolated verification checks. Python stdlib only."""
import argparse, concurrent.futures, errno, fnmatch, json, os, pathlib
import resource, selectors, shutil, signal, subprocess, sys, time, uuid

PHASES = ("dev", "merge", "production", "post-deploy")
RISKS = ("low", "medium", "high", "critical")
MAX_LOG = 256 * 1024


def matches(path, patterns):
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


def select(policy, paths, phase, all_checks=False):
    checks = {c["id"]: c for c in policy["checks"]}
    components = policy["components"]
    risk, affected, unknown = 0, set(), []
    for path in sorted(set(paths)):
        matching = [k for k, v in components.items() if matches(path, v["paths"])]
        if not matching:
            unknown.append(path)
        affected.update(matching)
    if unknown or all_checks:
        affected.update(components)
        risk = len(RISKS) - 1
    queue = list(affected)
    while queue:
        component = queue.pop()
        detail = components[component]
        risk = max(risk, RISKS.index(detail["risk"]))
        for dependent in detail.get("dependents", []):
            if dependent not in affected:
                affected.add(dependent)
                queue.append(dependent)
    wanted = set(policy["mandatory"].get(phase, []))
    for component in affected:
        wanted.update(components[component]["checks"])
    if all_checks or unknown:
        wanted.update(checks)
    eligible = [dict(checks[k]) for k in sorted(wanted) if phase in checks[k]["phases"]]
    superseded = {item for check in eligible for item in check.get("supersedes", [])}
    eligible = [c for c in eligible if c["id"] not in superseded]
    for check in eligible:
        check["lane"] = check.get("lane", "native")
        check["environment"] = check.get("env_by_phase", {}).get(phase, {})
    blockers = []
    if phase != "dev" and not eligible:
        blockers.append("No eligible verification checks configured")
    if phase in ("merge", "production") and risk >= RISKS.index("high"):
        # High-risk changes must not silently run only a generic smoke test.
        required = set(policy.get("high_risk_required", {}).get(phase, []))
        if not required:
            blockers.append("High-risk requirements not configured")
        for kind in sorted(required):
            if not any(c["kind"] == kind and c.get("required", True) for c in eligible):
                blockers.append("Missing required high-risk check kind: " + kind)
    return {"phase": phase, "risk": RISKS[risk], "paths": sorted(set(paths)),
            "components": sorted(affected), "unknown_paths": unknown,
            "checks": eligible, "superseded": sorted(superseded), "blockers": blockers}


def git_paths(root, base):
    sha = subprocess.check_output(["git", "rev-parse", "--verify", base + "^{commit}"],
                                  cwd=root, text=True, timeout=15).strip()
    a = subprocess.check_output(["git", "diff", "--name-only", "-z", "--no-renames",
                                 sha, "--"], cwd=root, timeout=30)
    b = subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard",
                                 "-z"], cwd=root, timeout=30)
    return sorted({os.fsdecode(p) for p in (a + b).split(b"\0") if p})


def capture(argv, cwd, timeout, max_log=MAX_LOG, memory_mb=0, extra_env=None):
    """Run one subprocess in its own session; retain bounded beginning and end."""
    first, tail, total = bytearray(), bytearray(), 0
    proc = None
    retries = 0
    start = time.monotonic()
    timed_out = False
    error = ""
    def limit():
        if memory_mb:
            cap = memory_mb * 1024 * 1024
            _, hard = resource.getrlimit(resource.RLIMIT_AS)
            resource.setrlimit(resource.RLIMIT_AS, (cap if hard < 0 else min(cap, hard), hard))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def kill(sig):
        if proc is not None:
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                pass
    def stop(_sig, _frame):
        raise KeyboardInterrupt
    old_term = signal.signal(signal.SIGTERM, stop)
    safe = {"PATH","HOME","LANG","LC_ALL","LC_CTYPE","TMPDIR","TMP","TEMP","TERM","NO_COLOR","CI",
            "CARGO_HOME","CARGO_TARGET_DIR","CARGO_NET_OFFLINE","CARGO_INCREMENTAL","CARGO_PROFILE_DEV_DEBUG","RUSTUP_HOME","RUSTUP_TOOLCHAIN"}
    child_env = {k:v for k,v in os.environ.items() if k in safe}
    for k,v in (extra_env or {}).items():
        if k not in {"PROPTEST_CASES","LOOM_MAX_PREEMPTIONS","FUZZ_SECONDS"}:
            raise ValueError("unreviewed verification environment variable")
        child_env[k] = str(v)
    child_env["CARGO_BUILD_JOBS"] = "2"
    try:
        while True:
            try:
                proc = subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        start_new_session=True, preexec_fn=limit, env=child_env)
                break
            except OSError as ex:
                if ex.errno in (errno.EAGAIN, errno.EINTR) and retries == 0:
                    retries += 1
                    time.sleep(0.2)
                    continue
                error = str(ex)
                return {"status": "unsupported" if ex.errno == errno.ENOENT else "error",
                        "code": None, "retries": retries, "bytes": 0, "error": error,
                        "output": ""}
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while True:
                remaining = timeout - (time.monotonic() - start)
                if remaining <= 0:
                    timed_out = True
                    break
                if not sel.get_map():
                    if proc.poll() is not None:
                        break
                    time.sleep(min(0.05, remaining))
                    continue
                for key, _ in sel.select(min(remaining, 0.25)):
                    buf = os.read(key.fd, 65536)
                    if not buf:
                        sel.unregister(key.fileobj)
                        continue
                    total += len(buf)
                    n = max_log // 2 - len(first)
                    if n > 0:
                        first.extend(buf[:n])
                    tail.extend(buf[max(n, 0):])
                    if len(tail) > max_log // 2:
                        del tail[:-max_log // 2]
        if timed_out:
            kill(signal.SIGTERM)
            time.sleep(0.2)
        code = proc.poll()
        if not timed_out and code is None:
            code = proc.wait(timeout=1)
        status = "timeout" if timed_out else ("passed" if code == 0 else "failed")
        omitted = total - len(first) - len(tail)
        separator = (("\n... %d output bytes omitted ...\n" % omitted).encode()
                     if omitted > 0 else b"")
        return {"status": status, "code": code, "retries": retries, "bytes": total,
                "error": error, "output": bytes(first + separator + tail).decode("utf-8", "replace"),
                "truncated": omitted > 0}
    finally:
        if proc is not None:
            # Kill descendants of this check only, including children holding inherited pipes.
            kill(signal.SIGKILL)
            proc.wait()
            proc.stdout.close()
        signal.signal(signal.SIGTERM, old_term)


def execute(check, root, logdir):
    started = time.time()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    cwd = (pathlib.Path(root) / check.get("cwd", ".")).resolve()
    root = pathlib.Path(root).resolve()
    if not cwd.is_relative_to(root):
        raise ValueError("check cwd outside project")
    tool = check["argv"][0]
    ver = capture(check.get("version_argv", [tool, "--version"]), cwd, 12, 4096)
    result = capture(check["argv"], cwd, check.get("timeout_s", 120),
                     memory_mb=check.get("memory_mb", 0), extra_env=check.get("environment", {}))
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    output = result.pop("output")
    if check.get("kind") == "targeted-tests" and result["status"] == "passed" and "running 0 tests" in output and not any(line.startswith("running ") and line != "running 0 tests" for line in output.splitlines()):
        result["status"] = "blocked"
        result["error"] = "Targeted test filter matched zero tests"
    # File names are generated from policy identifiers, never from changed paths.
    if not check["id"].replace("-", "").replace("_", "").isalnum():
        raise ValueError("invalid check id")
    path = pathlib.Path(logdir) / (check["id"] + ".log")
    path.write_text(output, encoding="utf-8")
    row = {"id": check["id"], "tool": tool, "version": ver["output"].strip()[:4096],
           "version_status": ver["status"], "component": check.get("component"),
           "invariant": check.get("invariant"), "evidence_kind": check["kind"],
           "required": check.get("required", True), "start_unix": started,
           "duration_seconds": round(time.time() - started, 3),
           "cpu_seconds": round(usage.ru_utime + usage.ru_stime -
                                before.ru_utime - before.ru_stime, 3),
           "peak_child_rss_kib": usage.ru_maxrss, "memory_limit_mb": check.get("memory_mb"),
           "log": path.name, "recommendation": check.get("recommendation"),
           **result}
    return row


def run_plan(plan, root, jobs, report_root):
    report_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory = report_root / ("run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) +
                               "-" + uuid.uuid4().hex[:8])
    directory.mkdir(mode=0o700)
    # Serialize checks sharing a compilation cache or other named resource.
    lanes = {}
    for check in plan["checks"]:
        lanes.setdefault(check.get("lock", check["id"]), []).append(check)
    def lane(checks):
        rows = []
        for check in checks:
            try:
                # This single-threaded monitor owns child signals and limit setup.
                p = subprocess.run([sys.executable, "-B", __file__, "_execute",
                                    json.dumps(check), str(root), str(directory)],
                                   capture_output=True, text=True)
                if p.returncode:
                    raise RuntimeError(p.stderr[-4096:])
                rows.append(json.loads(p.stdout))
            except Exception as ex:
                rows.append({"id": check["id"], "required": check.get("required", True),
                             "status": "error", "error": str(ex)[:4096]})
        return rows
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        results = [r for rs in pool.map(lane, lanes.values()) for r in rs]
    failed = bool(plan["blockers"]) or any(
        r["status"] != "passed" and (r["required"] or r["status"] != "unsupported")
        for r in results)
    summary = {**plan, "results": sorted(results, key=lambda x: x["id"]),
               "passed": not failed, "report_path": str(directory / "report.json"),
               "resource_note": "Peak child RSS is Linux child high-water mark, not aggregate process-tree RSS; CPU includes version probe. Memory cap is per child address space."}
    (directory / "report.json").write_text(json.dumps(summary, indent=2) + "\n")
    (directory / ".complete").touch()
    # Keep only eight completed directories produced by this runner.
    completed = sorted((p for p in report_root.glob("run-*") if p.is_dir()
                        and not p.is_symlink() and (p / ".complete").is_file()
                        and (p / "report.json").is_file()), reverse=True)
    for old in completed[8:]:
        if old != directory:
            shutil.rmtree(old)
    return summary


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_execute":
        print(json.dumps(execute(json.loads(sys.argv[2]), sys.argv[3], sys.argv[4])))
        return 0
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1])
    p.add_argument("--policy", type=pathlib.Path)
    p.add_argument("--phase", choices=PHASES, default="dev")
    p.add_argument("--base", help="explicit Git base commit for merge or production")
    p.add_argument("--all", action="store_true")
    p.add_argument("--plan", action="store_true")
    p.add_argument("--jobs", type=int, default=1, choices=range(1, 5))
    p.add_argument("--report-root", type=pathlib.Path)
    p.add_argument("--lane", help="Run only an explicitly selected CI lane; not a complete gate")
    args = p.parse_args()
    root = args.root.resolve()
    policy = json.loads((args.policy or root / "verification/policy.json").read_text())
    if args.phase != "dev" and not (args.base or args.all):
        p.error("non-development phases require --base or --all")
    paths = [] if args.all else git_paths(root, args.base or "HEAD")
    # Reports are generated artifacts, not relevant changes.
    paths = [p for p in paths if not p.startswith(".verification-runs/")]
    plan = select(policy, paths, args.phase, args.all)
    if args.lane:
        if args.lane not in {c.get("lane", "native") for c in policy["checks"]}:
            p.error("unknown verification lane")
        plan["all_planned_checks"] = [c["id"] for c in plan["checks"]]
        plan["checks"] = [c for c in plan["checks"] if c.get("lane", "native") == args.lane]
        plan["coverage_scope"] = "partial lane: " + args.lane
    else:
        plan["coverage_scope"] = "all selected checks"
    result = plan if args.plan else run_plan(plan, root, args.jobs,
                                             args.report_root or root / ".verification-runs")
    print(json.dumps(result, indent=2))
    return 1 if result["blockers"] or not result.get("passed", True) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}), file=sys.stderr)
        sys.exit(2)
