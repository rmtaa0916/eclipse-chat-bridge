# Fixed installed-tool reuse rehearsal

Base 403b60270ca2bfd41802e56eee5179a217dfb73e. No installer, dependency upgrade, production deployment, provider authorization or Docs intake. The locally authorized one-shot CLI runs only fixed harmless version probes plus Python installed-distribution metadata count. No arbitrary remote arguments, ADB device enumeration, Blender scene/app launch, authenticated CLASP/GH operations or actual network requests in tests. ADB only client `version`; Blender only `--version`.

## Owner-local manifest provisioning

In the separately authorized tablet environment, the local operator may produce a private review manifest from the fixed allowlist and actual `command -v` output. Review selected paths locally before invocation. The following is a **local setup example**, not an installer, provider command or remote upload. Keep real paths local.

```bash
umask 077
MANIFEST=/absolute/private-parent/review-existing-tools.json
REVIEW_LINES=$(mktemp)
for t in python3 git node npm clasp gh ffmpeg blender adb; do
  p=$(command -v "$t") || continue
  case "$p" in /*) c=$(readlink -f -- "$p") && printf '%s\t%s\t%s\n' "$t" "$p" "$c";; esac
done > "$REVIEW_LINES"
/usr/bin/python3 - "$REVIEW_LINES" "$MANIFEST" <<'PY'
import json, os, sys
source, destination = sys.argv[1:]
with open(source, encoding="utf-8") as f:
    tools = [dict(zip(("name","path","canonical"), line.rstrip("\n").split("\t"))) for line in f]
# Fixed explicit reviewed existing directories only, no blanket PATH inheritance.
dirs = [{"path":p,"canonical":os.path.realpath(p)}
        for p in ("/usr/local/bin","/usr/bin","/bin") if os.path.isdir(p)]
# Optional fixed Node wrapper fallback only for reviewed CLASP JS canonical path.
fallback = any(t["name"]=="node" for t in tools) and any(
    t["name"]=="clasp" and t["canonical"].endswith(".js") for t in tools)
fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd,"w",encoding="utf-8") as f:
    json.dump({"version":1,"path_dirs":dirs,"tools":tools,
               "clasp_node_fallback":fallback},f)
PY
rm -- "$REVIEW_LINES"
# Review MANIFEST locally; no raw paths printed or uploaded.
```

If `/usr/bin/python3` is unavailable, use the locally existing reviewed Python interpreter for metadata-only JSON construction. No reinstall. Existing user-specific venvs and Python dependencies are not copied or altered by the rehearsal. Manifest schema: `version:1`, `path_dirs:[{path,canonical}]`, `tools:[{name,path,canonical}]`, optional `clasp_node_fallback:bool`. Only fixed tool names accepted; omitted tools report BLOCK/not_reviewed.

Compile in the experimental checkout, then invoke once with a fresh absolute root whose basename begins `rust-runtime-smoke-`:

```sh
cargo build --locked --bin staging_tool_smoke
./target/debug/staging_tool_smoke --approved-local-smoke /absolute/private-parent/rust-runtime-smoke-unique /absolute/private-parent/review-existing-tools.json
```

Output is one aggregate JSON object with per-tool PASS/BLOCK and bounded version token, Python metadata distribution count, total passed/blocked. Raw program output, paths, profile entries, OAuth or credentials are not printed. Private runtime receipts remain local in the owner-only staging directory (not published); a new root is required, no automatic replay. Python distribution count is metadata-only via importlib.metadata, not import or testing of every package, and reflects the exact approved interpreter under a **fresh isolated HOME** (report context: approved_interpreter_isolated_home). User-site distribution count may differ from a previous inherited-home inventory such as 332; that is an environment-context difference, not evidence of package loss or reason to reinstall.

## Fixed profiles and wrapper compatibility

Each tool gets an independently reviewed profile and durable one-shot exact grant; the existing approved_runner default environment is unchanged. Missing or failed tools do not prevent others from reporting. PATH directories explicit. All tools version-only: python3/git/node/npm/clasp/gh/blender `--version`, ffmpeg `-version`, adb `version`. Python additionally performs exactly `import importlib.metadata as m; print(sum(1 for _ in m.distributions()))`. Fixed timeout, literal argv only.

When explicitly enabled and reviewed CLASP canonical file is .js, a failed direct invocation may attempt a separate fixed exact local Node grant: `node <reviewed-canonical-clasp-js> --version`. Both Node and CLASP are included in the same immutable profile, auxiliary JS wrapper is rehashed **after** the local fallback grant and before execution, and exact absolute wrapper argument is grant-bound. No fallback for shell wrappers, npm, unreviewed paths, redacted output or arbitrary arguments. The interpreter is descriptor-pinned; JS path is separately reviewed/hash-bound and revalidated but passed by absolute path so Node can resolve modules. Same-UID malicious modification after revalidation and transitive dependencies are not sandboxed. No claim authenticated CLASP works.

No credential inheritance or authenticated commands. The fixed smoke profiles now opt in to **fresh separate private HOME and XDG_CONFIG_HOME directories per tool**, initially empty, owner mode 0700, exact path/device/inode/owner/mode bound in the immutable profile digest and revalidated before execution. Only these synthetic paths are set; real HOME/config and token variables are not inherited. Local tools may create their own synthetic cache/config during the probe. The existing default runtime profile omits this optional field, preserving prior serialized digests and strict behavior. This is not an OS sandbox: a hostile executable could still directly access OS-readable files or account data. No provider credentials are needed or provisioned for these harmless probes; separately reviewed provider authorization and least-privilege OS isolation remain required before expanding the scope.

Tests `cargo test --locked --offline --lib tool_smoke` and `cargo test --locked --offline --lib runtime_profile`: synthetic fake executable scripts validate exact argument allowlist for all nine tools, Python count, aggregate-only output, fresh state, missing/wrong review and explicit fixed Node-wrapper fallback. No actual tablet, real provider, ADB listing, Blender model, or dependency installation in development tests. The root integration build verifies these tests before any separate authorized physical trial.
