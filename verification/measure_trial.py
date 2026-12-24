"""One-off comparable baseline on the same free CI runner; no production data."""
import json, os, pathlib, re, subprocess, sys, tempfile
BASE="db74b26e92c8ab7692275b8309784e47e0e24aae"
root=pathlib.Path(__file__).resolve().parents[1]
report=pathlib.Path(os.environ.get("VERIFICATION_MEASURE_DIR",".verification-runs/trial-baseline")).resolve()
report.mkdir(mode=0o700,parents=True,exist_ok=True)
target=pathlib.Path(os.environ["CARGO_TARGET_DIR"]).resolve()
def size():
    return int(subprocess.check_output(["du","-sb",str(target)],text=True).split()[0]) if target.exists() else 0
def run(label, cwd, more):
    check={"id":label,"argv":["cargo","test","--locked","--manifest-path","rust-experiment/Cargo.toml",*more],"kind":"regression-tests","component":"bridge","invariant":"controlled baseline measurement","timeout_s":600,"memory_mb":4096,"required":True}
    p=subprocess.run([sys.executable,"-B",str(root/"verification/verify.py"),"_execute",json.dumps(check),str(cwd),str(report)],check=True,text=True,capture_output=True,timeout=650)
    row=json.loads(p.stdout); log=(report/row["log"]).read_text()
    totals=[(int(a),int(b)) for a,b in re.findall(r"test result: .*? (\d+) passed; (\d+) failed",log)]
    row.update({"test_count":sum(a for a,b in totals),"failure_count":sum(b for a,b in totals),"target_bytes":size()})
    print("TRIAL_METRIC "+json.dumps(row),flush=True)
    if row["status"]!="passed": raise SystemExit("Baseline/build failed; see bounded log.")
    return row
with tempfile.TemporaryDirectory(prefix="eclipse-baseline-") as temp:
    base=pathlib.Path(temp)/"checkout"
    subprocess.run(["git","worktree","add","--detach",str(base),BASE],cwd=root,check=True,timeout=30)
    try:
        results=[run("baseline-build",base,["--no-run"]),run("baseline-warm-tests",base,[]),run("candidate-build",root,["--no-run"])]
        (report/"comparison.json").write_text(json.dumps(results,indent=2)+"\n")
    finally:
        subprocess.run(["git","worktree","remove","--force",str(base)],cwd=root,check=True,timeout=30)
