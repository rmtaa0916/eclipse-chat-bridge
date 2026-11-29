"""Translate locally executed ECLIPSE check receipts into correction evidence."""
import hashlib,json
from correction_policy import Evidence

def evidence_from_checks(checks,admission="ALLOW_NEW_WORK",*,uncertain=False,approval_required=False,quota_exhausted=False):
    options=dict(admission=admission,uncertain=uncertain,approval_required=approval_required,quota_exhausted=quota_exhausted)
    if not isinstance(checks,dict) or not isinstance(checks.get("results"),list):
        return Evidence(False,verified=False,**options)
    results=checks["results"]
    if not results or checks.get("validation_error"):
        return Evidence(False,verified=False,**options)
    failures=[]
    for index,r in enumerate(results):
        if not isinstance(r,dict) or type(r.get("returncode")) is not int or type(r.get("timeout")) is not bool:
            return Evidence(False,verified=False,**options)
        if r["returncode"]!=0 or r["timeout"]:
            # Use structural failure identity, never raw logs or sensitive data.
            failures.append([index,r["returncode"],r["timeout"]])
    passed=not failures
    if type(checks.get("passed")) is not bool or checks["passed"]!=passed:
        return Evidence(False,verified=False,**options)
    signature=hashlib.sha256(json.dumps(failures,separators=(",",":")).encode()).hexdigest() if failures else ""
    return Evidence(passed,signature,**options)
