"""Read-only normalization of evidence obtained by existing provider readers.

This module does not perform HTTP requests, access credentials, or mutate state.
Use only responses obtained through a trusted connector for the named resource.
Render metadata is deliberately not a full configuration or environment digest.
"""
import re

_SHA = re.compile(r"[0-9a-f]{40}")
_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def github_commit_snapshot(repository, commit_sha, response):
    """Validate the pinned Git commit response and its repository identity."""
    if not _match(_REPO, repository) or not _match(_SHA, commit_sha):
        raise ValueError("GITHUB_TARGET_INVALID")
    if not isinstance(response, dict):
        raise ValueError("GITHUB_RESPONSE_INVALID")
    tree = response.get("tree")
    prefix = "https://api.github.com/repos/" + repository + "/git/"
    if (response.get("sha") != commit_sha
            or response.get("url") != prefix + "commits/" + commit_sha
            or not isinstance(tree, dict) or not _match(_SHA, tree.get("sha"))
            or tree.get("url") != prefix + "trees/" + tree["sha"]):
        raise ValueError("GITHUB_IDENTITY_OR_REVISION_MISMATCH")
    return {"repository": repository, "commit": commit_sha, "tree": tree["sha"]}


def render_live_snapshot(service_id, repository, service, deploys):
    """Identify one live deploy; report metadata, not configuration completeness."""
    if not _match(_ID, service_id) or not _match(_REPO, repository):
        raise ValueError("RENDER_TARGET_INVALID")
    if (not isinstance(service, dict) or service.get("id") != service_id
            or service.get("repo") not in ("https://github.com/" + repository,
                                           "https://github.com/" + repository + ".git")
            or not isinstance(deploys, list) or not 1 <= len(deploys) <= 100):
        raise ValueError("RENDER_SERVICE_EVIDENCE_INVALID")
    if any(not isinstance(d, dict) for d in deploys):
        raise ValueError("RENDER_DEPLOY_EVIDENCE_INVALID")
    live = [d for d in deploys if d.get("status") == "live"]
    if len(live) != 1:
        raise ValueError("RENDER_LIVE_DEPLOY_NOT_UNIQUE")
    d = live[0]
    commit = d.get("commit")
    details = service.get("serviceDetails")
    if (not _match(_ID, d.get("id")) or not isinstance(commit, dict)
            or not _match(_SHA, commit.get("id")) or not isinstance(details, dict)
            or not isinstance(service.get("branch"), str)
            or service.get("autoDeploy") not in ("yes", "no")
            or not isinstance(details.get("plan"), str)):
        raise ValueError("RENDER_LIVE_METADATA_INVALID")
    return {"service_id": service_id, "repository": repository,
            "deploy_id": d["id"], "commit": commit["id"], "branch": service["branch"],
            "auto_deploy": service["autoDeploy"], "plan": details["plan"],
            "configuration_verified": False, "health_verified": False,
            "write_authorized": False}
