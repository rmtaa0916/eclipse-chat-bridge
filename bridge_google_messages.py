"""Read-only Google Messages browser preflight for BRIDGE.

Run on the tablet's Debian checkout: python3 bridge_google_messages.py status
Requires an existing, locally authorized Chromium DevTools listener on 9222.
No pairing, page navigation, DOM inspection, message reads or writes are performed.
"""
import argparse
import json
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, ProxyHandler, HTTPRedirectHandler, build_opener

MAX_BYTES = 262144
ENDPOINT = "http://127.0.0.1:9222/json/list"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def summarize_targets(targets):
    if not isinstance(targets, list):
        raise ValueError("invalid target list")
    count = 0
    for target in targets:
        if not isinstance(target, dict) or target.get("type") != "page":
            continue
        try:
            url = urlsplit(target.get("url", ""))
            if (url.scheme == "https" and url.hostname == "messages.google.com"
                    and url.port in (None, 443)
                    and url.username is None and url.password is None
                    and (url.path == "/web" or url.path.startswith("/web/"))):
                count += 1
        except (ValueError, TypeError, AttributeError):
            continue
    return {"status": "target_present" if count else "target_not_found",
            "messages_tab_count": count, "pairing": "unverified",
            "message_access": "disabled", "send_access": "disabled"}


def status():
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(Request(ENDPOINT, headers={"Accept": "application/json"}),
                         timeout=3) as response:
            payload = response.read(MAX_BYTES + 1)
        if len(payload) > MAX_BYTES:
            raise ValueError("target list too large")
        return summarize_targets(json.loads(payload))
    except (OSError, URLError, ValueError, TypeError, RecursionError):
        return {"status": "local_debug_endpoint_unavailable_or_invalid",
                "pairing": "unverified", "message_access": "disabled",
                "send_access": "disabled"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["status"])
    parser.parse_args()
    print(json.dumps(status(), sort_keys=True))


if __name__ == "__main__":
    main()
