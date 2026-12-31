import sys
import json
import hashlib
import uuid
import os
import subprocess
import urllib.request
import urllib.error

BROKER_URL = "http://127.0.0.1:9876"

def call_broker(path, method="GET", payload=None):
    url = f"{BROKER_URL}{path}"
    headers = {"Content-Type": "application/json"}
    data = json.dumps(payload).encode("utf-8") if payload else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            return json.loads(res.read().decode("utf-8"))
    except urllib.error.URLError as e:
        return {"ok": False, "error": "BROKER_UNAVAILABLE", "message": str(e)}
    except Exception as e:
        return {"ok": False, "error": "ERROR", "message": str(e)}

def handle_initialize(msg_id, params):
    result = {
        "protocolVersion": "2024-11-05",
        "capabilities": {
            "tools": {}
        },
        "serverInfo": {
            "name": "appium-mcp-server",
            "version": "1.0.0"
        }
    }
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}

def handle_tools_list(msg_id):
    tools = [
        {
            "name": "appium_status",
            "description": "Get current Appium status and session details.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_get_state",
            "description": "Get the current cached state of the device UI, including context, package, activity, and visible elements.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_refresh",
            "description": "Force a refresh of the Appium cached state from the active screen.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_screenshot",
            "description": "Capture and return a screenshot of the active device screen.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_set_control_mode",
            "description": "Switch the Appium control mode between 'human' and 'agent'.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "controlMode": {"type": "string", "enum": ["human", "agent"]}
                },
                "required": ["controlMode"]
            }
        },
        {
            "name": "appium_acquire_control",
            "description": "Acquire an agent control lease.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "leaseSeconds": {"type": "integer"}
                }
            }
        },
        {
            "name": "appium_release_control",
            "description": "Release the agent control lease and return to human mode.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_click",
            "description": "Perform a click on an element using a version check. Consequential actions require confirmConsequentialAction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "elementKey": {"type": "string"},
                    "expectedSessionGeneration": {"type": "string"},
                    "expectedVersion": {"type": "integer"},
                    "confirmConsequentialAction": {"type": "boolean"}
                },
                "required": ["elementKey", "expectedSessionGeneration", "expectedVersion"]
            }
        },
        {
            "name": "appium_type",
            "description": "Type text into an element using a version check. Consequential actions require confirmConsequentialAction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "elementKey": {"type": "string"},
                    "text": {"type": "string"},
                    "expectedSessionGeneration": {"type": "string"},
                    "expectedVersion": {"type": "integer"},
                    "confirmConsequentialAction": {"type": "boolean"}
                },
                "required": ["elementKey", "text", "expectedSessionGeneration", "expectedVersion"]
            }
        },
        {
            "name": "appium_clear",
            "description": "Clear the input text of an element using a version check.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "elementKey": {"type": "string"},
                    "expectedSessionGeneration": {"type": "string"},
                    "expectedVersion": {"type": "integer"}
                },
                "required": ["elementKey", "expectedSessionGeneration", "expectedVersion"]
            }
        },
        {
            "name": "appium_swipe",
            "description": "Perform a drag/swipe gesture between screen coordinates using a version check.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "startX": {"type": "integer"},
                    "startY": {"type": "integer"},
                    "endX": {"type": "integer"},
                    "endY": {"type": "integer"},
                    "expectedSessionGeneration": {"type": "string"},
                    "expectedVersion": {"type": "integer"}
                },
                "required": ["startX", "startY", "endX", "endY", "expectedSessionGeneration", "expectedVersion"]
            }
        },
        {
            "name": "appium_press_back",
            "description": "Press the device physical Back key using a version check.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "expectedSessionGeneration": {"type": "string"},
                    "expectedVersion": {"type": "integer"}
                },
                "required": ["expectedSessionGeneration", "expectedVersion"]
            }
        },
        {
            "name": "appium_recovery_status",
            "description": "Get current recovery state details and history of the broker.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_recover",
            "description": "Explicitly trigger the Appium session and ADB wireless recovery sequence.",
            "inputSchema": {"type": "object", "properties": {}}
        },
        {
            "name": "appium_get_session_identity",
            "description": "Get details about the active session generation, version, lease, and recovery state.",
            "inputSchema": {"type": "object", "properties": {}}
        }
    ]
    return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tools}}

def _handle_tools_call_unchecked(msg_id, name, arguments):
    path_map = {
        "appium_status": ("/status", "GET"),
        "appium_get_state": ("/state", "GET"),
        "appium_refresh": ("/refresh", "POST"),
        "appium_set_control_mode": ("/set_control_mode", "POST"),
        "appium_acquire_control": ("/acquire_control", "POST"),
        "appium_release_control": ("/release_control", "POST"),
        "appium_click": ("/click", "POST"),
        "appium_type": ("/type", "POST"),
        "appium_clear": ("/clear", "POST"),
        "appium_swipe": ("/swipe", "POST"),
        "appium_press_back": ("/press_back", "POST"),
        "appium_recover": ("/recover", "POST"),
        "appium_recovery_status": ("/status", "GET")
    }

    if name == "appium_screenshot":
        res = call_broker("/screenshot", "GET")
        if "value" in res:
            content = [{
                "type": "image",
                "data": res["value"],
                "mimeType": "image/png"
            }]
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": content}}
        else:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": f"Screenshot failed: {res.get('message', 'Unknown error')}"}], "isError": True}
            }

    if name == "appium_get_session_identity":
        res = call_broker("/status", "GET")
        if not res.get("ok", True):
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": json.dumps(res)}], "isError": True}}
            
        safe_id = (res["sessionId"][:8] + "...") if res.get("sessionId") else None
        identity = {
            "sessionGeneration": res.get("sessionGeneration"),
            "sessionId": safe_id,
            "version": res.get("version"),
            "deviceSerial": "192.168.1.100:44825",
            "controlMode": res.get("controlMode"),
            "leaseActive": res.get("leaseExpiryRemaining", 0.0) > 0.0,
            "recoveryState": res.get("recoveryState")
        }
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"content": [{"type": "text", "text": json.dumps(identity, indent=2)}]}}

    if name not in path_map:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Tool not found: {name}"}
        }

    path, method = path_map[name]
    res = call_broker(path, method, arguments if method == "POST" else None)
    is_error = not res.get("ok", True) if "ok" in res else False
    
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "isError": is_error
        }
    }


# Prepared candidate only: installation requires native owner approval.
# The Rust preflight owns state, lease, wake, authentication and restoration.
_ADAPTER_SESSION_ID = uuid.uuid4().hex
_BACKGROUND_ACTIONS = frozenset({
    "appium_status", "appium_get_session_identity", "appium_recovery_status",
    "appium_set_control_mode", "appium_acquire_control", "appium_release_control",
    "appium_recover"
})

def _preflight_call(binary, action, name, operation_id):
    try:
        result = subprocess.run(
            [binary, action, name, operation_id],
            capture_output=True, text=True, timeout=35, check=False)
        if result.returncode != 0 or len(result.stdout) > 4096:
            return False, "READINESS_UNAVAILABLE"
        parsed = json.loads(result.stdout)
        return parsed.get("state") == "READY", parsed.get("state", "UNVERIFIED")
    except (OSError, ValueError, subprocess.SubprocessError):
        return False, "READINESS_UNAVAILABLE"

def handle_tools_call(msg_id, name, arguments):
    if os.environ.get("ECLIPSE_DEVICE_READINESS_ENABLED") != "1" or name in _BACKGROUND_ACTIONS:
        return _handle_tools_call_unchecked(msg_id, name, arguments)
    binary = os.environ.get("ECLIPSE_DEVICE_RUNTIME_BIN", "")
    if not binary.startswith("/") or not os.path.isfile(binary):
        return {"jsonrpc":"2.0","id":msg_id,"result":{"content":[
            {"type":"text","text":"OWNER_APPROVED_RUNTIME_REQUIRED"}],"isError":True}}
    identity = hashlib.sha256(json.dumps([_ADAPTER_SESSION_ID,msg_id,name,arguments],sort_keys=True,
                                          separators=(",",":")).encode()).hexdigest()[:40]
    operation_id = "appium-" + identity
    ok, status = _preflight_call(binary, "--screen-preflight", name, operation_id)
    if not ok:
        return {"jsonrpc":"2.0","id":msg_id,"result":{"content":[
            {"type":"text","text":status}],"isError":True}}
    try:
        return _handle_tools_call_unchecked(msg_id, name, arguments)
    finally:
        # Rust checks exact wake ownership and user activity before sleeping;
        # a failed restore never repeats the external Appium action.
        _preflight_call(binary, "--screen-restore", name, operation_id)


def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        try:
            req = json.loads(line)
            msg_id = req.get("id")
            method = req.get("method")
            params = req.get("params", {})
            
            if method == "initialize":
                resp = handle_initialize(msg_id, params)
            elif method == "tools/list":
                resp = handle_tools_list(msg_id)
            elif method == "tools/call":
                resp = handle_tools_call(msg_id, params.get("name"), params.get("arguments", {}))
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"}
                }
            
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
        except Exception as e:
            sys.stderr.write(f"Server Error: {e}\n")
            sys.stderr.flush()

if __name__ == "__main__":
    main()
