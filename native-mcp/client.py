"""Experimental MCP transport. Signing is delegated to an enrolled client."""
import json, time, urllib.request, urllib.error, uuid

class MCPClient:
    def __init__(self, endpoint, sign, timeout=30):
        self.endpoint=endpoint
        self.sign=sign
        self.timeout=timeout

    def call(self, method, params=None, on_event=None):
        now=int(time.time())
        rid=uuid.uuid4().hex
        payload=dict(jsonrpc="2.0",id=rid,method=method,
                     params=dict(params or {},issued_at=now,expires_at=now+min(120,self.timeout)))
        body=json.dumps(payload,separators=(",",":")).encode()
        signature=self.sign(body)
        if isinstance(signature,bytes): signature=signature.hex()
        req=urllib.request.Request(self.endpoint,data=body,headers={
            "X-Eclipse-Signature":signature,"Content-Type":"application/json",
            "Accept":"application/json, text/event-stream"})
        with urllib.request.urlopen(req,timeout=self.timeout+5) as response:
            if response.headers.get_content_type()!="text/event-stream":
                result=json.load(response)
                if result.get("id")!=rid: raise ValueError("response ID mismatch")
                return result
            for line in response:
                if not line.startswith(b"data: "): continue
                event=json.loads(line[6:])
                if on_event: on_event(event)
                if event.get("id")==rid: return event
            raise ConnectionError("stream closed without final response")

    def discover(self):
        self.call("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"eclipse-client","version":"0.1"}})
        return self.call("tools/list")

    def status(self, request_id, stream=True, on_event=None):
        return self.call("tools/call",{"name":"eclipse_run_status","arguments":{"id":request_id,"stream":stream}},on_event)

    def recover(self, request_id, attempts=3, on_event=None):
        for i in range(attempts):
            try: return self.status(request_id,on_event=on_event)
            except (OSError,TimeoutError):
                if i+1==attempts: raise
                time.sleep(min(2**i,4))

    def submit_once(self, envelope):
        # Caller retains the durable ID before invoking. Never retry submission.
        return self.call("tools/call",{"name":"eclipse_run","arguments":{"envelope":envelope}})
