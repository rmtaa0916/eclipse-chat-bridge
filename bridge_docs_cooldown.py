"""Shared conservative transport cooldown for candidate Bridge processes.

No retry loops, alternate identities, credential access or API calls here.
"""
import email.utils
import threading
import time
import urllib.error

class Cooldown:
    def __init__(self, clock=time.monotonic, wall=time.time):
        self.clock, self.wall = clock, wall
        self.lock = threading.Lock()
        self.until = 0.0
        self.failures = 0

    def remaining(self):
        with self.lock:
            return max(0.0, self.until-self.clock())

    def fail(self, exc):
        # ChatDocsError may wrap the underlying urllib/SSL error.
        chain, seen = [], set()
        while exc is not None and id(exc) not in seen:
            chain.append(exc)
            seen.add(id(exc))
            exc = getattr(exc, "__cause__", None) or getattr(exc, "__context__", None)
        http = next((x for x in chain if isinstance(x,urllib.error.HTTPError)), None)
        quota = http is not None and http.code == 429
        if http is not None:
            transient = quota or http.code in (500,502,503,504)
        else:
            transient = any(isinstance(x,(TimeoutError,urllib.error.URLError,ConnectionError)) for x in chain)
        if not transient:
            return False
        retry = 0.0
        if http is not None and http.headers:
            value = http.headers.get("Retry-After")
            if value:
                try:
                    retry = max(0.0,float(value))
                except ValueError:
                    try:
                        retry = max(0.0,email.utils.parsedate_to_datetime(value).timestamp()-self.wall())
                    except (ValueError,TypeError,OverflowError):
                        pass
        with self.lock:
            self.failures += 1
            waits = (65,120,240) if quota else (15,30,60,120,240)
            delay=max(retry, waits[min(self.failures-1,len(waits)-1)])
            self.until=max(self.until,self.clock()+delay)
        return True

    def success(self):
        with self.lock:
            # Another lane may still be observing a rate limit.
            if self.clock() >= self.until:
                self.failures=0

docs_cooldown = Cooldown()
