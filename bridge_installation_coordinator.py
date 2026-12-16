"""Bounded local package cohort coordinator; not registered with the watcher.

No ordinary request can choose a backend, cohort, concurrency, or dependency.
The operator-side integration must supply reviewed, thread-safe backends.
Each package is advanced through the existing grant-checked durable broker.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Lock

from bridge_installation_intake import InstallationIntake, _validate_plan
from bridge_installation_schedule_plan import ready_batch


class PackageCoordinator:
    def __init__(self, intake: InstallationIntake, backends, *, limit=2, poll_seconds=10):
        if (not isinstance(backends, dict) or not 1 <= len(backends) <= 16
                or type(limit) is not int or not 1 <= limit <= 2
                or type(poll_seconds) is not int or not 1 <= poll_seconds <= 60):
            raise ValueError("COHORT_CONFIGURATION_INVALID")
        if len({id(b) for b in backends.values()}) != len(backends):
            raise ValueError("COHORT_BACKENDS_MUST_BE_DISTINCT")
        self.intake = intake
        self.backends = dict(backends)
        self.limit = limit
        self.poll_seconds = poll_seconds
        self.lock = Lock()

    def tick(self):
        if not self.lock.acquire(blocking=False):
            return {"status":"COHORT_BUSY","packages":[]}
        try:
            return self._tick()
        finally:
            self.lock.release()

    def _tick(self):
        with closing(self.intake._connect()) as conn:
            conn.execute("BEGIN")
            rows = {pid:self.intake._row(conn,pid) for pid in self.backends}
            holds = conn.execute("SELECT resource_key,plan_id FROM installation_resource_holds").fetchall()
        if any(row is None for row in rows.values()):
            return {"status":"COHORT_SUBMISSION_MISSING","packages":[]}
        nodes, verified, running, occupied = [], [], [], set()
        blocked = set()
        for pid, row in sorted(rows.items(), key=lambda item: (item[1]["updated_at"], item[0])):
            state = row["status"]
            try:
                plan = _validate_plan(self.backends[pid].resolve_plan(pid),
                                      pid,row["digest"],row["checkpoint"])
                resources = self.intake._resources(self.backends[pid],plan)
            except Exception:
                # Keep the unresolved identity unavailable to its dependants.
                # Durable holds are applied independently below.
                blocked.add(pid)
                nodes.append({"id":pid,"depends_on":[],"resources":["unresolved:" + pid]})
                continue
            deps = plan.get("depends_on",{})
            if any(dep not in rows or rows[dep]["digest"] != digest for dep,digest in deps.items()):
                raise ValueError("COHORT_DEPENDENCY_BINDING_INVALID")
            nodes.append({"id":pid,"depends_on":list(deps),"resources":list(resources)})
            if state == "VERIFIED":
                verified.append(pid)
            elif state == "RUNNING":
                running.append(pid)
            elif state in ("RECONCILIATION_REQUIRED","PLAN_REJECTED"):
                blocked.add(pid)
            elif state in ("WAITING_APPROVAL","WAITING_RESOURCE","WAITING_DEPENDENCY","WAITING_CAPACITY"):
                if row["updated_at"] > self.intake.clock()-self.poll_seconds:
                    blocked.add(pid)
            elif state not in ("WAITING_TRUSTED_BACKEND","READY"):
                blocked.add(pid)
        # Validate the full dependency graph before selecting any package.
        ready_batch(nodes,verified=verified,running=running,limit=1)
        # Schedule each candidate through the same planner. Existing holds for
        # a candidate itself are not conflicts; all other holds stay occupied.
        chosen=[]
        for node in nodes:
            pid=node["id"]
            if pid in blocked or pid in verified or pid in running:
                continue
            held_other={r["resource_key"] for r in holds if r["plan_id"] != pid}
            held_other.update(occupied)
            # Retain graph validation while selecting only the candidate.
            ordered=[node]+[n for n in nodes if n["id"]!=pid]
            result=ready_batch(ordered,verified=verified,running=running,
                               held_resources=held_other,limit=1)
            if result and result[0]==pid:
                chosen.append(pid)
                occupied.update(node["resources"])
                if len(chosen)==self.limit:
                    break
        if not chosen:
            return {"status":"COHORT_IDLE","packages":[]}
        # The broker rechecks all dependencies, grants and resource claims
        # atomically. The snapshot above is advisory, not authority.
        # The pool is joined before returning; no orphan background tasks.
        with ThreadPoolExecutor(max_workers=self.limit) as pool:
            futures=[pool.submit(self.intake.advance,pid,self.backends[pid]) for pid in chosen]
            outcomes=[]
            for pid,future in zip(chosen,futures):
                try:
                    outcomes.append(future.result())
                except Exception:
                    outcomes.append({"plan_id":pid,"status":"COHORT_STEP_ERROR_RECONCILE"})
        return {"status":"COHORT_TICK_COMPLETE","packages":outcomes}
