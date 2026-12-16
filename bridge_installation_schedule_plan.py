"""Pure dependency/conflict planning; not an execution or authorization path.

Only a trusted local caller may provide the reviewed dependency graph, canonical
resource identities, verified predecessors and held resources. No job is claimed
or run here. Actual runtime requires durable cross-worker claims and grant checks.
"""
import re

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,199}")
_MAX_NODES = 64
_MAX_PARALLEL = 4


def _id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _ids(values):
    return isinstance(values, (list, tuple, set, frozenset)) and all(_id(v) for v in values)


def ready_batch(nodes, *, verified=(), running=(), held_resources=(), limit=2):
    """Select a bounded dependency-ready, resource-disjoint review batch."""
    if (not isinstance(nodes, list) or not 1 <= len(nodes) <= _MAX_NODES
            or type(limit) is not int or not 1 <= limit <= _MAX_PARALLEL
            or not all(_ids(x) for x in (verified, running, held_resources))):
        raise ValueError("SCHEDULER_INPUT_INVALID")
    by_id = {}
    for node in nodes:
        if (not isinstance(node, dict) or set(node) != {"id", "depends_on", "resources"}
                or not _id(node["id"]) or node["id"] in by_id
                or not _ids(node["depends_on"]) or not _ids(node["resources"])
                or not node["resources"]
                or len(set(node["depends_on"])) != len(node["depends_on"])):
            raise ValueError("SCHEDULER_NODE_INVALID")
        by_id[node["id"]] = (set(node["depends_on"]), set(node["resources"]))
    all_ids = set(by_id)
    done, active = set(verified), set(running)
    if done & active or not done | active <= all_ids:
        raise ValueError("SCHEDULER_STATE_INVALID")
    if any(not deps <= all_ids or k in deps for k, (deps, _) in by_id.items()):
        raise ValueError("SCHEDULER_DEPENDENCY_INVALID")
    remaining, visited = set(all_ids), set()
    while remaining:
        next_ids = {k for k in remaining if by_id[k][0] <= visited}
        if not next_ids:
            raise ValueError("SCHEDULER_CYCLE")
        visited.update(next_ids)
        remaining.difference_update(next_ids)
    if any(not by_id[k][0] <= done for k in done | active):
        raise ValueError("SCHEDULER_UNVERIFIED_PREDECESSOR")
    occupied = set(held_resources)
    for k in active:
        occupied.update(by_id[k][1])
    result = []
    for k, (deps, resources) in by_id.items():
        if len(result) == limit:
            break
        if k in done or k in active or not deps <= done or resources & occupied:
            continue
        result.append(k)
        occupied.update(resources)
    return result
