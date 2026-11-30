"""Capability registry for discovering tools, permissions, resource profiles, and alternatives (P5)."""
from __future__ import annotations

from dataclasses import dataclass, field
import importlib.util
from pathlib import Path
import shutil
from typing import Any, Callable


@dataclass(frozen=True)
class CapabilitySpec:
    name: str
    lane: str = "lightweight"
    side_effects: bool = False
    idempotent: bool = True
    requires_approval: bool = False
    estimated_mem_kib: int = 128 * 1024
    alternatives: tuple[str, ...] = ()
    authorized: bool = True
    probe: Callable[[], bool] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


class CapabilityRegistry:
    """Authoritative registry of supported tools, authorization, and fallback capabilities."""

    def __init__(self, *, load_defaults: bool = True) -> None:
        self._caps: dict[str, CapabilitySpec] = {}
        if load_defaults:
            self.register_defaults()

    def register(self, spec: CapabilitySpec) -> None:
        self._caps[spec.name] = spec

    def unregister(self, name: str) -> None:
        self._caps.pop(name, None)

    def get(self, name: str) -> CapabilitySpec | None:
        return self._caps.get(name)

    def list_capabilities(self) -> list[CapabilitySpec]:
        return list(self._caps.values())

    def register_defaults(self) -> None:
        defaults = [
            CapabilitySpec("read_file", lane="read_only", side_effects=False, idempotent=True, estimated_mem_kib=64 * 1024, probe=lambda: True),
            CapabilitySpec("search_code", lane="read_only", side_effects=False, idempotent=True, estimated_mem_kib=64 * 1024, probe=lambda: shutil.which("rg") is not None or shutil.which("grep") is not None),
            CapabilitySpec("unittest_runner", lane="verification", side_effects=False, idempotent=True, estimated_mem_kib=256 * 1024, probe=lambda: importlib.util.find_spec("unittest") is not None),
            CapabilitySpec("pytest_runner", lane="verification", side_effects=False, idempotent=True, estimated_mem_kib=256 * 1024, alternatives=("unittest_runner",), probe=lambda: importlib.util.find_spec("pytest") is not None),
            CapabilitySpec("ecl_check", lane="verification", side_effects=False, idempotent=True, estimated_mem_kib=64 * 1024, probe=lambda: Path("/usr/local/bin/ECL").exists()),
            CapabilitySpec("git_commit", lane="lightweight", side_effects=True, idempotent=False, estimated_mem_kib=128 * 1024, probe=lambda: shutil.which("git") is not None),
            CapabilitySpec("git_push", lane="delivery", side_effects=True, idempotent=False, requires_approval=False, estimated_mem_kib=128 * 1024, probe=lambda: shutil.which("git") is not None),
            CapabilitySpec("cdp_chatgpt", lane="device", side_effects=True, idempotent=False, estimated_mem_kib=256 * 1024, probe=lambda: importlib.util.find_spec("websocket") is not None),
            CapabilitySpec("telegram_notify", lane="delivery", side_effects=True, idempotent=True, estimated_mem_kib=64 * 1024, probe=lambda: importlib.util.find_spec("requests") is not None),
        ]
        for spec in defaults:
            self.register(spec)

    def is_available(self, name: str) -> tuple[bool, str]:
        spec = self._caps.get(name)
        if spec is None:
            return False, f"unknown_capability:{name}"
        if not spec.authorized:
            return False, f"unauthorized:{name}"
        if spec.probe is not None:
            try:
                if not spec.probe():
                    return False, f"probe_failed:{name}"
            except Exception as exc:
                return False, f"probe_error:{type(exc).__name__}"
        return True, "ok"

    def resolve_or_alternative(self, name: str, *, allow_approval_escalation: bool = True) -> dict[str, Any]:
        """Return the requested capability, an authorized available alternative, or escalation metadata (D07)."""
        ok, reason = self.is_available(name)
        if ok:
            spec = self._caps[name]
            return {"available": True, "selected": spec.name, "fallback_used": False, "spec": spec}

        spec = self._caps.get(name)
        if spec is not None:
            for alt_name in spec.alternatives:
                alt_ok, _ = self.is_available(alt_name)
                if alt_ok:
                    alt_spec = self._caps[alt_name]
                    return {
                        "available": True,
                        "selected": alt_spec.name,
                        "fallback_used": True,
                        "original": name,
                        "reason": reason,
                        "spec": alt_spec,
                    }
        return {
            "available": False,
            "selected": None,
            "fallback_used": False,
            "original": name,
            "reason": reason,
            "escalate": allow_approval_escalation,
        }

    def classify_task(self, capability_name: str) -> dict[str, Any]:
        spec = self._caps.get(capability_name)
        if spec is None:
            return {
                "lane": "lightweight",
                "side_effects": True,
                "idempotent": False,
                "requires_approval": True,
                "estimated_mem_kib": 256 * 1024,
            }
        return {
            "lane": spec.lane,
            "side_effects": spec.side_effects,
            "idempotent": spec.idempotent,
            "requires_approval": spec.requires_approval,
            "estimated_mem_kib": spec.estimated_mem_kib,
        }
