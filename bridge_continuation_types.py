"""Provider-neutral continuation snapshots and poll outcomes.

No browser access, provider selection, or execution policy belongs here.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any


@dataclass(frozen=True)
class DOMState:
    """Normalized snapshot of an AI conversation page."""

    url: str
    title: str
    is_streaming: bool
    has_continue_button: bool
    assistant_count: int
    last_assistant_text: str
    has_composer: bool
    has_send_button: bool

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "DOMState":
        return cls(
            url=str(raw.get("url") or ""),
            title=str(raw.get("title") or ""),
            is_streaming=bool(raw.get("isStreaming", False)),
            has_continue_button=bool(raw.get("hasContinueButton", False)),
            assistant_count=int(raw.get("assistantCount", 0)),
            last_assistant_text=str(raw.get("lastAssistantText") or ""),
            has_composer=bool(raw.get("hasComposer", False)),
            has_send_button=bool(raw.get("hasSendButton", False)),
        )

    def message_hash(self) -> str:
        payload = f"{self.assistant_count}:{self.last_assistant_text}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class StepResult:
    """Outcome of a single monitor poll cycle."""

    action: str
    detail: str = ""
    reply: str = ""
    assistant_count: int = 0


