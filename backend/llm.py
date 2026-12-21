"""Shared Groq LLM client for explanation, MITRE mapping, and script remediation."""
from __future__ import annotations

import os
import re

_client = None


def llm_enabled() -> bool:
    return bool(os.getenv("GROQ_API_KEY"))


def strip_fences(text: str) -> str:
    return re.sub(r"^```[a-zA-Z0-9_-]*\n?|```$", "", text.strip(), flags=re.MULTILINE).strip()


def ask_llm(system: str, user: str) -> str | None:
    """One chat call to Groq. Returns None if no key is set or the call fails."""
    global _client
    if not llm_enabled():
        return None
    try:
        if _client is None:
            from groq import Groq
            _client = Groq(api_key=os.getenv("GROQ_API_KEY"), timeout=30)
        resp = _client.chat.completions.create(
            model=os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile"),
            temperature=0.2,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return (resp.choices[0].message.content or "").strip() or None
    except Exception as exc:  # noqa: BLE001 - network / quota / bad key -> fall back
        print(f"[llm] Groq call failed, using fallback: {exc}")
        return None