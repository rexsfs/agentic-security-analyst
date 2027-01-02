"""Shared Groq LLM client for explanation, MITRE mapping, and script remediation."""
from __future__ import annotations

import os
import re
import time

_client = None
DEFAULT_MODEL = "openai/gpt-oss-120b"
MAX_RETRIES = 3


def llm_enabled() -> bool:
    return bool(os.getenv("GROQ_API_KEY"))


def strip_fences(text: str) -> str:
    return re.sub(r"^```[a-zA-Z0-9_-]*\n?|```$", "", text.strip(), flags=re.MULTILINE).strip()


def _retry_delay(exc: Exception, attempt: int) -> float:
    m = re.search(r"try again in\s+(\d+(?:\.\d+)?)s", str(exc), re.IGNORECASE)
    if m:
        return min(float(m.group(1)) + 0.5, 30.0)
    return min(3.0 * (attempt + 1), 15.0)


def ask_llm(system: str, user: str) -> str | None:
    """One chat call to Groq with 429 rate-limit retry. Returns None if unavailable."""
    global _client
    if not llm_enabled():
        return None

    model = os.getenv("GROQ_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL
    kwargs: dict = {
        "model": model,
        "temperature": 0.2,
        "max_completion_tokens": 1024,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
    }
    if "gpt-oss" in model.lower():
        kwargs["extra_body"] = {"reasoning_effort": "low"}

    if _client is None:
        try:
            from groq import Groq
            _client = Groq(api_key=os.getenv("GROQ_API_KEY"), timeout=30)
        except Exception as exc:  # noqa: BLE001
            print(f"[llm] Groq client init failed, using fallback: {exc}")
            return None

    for attempt in range(MAX_RETRIES):
        try:
            resp = _client.chat.completions.create(**kwargs)
            return (resp.choices[0].message.content or "").strip() or None
        except Exception as exc:  # noqa: BLE001 - network / quota / rate limit
            msg = str(exc)
            if ("429" in msg or "rate_limit" in msg.lower()) and attempt < MAX_RETRIES - 1:
                wait = _retry_delay(exc, attempt)
                print(f"[llm] Rate limited (429), waiting {wait:.1f}s before retry {attempt + 2}/{MAX_RETRIES}...")
                time.sleep(wait)
                continue
            print(f"[llm] Groq call failed, using fallback: {exc}")
            return None
    return None