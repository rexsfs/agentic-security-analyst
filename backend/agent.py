"""Agentic AI Module facade (Section 4.1.2).

Coordinates:
- backend.llm         -> Groq API client
- backend.explainer   -> FR08 risk explanation & impact
- backend.mitre       -> FR09 MITRE ATT&CK mapping (data/reference/mitre.json)
- backend.validator   -> FR11 & NFR03 script syntax, parameter & safety validation
- backend.remediator  -> FR10 script generation & 3-attempt self-correction loop
"""
from backend.explainer import explain, impact
from backend.llm import llm_enabled
from backend.mitre import map_mitre
from backend.remediator import generate_script, remediate
from backend.validator import validate

__all__ = [
    "llm_enabled",
    "explain",
    "impact",
    "map_mitre",
    "generate_script",
    "validate",
    "remediate",
]