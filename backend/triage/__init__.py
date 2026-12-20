"""Evidence-grounded triage summary for SOC incidents.

Combines an incident, its alerts, and retrieved playbook context into a
deterministic triage summary: what happened, what the evidence says, what
retrieved guidance applies, what to do next, and how confident we are. Every
recommendation carries a rationale and links to retrieved sources or alert
evidence. No real LLM call and no real response action.
"""
from .summary import TriageSummary, summarize_incident

__all__ = ["TriageSummary", "summarize_incident"]
