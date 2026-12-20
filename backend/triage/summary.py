"""Evidence-grounded triage summary.

Builds a deterministic triage record from an incident, its alerts, and
retrieved playbook context. Output fields:

- summary: one-paragraph evidence-grounded description
- evidence: list of {event_id, source, description} from alert evidence
- retrieved: list of {citation, section, text, relevance} playbook hits
- recommendations: list of {action, priority, rationale, sources, requires_approval}
- confidence: float in [0,1]
- rationale: short explanation of the confidence and grouping
- next_steps: analyst-facing ordered steps
- provider: always "deterministic" (no LLM)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from backend.retrieval.index import PlaybookIndex, Chunk


@dataclass
class TriageSummary:
    incident_id: str
    title: str
    severity: str
    confidence: float
    summary: str
    evidence: list[dict] = field(default_factory=list)
    retrieved: list[dict] = field(default_factory=list)
    recommendations: list[dict] = field(default_factory=list)
    rationale: str = ""
    next_steps: list[str] = field(default_factory=list)
    provider: str = "deterministic"

    def to_dict(self) -> dict:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "summary": self.summary,
            "evidence": self.evidence,
            "retrieved": self.retrieved,
            "recommendations": self.recommendations,
            "rationale": self.rationale,
            "next_steps": self.next_steps,
            "provider": self.provider,
        }


def _event_descriptions(db, event_ids: list[str]) -> list[dict]:
    out = []
    for eid in event_ids:
        ev = db.get_event(eid) if db else None
        if ev:
            out.append(
                {
                    "event_id": eid,
                    "source": ev.get("source", ""),
                    "event_type": ev.get("event_type", ""),
                    "timestamp": ev.get("timestamp", ""),
                    "description": ev.get("message", "")
                    or f"{ev.get('event_type','')} on {ev.get('hostname') or ev.get('source_ip') or ''}",
                }
            )
    return out


def _retrieve(index: Optional[PlaybookIndex], incident: dict, alerts: list[dict]) -> list[dict]:
    """Retrieve playbook chunks relevant to the incident's rules and entities."""
    if index is None:
        return []

    rules = sorted({a.get("rule", "") for a in alerts if a.get("rule")})
    entities = incident.get("entities", {})
    entity_terms = []
    for field_name in ("source_ip", "destination_ip", "username", "hostname"):
        for v in entities.get(field_name, []) or []:
            entity_terms.append(str(v))

    queries = list(rules) + entity_terms[:4]
    seen_citations: set[str] = set()
    hits: list[dict] = []

    for q in queries:
        if not q:
            continue
        for chunk in index.search(q, top_k=3):
            if chunk.citation in seen_citations:
                continue
            seen_citations.add(chunk.citation)
            hits.append(
                {
                    "citation": chunk.citation,
                    "doc_id": chunk.doc_id,
                    "title": chunk.title,
                    "section": chunk.section,
                    "text": chunk.text,
                    "relevance": "keyword_match",
                }
            )
    return hits


def _build_recommendations(
    incident: dict, alerts: list[dict], retrieved: list[dict]
) -> list[dict]:
    """Merge existing mitigation recommendations with retrieved playbook guidance.

    Every recommendation carries requires_approval=True and lists its sources.
    """
    recs: list[dict] = []
    seen_actions: set[str] = set()

    # Start from existing incident recommendations (rule -> action table).
    for rec in incident.get("recommendations", []):
        action = rec.get("action", "")
        key = f"rule:{rec.get('rule','')}:{action}"
        if key in seen_actions:
            continue
        seen_actions.add(key)
        sources = [f"alert evidence {eid}" for eid in rec.get("evidence", [])]
        recs.append(
            {
                "action": action,
                "priority": rec.get("priority", "P2"),
                "rationale": rec.get("reason", ""),
                "sources": sources,
                "requires_approval": True,
            }
        )

    # Add retrieved playbook guidance as supporting recommendations.
    for hit in retrieved:
        text = hit["text"]
        # Derive a short actionable line from the playbook chunk.
        action = f"Follow playbook guidance: {hit['section']}"
        key = f"playbook:{hit['citation']}"
        if key in seen_actions:
            continue
        seen_actions.add(key)
        recs.append(
            {
                "action": action,
                "priority": "P2",
                "rationale": f"Retrieved from {hit['citation']} ({hit['section']}).",
                "sources": [hit["citation"]],
                "requires_approval": True,
            }
        )

    # Stable ordering: P1 first, then P2, then P3; stable within priority.
    prio_order = {"P1": 0, "P2": 1, "P3": 2}
    recs.sort(key=lambda r: prio_order.get(r["priority"], 9))
    return recs


def summarize_incident(
    incident: dict,
    alerts: list[dict],
    db=None,
    index: Optional[PlaybookIndex] = None,
) -> TriageSummary:
    """Produce a deterministic evidence-grounded triage summary."""
    incident_id = incident.get("incident_id", "unknown")
    title = incident.get("title", "Untitled incident")
    severity = incident.get("severity", "medium")
    confidence = float(incident.get("confidence", 0.0) or 0.0)

    # Evidence: de-duplicated event descriptions from alert evidence.
    evidence_ids: list[str] = []
    seen_eid: set[str] = set()
    for a in alerts:
        for eid in a.get("evidence", []):
            if eid not in seen_eid:
                seen_eid.add(eid)
                evidence_ids.append(eid)
    evidence = _event_descriptions(db, evidence_ids)

    # Retrieved playbook context.
    retrieved = _retrieve(index, incident, alerts)

    # One-paragraph summary grounded in alert evidence and retrieved sources.
    rule_names = sorted({a.get("rule", "") for a in alerts if a.get("rule")})
    entity_bits = []
    ents = incident.get("entities", {})
    if ents.get("username"):
        entity_bits.append(f"account(s) {', '.join(ents['username'])}")
    if ents.get("source_ip"):
        entity_bits.append(f"source IP(s) {', '.join(ents['source_ip'])}")
    if ents.get("hostname"):
        entity_bits.append(f"host(s) {', '.join(ents['hostname'])}")
    entities_text = "; ".join(entity_bits) or "unspecified entities"

    retrieved_names = sorted({h["doc_id"] for h in retrieved})
    retrieval_text = (
        f"Retrieved playbook guidance from {', '.join(retrieved_names)}."
        if retrieved_names
        else "No playbook guidance matched this incident's rules and entities."
    )

    summary = (
        f"{title}. Severity {severity}, confidence {confidence:.2f}. "
        f"Detections: {', '.join(rule_names) or 'none'}. "
        f"Involves {entities_text}. "
        f"{retrieval_text} "
        f"Based on {len(evidence)} correlated event(s)."
    )

    rationale = (
        f"Confidence {confidence:.2f} derived from the highest-severity contributing "
        f"rule and {len(evidence)} corroborating event(s). "
        f"{len(retrieved)} playbook source(s) retrieved; recommendations require analyst approval."
    )

    next_steps = [
        "Review the full event evidence list before taking action.",
        "Confirm with the account owner(s) whether the activity was authorized.",
        "Cross-check the retrieved playbook guidance against local policy.",
        "Propose any response action only after analyst review; all actions are simulated until approved.",
    ]

    recommendations = _build_recommendations(incident, alerts, retrieved)

    return TriageSummary(
        incident_id=incident_id,
        title=title,
        severity=severity,
        confidence=confidence,
        summary=summary,
        evidence=evidence,
        retrieved=retrieved,
        recommendations=recommendations,
        rationale=rationale,
        next_steps=next_steps,
    )
