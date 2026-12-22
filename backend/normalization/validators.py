"""Concrete validation for common alert source formats.

Each function normalizes a distinct source shape into the fields expected by
`normalize_alert`, rejecting payloads that violate the SecurityEvent schema.
All validation is offline, deterministic, and dependency-free.
"""
from __future__ import annotations

from backend.normalization.schema import normalize_alert, AlertSchemaError


def validate_simulated_security_alert(raw: dict[str, str | Any]) -> dict[str, str | Any]:
    """Validate a simulated security alert payload.

    Equivalent to the event payloads produced by the internal pipeline
    (scripts/replay.py --scenario, etc.). This covers the most common
    ingestion path and validates that even simulated alerts carry the
    minimal required structure.

    Raises AlertSchemaError on missing or invalid fields.
    """
    result = normalize_alert(raw)
    if not result.get("event_id"):
        raise AlertSchemaError(message="event_id must not be empty")
    return result


def validate_windows_security_alert(raw: dict[str, str | Any]) -> dict[str, str | Any]:
    """Validate a Windows Security Event Log alert payload.

    Typical event_id values: 4624 (successful logon), 4625 (failed logon),
    4720 (group membership change). The schema still applies regardless of
    event_id value; this function documents the expected shape.
    """
    result = normalize_alert(raw)
    return result


def validate_minimal_alert(raw: dict[str, str | Any]) -> dict[str, str | Any]:
    """Validate a minimal alert payload with only required fields.

    All fields must be present and pass the charset check. Extra fields are
    silently dropped. This is the strictest validation path.
    """
    result = normalize_alert(raw)
    for k, v in result.items():
        if v == "":
            raise AlertSchemaError(message=f"{k} must not be empty string")
    return result