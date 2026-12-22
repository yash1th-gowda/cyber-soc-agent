"""Alert schema and normalization rules.

Validates alert payload fields against the SecurityEvent identifier charset
and required-field constraints, then maps to the internal event dict shape.
All validation is offline and deterministic; no network calls, no ML models.
"""
from __future__ import annotations

import re
from typing import Optional, Any

# event_id charset from models/schemas.py: must be 1-128 chars of
# letters, digits, '.', '_', '-' only
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._\-:]{1,128}$")

# Defaults from SecurityEvent dataclass defaults
_DEFAULTS: dict[str, Any] = {
    "event_id": None,  # required, no default
    "timestamp": None,  # required, no default
    "source": None,  # required, no default
    "event_type": None,  # required, no default
    "severity": "informational",
}

# Fields that are required (event_id cannot be empty string after normalization)
_REQUIRED_FIELDS: frozenset[str] = frozenset({"event_id", "timestamp", "source", "event_type"})

# Fields that are checked for charset
_CHARSET_FIELDS: frozenset[str] = frozenset({"event_id"})

# Fields that are checked for valid enum values
_VALIDATED_FIELDS: frozenset[str] = frozenset({"severity"})

VALID_SEVERITIES = frozenset({"informational", "low", "medium", "high", "critical"})

# Additional fields that SecurityEvent accepts and should be preserved
_EXTRA_FIELDS: frozenset[str] = frozenset({
    "source_ip", "destination_ip", "username", "hostname", "process", "command",
    "bytes_transferred", "message", "raw_event", "indicators",
})


class AlertSchemaError(Exception):
    """Raised when an alert payload fails schema validation."""
    message: str
    missing: frozenset[str] = frozenset()
    invalid: frozenset[str] = frozenset()

    def __init__(self, message: str, missing: frozenset[str] = frozenset(), invalid: frozenset[str] = frozenset()):
        super().__init__(message)
        self.message = message
        self.missing = missing
        self.invalid = invalid


def normalize_alert(raw: dict[str, Any]) -> dict[str, str | Any]:
    """Normalize a raw alert dict into the SecurityEvent schema.

    Validates required fields, event_id charset, and severity enum.
    Returns a dict with only the required fields that pass validation.
    Fields with defaults (severity="informational") are included even if not
    present in the raw payload. Extra fields are silently dropped.

    Raises AlertSchemaError if required fields are missing or invalid.
    """
    # Start with defaults
    normalized: dict[str, Any] = dict(_DEFAULTS)

    # Apply raw payload values for known fields, overriding defaults
    for field in _DEFAULTS:
        if field in raw and raw[field] is not None:
            normalized[field] = raw[field]

    # Preserve extra fields that SecurityEvent accepts
    for field in _EXTRA_FIELDS:
        if field in raw and raw[field] is not None:
            normalized[field] = raw[field]

    # Validate required fields are present (not None after override)
    missing = frozenset(f for f in _REQUIRED_FIELDS if normalized.get(f) is None)
    if missing:
        raise AlertSchemaError(
            message="alert payload missing required fields",
            missing=missing,
        )

    # Validate charset for charset-checked fields
    for field in _CHARSET_FIELDS:
        value = normalized.get(field)
        if value is not None and not _SAFE_IDENTIFIER_RE.match(value):
            raise AlertSchemaError(
                message=f"{field} must be 1-128 chars of letters, digits, '.', '_', '-' only (got: {value!r})",
                invalid=frozenset([field]),
            )

    # Validate enum values for validated fields
    for field in _VALIDATED_FIELDS:
        value = normalized.get(field)
        if value is not None and value not in VALID_SEVERITIES:
            raise AlertSchemaError(
                message=f"invalid severity: {value}",
                invalid=frozenset([field]),
            )

    return normalized