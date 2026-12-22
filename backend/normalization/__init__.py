"""Alert normalization and validation boundary.

Provides a pluggable connector boundary for alert sources. Normalizes diverse
structured alert payloads into the common SecurityEvent schema used by the
rest of the pipeline (detection rules, correlation, MITRE mapping, risk
scoring). Rejects malformed or missing required fields.

Offline, deterministic, no network calls, no heavy dependencies. Designed to
sit between raw event intake and the existing pipeline — the first mile of the
ingest path, keeping the detection core unchanged.
"""
from .schema import normalize_alert, AlertSchemaError
from .validators import validate_simulated_security_alert, validate_windows_security_alert, validate_minimal_alert

__all__ = ["normalize_alert", "AlertSchemaError",
           "validate_simulated_security_alert",
           "validate_windows_security_alert",
           "validate_minimal_alert"]