"""Windows Security Event adapter: converts parsed Windows events to canonical schema.

This adapter bridges the Windows Security event parser output to the project's
canonical SecurityEvent schema via the alert normalization layer.
"""
from __future__ import annotations

from backend.ingestion.windows_security_collector import (
    WindowsSecurityEventParseError,
    normalize_windows_security_event,
)
from backend.normalization.schema import normalize_alert, AlertSchemaError


def adapt_windows_security_event(xml_text: str) -> dict | None:
    """Convert a Windows Security event XML to a canonical SecurityEvent.

    Args:
        xml_text: Raw Windows Security Event Log XML for Event ID 4624 or 4625.

    Returns:
        A normalized SecurityEvent dictionary compatible with the ingestion
        pipeline, or None if the event is unsupported (non-logon, non-security
        channel, etc.).

    Raises:
        WindowsSecurityEventParseError: If XML is invalid or missing required
            metadata for a Security event.
        AlertSchemaError: If the normalized event fails schema validation
            (missing required fields, invalid event_id charset, invalid severity).
    """
    # Parse and normalize using existing Windows parser
    windows_event = normalize_windows_security_event(xml_text)

    if windows_event is None:
        # Unsupported event type (e.g., service logon, wrong channel)
        return None

    # The Windows parser already produces a normalized event dict.
    # Convert it to the canonical schema via the alert normalization layer.
    # The Windows parser output already matches the canonical schema fields,
    # so we just need to ensure it passes the normalization validation.
    try:
        return normalize_alert(windows_event)
    except AlertSchemaError:
        # Re-raise with context
        raise
    except Exception as exc:
        raise AlertSchemaError(
            message=f"Windows event adapter error: {exc}",
            missing=frozenset(),
            invalid=frozenset(),
        ) from exc


def batch_adapt_windows_security_events(xml_records: list[str]) -> dict:
    """Convert a batch of Windows Security event XML records to canonical events.

    Args:
        xml_records: List of Windows Security event XML strings.

    Returns:
        Dictionary with counts and lists of adapted/ignored/error events.
    """
    result = {
        "adapted": 0,
        "unsupported": 0,
        "parse_errors": [],
        "validation_errors": [],
        "events": [],
    }

    for index, xml_record in enumerate(xml_records):
        try:
            event = adapt_windows_security_event(xml_record)
            if event is None:
                result["unsupported"] += 1
            else:
                result["events"].append(event)
                result["adapted"] += 1
        except WindowsSecurityEventParseError as exc:
            result["parse_errors"].append({
                "record": index + 1,
                "error": str(exc),
            })
        except Exception as exc:
            result["validation_errors"].append({
                "record": index + 1,
                "error": str(exc),
            })

    return result