import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import unittest

from backend.ingestion.windows_adapter import (
    adapt_windows_security_event,
    batch_adapt_windows_security_events,
)
from backend.ingestion.windows_security_collector import (
    WindowsSecurityEventParseError,
    normalize_windows_security_event,
)


def make_security_xml(
    event_id="4625",
    logon_type="2",
    record_id="1001",
    channel="Security",
    extra_data="",
    timestamp="2026-11-21T10:00:00.0000000Z",
    source_ip="192.168.1.10",
    username="testuser",
):
    return f"""\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{{54849625-5478-4994-a5ba-3e3b0328c30d}}"/>
        <EventID>{event_id}</EventID>
        <TimeCreated SystemTime="{timestamp}"/>
        <EventRecordID>{record_id}</EventRecordID>
        <Channel>{channel}</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">{username}</Data>
        <Data Name="LogonType">{logon_type}</Data>
        <Data Name="IpAddress">{source_ip}</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
        {extra_data}
    </EventData>
</Event>
"""


class TestWindowsAdapter(unittest.TestCase):
    """Test the Windows Security event adapter."""

    def setUp(self):
        self.failed_xml = make_security_xml(
            event_id="4625",
            logon_type="2",
            record_id="1001",
            channel="Security",
            timestamp="2026-11-21T10:00:00.0000000Z",
            source_ip="192.168.1.10",
            username="testuser",
        )
        self.success_xml = make_security_xml(
            event_id="4624",
            logon_type="2",
            record_id="1002",
            channel="Security",
            timestamp="2026-11-21T11:00:00.0000000Z",
            source_ip="192.168.1.11",
            username="admin",
        )

    def test_adapt_failed_logon(self):
        """Adapt a failed logon event (4625)."""
        event = adapt_windows_security_event(self.failed_xml)
        self.assertIsNotNone(event)
        self.assertEqual(event["event_type"], "login_failure")
        self.assertEqual(event["username"], "testuser")
        self.assertEqual(event["source_ip"], "192.168.1.10")
        self.assertEqual(event["hostname"], "TEST-PC")
        self.assertEqual(event["source"], "windows_event_log:Security")
        self.assertEqual(event["severity"], "informational")
        self.assertTrue(event["event_id"].startswith("WINEVT-"))

    def test_adapt_successful_logon(self):
        """Adapt a successful logon event (4624)."""
        event = adapt_windows_security_event(self.success_xml)
        self.assertIsNotNone(event)
        self.assertEqual(event["event_type"], "login_success")
        self.assertEqual(event["username"], "admin")
        self.assertEqual(event["source_ip"], "192.168.1.11")

    def test_unsupported_event_returns_none(self):
        """Unsupported logon types return None."""
        service_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime="2026-11-21T10:00:00.0000000Z"/>
        <EventRecordID>1001</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">testuser</Data>
        <Data Name="LogonType">5</Data>
        <Data Name="IpAddress">192.168.1.10</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>
"""
        event = adapt_windows_security_event(service_xml)
        self.assertIsNone(event)

    def test_malformed_xml_raises_parse_error(self):
        """Malformed XML raises WindowsSecurityEventParseError."""
        with self.assertRaises(WindowsSecurityEventParseError):
            adapt_windows_security_event("<Event>")

    def test_empty_input_raises_parse_error(self):
        """Empty input raises WindowsSecurityEventParseError."""
        with self.assertRaises(WindowsSecurityEventParseError):
            adapt_windows_security_event("")

    def test_batch_adapt(self):
        """Batch adapter processes multiple events."""
        result = batch_adapt_windows_security_events([
            self.failed_xml,
            self.success_xml,
            "invalid xml",
        ])
        self.assertEqual(result["adapted"], 2)
        self.assertEqual(result["unsupported"], 0)
        self.assertEqual(len(result["parse_errors"]), 1)
        self.assertEqual(len(result["validation_errors"]), 0)
        self.assertEqual(len(result["events"]), 2)

    def test_batch_adapt_with_unsupported(self):
        """Batch adapter handles unsupported events."""
        service_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime="2026-11-21T10:00:00.0000000Z"/>
        <EventRecordID>1001</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">testuser</Data>
        <Data Name="LogonType">5</Data>
        <Data Name="IpAddress">192.168.1.10</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>
"""
        result = batch_adapt_windows_security_events([
            "invalid xml",
            self.success_xml,
        ])
        self.assertEqual(result["adapted"], 1)
        self.assertEqual(len(result["parse_errors"]), 1)

    def test_adapt_preserves_fields(self):
        """Adapted event preserves useful fields."""
        event = adapt_windows_security_event(self.failed_xml)
        # Check that useful fields are preserved
        self.assertEqual(event["username"], "testuser")
        self.assertEqual(event["source_ip"], "192.168.1.10")
        self.assertEqual(event["hostname"], "TEST-PC")
        self.assertEqual(event["message"], "Windows failed logon for testuser")
        self.assertEqual(event["raw_event"]["windows_event_id"], "4625")
        self.assertEqual(event["raw_event"]["record_id"], "1001")
        self.assertEqual(event["raw_event"]["provider"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(event["raw_event"]["logon_type"], 2)

    def test_canonical_payloads_still_work(self):
        """Existing canonical payloads still work."""
        from backend.normalization.schema import normalize_alert
        result = normalize_alert({
            "event_id": "e1", "timestamp": "2026-01-01T00:00:00",
            "source": "t", "event_type": "login_success"
        })
        self.assertEqual(result["event_id"], "e1")
        self.assertEqual(result["severity"], "informational")


if __name__ == "__main__":
    unittest.main()