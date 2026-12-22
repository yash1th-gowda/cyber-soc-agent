import threading
import sqlite3
from unittest import mock
import json, os, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from backend.api.app import create_app
from backend.database.db import Database
SCEN = ROOT / "data" / "scenarios"
PRIV = [{"event_id": "mi1", "timestamp": "2026-01-01T00:00:00", "source": "t", "event_type": "group_membership_change",
         "username": "x", "hostname": "h", "message": "x added to Administrators group"}]


class TestAPI(unittest.TestCase):

    def setUp(self):
        self.path = tempfile.mktemp(suffix=".db")
        self.app = create_app(self.path)
        self.c = self.app.test_client()
        self.extra_apps = []

    def tearDown(self):
        # Close every app's database connection before deleting the file.
        apps = self.extra_apps + [self.app]
        seen = set()

        for app in apps:
            db = app.config.get("DB")
            if db is not None and id(db) not in seen:
                seen.add(id(db))
                db.close()

        if os.path.exists(self.path):
            os.remove(self.path)

    def inc(self, events=PRIV):
        return self.c.post("/events/upload", json={"events": events}).json["incidents"][0]

    def test_health(self):
        self.assertEqual(self.c.get("/health").json["status"], "ok")

    def test_validation_422(self):
        self.assertEqual(self.c.post("/events", json={"event_id": "x"}).status_code, 422)

    def test_non_json_400(self):
        self.assertEqual(self.c.post("/events", data="not json", content_type="application/json").status_code, 400)

    def test_valid_event_201(self):
        self.assertEqual(self.c.post("/events", json={"event_id": "e1", "timestamp": "2026-01-01T00:00:00", "source": "t", "event_type": "login_success"}).status_code, 201)

    def test_all_incident_routes(self):
        events = json.loads((SCEN / "02_credential_compromise.json").read_text())["events"]
        iid = self.inc(events)["incident_id"]
        for suffix in ("", "/timeline", "/evidence", "/mitre", "/risk"):
            self.assertEqual(self.c.get(f"/incidents/{iid}{suffix}").status_code, 200, suffix)
        self.assertEqual(self.c.post(f"/incidents/{iid}/investigate").status_code, 200)
        self.assertEqual(self.c.get(f"/reports/{iid}").status_code, 200)
        self.assertEqual(self.c.get(f"/reports/{iid}?format=markdown").status_code, 200)

    def test_unknown_ids_404(self):
        for url in ("/incidents/INC-NOPE", "/incidents/INC-NOPE/timeline", "/reports/INC-NOPE"):
            self.assertEqual(self.c.get(url).status_code, 404, url)
        self.assertEqual(self.c.post("/actions/ACT-NOPE/approve").status_code, 404)
        self.assertEqual(self.c.post("/actions/ACT-NOPE/reject").status_code, 404)
        self.assertEqual(self.c.post("/incidents/INC-NOPE/actions", json={"recommendation_index": 0}).status_code, 404)
        self.assertEqual(self.c.get("/nope").json, {"error": "not found"})


    def test_approve_workflow_and_double_approval_409(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        incident = self.c.get(f"/incidents/{iid}").json
        idx = next(
            k for k, rec in enumerate(incident["recommendations"])
            if rec["action"] ==
            "Temporarily disable the affected account pending verification"
        )

        a = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual((a.status_code, a.json["status"]), (201, "pending_approval"))

        aid = a.json["action_id"]
        r = self.c.post(
            f"/actions/{aid}/approve",
            json={"approved_by": "analyst_01"},
        )
        self.assertEqual(r.json["status"], "simulated")
        self.assertEqual(self.c.post(f"/actions/{aid}/approve").status_code, 409)
        self.assertEqual(self.c.post(f"/actions/{aid}/reject").status_code, 409)

        audit = self.c.get("/audit").json
        self.assertTrue(any(
            x["action"] == "approve_response" and x["actor"] == "analyst_01"
            for x in audit
        ))
        self.assertIn(
            "SIMULATED",
            self.c.get(f"/reports/{iid}?format=markdown").data.decode(),
        )

    def test_duplicate_pending_proposal_returns_409(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        incident = self.c.get(f"/incidents/{iid}").json
        idx = next(
            k for k, rec in enumerate(incident["recommendations"])
            if rec["action"] ==
            "Temporarily disable the affected account pending verification"
        )

        first = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual(first.status_code, 201)

        duplicate = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(
            duplicate.json["existing_action_id"],
            first.json["action_id"],
        )

        # Once the original action is decided, a new proposal is allowed.
        approved = self.c.post(
            f"/actions/{first.json['action_id']}/approve",
            json={"approved_by": "analyst_01"},
        )
        self.assertEqual(approved.json["status"], "simulated")

        subsequent = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual(subsequent.status_code, 201)
        self.assertEqual(subsequent.json["status"], "pending_approval")

    def test_reject_workflow_never_simulates(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        incident = self.c.get(f"/incidents/{iid}").json
        idx = next(
            k for k, rec in enumerate(incident["recommendations"])
            if rec["action"] ==
            "Temporarily disable the affected account pending verification"
        )

        response = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual(response.status_code, 201)

        aid = response.json["action_id"]
        r = self.c.post(
            f"/actions/{aid}/reject",
            json={"rejected_by": "analyst_01"},
        )
        self.assertEqual(r.json["status"], "rejected")
        self.assertNotIn("SIMULATED:", r.json.get("result", ""))
        self.assertEqual(
            self.c.get(f"/incidents/{iid}").json["response_actions"], []
        )


    def test_bad_recommendation_index_400_no_traceback(self):
        iid = self.inc()["incident_id"]
        for bad in ("not_a_number", True, -1, 999, None, 1.5):
            r = self.c.post(f"/incidents/{iid}/actions", json={"recommendation_index": bad})
            self.assertEqual(r.status_code, 400, bad)
            self.assertNotIn("Traceback", r.data.decode())

    def test_duplicate_conflict_409(self):
        base = {"event_id": "dupapi", "timestamp": "2026-01-01T00:00:00", "source": "t", "event_type": "login_failure"}
        self.assertEqual(self.c.post("/events", json=base).status_code, 201)
        self.assertEqual(self.c.post("/events", json=dict(base, event_type="login_success")).status_code, 409)

    def test_xss_shaped_identifier_rejected_free_text_stored(self):
        self.assertEqual(self.c.post("/events", json={"event_id": "<script>alert(1)</script>", "timestamp": "2026-01-01T00:00:00", "source": "t", "event_type": "t"}).status_code, 422)
        r = self.c.post("/events", json={"event_id": "xss1", "timestamp": "2026-01-01T00:00:00", "source": "t", "event_type": "t", "message": "<img src=x onerror=alert(1)>"})
        self.assertEqual(r.json["event"]["message"], "<img src=x onerror=alert(1)>")

    def test_unhandled_exception_returns_clean_500(self):
        app = create_app(self.path)
        self.extra_apps.append(app)
        @app.route("/boom")
        def boom(): raise RuntimeError("secret internals /home/x/app.py")
        r = app.test_client().get("/boom")
        self.assertEqual(r.status_code, 500)
        body = r.data.decode()
        self.assertEqual(json.loads(body), {"error": "internal server error"})
        self.assertNotIn("secret internals", body)

    def test_upload_requires_events_list(self):
        self.assertEqual(self.c.post("/events/upload", json={"events": "nope"}).status_code, 400)

    def test_dashboard_and_summary(self):
        self.assertEqual(self.c.get("/dashboard/summary").status_code, 200)
        self.assertIn(b"CYBER", self.c.get("/").data)

    def test_dashboard_includes_triage_tab(self):
        html = self.c.get("/").data
        self.assertIn(b'data-v="triage"', html)

    def test_triage_panel_references_triage_endpoint(self):
        html = self.c.get("/").data
        self.assertIn(b"/incidents/", html)
        self.assertIn(b"/triage", html)

    def test_triage_endpoint_structure_on_incident(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        r = self.c.get(f"/incidents/{iid}/triage")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["incident_id"], iid)
        self.assertEqual(body["provider"], "deterministic")
        self.assertGreaterEqual(body["confidence"], 0.0)
        self.assertLessEqual(body["confidence"], 1.0)
        self.assertIsInstance(body["summary"], str)
        self.assertIsInstance(body["evidence"], list)
        self.assertIsInstance(body["retrieved"], list)
        self.assertIsInstance(body["recommendations"], list)
        self.assertIsInstance(body["rationale"], str)
        self.assertIsInstance(body["next_steps"], list)

        # Every retrieved chunk carries a citation and text.
        for h in body["retrieved"]:
            self.assertTrue(h["citation"])
            self.assertTrue(h["text"])
            self.assertTrue(h["section"])

        # Every recommendation requires approval and lists sources.
        for rec in body["recommendations"]:
            self.assertTrue(rec["requires_approval"])
            self.assertTrue(rec["sources"])
            self.assertTrue(rec["action"])
            self.assertTrue(rec["rationale"])

    def test_triage_endpoint_unknown_incident_404(self):
        r = self.c.get("/incidents/INC-NOPE/triage")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.get_json(), {"error": "incident not found"})

    def test_triage_evidence_includes_event_level_fields(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        r = self.c.get(f"/incidents/{iid}/triage")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        # Evidence must carry event-level fields so the dashboard can render them.
        self.assertGreater(len(body["evidence"]), 0)
        for e in body["evidence"]:
            self.assertTrue(e.get("event_id"))
            self.assertTrue(e.get("source"))
            self.assertTrue(e.get("event_type"))
            self.assertTrue(e.get("timestamp"))

    def test_normalize_alert_valid(self):
        from backend.normalization.schema import normalize_alert
        result = normalize_alert({
            "event_id": "e1", "timestamp": "2026-10-01T03:11:00", "source": "t",
            "event_type": "login_failure", "severity": "low"
        })
        self.assertEqual(result["event_id"], "e1")
        self.assertEqual(result["severity"], "low")

    def test_upload_windows_events_xml(self):
        """Upload Windows Security event XML for successful logon."""
        success_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime="2026-11-21T11:00:00.0000000Z"/>
        <EventRecordID>1002</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">admin</Data>
        <Data Name="LogonType">2</Data>
        <Data Name="IpAddress">192.168.1.11</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>"""
        r = self.c.post("/events/windows",
                        data=success_xml,
                        content_type="application/xml")
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertEqual(body["ingested"], 1)
        self.assertEqual(body["unsupported"], 0)
        self.assertEqual(len(body["events"]), 1)
        self.assertEqual(body["events"][0]["event_type"], "login_success")

    def test_upload_windows_events_failed_logon_xml(self):
        """Upload Windows Security event XML for failed logon."""
        failed_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4625</EventID>
        <TimeCreated SystemTime="2026-11-21T10:00:00.0000000Z"/>
        <EventRecordID>1001</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">testuser</Data>
        <Data Name="LogonType">2</Data>
        <Data Name="IpAddress">192.168.1.10</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>"""
        r = self.c.post("/events/windows",
                        data=failed_xml,
                        content_type="application/xml")
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertEqual(body["ingested"], 1)
        self.assertEqual(body["events"][0]["event_type"], "login_failure")

    def test_upload_windows_events_json(self):
        """Upload Windows Security event via JSON with xml field."""
        success_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime="2026-11-21T11:00:00.0000000Z"/>
        <EventRecordID>1002</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">admin</Data>
        <Data Name="LogonType">2</Data>
        <Data Name="IpAddress">192.168.1.11</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>"""
        r = self.c.post("/events/windows",
                        json={"xml": success_xml},
                        content_type="application/json")
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertEqual(body["ingested"], 1)

    def test_upload_windows_events_array(self):
        """Upload multiple Windows events via JSON events array."""
        success_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4624</EventID>
        <TimeCreated SystemTime="2026-11-21T11:00:00.0000000Z"/>
        <EventRecordID>1002</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">admin</Data>
        <Data Name="LogonType">2</Data>
        <Data Name="IpAddress">192.168.1.11</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>"""
        failed_xml = """\
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <Provider Name="Microsoft-Windows-Security-Auditing"
                  Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
        <EventID>4625</EventID>
        <TimeCreated SystemTime="2026-11-21T10:00:00.0000000Z"/>
        <EventRecordID>1001</EventRecordID>
        <Channel>Security</Channel>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">testuser</Data>
        <Data Name="LogonType">2</Data>
        <Data Name="IpAddress">192.168.1.10</Data>
        <Data Name="ProcessName">C:\\Windows\\System32\\test.exe</Data>
    </EventData>
</Event>"""
        r = self.c.post("/events/windows",
                        json={"events": [success_xml, failed_xml]},
                        content_type="application/json")
        self.assertEqual(r.status_code, 201)
        body = r.get_json()
        self.assertEqual(body["ingested"], 2)

    def test_upload_windows_unsupported_logon_type(self):
        """Unsupported logon type returns 200 with unsupported count."""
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
</Event>"""
        r = self.c.post("/events/windows",
                        data=service_xml,
                        content_type="application/xml")
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["ingested"], 0)
        self.assertEqual(body["unsupported"], 1)

    def test_upload_windows_malformed_xml(self):
        """Malformed XML returns 400 with parse error."""
        r = self.c.post("/events/windows",
                        data="<Event>not closed",
                        content_type="application/xml")
        self.assertEqual(r.status_code, 400)
        body = r.get_json()
        self.assertEqual(len(body["parse_errors"]), 1)
        self.assertEqual(body["ingested"], 0)

    def test_upload_windows_malformed_xml_json(self):
        """Malformed XML in JSON returns 422 with parse error."""
        r = self.c.post("/events/windows",
                        json={"xml": "<Event>not closed"},
                        content_type="application/json")
        self.assertEqual(r.status_code, 422)
        body = r.get_json()
        self.assertEqual(len(body["parse_errors"]), 1)

    def test_upload_windows_empty_body(self):
        """Empty XML body returns 400."""
        r = self.c.post("/events/windows",
                        data="",
                        content_type="application/xml")
        self.assertEqual(r.status_code, 400)
        body = r.get_json()
        self.assertIn("empty", body["error"].lower())

    def test_upload_windows_oversized(self):
        """Oversized request returns 413."""
        # Create XML larger than 1 MiB
        large_xml = "<Event>" + "x" * (2 * 1024 * 1024) + "</Event>"
        r = self.c.post("/events/windows",
                        data=large_xml,
                        content_type="application/xml")
        self.assertEqual(r.status_code, 413)
        body = r.get_json()
        self.assertEqual(body["error"], "request body too large")

    def test_upload_windows_unsupported_media_type(self):
        """Unsupported media type returns 415."""
        r = self.c.post("/events/windows",
                        data="some text",
                        content_type="text/plain")
        self.assertEqual(r.status_code, 415)
        body = r.get_json()
        self.assertEqual(body["error"], "unsupported media type; use application/xml or application/json")

    def test_upload_windows_invalid_json(self):
        """Invalid JSON returns 400."""
        r = self.c.post("/events/windows",
                        data="not json",
                        content_type="application/json")
        self.assertEqual(r.status_code, 400)
        body = r.get_json()
        self.assertEqual(body["error"], "request body must be JSON")

    def test_normalize_alert_missing_fields(self):
        from backend.normalization.schema import AlertSchemaError, normalize_alert
        with self.assertRaises(AlertSchemaError):
            normalize_alert({"event_id": "e1", "timestamp": "bad"})

    def test_normalize_alert_bad_event_id(self):
        from backend.normalization.schema import normalize_alert, AlertSchemaError
        with self.assertRaises(AlertSchemaError):
            normalize_alert({
                "event_id": "x<y", "timestamp": "2026-10-01T03:11:00", "source": "t",
                "event_type": "login_failure", "severity": "low"
            })

    def test_normalize_alert_empty_severity(self):
        from backend.normalization.schema import normalize_alert, AlertSchemaError
        with self.assertRaises(AlertSchemaError):
            normalize_alert({
                "event_id": "e1", "timestamp": "2026-10-01T03:11:00", "source": "t",
                "event_type": "login_failure", "severity": "doomsday"
            })

    def test_validate_simulated_security_alert(self):
        from backend.normalization.validators import validate_simulated_security_alert
        result = validate_simulated_security_alert({
            "event_id": "e1", "timestamp": "2026-10-01T03:11:00", "source": "t",
            "event_type": "login_failure", "severity": "low"
        })
        self.assertEqual(result["event_id"], "e1")

    def test_validate_windows_security_alert(self):
        from backend.normalization.validators import validate_windows_security_alert
        result = validate_windows_security_alert({
            "event_id": "4624", "timestamp": "2026-11-21T10:00:00.0000000Z",
            "source": "TEST-PC", "event_type": "login_success",
            "username": "testuser", "source_ip": "192.168.1.10"
        })
        self.assertEqual(result["event_id"], "4624")

    def test_validate_minimal_alert(self):
        from backend.normalization.validators import validate_minimal_alert
        result = validate_minimal_alert({
            "event_id": "e1", "timestamp": "2026-10-01T03:11:00", "source": "t",
            "event_type": "login_failure", "severity": "low"
        })
        self.assertEqual(result["event_id"], "e1")

    def test_validate_minimal_alert_empty_string(self):
        from backend.normalization.validators import validate_minimal_alert, AlertSchemaError
        with self.assertRaises(AlertSchemaError):
            validate_minimal_alert({
                "event_id": "", "timestamp": "2026-10-01T03:11:00", "source": "t",
                "event_type": "login_failure", "severity": "low"
            })
            self.assertTrue(e.get("description"))

    def test_dashboard_detail_html_escapes_evidence_fields(self):
        # Confirm the dashboard template escapes all evidence-derived fields in
        # its static markup (static guard; no JS runner available).
        s = (ROOT / "frontend" / "dashboard.html").read_text()
        for field in ("e.event_id", "e.source", "e.event_type", "e.timestamp", "e.description"):
            hits = __import__("re").findall(
                r"\$\{([^}]*" + __import__("re").escape(field) + r"[^}]*)\}", s
            )
            self.assertTrue(hits, f"{field} not rendered in dashboard template?")
            for h in hits:
                self.assertIn("esc(", h, f"{field} rendered without esc(): {h}")

    def test_state_consistent_across_api_views(self):
        events = json.loads((SCEN / "02_credential_compromise.json").read_text())["events"]
        i = self.inc(events)
        iid = i["incident_id"]
        rep = self.c.get(f"/reports/{iid}").json
        self.assertEqual((rep["severity"], rep["risk_score"]), (i["severity"], i["risk_score"]))
        self.assertEqual(self.c.get(f"/incidents/{iid}/risk").json["total"], i["risk_score"])
        self.assertEqual(self.c.get("/dashboard/summary").json["total_incidents"], 1)

    def test_competing_decisions_only_one_succeeds(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        incident = self.c.get(f"/incidents/{iid}").json
        idx = next(
            k for k, rec in enumerate(incident["recommendations"])
            if rec["action"] ==
            "Temporarily disable the affected account pending verification"
        )

        proposal = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual(proposal.status_code, 201)

        action_id = proposal.json["action_id"]
        action = self.app.config["DB"].get_response_action(action_id)

        barrier = threading.Barrier(2)
        outcomes = []
        errors = []
        outcome_lock = threading.Lock()

        def decide(actor):
            db = Database(self.path)
            try:
                result = {
                    **action,
                    "status": "simulated",
                    "approved_by": actor,
                    "result": f"SIMULATED: approved by {actor}",
                    "decided_at": f"2026-11-23T00:00:0{1 if actor == 'analyst_1' else 2}+00:00",
                }

                barrier.wait(timeout=5)

                success = db.finalize_response_action(
                    result,
                    actor=actor,
                    audit_action="approve_response",
                    audit_result="simulated",
                    include_in_incident=True,
                )

                with outcome_lock:
                    outcomes.append(success)

            except Exception as exc:
                with outcome_lock:
                    errors.append(exc)
            finally:
                db.close()

        threads = [
            threading.Thread(target=decide, args=("analyst_1",)),
            threading.Thread(target=decide, args=("analyst_2",)),
        ]

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join(timeout=10)

        self.assertTrue(
            all(not thread.is_alive() for thread in threads),
            "Decision threads did not finish",
        )
        self.assertEqual(errors, [])
        self.assertEqual(sorted(outcomes), [False, True])

        db = self.app.config["DB"]
        stored = db.get_response_action(action_id)
        self.assertEqual(stored["status"], "simulated")

        audit = self.c.get("/audit").json
        approvals = [
            entry for entry in audit
            if entry["action"] == "approve_response"
            and json.loads(entry["details"]).get("action_id") == action_id
        ]
        self.assertEqual(len(approvals), 1)


    def test_response_decision_rolls_back_when_audit_insert_fails(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        incident = self.c.get(f"/incidents/{iid}").json
        idx = next(
            k for k, rec in enumerate(incident["recommendations"])
            if rec["action"] ==
            "Temporarily disable the affected account pending verification"
        )

        proposal = self.c.post(
            f"/incidents/{iid}/actions",
            json={"recommendation_index": idx},
        )
        self.assertEqual(proposal.status_code, 201)
        action_id = proposal.json["action_id"]

        db = self.app.config["DB"]


        # The new atomic method writes audit_log directly through SQL.
        # Install a SQLite trigger to simulate an audit insertion failure.
        with db.cursor() as cur:
            cur.execute("""
                CREATE TRIGGER fail_response_audit
                BEFORE INSERT ON audit_log
                WHEN NEW.action = 'approve_response'
                BEGIN
                    SELECT RAISE(ABORT, 'simulated audit failure');
                END
            """)

        # Capture the incident only after releasing the database lock.
        incident_before = self.c.get(f"/incidents/{iid}").json
        action = db.get_response_action(action_id)
        result = {
            **action,
            "status": "simulated",
            "approved_by": "analyst_01",
            "result": "SIMULATED: test",
            "decided_at": "2026-11-23T00:00:00+00:00",
        }

        with self.assertRaisesRegex(Exception, "simulated audit failure"):
            db.finalize_response_action(
                result,
                actor="analyst_01",
                audit_action="approve_response",
                audit_result="simulated",
                include_in_incident=True,
            )

        # The action must remain pending after transaction rollback.
        refreshed = self.c.get(f"/incidents/{iid}").json
        self.assertEqual(
            refreshed["response_actions"],
            incident_before["response_actions"],
        )

        # No approval audit entry should have been committed.
        audit = self.c.get("/audit").json
        self.assertFalse(any(
            entry["action"] == "approve_response"
            and entry["target"] == action["target"]
            for entry in audit
        ))

        # Remove the test trigger.
        with db.cursor() as cur:
            cur.execute("DROP TRIGGER fail_response_audit")

    def test_unrelated_integrity_error_is_not_reported_as_duplicate(self):
        events = json.loads(
            (SCEN / "02_credential_compromise.json").read_text()
        )["events"]
        iid = self.inc(events)["incident_id"]

        incident = self.c.get(f"/incidents/{iid}").json
        idx = next(
            k for k, rec in enumerate(incident["recommendations"])
            if rec["action"] ==
            "Temporarily disable the affected account pending verification"
        )

        with mock.patch.object(
            self.c.application.config["DB"],
            "insert_response_action",
            side_effect=sqlite3.IntegrityError("unrelated constraint failure"),
        ):
            response = self.c.post(
                f"/incidents/{iid}/actions",
                json={"recommendation_index": idx},
            )

        self.assertEqual(response.status_code, 500)
        self.assertEqual(
            response.json,
            {"error": "internal server error"},
        )


    def test_oversized_json_request_returns_413(self):
        response = self.c.post(
            "/events/upload",
            data=b'{"events":[]}' + (b" " * (1024 * 1024)),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json, {"error": "request body too large"})

    def test_demo_reset_is_disabled_by_default(self):
        response = self.c.post("/demo/reset")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json, {"error": "demo reset is disabled"})

    def test_demo_reset_requires_explicit_opt_in(self):
        path = tempfile.mktemp(suffix=".db")
        with mock.patch.dict(os.environ, {"DEMO_RESET_ENABLED": "1"}):
            app = create_app(path)
        self.extra_apps.append(app)
        client = app.test_client()
        event = {
            "event_id": "reset-test",
            "timestamp": "2026-01-01T00:00:00",
            "source": "test",
            "event_type": "login_success",
        }
        self.assertEqual(client.post("/events", json=event).status_code, 201)
        response = client.post("/demo/reset")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json, {"status": "reset"})
        self.assertEqual(client.get("/events").json, [])

if __name__ == "__main__":
    unittest.main()
