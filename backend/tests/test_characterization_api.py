"""Characterization tests for the JSON API (backend/app/main.py).

PURPOSE: pin the exact shape of every response the dashboard and agents depend
on, plus the incident lifecycle as it behaves TODAY (detect, apply, self-resolve).
The frontend reads these fields by name, so renaming or dropping one breaks it.

Tests named `test_quirk_*` pin behaviour that looks unintended but is current.
Tests named `test_current_*` pin behaviour that later phases are EXPECTED to
change on purpose (for example: detection currently runs inside GET /api/state,
and GET /api/state needs no authentication). When that happens, update the test
in the same change.
"""
import re
import time

LAYERS = ["Network", "Compute", "Storage", "Virtualization", "Cloud", "Application"]
INCIDENT_ID = re.compile(r"^INC-\d{5}-[0-9a-f]{4}$")


def ingest(api, **record):
    r = api.client.post("/api/ingest", headers=api.headers, json=record)
    assert r.status_code == 200, r.text
    return r


def state(api):
    r = api.client.get("/api/state")
    assert r.status_code == 200
    return r.json()


def apply_fix(api, inc_id, action):
    return api.client.post(f"/api/incidents/{inc_id}/apply", headers=api.headers, json={"action": action})


def healthy(**kw):
    return dict(layer="Compute", cpu=20, mem=30, disk=40, latency=100, **kw)


def only_incident(api):
    (inc,) = state(api)["incidents"]
    return inc


# --------------------------------------------------------------------------- /api/health

def test_health_response(api):
    body = api.client.get("/api/health").json()
    assert set(body) == {"ok", "time"}
    assert body["ok"] is True
    assert isinstance(body["time"], float)


# --------------------------------------------------------------------------- /api/state, empty system

def test_state_of_an_empty_system(api):
    s = state(api)
    assert set(s) == {"mode", "now", "hosts", "incidents", "layers", "kpis", "series", "audit"}
    assert s["mode"] == "live"
    assert isinstance(s["now"], float)
    assert s["hosts"] == [] and s["incidents"] == [] and s["audit"] == []
    assert s["layers"] == [{"name": n, "health": None, "hosts": 0} for n in LAYERS]
    assert s["kpis"] == {"health": 100, "open_incidents": 0, "mttr_min": 0, "evidence": 0, "rules": 6}
    assert s["series"] == {"t": [], "latency": [], "cpu": []}


def test_current_state_needs_no_api_key(api):
    # Phase 1/4 will require authentication here and this test should then change.
    assert api.client.get("/api/state").status_code == 200
    assert api.client.get("/api/health").status_code == 200


# --------------------------------------------------------------------------- /api/state, one healthy host

def test_host_object_structure_for_a_healthy_host(api):
    ingest(api, host="web-1", **healthy(services={"nginx": True}))
    (h,) = state(api)["hosts"]
    assert set(h) == {"name", "layer", "platform", "env", "source", "cpu", "mem", "disk", "latency",
                      "services", "last_seen", "cpu_hist", "status"}
    assert h["name"] == "web-1" and h["layer"] == "Compute" and h["status"] == "healthy"
    assert h["services"] == {"nginx": True}
    assert isinstance(h["last_seen"], float)
    assert h["cpu_hist"] == [20.0]
    assert state(api)["incidents"] == []


def test_series_structure(api):
    ingest(api, host="web-1", layer="Compute", cpu=95, latency=120)
    ingest(api, host="web-2", layer="Compute", cpu=5, latency=80)
    s = state(api)["series"]
    assert set(s) == {"t", "latency", "cpu"}
    assert len(s["t"]) == len(s["latency"]) == len(s["cpu"]) >= 1
    assert all(t % 60 == 0 for t in s["t"])            # one point per minute bucket
    assert s["latency"][-1] == 100.0 and s["cpu"][-1] == 50.0   # averaged across hosts


# --------------------------------------------------------------------------- /api/state, one incident

def test_incident_object_structure(api):
    ingest(api, host="esx-1", layer="Virtualization", cpu=95, mem=50, disk=40, latency=120)
    inc = only_incident(api)
    assert set(inc) == {"id", "host", "layer", "status", "detected_at", "title", "severity", "kind",
                        "root_cause", "evidence", "blast_radius", "options", "recommended",
                        "runbook", "explanation"}
    assert INCIDENT_ID.match(inc["id"])
    assert (inc["host"], inc["layer"], inc["status"]) == ("esx-1", "Virtualization", "Open")
    assert isinstance(inc["detected_at"], float)
    assert inc["title"] == "CPU saturation on esx-1"
    assert (inc["severity"], inc["kind"]) == ("high", "cpu")
    assert inc["root_cause"] == {"label": "CPU saturation", "rule": "R-CPU-01", "confidence": 0.7}
    assert inc["blast_radius"] == ["Virtualization", "Compute", "Application"]
    assert inc["recommended"] == "Scale out (add node)"
    assert len(inc["runbook"]) == 4
    assert inc["explanation"].startswith("esx-1 (Virtualization layer) has a problem: cpu saturation.")


def test_incident_evidence_and_option_item_structure(api):
    ingest(api, host="esx-1", layer="Virtualization", cpu=95)
    inc = only_incident(api)
    (e,) = inc["evidence"]
    assert set(e) == {"rule", "label", "message", "value", "source", "at"}
    assert (e["rule"], e["label"], e["message"], e["value"], e["source"]) == (
        "R-CPU-01", "CPU saturation", "CPU 95% (limit 90%)", 95.0, "agent")
    assert len(inc["options"]) == 4
    for o in inc["options"]:
        assert set(o) == {"action", "cost", "downtime", "success", "penalty", "expected"}
    assert [o["expected"] for o in inc["options"]] == [245.0, 60.0, 315.0, 2520.0]


def test_kpis_layers_and_audit_while_an_incident_is_open(api):
    ingest(api, host="esx-1", layer="Virtualization", cpu=95)
    s = state(api)
    inc = s["incidents"][0]
    assert s["kpis"] == {"health": 0, "open_incidents": 1, "mttr_min": 0, "evidence": 1, "rules": 6}
    virt = next(l for l in s["layers"] if l["name"] == "Virtualization")
    assert virt == {"name": "Virtualization", "health": 0, "hosts": 1}
    assert [l["health"] for l in s["layers"] if l["name"] != "Virtualization"] == [None] * 5
    assert s["hosts"][0]["status"] == "critical"
    (a,) = s["audit"]
    assert set(a) == {"ts", "actor", "action", "detail"}
    assert (a["actor"], a["action"], a["detail"]) == ("engine", "detected", f"{inc['id']}: CPU saturation on esx-1")


def test_layer_health_and_overall_health_arithmetic(api):
    ingest(api, host="c-bad", layer="Compute", cpu=95)                # critical -> counts 1.0
    ingest(api, host="c-ok", **healthy())                              # healthy
    ingest(api, host="a-ok", layer="Application", cpu=10)              # healthy
    s = state(api)
    by_layer = {l["name"]: l for l in s["layers"]}
    assert by_layer["Compute"] == {"name": "Compute", "health": 50, "hosts": 2}
    assert by_layer["Application"] == {"name": "Application", "health": 100, "hosts": 1}
    assert s["kpis"]["health"] == 75          # mean of the layers that have hosts: (50 + 100) / 2


def test_medium_severity_marks_the_host_warning_and_counts_half(api):
    ingest(api, host="slow", layer="Compute", latency=500)
    ingest(api, host="fine", **healthy())
    s = state(api)
    assert s["incidents"][0]["severity"] == "medium"
    assert {h["name"]: h["status"] for h in s["hosts"]} == {"fine": "healthy", "slow": "warning"}
    assert next(l for l in s["layers"] if l["name"] == "Compute")["health"] == 75


def test_several_findings_on_one_host_make_one_incident(api):
    ingest(api, host="multi", layer="Compute", cpu=95, mem=95, latency=500)
    s = state(api)
    inc = only_incident(api)
    assert inc["root_cause"] == {"label": "Memory exhaustion", "rule": "R-MEM-02", "confidence": 0.93}
    assert [e["rule"] for e in inc["evidence"]] == ["R-MEM-02", "R-CPU-01", "R-LAT-04"]
    assert inc["severity"] == "high" and inc["recommended"] == "Fail over to standby"
    assert s["kpis"]["evidence"] == 3 and s["kpis"]["open_incidents"] == 1


def test_each_unhealthy_host_gets_its_own_incident_with_a_distinct_id(api):
    ingest(api, host="a", cpu=95)
    ingest(api, host="b", cpu=95)
    ids = [i["id"] for i in state(api)["incidents"]]
    assert len(ids) == 2 and len(set(ids)) == 2
    assert all(INCIDENT_ID.match(i) for i in ids)


def test_stale_heartbeat_opens_an_unreachable_incident(api):
    ingest(api, host="gone", layer="Compute", ts=time.time() - 200, cpu=10)
    inc = only_incident(api)
    assert inc["root_cause"] == {"label": "Host unreachable", "rule": "R-HB-06", "confidence": 0.82}
    assert inc["severity"] == "critical" and inc["recommended"] == "Fail over to standby"
    assert re.fullmatch(r"No heartbeat for 20\d+s \(limit 90s\)", inc["evidence"][0]["message"])


def test_service_down_opens_a_critical_service_incident(api):
    ingest(api, host="web", layer="Application", services={"nginx": False})
    inc = only_incident(api)
    assert inc["root_cause"] == {"label": "Service down", "rule": "R-SVC-05", "confidence": 0.79}
    assert inc["severity"] == "critical"
    assert inc["evidence"][0]["message"] == "Service 'nginx' reported down"


# --------------------------------------------------------------------------- current lifecycle behaviour

def test_current_incidents_are_created_when_state_is_read_not_when_data_arrives(api):
    # Phase 5 is expected to move detection to ingest time; this test should then change.
    count = lambda: api.store.db().execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    ingest(api, host="late", cpu=95)
    assert count() == 0
    only_incident(api)                   # reading the state is what detects
    assert count() == 1


def test_current_repeated_reads_do_not_duplicate_the_incident_or_move_its_start_time(api):
    ingest(api, host="steady", cpu=95)
    first = only_incident(api)
    second = only_incident(api)
    assert second["id"] == first["id"]
    assert second["detected_at"] == first["detected_at"]
    assert api.store.db().execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1


def test_apply_resolves_the_incident_and_returns_the_chosen_action(api):
    ingest(api, host="esx-1", layer="Virtualization", cpu=95)
    inc = only_incident(api)
    r = apply_fix(api, inc["id"], "Scale out (add node)")
    assert (r.status_code, r.json()) == (200, {"status": "Resolved", "action": "Scale out (add node)"})
    s = state(api)
    assert s["incidents"] == []                       # resolved incidents are not listed in live mode
    assert s["kpis"]["open_incidents"] == 0
    assert {"actor": "operator", "action": "applied", "detail": f"{inc['id']}: Scale out (add node)"}.items() <= s["audit"][0].items()
    assert s["audit"][1]["action"] == "detected"      # newest audit entry first


def test_applying_to_an_already_resolved_incident_is_a_no_op_without_an_action_field(api):
    ingest(api, host="x", cpu=95)
    inc = only_incident(api)
    apply_fix(api, inc["id"], "Restart service")
    again = apply_fix(api, inc["id"], "Do nothing")
    assert (again.status_code, again.json()) == (200, {"status": "Resolved"})
    row = api.store.db().execute("SELECT applied_action FROM incidents WHERE id=?", (inc["id"],)).fetchone()
    assert row["applied_action"] == "Restart service"  # first decision is kept


def test_apply_error_responses(api):
    unknown = apply_fix(api, "INC-00000-0000", "Restart service")
    assert (unknown.status_code, unknown.json()) == (404, {"detail": "Unknown incident"})
    assert api.client.post("/api/incidents/x/apply", headers=api.headers).status_code == 422   # no body
    no_key = api.client.post("/api/incidents/x/apply", json={"action": "a"})
    assert (no_key.status_code, no_key.json()) == (401, {"detail": "Missing or wrong X-API-Key"})
    wrong = api.client.post("/api/incidents/x/apply", headers={"X-API-Key": "nope"}, json={"action": "a"})
    assert wrong.status_code == 401


def test_quirk_apply_accepts_any_action_text_even_if_it_was_not_offered(api):
    ingest(api, host="x", cpu=95)
    inc = only_incident(api)
    r = apply_fix(api, inc["id"], "Reboot the moon")
    assert (r.status_code, r.json()) == (200, {"status": "Resolved", "action": "Reboot the moon"})


def test_quirk_after_apply_the_host_is_exempt_from_new_incidents_for_120_seconds(api):
    ingest(api, host="x", layer="Compute", cpu=95)
    apply_fix(api, only_incident(api)["id"], "Restart service")
    ingest(api, host="x", layer="Compute", cpu=99)        # still badly overloaded
    s = state(api)
    assert s["incidents"] == []
    assert s["hosts"][0]["status"] == "healthy"            # reported healthy despite cpu 99


def test_an_incident_resolves_by_itself_when_the_problem_goes_away(api):
    ingest(api, host="blip", layer="Compute", cpu=95)
    assert len(state(api)["incidents"]) == 1
    ingest(api, host="blip", layer="Compute", cpu=10)
    s = state(api)
    assert s["incidents"] == [] and s["hosts"][0]["status"] == "healthy"
    row = api.store.db().execute("SELECT status, applied_action, resolved_at FROM incidents").fetchone()
    assert row["status"] == "Resolved" and row["applied_action"] is None and row["resolved_at"] is not None


def test_mttr_is_a_non_negative_number_once_something_was_resolved(api):
    ingest(api, host="x", cpu=95)
    apply_fix(api, only_incident(api)["id"], "Restart service")
    mttr = state(api)["kpis"]["mttr_min"]
    assert isinstance(mttr, (int, float)) and mttr >= 0
