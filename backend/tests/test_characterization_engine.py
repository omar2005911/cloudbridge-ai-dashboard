"""Characterization tests for backend/app/engine.py.

PURPOSE: record what the diagnostic engine does TODAY, so later phases of the
SaaS transformation cannot change it by accident. These are not a specification:
if a number here changes on purpose (for example per-tenant thresholds), update
the test in the same change and say why.

Tests named `test_quirk_*` pin behaviour that looks unintended but is current.
They exist so a change is noticed, not because the behaviour is desirable.
"""
import pytest

from app import engine
from app.engine import (
    LAYER_NEIGHBOURS,
    OPTIONS,
    RULES,
    RUNBOOK,
    build_incident,
    evaluate_host,
    expected_cost,
)

NOW = 1_000_000.0


def host(**overrides):
    """A perfectly healthy host. Override fields to trigger rules."""
    base = dict(name="h1", layer="Compute", source="agent", cpu=0, mem=0, disk=0,
                latency=0, services={}, last_seen=NOW)
    base.update(overrides)
    return base


def hits(h, now=NOW):
    return [e["rule"] for e in evaluate_host(h, now)]


def evidence(*rule_ids):
    """Evidence items as evaluate_host would produce them (message text is irrelevant here)."""
    return [{"rule": r, "label": RULES[r].label, "message": f"msg {r}", "value": 0,
             "source": "agent", "at": NOW} for r in rule_ids]


# --------------------------------------------------------------------------- rules table

def test_rule_table_is_pinned():
    table = {rid: (r.kind, r.label, r.weight, r.severity) for rid, r in RULES.items()}
    assert table == {
        "R-HB-06": ("unreachable", "Host unreachable", 0.90, "critical"),
        "R-SVC-05": ("service", "Service down", 0.80, "critical"),
        "R-MEM-02": ("memory", "Memory exhaustion", 0.60, "high"),
        "R-DSK-03": ("disk", "Disk nearly full", 0.60, "high"),
        "R-CPU-01": ("cpu", "CPU saturation", 0.50, "high"),
        "R-LAT-04": ("latency", "High latency", 0.30, "medium"),
    }


def test_global_constants_are_pinned():
    assert engine.DOWNTIME_COST_PER_MIN == 60.0
    assert engine.STALE_AFTER_SEC == 90


def test_every_rule_kind_has_options_and_runbook():
    kinds = {r.kind for r in RULES.values()}
    assert kinds == set(OPTIONS) == set(RUNBOOK)


# --------------------------------------------------------------------------- thresholds

@pytest.mark.parametrize("field, rule, limit", [
    ("mem", "R-MEM-02", 92),
    ("disk", "R-DSK-03", 90),
    ("cpu", "R-CPU-01", 90),
    ("latency", "R-LAT-04", 400),
])
def test_threshold_is_inclusive_at_the_limit(field, rule, limit):
    assert hits(host(**{field: limit - 0.01})) == []        # just below: no hit
    assert hits(host(**{field: limit})) == [rule]            # exactly at the limit: hit
    assert hits(host(**{field: limit + 0.01})) == [rule]     # above: hit


def test_heartbeat_is_stale_only_when_strictly_older_than_90_seconds():
    assert hits(host(last_seen=NOW - 90)) == []              # exactly 90 s: still fine
    assert hits(host(last_seen=NOW - 90.01)) == ["R-HB-06"]  # just over: unreachable


def test_healthy_host_has_no_evidence():
    assert evaluate_host(host(cpu=50, mem=50, disk=50, latency=100, services={"nginx": True}), NOW) == []


def test_missing_metrics_default_to_zero_and_missing_last_seen_is_never_stale():
    assert evaluate_host({"name": "bare"}, NOW) == []


def test_services_down_each_produce_one_hit_in_dict_order():
    h = host(services={"nginx": False, "pg": True, "redis": False})
    ev = evaluate_host(h, NOW)
    assert [(e["rule"], e["value"]) for e in ev] == [("R-SVC-05", "nginx"), ("R-SVC-05", "redis")]
    assert [e["message"] for e in ev] == ["Service 'nginx' reported down", "Service 'redis' reported down"]


@pytest.mark.parametrize("services", [None, {}, {"a": True}])
def test_no_service_hit_when_services_missing_empty_or_all_up(services):
    assert hits(host(services=services)) == []


def test_all_six_rules_fire_together_in_fixed_order():
    h = host(last_seen=NOW - 200, services={"a": False}, mem=95, disk=95, cpu=95, latency=500)
    assert hits(h) == ["R-HB-06", "R-SVC-05", "R-MEM-02", "R-DSK-03", "R-CPU-01", "R-LAT-04"]


def test_stale_host_still_has_its_other_metrics_evaluated():
    assert hits(host(last_seen=NOW - 120, cpu=99)) == ["R-HB-06", "R-CPU-01"]


# --------------------------------------------------------------------------- evidence shape

@pytest.mark.parametrize("overrides, message, value", [
    (dict(last_seen=NOW - 120), "No heartbeat for 120s (limit 90s)", 120),
    (dict(mem=92), "Memory 92% (limit 92%)", 92),
    (dict(disk=95), "Disk 95% full (limit 90%)", 95),
    (dict(cpu=90), "CPU 90% (limit 90%)", 90),
    (dict(latency=400), "Latency 400 ms (limit 400 ms)", 400),
    (dict(mem=92.6), "Memory 93% (limit 92%)", 92.6),   # message is rounded, value is not
])
def test_evidence_message_and_value_text(overrides, message, value):
    (e,) = evaluate_host(host(**overrides), NOW)
    assert e["message"] == message
    assert e["value"] == value


def test_evidence_item_structure():
    (e,) = evaluate_host(host(cpu=95, last_seen=NOW - 5), NOW)
    assert set(e) == {"rule", "label", "message", "value", "source", "at"}
    assert e["rule"] == "R-CPU-01"
    assert e["label"] == "CPU saturation"
    assert e["source"] == "agent"
    assert e["at"] == NOW - 5


def test_evidence_source_comes_from_host_and_defaults_to_agent():
    assert evaluate_host(host(cpu=95, source="upload"), NOW)[0]["source"] == "upload"
    h = host(cpu=95)
    del h["source"]
    assert evaluate_host(h, NOW)[0]["source"] == "agent"


def test_evidence_timestamp_falls_back_to_now_without_last_seen():
    assert evaluate_host({"name": "x", "cpu": 95}, NOW)[0]["at"] == NOW


# --------------------------------------------------------------------------- confidence

@pytest.mark.parametrize("rule, expected", [
    ("R-HB-06", 0.82),   # 0.55 + 0.30 * 0.90
    ("R-SVC-05", 0.79),  # 0.55 + 0.30 * 0.80
    ("R-MEM-02", 0.73),
    ("R-DSK-03", 0.73),
    ("R-CPU-01", 0.70),
    ("R-LAT-04", 0.64),
])
def test_confidence_for_a_single_rule(rule, expected):
    inc = build_incident(host(), evidence(rule))
    assert inc["root_cause"]["confidence"] == expected


@pytest.mark.parametrize("rules, expected", [
    (["R-CPU-01", "R-LAT-04"], 0.80),             # top weight 0.5, +0.10 for one extra rule
    (["R-MEM-02", "R-CPU-01", "R-LAT-04"], 0.93),  # top 0.6, +0.20
    (["R-HB-06", "R-SVC-05"], 0.92),               # top 0.9, +0.10
])
def test_confidence_grows_ten_points_per_extra_evidence_item(rules, expected):
    assert build_incident(host(), evidence(*rules))["root_cause"]["confidence"] == expected


@pytest.mark.parametrize("rules", [
    ["R-HB-06", "R-SVC-05", "R-MEM-02"],                                           # 1.02 raw
    ["R-HB-06", "R-SVC-05", "R-MEM-02", "R-DSK-03", "R-CPU-01", "R-LAT-04"],       # 1.32 raw
])
def test_confidence_is_capped_at_98_percent(rules):
    assert build_incident(host(), evidence(*rules))["root_cause"]["confidence"] == 0.98


def test_quirk_confidence_counts_evidence_items_not_distinct_rules():
    # Two services down = two R-SVC-05 items: 0.55 + 0.10 * (2 - 1) + 0.30 * 0.80 = 0.89
    inc = build_incident(host(services={"a": False, "b": False}), evaluate_host(host(services={"a": False, "b": False}), NOW))
    assert inc["root_cause"]["rule"] == "R-SVC-05"
    assert inc["root_cause"]["confidence"] == 0.89


# --------------------------------------------------------------------------- root cause / severity / blast radius

def test_root_cause_is_the_highest_weight_rule():
    ev = evaluate_host(host(cpu=95, mem=95, latency=500), NOW)
    inc = build_incident(host(), ev)
    assert inc["root_cause"] == {"label": "Memory exhaustion", "rule": "R-MEM-02", "confidence": 0.93}
    assert inc["kind"] == "memory"


def test_quirk_root_cause_tie_goes_to_first_evidence_item():
    # Memory and disk both weigh 0.60. Evaluation order is memory first, so memory wins.
    assert build_incident(host(), evaluate_host(host(mem=95, disk=95), NOW))["root_cause"]["rule"] == "R-MEM-02"
    # ...and the tie-break is positional: reversing the list flips the winner.
    assert build_incident(host(), evidence("R-DSK-03", "R-MEM-02"))["root_cause"]["rule"] == "R-DSK-03"


@pytest.mark.parametrize("rules, severity", [
    (["R-LAT-04"], "medium"),
    (["R-CPU-01"], "high"),
    (["R-MEM-02", "R-DSK-03"], "high"),
    (["R-LAT-04", "R-CPU-01"], "high"),         # highest severity among all evidence wins
    (["R-SVC-05"], "critical"),
    (["R-LAT-04", "R-HB-06"], "critical"),
])
def test_incident_severity_is_the_highest_among_evidence(rules, severity):
    assert build_incident(host(), evidence(*rules))["severity"] == severity


@pytest.mark.parametrize("layer, blast", [
    ("Virtualization", ["Virtualization", "Compute", "Application"]),
    ("Compute", ["Compute", "Application"]),
    ("Storage", ["Storage", "Virtualization", "Application"]),
    ("Network", ["Network", "Cloud", "Application"]),
    ("Cloud", ["Cloud", "Application"]),
    ("Application", ["Application"]),
    ("SomethingElse", ["SomethingElse"]),        # unknown layer: itself only, no error
])
def test_blast_radius_is_layer_plus_neighbours(layer, blast):
    assert build_incident(host(layer=layer), evidence("R-CPU-01"))["blast_radius"] == blast
    assert set(LAYER_NEIGHBOURS) == {"Network", "Compute", "Storage", "Virtualization", "Cloud", "Application"}


def test_incident_structure_title_and_explanation_text():
    h = host(cpu=95)
    inc = build_incident(h, evaluate_host(h, NOW))
    assert set(inc) == {"title", "severity", "kind", "root_cause", "evidence", "blast_radius",
                        "options", "recommended", "runbook", "explanation"}
    assert inc["title"] == "CPU saturation on h1"
    assert inc["explanation"] == (
        "h1 (Compute layer) has a problem: cpu saturation. "
        "What the system measured: CPU 95% (limit 90%). "
        "Cheapest option by expected cost: Scale out (add node)."
    )


def test_explanation_joins_all_evidence_messages_with_semicolons():
    h = host(cpu=95, mem=95)
    inc = build_incident(h, evaluate_host(h, NOW))
    assert "What the system measured: Memory 95% (limit 92%); CPU 95% (limit 90%)." in inc["explanation"]


def test_incident_carries_the_evidence_it_was_built_from_unchanged():
    ev = evaluate_host(host(cpu=95, latency=500), NOW)
    assert build_incident(host(), ev)["evidence"] == ev


# --------------------------------------------------------------------------- cost

@pytest.mark.parametrize("cost, downtime, success, penalty, expected", [
    (5, 2, 0.7, 400, 245.0),
    (0, 0, 1.0, 0, 0.0),
    (0, 30, 0.1, 800, 2520.0),
    (60, 1, 0.92, 300, 144.0),
    (20, 3, 0.85, 250, 237.5),
])
def test_expected_cost_formula(cost, downtime, success, penalty, expected):
    # expected = action cost + downtime minutes x $60 + (1 - success) x penalty
    assert expected_cost(cost, downtime, success, penalty) == expected


def test_expected_cost_is_rounded_to_two_decimals():
    assert expected_cost(0, 0, 0.3333, 1) == 0.67


def test_expected_cost_reads_the_downtime_rate_at_call_time(monkeypatch):
    monkeypatch.setattr(engine, "DOWNTIME_COST_PER_MIN", 100.0)
    assert expected_cost(0, 2, 1.0, 0) == 200.0


RAW_OPTIONS = {   # action, cost USD, downtime min, success probability, failure penalty USD
    "cpu": [("Restart service", 5, 2, 0.70, 400), ("Scale out (add node)", 40, 0, 0.90, 200),
            ("Roll back last release", 15, 4, 0.80, 300), ("Do nothing", 0, 30, 0.10, 800)],
    "memory": [("Restart service", 5, 2, 0.75, 400), ("Increase memory limit", 20, 3, 0.85, 250),
               ("Fail over to standby", 60, 1, 0.92, 300), ("Do nothing", 0, 25, 0.10, 800)],
    "disk": [("Clean logs and temp files", 2, 0, 0.60, 300), ("Expand volume", 25, 1, 0.95, 200),
             ("Move data to cold storage", 30, 0, 0.80, 250), ("Do nothing", 0, 40, 0.05, 900)],
    "service": [("Restart service", 5, 2, 0.80, 400), ("Roll back last release", 15, 4, 0.85, 300),
                ("Fail over to standby", 60, 1, 0.92, 300), ("Do nothing", 0, 45, 0.00, 900)],
    "latency": [("Scale out (add node)", 40, 0, 0.85, 200), ("Restart service", 5, 2, 0.60, 300),
                ("Re-route traffic", 10, 1, 0.75, 250), ("Do nothing", 0, 20, 0.15, 600)],
    "unreachable": [("Power-cycle host", 10, 5, 0.60, 500), ("Fail over to standby", 60, 1, 0.92, 300),
                    ("Escalate to on-call engineer", 30, 12, 0.90, 200), ("Do nothing", 0, 60, 0.00, 1200)],
}

EXPECTED_COSTS = {   # hand-calculated from the formula, in option order
    "cpu": [245.0, 60.0, 315.0, 2520.0],
    "memory": [225.0, 237.5, 144.0, 2220.0],
    "disk": [122.0, 95.0, 80.0, 3255.0],
    "service": [205.0, 300.0, 144.0, 3600.0],
    "latency": [70.0, 245.0, 132.5, 1710.0],
    "unreachable": [510.0, 144.0, 770.0, 4800.0],
}

RECOMMENDED = {
    "cpu": "Scale out (add node)",
    "memory": "Fail over to standby",
    "disk": "Move data to cold storage",
    "service": "Fail over to standby",
    "latency": "Scale out (add node)",
    "unreachable": "Fail over to standby",
}


def test_option_table_is_pinned():
    assert {k: [tuple(o) for o in v] for k, v in OPTIONS.items()} == RAW_OPTIONS


@pytest.mark.parametrize("kind", sorted(EXPECTED_COSTS))
def test_expected_cost_of_every_option(kind):
    assert [expected_cost(c, d, s, p) for _, c, d, s, p in OPTIONS[kind]] == EXPECTED_COSTS[kind]


@pytest.mark.parametrize("kind", sorted(RECOMMENDED))
def test_recommended_action_is_the_cheapest_by_expected_cost(kind):
    rule_id = next(rid for rid, r in RULES.items() if r.kind == kind)
    inc = build_incident(host(), evidence(rule_id))
    assert inc["recommended"] == RECOMMENDED[kind]
    assert inc["recommended"] == min(inc["options"], key=lambda o: o["expected"])["action"]


@pytest.mark.parametrize("kind", sorted(RECOMMENDED))
def test_every_kind_has_four_options_and_do_nothing_is_always_the_costliest(kind):
    rule_id = next(rid for rid, r in RULES.items() if r.kind == kind)
    opts = build_incident(host(), evidence(rule_id))["options"]
    assert len(opts) == 4
    assert opts[-1]["action"] == "Do nothing"
    assert opts[-1]["expected"] == max(o["expected"] for o in opts)


def test_option_item_structure():
    (o, *_) = build_incident(host(), evidence("R-CPU-01"))["options"]
    assert o == {"action": "Restart service", "cost": 5, "downtime": 2, "success": 0.70,
                 "penalty": 400, "expected": 245.0}


@pytest.mark.parametrize("kind", sorted(RUNBOOK))
def test_runbook_has_four_steps_with_the_apply_step_third(kind):
    assert len(RUNBOOK[kind]) == 4
    assert RUNBOOK[kind][2] == "Apply the recommended action"
    rule_id = next(rid for rid, r in RULES.items() if r.kind == kind)
    assert build_incident(host(), evidence(rule_id))["runbook"] == RUNBOOK[kind]
