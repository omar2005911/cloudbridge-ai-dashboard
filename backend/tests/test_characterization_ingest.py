"""Characterization tests for data ingestion (backend/app/main.py + db.py).

PURPOSE: record how data gets in TODAY: CSV parsing, JSON/CSV upload, validation
limits, and how a new record merges into an existing host. Later phases (tenant
scoping, new database) must keep this behaviour unless a change is deliberate.

Tests named `test_quirk_*` pin behaviour that looks unintended but is current.
Each test gets its own empty database from the `api` fixture (see conftest.py).
"""
import json
import time

import pytest


def _parse_csv(text):
    # Imported lazily on purpose: importing app.main at collection time would fix the API key
    # and database path before tests/test_api.py (which sets its own) has been imported.
    from app.main import _parse_csv as parse

    return parse(text)


def post_ingest(api, body, ok=True):
    r = api.client.post("/api/ingest", headers=api.headers, json=body)
    if ok:
        assert r.status_code == 200, r.text
    return r


def upload(api, name, content, content_type="text/plain"):
    return api.client.post("/api/ingest/upload", headers=api.headers,
                           files={"file": (name, content, content_type)})


def hosts_by_name(api):
    return {h["name"]: h for h in api.client.get("/api/state").json()["hosts"]}


# --------------------------------------------------------------------------- CSV parser (pure function)

def test_csv_headers_are_trimmed_and_lowercased_and_values_trimmed_but_stay_strings():
    assert _parse_csv("HOST , CPU \n h1 , 7 \n") == [{"host": "h1", "cpu": "7"}]


def test_csv_rows_without_a_host_are_skipped():
    assert _parse_csv("host,cpu\n,10\nh3,20\n") == [{"host": "h3", "cpu": "20"}]


@pytest.mark.parametrize("text", ["", "host,cpu\n", "\n\n\n"])
def test_csv_without_data_rows_gives_no_records(text):
    assert _parse_csv(text) == []


@pytest.mark.parametrize("flag", ["1", "true", "TRUE", "True", "up", "Up", "yes", "YES"])
def test_csv_service_up_truthy_values(flag):
    (rec,) = _parse_csv(f"host,service_up,service\ns1,{flag},nginx\n")
    assert rec["services"] == {"nginx": True}


@pytest.mark.parametrize("flag", ["0", "false", "down", "no", "maybe", "2"])
def test_csv_service_up_everything_else_is_down(flag):
    (rec,) = _parse_csv(f"host,service_up,service\ns1,{flag},nginx\n")
    assert rec["services"] == {"nginx": False}


def test_csv_empty_service_up_means_no_service_information():
    (rec,) = _parse_csv("host,service_up,service,cpu\ns4,,y,5\n")
    assert rec == {"host": "s4", "cpu": "5"}


def test_csv_service_name_defaults_to_app_when_there_is_no_service_column():
    (rec,) = _parse_csv("host,service_up\ns5,yes\n")
    assert rec["services"] == {"app": True}


def test_csv_service_helper_columns_are_removed_from_the_record():
    (rec,) = _parse_csv("host,service_up,service\ns1,1,nginx\n")
    assert "service_up" not in rec and "service" not in rec


def test_csv_unknown_columns_are_kept_by_the_parser_and_a_blank_header_is_dropped():
    assert _parse_csv("host,cpu,foo,\nh1,5,bar,zzz\n") == [{"host": "h1", "cpu": "5", "foo": "bar"}]


def test_quirk_csv_blank_service_name_becomes_an_empty_string_key():
    (rec,) = _parse_csv("host,service_up,service\ns5,TRUE,\n")
    assert rec["services"] == {"": True}


def test_quirk_csv_short_row_leaves_missing_cells_as_none():
    assert _parse_csv("host,cpu\nh1\n") == [{"host": "h1", "cpu": None}]


# --------------------------------------------------------------------------- CSV upload through the API

def test_csv_upload_happy_path_marks_hosts_as_uploaded_and_coerces_numbers(api):
    csv_text = "host,layer,platform,env,cpu,mem,disk,latency\nweb-1,Application,Ubuntu,staging,20,30,40,100\n"
    r = upload(api, "d.csv", csv_text, "text/csv")
    assert (r.status_code, r.json()) == (200, {"accepted": 1})
    h = hosts_by_name(api)["web-1"]
    assert (h["layer"], h["platform"], h["env"], h["source"]) == ("Application", "Ubuntu", "staging", "upload")
    assert (h["cpu"], h["mem"], h["disk"], h["latency"]) == (20.0, 30.0, 40.0, 100.0)
    assert h["status"] == "healthy"


def test_csv_upload_ignores_unknown_columns(api):
    r = upload(api, "d.csv", "host,cpu,color\nh2,10,blue\n")
    assert (r.status_code, r.json()) == (200, {"accepted": 1})
    assert "color" not in hosts_by_name(api)["h2"]


def test_csv_upload_skips_rows_without_host_and_counts_only_accepted_rows(api):
    r = upload(api, "d.csv", "host,cpu\n,10\nh3,20\n")
    assert r.json() == {"accepted": 1}


def test_csv_upload_header_only_or_empty_file_accepts_zero(api):
    assert upload(api, "a.csv", "host,cpu\n").json() == {"accepted": 0}
    assert upload(api, "b.csv", "").json() == {"accepted": 0}


def test_csv_upload_service_down_row_opens_a_service_incident(api):
    upload(api, "s.csv", "host,service_up,service\nweb-1,0,nginx\n")
    (inc,) = api.client.get("/api/state").json()["incidents"]
    assert inc["root_cause"]["rule"] == "R-SVC-05"
    assert inc["evidence"][0]["message"] == "Service 'nginx' reported down"


def test_quirk_csv_blank_numeric_cell_rejects_the_whole_file(api):
    r = upload(api, "a.csv", "host,cpu\nh1,\n")
    assert r.status_code == 422
    assert r.json()["detail"].startswith("Could not read file:")
    assert hosts_by_name(api) == {}          # nothing was stored


def test_quirk_csv_missing_trailing_service_cell_rejects_the_whole_file(api):
    r = upload(api, "a.csv", "host,service_up,service\ns5,yes\n")
    assert r.status_code == 422
    assert r.json()["detail"].startswith("Could not read file:")


def test_upload_size_limit_is_5_000_000_bytes(api):
    assert upload(api, "ok.csv", "\n" * 5_000_000).json() == {"accepted": 0}
    r = upload(api, "big.csv", "\n" * 5_000_001)
    assert (r.status_code, r.json()) == (413, {"detail": "File too large (max 5 MB)"})


# --------------------------------------------------------------------------- JSON upload

@pytest.mark.parametrize("name, payload", [
    ("list.json", [{"host": "j1", "cpu": 5}]),
    ("wrapped.json", {"records": [{"host": "j2"}]}),
    ("single.json", {"host": "j3"}),
    ("UPPER.JSON", [{"host": "j4"}]),            # extension check is case-insensitive
])
def test_json_upload_accepts_list_wrapped_and_single_object(api, name, payload):
    r = upload(api, name, json.dumps(payload), "application/json")
    assert (r.status_code, r.json()) == (200, {"accepted": 1})


def test_json_upload_invalid_json_is_a_422_with_a_readable_message(api):
    r = upload(api, "bad.json", "{nope")
    assert r.status_code == 422
    assert r.json()["detail"].startswith("Could not read file:")


def test_file_extension_decides_the_parser_json_text_in_a_txt_file_is_read_as_csv(api):
    r = upload(api, "data.txt", json.dumps([{"host": "j1"}]))
    assert r.json() == {"accepted": 0}


def test_upload_without_a_file_is_a_422(api):
    assert api.client.post("/api/ingest/upload", headers=api.headers).status_code == 422


def test_upload_writes_an_audit_entry_but_plain_ingest_does_not(api):
    post_ingest(api, {"host": "agent-1"})
    assert api.client.get("/api/state").json()["audit"] == []
    upload(api, "d.csv", "host,cpu\nweb-1,20\nweb-2,30\n")
    (entry,) = api.client.get("/api/state").json()["audit"]
    assert (entry["actor"], entry["action"], entry["detail"]) == ("api", "upload", "d.csv: 2 records")


# --------------------------------------------------------------------------- /api/ingest body forms and validation

def test_ingest_accepts_a_single_record_or_a_records_list(api):
    assert post_ingest(api, {"host": "a"}).json() == {"accepted": 1}
    assert post_ingest(api, {"records": [{"host": "b"}, {"host": "c"}]}).json() == {"accepted": 2}
    assert post_ingest(api, {"records": []}).json() == {"accepted": 0}


def test_ingest_rejects_a_bare_json_list_and_a_record_without_host(api):
    assert post_ingest(api, [{"host": "a"}], ok=False).status_code == 422
    assert post_ingest(api, {"cpu": 5}, ok=False).status_code == 422


@pytest.mark.parametrize("field, ok_values, bad_values", [
    ("cpu", [0, 100, 55.5], [-0.1, 100.01]),
    ("mem", [0, 100], [-1, 101]),
    ("disk", [0, 100], [-1, 101]),
    ("latency", [0, 600000], [-1, 600001]),
])
def test_numeric_field_bounds(api, field, ok_values, bad_values):
    for v in ok_values:
        assert post_ingest(api, {"host": "x", field: v}, ok=False).status_code == 200, (field, v)
    for v in bad_values:
        assert post_ingest(api, {"host": "x", field: v}, ok=False).status_code == 422, (field, v)


def test_host_name_length_bounds(api):
    assert post_ingest(api, {"host": "x" * 120}, ok=False).status_code == 200
    assert post_ingest(api, {"host": "x" * 121}, ok=False).status_code == 422
    assert post_ingest(api, {"host": ""}, ok=False).status_code == 422


def test_batch_limit_is_5000_records(api):
    assert post_ingest(api, {"records": [{"host": "a"}] * 5001}, ok=False).status_code == 422


def test_validation_error_detail_is_a_short_string(api):
    r = post_ingest(api, {"host": "x", "cpu": 900}, ok=False)
    assert r.status_code == 422
    assert isinstance(r.json()["detail"], str) and len(r.json()["detail"]) <= 400


def test_numeric_strings_are_coerced_and_unknown_fields_are_ignored(api):
    post_ingest(api, {"host": "s", "cpu": "42", "unknown_field": "zzz"})
    h = hosts_by_name(api)["s"]
    assert h["cpu"] == 42.0
    assert "unknown_field" not in h


# --------------------------------------------------------------------------- how a record merges into a host

def test_new_host_gets_defaults(api):
    post_ingest(api, {"host": "fresh"})
    h = hosts_by_name(api)["fresh"]
    assert (h["layer"], h["platform"], h["env"], h["source"]) == ("Compute", "Linux", "prod", "agent")
    assert (h["cpu"], h["mem"], h["disk"], h["latency"]) == (0.0, 0.0, 0.0, 0.0)
    assert h["services"] == {}


def test_partial_update_keeps_previous_values(api):
    post_ingest(api, {"host": "m", "layer": "Storage", "platform": "SAN", "env": "DC1",
                      "cpu": 30, "mem": 40, "disk": 50, "latency": 60})
    post_ingest(api, {"host": "m", "mem": 45})
    h = hosts_by_name(api)["m"]
    assert (h["layer"], h["platform"], h["env"]) == ("Storage", "SAN", "DC1")
    assert (h["cpu"], h["mem"], h["disk"], h["latency"]) == (30.0, 45.0, 50.0, 60.0)


def test_services_are_replaced_as_a_whole_when_sent_and_kept_when_omitted(api):
    post_ingest(api, {"host": "svc", "services": {"a": False, "b": True}})
    post_ingest(api, {"host": "svc", "cpu": 10})                      # omitted: kept
    assert hosts_by_name(api)["svc"]["services"] == {"a": False, "b": True}
    post_ingest(api, {"host": "svc", "services": {"c": True}})        # sent: replaced, not merged
    assert hosts_by_name(api)["svc"]["services"] == {"c": True}


def test_source_is_whoever_wrote_last(api):
    upload(api, "d.csv", "host,cpu\nsrc,10\n")
    assert hosts_by_name(api)["src"]["source"] == "upload"
    post_ingest(api, {"host": "src", "cpu": 11})
    assert hosts_by_name(api)["src"]["source"] == "agent"


def test_supplied_timestamp_becomes_last_seen_and_default_is_now(api):
    ts = time.time() - 30
    post_ingest(api, {"host": "t1", "ts": ts})
    before = time.time()
    post_ingest(api, {"host": "t2"})
    hosts = hosts_by_name(api)
    assert hosts["t1"]["last_seen"] == ts
    assert before - 1 <= hosts["t2"]["last_seen"] <= time.time() + 1


def test_every_record_adds_a_history_sample_and_only_the_latest_30_cpu_values_are_returned_oldest_first(api):
    base = time.time() - 60                      # explicit, strictly increasing timestamps
    for i in range(35):
        post_ingest(api, {"host": "hist", "cpu": i, "ts": base + i})
    assert hosts_by_name(api)["hist"]["cpu_hist"] == [float(i) for i in range(5, 35)]


def test_hosts_are_returned_sorted_by_name(api):
    post_ingest(api, {"records": [{"host": "b"}, {"host": "c"}, {"host": "a"}]})
    assert list(hosts_by_name(api)) == ["a", "b", "c"]


# --------------------------------------------------------------------------- API key (current behaviour)

def test_ingest_endpoints_require_the_api_key(api):
    assert api.client.post("/api/ingest", json={"host": "a"}).status_code == 401
    assert api.client.post("/api/ingest", headers={"X-API-Key": "wrong"}, json={"host": "a"}).status_code == 401
    r = api.client.post("/api/ingest/upload", files={"file": ("d.csv", "host\na\n")})
    assert r.status_code == 401
    assert r.json() == {"detail": "Missing or wrong X-API-Key"}
    assert hosts_by_name(api) == {}
