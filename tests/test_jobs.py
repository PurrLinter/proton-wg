import json

from proton_wg.jobs import (JOB_FILE_NAME, JOB_VERSION, clear_job, job_id, job_options, job_path, load_job, new_job,
                            save_job, server_from_dict, server_to_dict, warn_changed_options)


def test_server_dict_round_trip_restores_int_port_keys(make_server):
    server = make_server(open_ports = {443: 12.0}, udp_ports = {51820: 30.5}, endpoint_ports = [51820], port_source = "udp")
    restored = server_from_dict(json.loads(json.dumps(server_to_dict(server))))  # JSON turns int keys into strings
    assert restored.open_ports == {443: 12.0}
    assert restored.udp_ports == {51820: 30.5}
    assert restored.endpoint_ports == [51820]
    assert (restored.name, restored.entry_ip, restored.public_key) == (server.name, server.entry_ip, server.public_key)


def test_job_id_is_stable(make_server):
    server = make_server()
    assert job_id(server.name, server.entry_ip, server.public_key) == "NL#55|1.2.3.4|SERVERPUBKEY="


def test_new_job_is_saved_and_loadable(options, make_server):
    job = new_job(options, [make_server(), make_server("SE#2", "2.2.2.2")])
    assert job_path(options).name == JOB_FILE_NAME
    loaded = load_job(options)
    assert loaded["version"] == JOB_VERSION
    assert [item["name"] for item in loaded["pending"]] == ["NL#55", "SE#2"]
    assert loaded["done"] == job["done"] == []


def test_save_job_persists_progress_and_leaves_no_temp_file(options, make_server):
    job = new_job(options, [make_server()])
    job["done"].append("NL#55|1.2.3.4|SERVERPUBKEY=")
    save_job(options, job)
    assert load_job(options)["done"] == ["NL#55|1.2.3.4|SERVERPUBKEY="]
    assert not list(job_path(options).parent.glob("*.tmp"))


def test_load_job_without_file_is_none(options):
    assert load_job(options) is None


def test_load_job_ignores_corrupt_and_wrong_version(options):
    job_path(options).write_text("{not json", encoding = "utf-8")
    assert load_job(options) is None
    job_path(options).write_text(json.dumps({"version": 1, "pending": [], "done": []}), encoding = "utf-8")
    assert load_job(options) is None


def test_clear_job_is_idempotent(options, make_server):
    new_job(options, [make_server()])
    clear_job(options)
    clear_job(options)
    assert load_job(options) is None


def test_warn_changed_options_reports_only_differences(options, capsys):
    job = {"options": job_options(options)}
    options.safe_mode = True
    warn_changed_options(job, options)
    out = capsys.readouterr().out
    assert "safe_mode" in out and "netshield_level" not in out


def test_warn_changed_options_silent_when_unchanged(options, capsys):
    warn_changed_options({"options": job_options(options)}, options)
    assert capsys.readouterr().out == ""


def test_renewal_paths_survive_a_job_round_trip(make_server):
    from proton_wg.jobs import server_from_dict, server_to_dict
    server = make_server(replace_paths = ["configs/NL-55.conf"], exit_country = "NL", kind = "tor", extras = ["p2p"])
    again = server_from_dict(server_to_dict(server))
    assert again.replace_paths == ["configs/NL-55.conf"] and again.exit_country == "NL" and again.kind == "tor" and again.extras == ["p2p"]
