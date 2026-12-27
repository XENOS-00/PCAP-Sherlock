"""Tests for the PCAP-Sherlock command-line interface."""

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from pcap_sherlock.cli import _dns_domain_counts, main


SAMPLE_CAPTURE = (
    Path(__file__).resolve().parents[1]
    / "samples"
    / "smoke-test.pcap"
)


def _run_cli(monkeypatch, *arguments):
    monkeypatch.setattr(
        sys,
        "argv",
        ["pcap-sherlock", *map(str, arguments)],
    )
    main()


def test_cli_default_output_is_concise(monkeypatch, capsys):
    _run_cli(monkeypatch, SAMPLE_CAPTURE)

    output = capsys.readouterr().out

    assert "PCAP-SHERLOCK" in output
    assert "Total packets: 1" in output
    assert "--- PROTOCOL STATISTICS ---" in output
    assert "--- SECURITY FINDINGS ---" in output
    assert "--- SOURCE IP ADDRESSES ---" not in output
    assert "--- PORT STATISTICS ---" not in output
    assert "--- NETWORK CONVERSATIONS ---" not in output


def test_cli_can_select_host_statistics(monkeypatch, capsys):
    _run_cli(monkeypatch, SAMPLE_CAPTURE, "--hosts")

    output = capsys.readouterr().out

    assert "--- SOURCE IP ADDRESSES ---" in output
    assert "--- DESTINATION IP ADDRESSES ---" in output
    assert "192.0.2.10" in output
    assert "198.51.100.53" in output
    assert "--- PROTOCOL STATISTICS ---" not in output
    assert "--- SECURITY FINDINGS ---" not in output


def test_cli_combines_selected_sections(monkeypatch, capsys):
    _run_cli(
        monkeypatch,
        SAMPLE_CAPTURE,
        "-t",
        "-d",
    )

    output = capsys.readouterr().out

    assert "--- TCP CONVERSATIONS ---" in output
    assert "--- DNS ACTIVITY ---" in output
    assert "--- UDP CONVERSATIONS ---" not in output
    assert "--- SOURCE IP ADDRESSES ---" not in output
    assert "DNS questions:" in output


def test_dns_domain_counts_group_registered_and_local_domains():
    queries = [
        SimpleNamespace(query_name="one.example.com"),
        SimpleNamespace(query_name="two.example.com"),
        SimpleNamespace(query_name="host1.windomain.local"),
        SimpleNamespace(query_name="host2.windomain.local"),
    ]

    assert _dns_domain_counts(queries) == {
        "example.com": 2,
        "windomain.local": 2,
    }


def test_cli_dns_view_groups_queries_by_domain(monkeypatch, capsys):
    _run_cli(monkeypatch, SAMPLE_CAPTURE, "-d")

    output = capsys.readouterr().out

    assert "--- DNS ACTIVITY ---" in output
    assert "--- MOST QUERIED DOMAINS ---" in output
    assert "Domain" in output and "Queries" in output
    assert "--- INDIVIDUAL DNS QUESTION NAMES ---" not in output
    assert "Unique names:" in output
    assert "Unique domains:" in output


def test_cli_can_show_individual_dns_names(monkeypatch, capsys):
    _run_cli(monkeypatch, SAMPLE_CAPTURE, "--dns-names")

    output = capsys.readouterr().out

    assert "--- DNS ACTIVITY ---" in output
    assert "--- MOST QUERIED DOMAINS ---" in output
    assert "--- INDIVIDUAL DNS QUESTION NAMES ---" in output


def test_cli_all_sections_displays_full_analysis(monkeypatch, capsys):
    _run_cli(monkeypatch, SAMPLE_CAPTURE, "-a")

    output = capsys.readouterr().out

    assert "Capture:" in output
    assert "--- PROTOCOL STATISTICS ---" in output
    assert "--- SOURCE IP ADDRESSES ---" in output
    assert "--- DESTINATION IP ADDRESSES ---" in output
    assert "--- SOURCE PORTS ---" in output
    assert "--- DESTINATION PORTS ---" in output
    assert "--- NETWORK CONVERSATIONS ---" in output
    assert "--- DNS ACTIVITY ---" in output
    assert "--- SECURITY FINDINGS ---" in output


def test_cli_handles_missing_file(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "missing-file.pcap")

    assert exc.value.code == 2
    assert "Capture file not found" in capsys.readouterr().err


def test_cli_displays_help_without_input(monkeypatch, capsys):
    _run_cli(monkeypatch)

    output = capsys.readouterr().out

    assert "usage:" in output
    assert "PCAP or PCAPNG" in output
    assert "-d" in output
    assert "-t" in output
    assert "--max-rows" in output
    assert "--dns-names" in output
    assert "Examples:" in output
    assert "traffic.pcap -d --dns-names" in output


@pytest.mark.parametrize("option", ["-o", "--json-report"])
def test_cli_writes_complete_json_report(monkeypatch, capsys, tmp_path, option):
    import json

    output_file = tmp_path / "reports" / "analysis.json"

    _run_cli(
        monkeypatch,
        SAMPLE_CAPTURE,
        option,
        output_file,
        "-t",
    )

    output = capsys.readouterr().out

    assert "JSON report saved:" in output
    assert output_file.exists()

    report = json.loads(output_file.read_text(encoding="utf-8"))

    assert report["tool"]["name"] == "PCAP-Sherlock"
    assert report["capture"]["packet_count"] == 1
    assert "statistics" in report
    assert "findings" in report
    assert "informational_activity" in report


def test_cli_rejects_negative_max_rows(monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, SAMPLE_CAPTURE, "--max-rows", "-1")

    assert exc.value.code == 2
    assert "--max-rows must be 0 or greater" in capsys.readouterr().err


def test_cli_does_not_overwrite_input_capture(
    monkeypatch, capsys, tmp_path
):
    capture_path = tmp_path / "original.pcap"

    original_content = SAMPLE_CAPTURE.read_bytes()
    capture_path.write_bytes(original_content)

    with pytest.raises(SystemExit) as exc:
        _run_cli(
            monkeypatch,
            capture_path,
            "--json-report",
            capture_path,
        )

    assert exc.value.code == 2

    error = capsys.readouterr().err
    assert "must not overwrite" in error
    assert capture_path.read_bytes() == original_content
