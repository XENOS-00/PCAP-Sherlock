"""Tests for the PCAP-Sherlock command-line interface."""

import sys
from pathlib import Path

import pytest

from pcap_sherlock.cli import main


SAMPLE_CAPTURE = (
    Path(__file__).resolve().parents[1]
    / "samples"
    / "smoke-test.pcap"
)


def test_cli_analyzes_capture(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["pcap-sherlock", str(SAMPLE_CAPTURE)],
    )

    main()

    output = capsys.readouterr().out

    assert "PCAP-SHERLOCK" in output
    assert "Total packets: 1" in output
    assert any(
        line.startswith("Protocol") and "Packets" in line
        for line in output.splitlines()
    )
    assert any(
        line.startswith("Source IP") and "Packets" in line
        for line in output.splitlines()
    )
    assert any(
        line.startswith("Destination IP") and "Packets" in line
        for line in output.splitlines()
    )
    assert any(
        line.strip().startswith("Port") and "Packets" in line
        for line in output.splitlines()
    )
    assert "192.0.2.10" in output
    assert "198.51.100.53" in output


def test_cli_handles_missing_file(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["pcap-sherlock", "missing-file.pcap"],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2
    assert "Capture file not found" in capsys.readouterr().err


def test_cli_displays_help_without_input(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["pcap-sherlock"],
    )

    main()

    output = capsys.readouterr().out

    assert "usage:" in output
    assert "PCAP and PCAPNG" in output


@pytest.mark.parametrize("option", ["-o", "--json-report"])
def test_cli_writes_json_report(monkeypatch, capsys, tmp_path, option):
    import json

    output_file = tmp_path / "reports" / "analysis.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(SAMPLE_CAPTURE),
            option,
            str(output_file),
        ],
    )

    main()

    output = capsys.readouterr().out

    assert "JSON report saved:" in output
    assert output_file.exists()

    report = json.loads(output_file.read_text(encoding="utf-8"))

    assert report["tool"]["name"] == "PCAP-Sherlock"
    assert report["capture"]["packet_count"] == 1

def test_cli_does_not_overwrite_input_capture(
    monkeypatch, capsys, tmp_path
):
    capture_path = tmp_path / "original.pcap"

    original_content = SAMPLE_CAPTURE.read_bytes()
    capture_path.write_bytes(original_content)

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(capture_path),
            "--json-report",
            str(capture_path),
        ],
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2

    error = capsys.readouterr().err
    assert "must not overwrite" in error

    assert capture_path.read_bytes() == original_content
