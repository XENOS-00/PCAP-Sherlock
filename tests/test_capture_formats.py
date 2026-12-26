"""Tests for PCAP and PCAPNG capture compatibility."""

import socket
import struct
import sys

from pathlib import Path

import pytest

from pcap_sherlock.capture import CaptureReadError, load_capture
from pcap_sherlock.analyzer import analyze_capture
from pcap_sherlock.cli import main


SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"
PCAPNG_SAMPLE = SAMPLES_DIR / "smoke-test.pcapng"


def _pcapng_block(block_type, body):
    length = 12 + len(body)
    return (
        struct.pack("<II", block_type, length)
        + body
        + struct.pack("<I", length)
    )


def _build_single_packet_pcapng(linktype, packet):
    section_header = struct.pack(
        "<IIIHHqI",
        0x0A0D0D0A,
        28,
        0x1A2B3C4D,
        1,
        0,
        -1,
        28,
    )
    interface = _pcapng_block(
        1,
        struct.pack("<HHI", linktype, 0, 65535),
    )

    timestamp = 1_700_000_000 * 1_000_000
    packet_padding = b"\x00" * (-len(packet) % 4)
    packet_block = _pcapng_block(
        6,
        struct.pack(
            "<IIIII",
            0,
            timestamp >> 32,
            timestamp & 0xFFFFFFFF,
            len(packet),
            len(packet),
        )
        + packet
        + packet_padding,
    )
    return section_header + interface + packet_block


def _build_ipv4_tcp_frame(*, mpls=False):
    tcp = struct.pack(
        "!HHIIHHHH",
        49152,
        443,
        1000,
        0,
        0x5002,
        64240,
        0,
        0,
    )
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp),
        1,
        0x4000,
        64,
        6,
        0,
        socket.inet_aton("192.0.2.10"),
        socket.inet_aton("198.51.100.20"),
    ) + tcp

    ethertype = b"\x88\x47" if mpls else b"\x08\x00"
    ethernet = bytes.fromhex("00112233445566778899aabb") + ethertype
    if mpls:
        # One MPLS label with the bottom-of-stack bit set.
        ethernet += struct.pack("!I", 0x000121FE)
    return ethernet + ipv4


@pytest.mark.parametrize(
    "preamble",
    [
        b"\x55" * 7 + b"\xd5",
        b"\x55" * 6 + b"\xd5",
    ],
)
def test_load_capture_decodes_ethernet_mpacket(tmp_path, preamble):
    packet = preamble + _build_ipv4_tcp_frame()
    capture_path = tmp_path / "ethernet-mpacket.pcapng"
    capture_path.write_bytes(_build_single_packet_pcapng(274, packet))

    capture = load_capture(capture_path)

    assert capture.packet_count == 1
    assert capture.protocol_counts["Ethernet"] == 1
    assert capture.protocol_counts["IPv4"] == 1
    assert capture.protocol_counts["TCP"] == 1
    assert capture.source_ips == {"192.0.2.10": 1}
    assert capture.destination_ips == {"198.51.100.20": 1}
    assert capture.source_ports == {49152: 1}
    assert capture.destination_ports == {443: 1}
    assert len(capture.tcp_probes) == 1


def test_load_capture_decodes_mpls_inner_ipv4(tmp_path):
    packet = _build_ipv4_tcp_frame(mpls=True)
    capture_path = tmp_path / "mpls-traffic.pcapng"
    capture_path.write_bytes(_build_single_packet_pcapng(1, packet))

    capture = load_capture(capture_path)

    assert capture.packet_count == 1
    assert capture.protocol_counts["MPLS"] == 1
    assert capture.protocol_counts["IPv4"] == 1
    assert capture.protocol_counts["TCP"] == 1
    assert capture.source_ips == {"192.0.2.10": 1}
    assert capture.destination_ips == {"198.51.100.20": 1}
    assert capture.source_ports == {49152: 1}
    assert capture.destination_ports == {443: 1}
    assert len(capture.tcp_probes) == 1


def test_load_capture_reads_pcapng():
    capture = load_capture(PCAPNG_SAMPLE)

    assert capture.packet_count == 1

    assert capture.protocol_counts == {
        "Ethernet": 1,
        "IPv4": 1,
        "UDP": 1,
        "DNS": 1,
    }
    assert len(capture.udp_probes) == 1
    assert capture.udp_probes[0].source_ip == "192.0.2.10"
    assert capture.udp_probes[0].destination_ip == "198.51.100.53"
    assert capture.udp_probes[0].source_port == 53000
    assert capture.udp_probes[0].destination_port == 53
    assert not hasattr(capture, "extraction")


def test_analyzer_processes_pcapng():
    capture = load_capture(PCAPNG_SAMPLE)
    stats = analyze_capture(capture)

    assert stats.packet_count == 1
    assert stats.source_ips == {"192.0.2.10": 1}
    assert stats.destination_ips == {"198.51.100.53": 1}
    assert stats.source_ports == {53000: 1}
    assert stats.destination_ports == {53: 1}


def test_cli_analyzes_pcapng(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["pcap-sherlock", str(PCAPNG_SAMPLE), "--show", "hosts", "--show", "summary"],
    )

    main()

    output = capsys.readouterr().out

    assert "Total packets: 1" in output
    assert "192.0.2.10" in output
    assert "198.51.100.53" in output


def test_detects_port_scan_in_pcapng():
    from pcap_sherlock.detectors.port_scan import detect_tcp_port_scans

    capture = load_capture(SAMPLES_DIR / "port-scan-test.pcapng")
    findings = detect_tcp_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_ip == "192.0.2.50"
    assert finding.destination_ports == tuple(range(20, 30))
    assert finding.syn_packet_count == 10
    assert finding.duration_seconds == 0.9


def test_cli_detects_port_scan_in_pcapng(monkeypatch, capsys, tmp_path):
    import json

    report_path = tmp_path / "pcapng-port-scan.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(SAMPLES_DIR / "port-scan-test.pcapng"),
            "-o",
            str(report_path),
        ],
    )

    main()

    output = capsys.readouterr().out

    assert "Potential TCP SYN port scan" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["capture"]["packet_count"] == 10
    assert report["findings"]["count"] == 1
    assert report["findings"]["items"][0]["type"] == "tcp_syn_port_scan"

def test_detects_horizontal_scan_in_pcapng():
    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(
        SAMPLES_DIR / "horizontal-scan-test.pcapng"
    )

    findings = detect_tcp_horizontal_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_port == 22
    assert len(finding.destination_ips) == 10
    assert finding.syn_packet_count == 10
    assert finding.duration_seconds == 0.9


def test_cli_detects_horizontal_scan_in_pcapng(
    monkeypatch, capsys, tmp_path
):
    import json

    report_path = tmp_path / "horizontal-scan-pcapng.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(SAMPLES_DIR / "horizontal-scan-test.pcapng"),
            "-o",
            str(report_path),
        ],
    )

    main()

    output = capsys.readouterr().out

    assert "Potential horizontal TCP SYN port scan" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["findings"]["count"] == 1

    finding = report["findings"]["items"][0]

    assert finding["type"] == "tcp_syn_horizontal_port_scan"
    assert finding["destination_port"] == 22
    assert len(finding["destination_ips"]) == 10

def test_truncated_pcapng_raises_capture_read_error(tmp_path):
    original_data = PCAPNG_SAMPLE.read_bytes()

    truncated_capture = tmp_path / "truncated.pcapng"
    truncated_capture.write_bytes(original_data[:-8])

    with pytest.raises(CaptureReadError):
        load_capture(truncated_capture)
