"""Tests for TCP SYN port-scan detection."""

import socket
import struct

import pytest

from pcap_sherlock.capture import load_capture
from pcap_sherlock.detectors.port_scan import detect_tcp_port_scans


def build_tcp_packet(src_ip, dst_ip, src_port, dst_port, flags, packet_id):
    """Build an Ethernet/IPv4/TCP packet."""

    tcp_flags = (5 << 12) | flags

    tcp = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        1000,
        0,
        tcp_flags,
        64240,
        0,
        0,
    )

    ip_length = 20 + len(tcp)

    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_length,
        packet_id,
        0x4000,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb0800")

    return ethernet + ip + tcp


def create_capture(tmp_path, packet_specs):
    """Create a PCAP file from timestamped TCP packet specifications."""

    global_header = struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        65535,
        1,
    )

    records = []

    for index, spec in enumerate(packet_specs, start=1):
        src_ip, dst_ip, src_port, dst_port, flags, timestamp_us = spec

        packet = build_tcp_packet(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            flags,
            index,
        )

        seconds, microseconds = divmod(timestamp_us, 1_000_000)

        packet_header = struct.pack(
            "<IIII",
            1700000000 + seconds,
            microseconds,
            len(packet),
            len(packet),
        )

        records.append(packet_header + packet)

    path = tmp_path / "port-scan-test.pcap"
    path.write_bytes(global_header + b"".join(records))

    return path


def syn_probe(port, timestamp_us):
    """Create an initial TCP SYN packet."""
    return (
        "192.0.2.10",
        "192.0.2.50",
        53000,
        port,
        0x02,
        timestamp_us,
    )


def test_detects_tcp_syn_port_scan(tmp_path):
    packets = [
        syn_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    capture_path = create_capture(tmp_path, packets)
    capture = load_capture(capture_path)

    findings = detect_tcp_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_ip == "192.0.2.50"
    assert finding.destination_ports == tuple(range(20, 30))
    assert finding.syn_packet_count == 10
    assert finding.duration_seconds == pytest.approx(0.9)


def test_ignores_duplicate_ports_and_syn_ack_responses(tmp_path):
    packets = [
        syn_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    # Duplicate SYN to an already-probed port.
    packets.append(syn_probe(20, 1_100_000))

    # SYN-ACK response from the destination.
    packets.append(
        (
            "192.0.2.50",
            "192.0.2.10",
            80,
            53000,
            0x12,
            1_200_000,
        )
    )

    capture = load_capture(create_capture(tmp_path, packets))
    findings = detect_tcp_port_scans(capture)

    assert len(findings) == 1
    assert len(findings[0].destination_ports) == 10
    assert findings[0].syn_packet_count == 10


def test_does_not_detect_below_threshold(tmp_path):
    packets = [
        syn_probe(20 + index, index * 100_000)
        for index in range(9)
    ]

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_port_scans(capture) == ()


def test_respects_detection_time_window(tmp_path):
    packets = [
        syn_probe(20 + index, index * 2_000_000)
        for index in range(10)
    ]

    capture = load_capture(create_capture(tmp_path, packets))

    findings = detect_tcp_port_scans(
        capture,
        min_unique_ports=10,
        window_seconds=5,
    )

    assert findings == ()


@pytest.mark.parametrize(
    "threshold",
    [0, 1, -1, 2.5, True],
)
def test_rejects_invalid_port_threshold(tmp_path, threshold):
    capture = load_capture(
        create_capture(tmp_path, [syn_probe(80, 100_000)])
    )

    with pytest.raises(ValueError):
        detect_tcp_port_scans(
            capture,
            min_unique_ports=threshold,
        )


@pytest.mark.parametrize(
    "window",
    [0, -1, float("inf"), float("nan"), "invalid"],
)
def test_rejects_invalid_time_window(tmp_path, window):
    capture = load_capture(
        create_capture(tmp_path, [syn_probe(80, 100_000)])
    )

    with pytest.raises(ValueError):
        detect_tcp_port_scans(
            capture,
            window_seconds=window,
        )


def test_ignores_syn_ack_only_traffic(tmp_path):
    """SYN-ACK packets must not trigger initial SYN scan detection."""

    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            20 + index,
            0x12,
            index * 100_000,
        )
        for index in range(10)
    ]

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_port_scans(capture) == ()

def test_cli_detects_port_scan_and_writes_json(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    packets = [
        syn_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    capture_path = create_capture(tmp_path, packets)
    report_path = tmp_path / "port-scan-report.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(capture_path),
            "-o",
            str(report_path),
        ],
    )

    main()

    output = capsys.readouterr().out

    assert "Potential TCP SYN port scan" in output
    assert "Unique ports:    10" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["findings"]["count"] == 1
    assert report["findings"]["items"][0]["type"] == "tcp_syn_port_scan"