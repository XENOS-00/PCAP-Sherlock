"""Tests for TCP SYN port-scan detection."""

import socket
import struct

import pytest

from pcap_sherlock.capture import load_capture
from pcap_sherlock.detectors.port_scan import (
    detect_tcp_horizontal_port_scans,
    detect_tcp_port_scans,
)


def build_tcp_packet(
    src_ip,
    dst_ip,
    src_port,
    dst_port,
    flags,
    packet_id,
    sequence=1000,
    acknowledgement=0,
    payload=b"",
):
    """Build an Ethernet/IPv4/TCP packet."""

    tcp_flags = (5 << 12) | flags

    tcp = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        sequence,
        acknowledgement,
        tcp_flags,
        64240,
        0,
        0,
    )

    ip_length = 20 + len(tcp) + len(payload)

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

    return ethernet + ip + tcp + payload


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
        (
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            flags,
            timestamp_us,
            *tcp_fields,
        ) = spec
        sequence = tcp_fields[0] if len(tcp_fields) > 0 else 1000
        acknowledgement = tcp_fields[1] if len(tcp_fields) > 1 else 0
        payload = tcp_fields[2] if len(tcp_fields) > 2 else b""

        packet = build_tcp_packet(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            flags,
            index,
            sequence,
            acknowledgement,
            payload,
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

def build_ipv6_tcp_packet(src_ip, dst_ip, src_port, dst_port, flags):
    """Build an Ethernet/IPv6/TCP packet."""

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

    ipv6 = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(tcp),
        6,
        64,
        socket.inet_pton(socket.AF_INET6, src_ip),
        socket.inet_pton(socket.AF_INET6, dst_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb86dd")

    return ethernet + ipv6 + tcp


def create_ipv6_tcp_capture(tmp_path, packet_specs):
    """Create a PCAP file containing timestamped IPv6 TCP packets."""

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

    for src_ip, dst_ip, src_port, dst_port, flags, timestamp_us in packet_specs:
        packet = build_ipv6_tcp_packet(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            flags,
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

    path = tmp_path / "ipv6-port-scan-test.pcap"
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


def test_untracked_tcp_packets_skip_timestamp_conversion(
    monkeypatch, tmp_path
):
    import pcap_sherlock.capture as capture_module

    packet = (
        "192.0.2.10",
        "192.0.2.50",
        53000,
        443,
        0x10,
        100_000,
    )
    capture_path = create_capture(tmp_path, [packet])

    def unexpected_timestamp(_frame):
        raise AssertionError("Untracked TCP packets should not need timestamps")

    monkeypatch.setattr(
        capture_module,
        "_packet_timestamp",
        unexpected_timestamp,
    )

    capture = load_capture(capture_path)
    assert capture.packet_count == 1
    assert capture.tcp_probes == ()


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

def horizontal_probe(
    host,
    timestamp_us,
    flags=0x02,
    source_port=53000,
    destination_port=22,
    sequence=1000,
    acknowledgement=0,
    payload=b"",
):
    """Create a TCP probe targeting the same port on different hosts."""
    return (
        "192.0.2.10",
        host,
        source_port,
        destination_port,
        flags,
        timestamp_us,
        sequence,
        acknowledgement,
        payload,
    )


def test_detects_horizontal_tcp_syn_scan(tmp_path):
    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
        )
        for index in range(10)
    ]

    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(create_capture(tmp_path, packets))
    findings = detect_tcp_horizontal_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_port == 22
    assert len(finding.destination_ips) == 10
    assert finding.syn_packet_count == 10
    assert finding.duration_seconds == pytest.approx(0.9)


def test_horizontal_connection_fanout_is_not_classified_as_syn_scan(tmp_path):
    packets = []

    # Model a busy HTTPS client: 11 initial SYNs to 11 hosts. Ten
    # complete handshakes and exchange application payload.
    for index in range(11):
        host = f"192.0.2.{20 + index % 11}"
        source_port = 53000 + index
        timestamp_us = index * 300_000

        packets.append(
            horizontal_probe(
                host,
                timestamp_us,
                source_port=source_port,
                destination_port=443,
            )
        )

        if index < 10:
            packets.append(
                (
                    host,
                    "192.0.2.10",
                    443,
                    source_port,
                    0x12,
                    timestamp_us + 50_000,
                    2000 + index,
                    1001,
                    b"",
                )
            )
            packets.append(
                (
                    "192.0.2.10",
                    host,
                    source_port,
                    443,
                    0x10,
                    timestamp_us + 100_000,
                    1001,
                    2001 + index,
                    b"",
                )
            )
            packets.append(
                (
                    "192.0.2.10",
                    host,
                    source_port,
                    443,
                    0x18,
                    timestamp_us + 150_000,
                    1001,
                    2001 + index,
                    b"GET / HTTP/1.1\\r\\n\\r\\n",
                )
            )

    capture = load_capture(create_capture(tmp_path, packets))
    findings = detect_tcp_horizontal_port_scans(capture)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.syn_packet_count == 11
    assert len(finding.destination_ips) == 11
    assert finding.syn_ack_host_count == 10
    assert finding.handshake_host_count == 10
    assert finding.payload_host_count == 10
    assert finding.payload_packet_count == 10
    assert finding.classification == "connection_fanout"


def test_horizontal_scan_ignores_duplicate_hosts(tmp_path):
    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
        )
        for index in range(8)
    ]

    packets.extend([
        horizontal_probe("192.0.2.20", 900_000),
        horizontal_probe("192.0.2.21", 1_000_000),
        horizontal_probe("192.0.2.22", 1_100_000),
    ])

    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_horizontal_port_scans(capture) == ()


def test_horizontal_scan_ignores_syn_ack(tmp_path):
    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
            flags=0x12,
        )
        for index in range(10)
    ]

    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_horizontal_port_scans(capture) == ()


def test_horizontal_scan_below_threshold(tmp_path):
    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
        )
        for index in range(9)
    ]

    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_horizontal_port_scans(capture) == ()


def test_horizontal_scan_respects_time_window(tmp_path):
    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 2_000_000,
        )
        for index in range(10)
    ]

    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_horizontal_port_scans(
        capture,
        min_unique_hosts=10,
        window_seconds=5,
    ) == ()

def test_cli_detects_horizontal_port_scan_and_writes_json(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
        )
        for index in range(10)
    ]

    capture_path = create_capture(tmp_path, packets)
    report_path = tmp_path / "horizontal-scan-report.json"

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

    assert "Potential horizontal TCP SYN port scan" in output
    assert "Unique hosts:    10" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["findings"]["count"] == 1

    finding = report["findings"]["items"][0]

    assert finding["type"] == "tcp_syn_horizontal_port_scan"
    assert finding["destination_port"] == 22
    assert len(finding["destination_ips"]) == 10

def test_vertical_scan_does_not_combine_different_destinations(tmp_path):
    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            20 + index,
            0x02,
            index * 100_000,
        )
        for index in range(5)
    ]

    packets += [
        (
            "192.0.2.10",
            "192.0.2.51",
            53000,
            25 + index,
            0x02,
            (5 + index) * 100_000,
        )
        for index in range(5)
    ]

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_port_scans(capture) == ()


def test_horizontal_scan_does_not_combine_different_ports(tmp_path):
    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
        )
        for index in range(5)
    ]

    packets += [
        (
            "192.0.2.10",
            f"192.0.2.{30 + index}",
            53000,
            23,
            0x02,
            (5 + index) * 100_000,
        )
        for index in range(5)
    ]

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_horizontal_port_scans(capture) == ()


def test_horizontal_scan_does_not_combine_different_sources(tmp_path):
    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    packets = [
        horizontal_probe(
            f"192.0.2.{20 + index}",
            index * 100_000,
        )
        for index in range(5)
    ]

    packets += [
        (
            "192.0.2.11",
            f"192.0.2.{30 + index}",
            53000,
            22,
            0x02,
            (5 + index) * 100_000,
        )
        for index in range(5)
    ]

    capture = load_capture(create_capture(tmp_path, packets))

    assert detect_tcp_horizontal_port_scans(capture) == ()


@pytest.mark.parametrize("threshold", [0, 1, -1, 2.5, True])
def test_horizontal_scan_rejects_invalid_threshold(tmp_path, threshold):
    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(
        create_capture(tmp_path, [horizontal_probe("192.0.2.20", 100_000)])
    )

    with pytest.raises(ValueError):
        detect_tcp_horizontal_port_scans(
            capture,
            min_unique_hosts=threshold,
        )


@pytest.mark.parametrize(
    "window",
    [0, -1, float("inf"), float("nan"), "invalid"],
)
def test_horizontal_scan_rejects_invalid_window(tmp_path, window):
    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    capture = load_capture(
        create_capture(tmp_path, [horizontal_probe("192.0.2.20", 100_000)])
    )

    with pytest.raises(ValueError):
        detect_tcp_horizontal_port_scans(
            capture,
            window_seconds=window,
        )

def test_ignores_syn_fin_and_syn_rst_packets(tmp_path):
    from pcap_sherlock.detectors.port_scan import (
        detect_tcp_horizontal_port_scans,
    )

    vertical_packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            20 + index,
            0x03 if index < 5 else 0x06,
            index * 100_000,
        )
        for index in range(10)
    ]

    horizontal_packets = [
        (
            "192.0.2.10",
            f"192.0.2.{60 + index}",
            53000,
            22,
            0x03 if index < 5 else 0x06,
            index * 100_000,
        )
        for index in range(10)
    ]

    capture = load_capture(
        create_capture(
            tmp_path,
            vertical_packets + horizontal_packets,
        )
    )

    assert detect_tcp_port_scans(capture) == ()
    assert detect_tcp_horizontal_port_scans(capture) == ()

def test_detects_ipv6_tcp_vertical_and_horizontal_scans(tmp_path):
    vertical_packets = [
        (
            "2001:db8::10",
            "2001:db8::50",
            53000,
            20 + index,
            0x02,
            index * 100_000,
        )
        for index in range(10)
    ]

    horizontal_packets = [
        (
            "2001:db8::11",
            f"2001:db8::{60 + index}",
            53000,
            22,
            0x02,
            index * 100_000,
        )
        for index in range(10)
    ]

    capture = load_capture(
        create_ipv6_tcp_capture(
            tmp_path,
            vertical_packets + horizontal_packets,
        )
    )

    vertical_findings = detect_tcp_port_scans(capture)
    horizontal_findings = detect_tcp_horizontal_port_scans(capture)

    assert len(vertical_findings) == 1
    assert len(horizontal_findings) == 1

def test_tcp_vertical_scan_uses_shortest_window(tmp_path):
    packets = [
        syn_probe(20, 0),
        syn_probe(20, 9_000_000),
    ]

    packets.extend(
        syn_probe(21 + index, 9_100_000 + index * 100_000)
        for index in range(9)
    )

    capture = load_capture(create_capture(tmp_path, packets))
    findings = detect_tcp_port_scans(capture)

    assert len(findings) == 1
    assert findings[0].destination_ports == tuple(range(20, 30))
    assert findings[0].syn_packet_count == 10
    assert findings[0].duration_seconds == pytest.approx(0.9)


def test_tcp_horizontal_scan_uses_shortest_window(tmp_path):
    packets = [
        horizontal_probe("192.0.2.60", 0),
        horizontal_probe("192.0.2.60", 9_000_000),
    ]

    packets.extend(
        horizontal_probe(
            f"192.0.2.{61 + index}",
            9_100_000 + index * 100_000,
        )
        for index in range(9)
    )

    capture = load_capture(create_capture(tmp_path, packets))
    findings = detect_tcp_horizontal_port_scans(capture)

    assert len(findings) == 1
    assert findings[0].destination_ips == tuple(
        f"192.0.2.{60 + index}" for index in range(10)
    )
    assert findings[0].syn_packet_count == 10
    assert findings[0].duration_seconds == pytest.approx(0.9)