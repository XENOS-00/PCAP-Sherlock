"""Tests for UDP scan detection."""

import socket
import struct
from dataclasses import replace
from decimal import Decimal

import pytest

from pcap_sherlock.capture import (
    DNSQuery,
    DNSResponse,
    UDPProbe,
    load_capture,
)


def build_udp_packet(
    src_ip, dst_ip, src_port, dst_port, packet_id, ttl=64, payload=b""
):
    """Build an Ethernet/IPv4/UDP packet."""

    udp_length = 8 + len(payload)

    udp = struct.pack(
        "!HHHH",
        src_port,
        dst_port,
        udp_length,
        0,
    ) + payload

    ip_length = 20 + len(udp)

    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_length,
        packet_id,
        0x4000,
        ttl,
        17,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb0800")

    return ethernet + ip + udp


def create_udp_capture(tmp_path, packet_specs):
    """Create a PCAP file from timestamped UDP packet specifications."""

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
        src_ip, dst_ip, src_port, dst_port, timestamp_us, *extra = spec
        ttl = extra[0] if extra else 64

        packet = build_udp_packet(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            index,
            ttl=ttl,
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

    path = tmp_path / "udp-scan-test.pcap"
    path.write_bytes(global_header + b"".join(records))

    return path

def build_ipv6_udp_packet(src_ip, dst_ip, src_port, dst_port, hop_limit=64):
    """Build an Ethernet/IPv6/UDP packet."""

    udp_length = 8

    udp = struct.pack(
        "!HHHH",
        src_port,
        dst_port,
        udp_length,
        0,
    )

    ipv6 = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(udp),
        17,
        hop_limit,
        socket.inet_pton(socket.AF_INET6, src_ip),
        socket.inet_pton(socket.AF_INET6, dst_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb86dd")

    return ethernet + ipv6 + udp


def create_ipv6_udp_capture(tmp_path, packet_specs):
    """Create a PCAP file containing timestamped IPv6 UDP packets."""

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

    for (
        src_ip, dst_ip, src_port, dst_port, timestamp_us, *extra
    ) in packet_specs:
        hop_limit = extra[0] if extra else 64
        packet = build_ipv6_udp_packet(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            hop_limit=hop_limit,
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

    path = tmp_path / "ipv6-udp-scan-test.pcap"
    path.write_bytes(global_header + b"".join(records))

    return path

def udp_probe(port, timestamp_us):
    """Create a UDP packet targeting a destination port."""

    return (
        "192.0.2.10",
        "192.0.2.50",
        53000,
        port,
        timestamp_us,
    )


def test_load_capture_reads_udp_packets(tmp_path):
    packets = [udp_probe(53, 100_000)]

    capture_path = create_udp_capture(tmp_path, packets)
    capture = load_capture(capture_path)

    assert capture.packet_count == 1

    assert len(capture.udp_probes) == 1
    probe = capture.udp_probes[0]

    assert probe.source_ip == "192.0.2.10"
    assert probe.destination_ip == "192.0.2.50"
    assert probe.source_port == 53000
    assert probe.destination_port == 53
    assert probe.hop_limit == 64
    assert not hasattr(capture, "extraction")

def test_iter_udp_probes_extracts_packet_details(tmp_path):
    from pcap_sherlock.detectors.common import iter_udp_probes

    packets = [udp_probe(53, 100_000)]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    probes = list(iter_udp_probes(capture))

    assert len(probes) == 1

    probe = probes[0]

    assert probe.source_ip == "192.0.2.10"
    assert probe.destination_ip == "192.0.2.50"
    assert probe.destination_port == 53
    assert probe.packet_time

def test_detects_udp_port_scan(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    findings = detect_udp_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_ip == "192.0.2.50"
    assert finding.destination_ports == tuple(range(20, 30))
    assert finding.udp_packet_count == 10
    assert finding.duration_seconds == pytest.approx(0.9)


def test_detects_traceroute_from_sequential_ports_and_increasing_ttl(
    tmp_path,
):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_port_scans,
        detect_udp_traceroute_activity,
    )

    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            33434 + index,
            index * 100_000,
            index + 1,
        )
        for index in range(10)
    ]
    capture = load_capture(create_udp_capture(tmp_path, packets))

    traceroute = detect_udp_traceroute_activity(capture)

    assert len(traceroute) == 1
    assert traceroute[0].destination_ports == tuple(range(33434, 33444))
    assert traceroute[0].hop_limits == tuple(range(1, 11))
    assert traceroute[0].time_exceeded_responses == 0
    assert detect_udp_port_scans(capture) == ()


def test_sequential_traceroute_ports_without_hop_evidence_remain_scan(
    tmp_path,
):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_port_scans,
        detect_udp_traceroute_activity,
    )

    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            33434 + index,
            index * 100_000,
            64,
        )
        for index in range(10)
    ]
    capture = load_capture(create_udp_capture(tmp_path, packets))

    assert detect_udp_traceroute_activity(capture) == ()
    findings = detect_udp_port_scans(capture)
    assert len(findings) == 1
    assert findings[0].destination_ports == tuple(range(33434, 33444))



def test_detects_ipv6_traceroute_from_increasing_hop_limit(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_port_scans,
        detect_udp_traceroute_activity,
    )

    packets = [
        (
            "2001:db8::10",
            "2001:db8::50",
            53000,
            33434 + index,
            index * 100_000,
            index + 1,
        )
        for index in range(10)
    ]
    capture = load_capture(create_ipv6_udp_capture(tmp_path, packets))

    traceroute = detect_udp_traceroute_activity(capture)

    assert len(traceroute) == 1
    assert traceroute[0].hop_limits == tuple(range(1, 11))
    assert detect_udp_port_scans(capture) == ()


def test_correlated_icmp_time_exceeded_classifies_udp_traceroute(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_port_scans,
        detect_udp_traceroute_activity,
    )

    packet_specs = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            33434 + index,
            index * 100_000,
            64,
        )
        for index in range(10)
    ]
    udp_frames = [
        build_udp_packet(
            *spec[:4],
            packet_id=index + 1,
            ttl=spec[5],
        )
        for index, spec in enumerate(packet_specs)
    ]
    timestamped_frames = [
        (spec[4], frame)
        for spec, frame in zip(packet_specs, udp_frames)
    ]
    timestamped_frames.extend([
        (
            1_500_000,
            build_ipv4_icmp_unreachable_frame(
                udp_frames[0],
                code=0,
                icmp_type=11,
            ),
        ),
        (
            1_600_000,
            build_ipv4_icmp_unreachable_frame(
                udp_frames[1],
                code=0,
                icmp_type=11,
            ),
        ),
    ])

    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            timestamped_frames,
            "udp-traceroute-icmp.pcap",
        )
    )

    traceroute = detect_udp_traceroute_activity(capture)
    assert len(traceroute) == 1
    assert traceroute[0].hop_limits == (64,)
    assert traceroute[0].time_exceeded_responses == 2
    assert detect_udp_port_scans(capture) == ()



def test_icmp_reassembly_timeout_does_not_classify_traceroute(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_port_scans,
        detect_udp_traceroute_activity,
    )

    packet_specs = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            33434 + index,
            index * 100_000,
            64,
        )
        for index in range(10)
    ]
    udp_frames = [
        build_udp_packet(
            *spec[:4],
            packet_id=index + 1,
            ttl=spec[5],
        )
        for index, spec in enumerate(packet_specs)
    ]
    timestamped_frames = [
        (spec[4], frame)
        for spec, frame in zip(packet_specs, udp_frames)
    ]
    timestamped_frames.append(
        (
            1_500_000,
            build_ipv4_icmp_unreachable_frame(
                udp_frames[0],
                code=1,
                icmp_type=11,
            ),
        )
    )
    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            timestamped_frames,
            "udp-fragment-timeout.pcap",
        )
    )

    assert detect_udp_traceroute_activity(capture) == ()
    assert len(detect_udp_port_scans(capture)) == 1


def test_cli_reports_traceroute_as_informational_activity(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            33434 + index,
            index * 100_000,
            index + 1,
        )
        for index in range(10)
    ]
    capture_path = create_udp_capture(tmp_path, packets)
    report_path = tmp_path / "udp-traceroute-report.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(capture_path),
            "--json-report",
            str(report_path),
            "--show",
            "udp",
        ],
    )

    main()
    output = capsys.readouterr().out

    assert "Traceroute-like UDP activity" in output
    assert "Potential UDP port scan" not in output

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["findings"]["count"] == 0
    assert report["informational_activity"]["count"] == 1
    assert (
        report["informational_activity"]["items"][0]["type"]
        == "udp_traceroute_activity"
    )


def test_udp_scan_ignores_duplicate_ports(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(20 + index, index * 100_000)
        for index in range(8)
    ]

    packets.extend([
        udp_probe(20, 900_000),
        udp_probe(21, 1_000_000),
    ])

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    assert detect_udp_port_scans(capture) == ()


def test_udp_scan_does_not_detect_below_threshold(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(20 + index, index * 100_000)
        for index in range(9)
    ]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    assert detect_udp_port_scans(capture) == ()


def test_udp_scan_respects_detection_time_window(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(20 + index, index * 2_000_000)
        for index in range(10)
    ]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    findings = detect_udp_port_scans(
        capture,
        min_unique_ports=10,
        window_seconds=5,
    )

    assert findings == ()

@pytest.mark.parametrize(
    "threshold",
    [0, 1, -1, 2.5, True],
)
def test_udp_scan_rejects_invalid_threshold(tmp_path, threshold):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    capture = load_capture(
        create_udp_capture(tmp_path, [udp_probe(53, 100_000)])
    )

    with pytest.raises(ValueError):
        detect_udp_port_scans(
            capture,
            min_unique_ports=threshold,
        )


@pytest.mark.parametrize(
    "window",
    [0, -1, float("inf"), float("nan"), "invalid"],
)
def test_udp_scan_rejects_invalid_time_window(tmp_path, window):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    capture = load_capture(
        create_udp_capture(tmp_path, [udp_probe(53, 100_000)])
    )

    with pytest.raises(ValueError):
        detect_udp_port_scans(
            capture,
            window_seconds=window,
        )

def test_udp_scan_does_not_combine_different_destinations(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            20 + index,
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
            (5 + index) * 100_000,
        )
        for index in range(5)
    ]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    assert detect_udp_port_scans(capture) == ()

def test_cli_detects_udp_scan_and_writes_json(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    packets = [
        udp_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    capture_path = create_udp_capture(tmp_path, packets)
    report_path = tmp_path / "udp-scan-report.json"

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

    assert "Potential UDP port scan" in output
    assert "Unique ports:    10" in output
    assert "UDP packets:     10" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["findings"]["count"] == 1

    finding = report["findings"]["items"][0]

    assert finding["type"] == "udp_port_scan"
    assert finding["source_ip"] == "192.0.2.10"
    assert finding["destination_ip"] == "192.0.2.50"
    assert len(finding["destination_ports"]) == 10

def create_udp_pcapng(tmp_path, packet_specs):
    """Create a PCAPNG file containing timestamped UDP packets."""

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

    interface_description = struct.pack(
        "<IIHHII",
        1,
        20,
        1,
        0,
        65535,
        20,
    )

    packet_blocks = []

    for index, spec in enumerate(packet_specs, start=1):
        src_ip, dst_ip, src_port, dst_port, timestamp_us, *extra = spec
        ttl = extra[0] if extra else 64

        packet = build_udp_packet(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            index,
            ttl=ttl,
        )

        seconds, microseconds = divmod(timestamp_us, 1_000_000)

        timestamp_ticks = (
            (1700000000 + seconds) * 1_000_000
            + microseconds
        )

        timestamp_high, timestamp_low = divmod(
            timestamp_ticks,
            2**32,
        )

        padding = b"\x00" * (-len(packet) % 4)
        padded_packet = packet + padding

        block_length = 32 + len(padded_packet)

        packet_block = struct.pack(
            "<IIIIIII",
            6,
            block_length,
            0,
            timestamp_high,
            timestamp_low,
            len(packet),
            len(packet),
        )

        packet_block += padded_packet
        packet_block += struct.pack("<I", block_length)

        packet_blocks.append(packet_block)

    path = tmp_path / "udp-scan-test.pcapng"

    path.write_bytes(
        section_header
        + interface_description
        + b"".join(packet_blocks)
    )

    return path

def test_detects_udp_port_scan_in_pcapng(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    capture_path = create_udp_pcapng(tmp_path, packets)
    capture = load_capture(capture_path)

    assert capture.packet_count == 10

    findings = detect_udp_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_ip == "192.0.2.50"
    assert finding.destination_ports == tuple(range(20, 30))
    assert finding.udp_packet_count == 10
    assert finding.duration_seconds == 0.9

def test_cli_detects_udp_scan_in_pcapng(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    packets = [
        udp_probe(20 + index, index * 100_000)
        for index in range(10)
    ]

    capture_path = create_udp_pcapng(tmp_path, packets)
    report_path = tmp_path / "udp-pcapng-report.json"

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

    assert "Potential UDP port scan" in output

    report = json.loads(
        report_path.read_text(encoding="utf-8")
    )

    assert report["capture"]["packet_count"] == 10
    assert report["findings"]["count"] == 1

    finding = report["findings"]["items"][0]

    assert finding["type"] == "udp_port_scan"
    assert len(finding["destination_ports"]) == 10

def test_udp_scan_includes_exact_window_boundary(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(20 + index, index * 1_000_000)
        for index in range(10)
    ]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    findings = detect_udp_port_scans(
        capture,
        min_unique_ports=10,
        window_seconds=9,
    )

    assert len(findings) == 1
    assert findings[0].duration_seconds == pytest.approx(9.0)

def test_udp_scan_does_not_combine_different_sources(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        (
            "192.0.2.10",
            "192.0.2.50",
            53000,
            20 + index,
            index * 100_000,
        )
        for index in range(5)
    ]

    packets += [
        (
            "192.0.2.11",
            "192.0.2.50",
            53001,
            25 + index,
            (5 + index) * 100_000,
        )
        for index in range(5)
    ]

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    assert detect_udp_port_scans(capture) == ()

def test_detects_ipv6_udp_port_scan(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        (
            "2001:db8::10",
            "2001:db8::50",
            53000,
            20 + index,
            index * 100_000,
        )
        for index in range(10)
    ]

    capture = load_capture(
        create_ipv6_udp_capture(tmp_path, packets)
    )

    findings = detect_udp_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.source_ip == "2001:db8::10"
    assert finding.destination_ip == "2001:db8::50"
    assert finding.destination_ports == tuple(range(20, 30))
    assert finding.udp_packet_count == 10

def test_udp_scan_uses_shortest_window_for_same_unique_ports(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packets = [
        udp_probe(53, 0),
        udp_probe(53, 9_000_000),
    ]

    packets.extend(
        udp_probe(54 + index, 9_100_000 + index * 100_000)
        for index in range(9)
    )

    capture = load_capture(
        create_udp_capture(tmp_path, packets)
    )

    findings = detect_udp_port_scans(capture)

    assert len(findings) == 1

    finding = findings[0]

    assert finding.destination_ports == tuple(range(53, 63))
    assert finding.udp_packet_count == 10
    assert finding.duration_seconds == pytest.approx(0.9)


def horizontal_udp_probe(
    dst_ip,
    timestamp_us,
    dst_port=5353,
    src_ip="192.0.2.10",
):
    """Create a UDP packet targeting one host on a fixed destination port."""

    return (src_ip, dst_ip, 53000, dst_port, timestamp_us)


def horizontal_udp_test_packets(
    count=10,
    dst_port=5353,
    src_ip="192.0.2.10",
):
    """Create one source probing multiple unique destination hosts."""

    return [
        horizontal_udp_probe(
            f"198.51.100.{10 + index}",
            index * 100_000,
            dst_port=dst_port,
            src_ip=src_ip,
        )
        for index in range(count)
    ]


def test_detects_horizontal_udp_port_scan(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    capture = load_capture(
        create_udp_capture(tmp_path, horizontal_udp_test_packets())
    )
    findings = detect_udp_horizontal_port_scans(capture)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.source_ip == "192.0.2.10"
    assert finding.destination_port == 5353
    assert finding.destination_ips == tuple(
        f"198.51.100.{10 + index}" for index in range(10)
    )
    assert finding.udp_packet_count == 10
    assert finding.duration_seconds == pytest.approx(0.9)


def test_horizontal_udp_scan_ignores_duplicate_hosts(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packets = horizontal_udp_test_packets(count=9)
    packets.append(horizontal_udp_probe("198.51.100.10", 900_000))
    capture = load_capture(create_udp_capture(tmp_path, packets))

    assert detect_udp_horizontal_port_scans(capture) == ()


def test_horizontal_udp_scan_does_not_detect_below_threshold(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    capture = load_capture(
        create_udp_capture(tmp_path, horizontal_udp_test_packets(count=9))
    )
    assert detect_udp_horizontal_port_scans(capture) == ()


def test_horizontal_udp_scan_respects_time_window(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packets = [
        horizontal_udp_probe(
            f"198.51.100.{10 + index}",
            index * 2_000_000,
        )
        for index in range(10)
    ]
    capture = load_capture(create_udp_capture(tmp_path, packets))

    assert detect_udp_horizontal_port_scans(
        capture,
        min_unique_hosts=10,
        window_seconds=5,
    ) == ()


def test_horizontal_udp_scan_does_not_combine_different_ports(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packets = horizontal_udp_test_packets(count=5, dst_port=53)
    packets.extend(horizontal_udp_test_packets(count=5, dst_port=123))
    packets = [
        (*packet[:4], packet[4] + (index // 5) * 500_000)
        for index, packet in enumerate(packets)
    ]
    capture = load_capture(create_udp_capture(tmp_path, packets))

    assert detect_udp_horizontal_port_scans(capture) == ()


def test_horizontal_udp_scan_does_not_combine_different_sources(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packets = horizontal_udp_test_packets(count=5, src_ip="192.0.2.10")
    packets.extend(
        horizontal_udp_test_packets(count=5, src_ip="192.0.2.11")
    )
    packets = [
        (*packet[:4], packet[4] + (index // 5) * 500_000)
        for index, packet in enumerate(packets)
    ]
    capture = load_capture(create_udp_capture(tmp_path, packets))

    assert detect_udp_horizontal_port_scans(capture) == ()


@pytest.mark.parametrize("threshold", [0, 1, -1, 2.5, True])
def test_horizontal_udp_scan_rejects_invalid_threshold(
    tmp_path, threshold
):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    capture = load_capture(
        create_udp_capture(
            tmp_path,
            [horizontal_udp_probe("198.51.100.10", 0)],
        )
    )
    with pytest.raises(ValueError):
        detect_udp_horizontal_port_scans(
            capture,
            min_unique_hosts=threshold,
        )


@pytest.mark.parametrize(
    "window",
    [0, -1, float("inf"), float("nan"), "invalid"],
)
def test_horizontal_udp_scan_rejects_invalid_window(tmp_path, window):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    capture = load_capture(
        create_udp_capture(
            tmp_path,
            [horizontal_udp_probe("198.51.100.10", 0)],
        )
    )
    with pytest.raises(ValueError):
        detect_udp_horizontal_port_scans(
            capture,
            window_seconds=window,
        )


def test_detects_ipv6_horizontal_udp_port_scan(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packets = [
        (
            "2001:db8::10",
            f"2001:db8::{index + 100}",
            53000,
            5353,
            index * 100_000,
        )
        for index in range(10)
    ]
    capture = load_capture(create_ipv6_udp_capture(tmp_path, packets))
    findings = detect_udp_horizontal_port_scans(capture)

    assert len(findings) == 1
    assert findings[0].source_ip == "2001:db8::10"
    assert findings[0].destination_port == 5353
    assert len(findings[0].destination_ips) == 10
    assert findings[0].udp_packet_count == 10


def test_detects_horizontal_udp_port_scan_in_pcapng(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    capture = load_capture(
        create_udp_pcapng(tmp_path, horizontal_udp_test_packets())
    )
    findings = detect_udp_horizontal_port_scans(capture)

    assert len(findings) == 1
    assert findings[0].destination_port == 5353
    assert len(findings[0].destination_ips) == 10


def test_cli_detects_horizontal_udp_scan_and_writes_json(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    capture_path = create_udp_capture(
        tmp_path,
        horizontal_udp_test_packets(),
    )
    report_path = tmp_path / "horizontal-udp-report.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(capture_path),
            "--json-report",
            str(report_path),
        ],
    )

    main()
    output = capsys.readouterr().out

    assert "Potential horizontal UDP port scan" in output
    assert "Unique hosts:    10" in output
    assert "UDP packets:     10" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["findings"]["count"] == 1
    finding = report["findings"]["items"][0]
    assert finding["type"] == "udp_horizontal_port_scan"
    assert finding["source_ip"] == "192.0.2.10"
    assert finding["destination_port"] == 5353
    assert len(finding["destination_ips"]) == 10
    assert finding["udp_packet_count"] == 10


def test_horizontal_udp_scan_uses_shortest_window_for_same_hosts(
    tmp_path,
):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packets = [
        horizontal_udp_probe("198.51.100.10", 0),
        horizontal_udp_probe("198.51.100.10", 9_000_000),
    ]
    packets.extend(
        horizontal_udp_probe(
            f"198.51.100.{11 + index}",
            9_100_000 + index * 100_000,
        )
        for index in range(9)
    )
    capture = load_capture(create_udp_capture(tmp_path, packets))
    findings = detect_udp_horizontal_port_scans(capture)

    assert len(findings) == 1
    assert len(findings[0].destination_ips) == 10
    assert findings[0].udp_packet_count == 10
    assert findings[0].duration_seconds == pytest.approx(0.9)



def build_ipv4_icmp_unreachable_frame(
    quoted_udp_frame,
    source_ip="192.0.2.1",
    destination_ip="192.0.2.10",
    code=3,
    icmp_type=3,
):
    """Build an IPv4 ICMP error with a quoted UDP packet."""

    quoted_ip_packet = quoted_udp_frame[14:]
    icmp = struct.pack("!BBH4s", icmp_type, code, 0, b"\x00" * 4)
    icmp += quoted_ip_packet

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(icmp),
        500,
        0,
        64,
        1,
        0,
        socket.inet_aton(source_ip),
        socket.inet_aton(destination_ip),
    )
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return ethernet + ip_header + icmp


def build_ipv6_icmp_unreachable_frame(
    quoted_udp_frame,
    source_ip="2001:db8::ff",
    destination_ip="2001:db8::10",
    code=4,
):
    """Build an IPv6 ICMPv6 Destination Unreachable with a UDP quotation."""

    quoted_ip_packet = quoted_udp_frame[14:]
    icmp = struct.pack("!BBH4s", 1, code, 0, b"\x00" * 4)
    icmp += quoted_ip_packet

    ipv6_header = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(icmp),
        58,
        64,
        socket.inet_pton(socket.AF_INET6, source_ip),
        socket.inet_pton(socket.AF_INET6, destination_ip),
    )
    ethernet = bytes.fromhex("00112233445566778899aabb86dd")
    return ethernet + ipv6_header + icmp


def create_capture_from_frames(tmp_path, timestamped_frames, filename):
    """Create a PCAP file from timestamped Ethernet frames."""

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

    for timestamp_us, packet in timestamped_frames:
        seconds, microseconds = divmod(timestamp_us, 1_000_000)
        packet_header = struct.pack(
            "<IIII",
            1700000000 + seconds,
            microseconds,
            len(packet),
            len(packet),
        )
        records.append(packet_header + packet)

    path = tmp_path / filename
    path.write_bytes(global_header + b"".join(records))
    return path


def test_udp_probe_exposes_source_port_for_icmp_correlation(tmp_path):
    from pcap_sherlock.detectors.common import iter_udp_probes

    capture = load_capture(
        create_udp_capture(tmp_path, [udp_probe(53, 100_000)])
    )
    probe = next(iter_udp_probes(capture))

    assert probe.source_port == 53000
    assert probe.destination_port == 53


def test_correlates_ipv4_port_unreachable_with_udp_scan(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packet_specs = [
        udp_probe(20 + index, index * 100_000)
        for index in range(10)
    ]
    udp_frames = [
        build_udp_packet(*spec[:4], packet_id=index + 1)
        for index, spec in enumerate(packet_specs)
    ]
    timestamped_frames = [
        (spec[4], frame)
        for spec, frame in zip(packet_specs, udp_frames)
    ]
    timestamped_frames.append(
        (1_500_000, build_ipv4_icmp_unreachable_frame(udp_frames[0], code=3))
    )

    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            timestamped_frames,
            "udp-with-icmpv4.pcap",
        )
    )
    findings = detect_udp_port_scans(capture)

    assert len(findings) == 1
    assert len(findings[0].icmp_responses) == 1
    response = findings[0].icmp_responses[0]
    assert response.protocol == "ICMPv4"
    assert response.icmp_type == 3
    assert response.icmp_code == 3
    assert response.description == "Port unreachable"
    assert response.responder_ip == "192.0.2.1"
    assert response.quoted_source_port == 53000
    assert response.quoted_destination_port == 20


def test_correlates_ipv4_network_unreachable(tmp_path):
    from pcap_sherlock.detectors.common import (
        correlate_udp_icmp_responses,
        iter_udp_probes,
    )

    udp_frame = build_udp_packet(
        "192.0.2.10", "192.0.2.50", 53000, 53, 1
    )
    icmp_frame = build_ipv4_icmp_unreachable_frame(
        udp_frame,
        source_ip="192.0.2.1",
        destination_ip="192.0.2.10",
        code=0,
    )
    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            [(100_000, udp_frame), (200_000, icmp_frame)],
            "network-unreachable.pcap",
        )
    )
    correlations = correlate_udp_icmp_responses(
        capture,
        list(iter_udp_probes(capture)),
    )

    assert len(correlations) == 1
    assert correlations[0].response.description == "Network unreachable"


def test_ignores_icmp_response_with_mismatched_quoted_flow(tmp_path):
    from pcap_sherlock.detectors.common import (
        correlate_udp_icmp_responses,
        iter_udp_probes,
    )

    udp_frame = build_udp_packet(
        "192.0.2.10", "192.0.2.50", 53000, 53, 1
    )
    different_destination = build_udp_packet(
        "192.0.2.10", "192.0.2.51", 53000, 53, 2
    )
    icmp_frame = build_ipv4_icmp_unreachable_frame(different_destination)
    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            [(100_000, udp_frame), (200_000, icmp_frame)],
            "mismatched-icmp-quotation.pcap",
        )
    )

    correlations = correlate_udp_icmp_responses(
        capture,
        list(iter_udp_probes(capture)),
    )
    assert correlations == ()


def test_ignores_icmp_response_received_more_than_ten_seconds_later(tmp_path):
    from pcap_sherlock.detectors.common import (
        correlate_udp_icmp_responses,
        iter_udp_probes,
    )

    udp_frame = build_udp_packet(
        "192.0.2.10", "192.0.2.50", 53000, 53, 1
    )
    icmp_frame = build_ipv4_icmp_unreachable_frame(udp_frame)
    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            [(100_000, udp_frame), (11_000_000, icmp_frame)],
            "late-icmp-response.pcap",
        )
    )
    correlations = correlate_udp_icmp_responses(
        capture,
        list(iter_udp_probes(capture)),
    )
    assert correlations == ()


def test_correlates_ipv6_port_unreachable_with_udp_scan(tmp_path):
    from pcap_sherlock.detectors.udp_scan import detect_udp_port_scans

    packet_specs = [
        (
            "2001:db8::10",
            "2001:db8::50",
            53000,
            20 + index,
            index * 100_000,
        )
        for index in range(10)
    ]
    udp_frames = [
        build_ipv6_udp_packet(*spec[:4])
        for spec in packet_specs
    ]
    timestamped_frames = [
        (spec[4], frame)
        for spec, frame in zip(packet_specs, udp_frames)
    ]
    timestamped_frames.append(
        (
            1_500_000,
            build_ipv6_icmp_unreachable_frame(
                udp_frames[0],
                source_ip="2001:db8::ff",
                destination_ip="2001:db8::10",
                code=4,
            ),
        )
    )

    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            timestamped_frames,
            "udp-with-icmpv6.pcap",
        )
    )
    findings = detect_udp_port_scans(capture)

    assert len(findings) == 1
    assert len(findings[0].icmp_responses) == 1
    response = findings[0].icmp_responses[0]
    assert response.protocol == "ICMPv6"
    assert response.icmp_type == 1
    assert response.icmp_code == 4
    assert response.description == "Port unreachable"
    assert response.responder_ip == "2001:db8::ff"


def test_horizontal_udp_finding_includes_icmp_response_evidence(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
    )

    packet_specs = horizontal_udp_test_packets()
    udp_frames = [
        build_udp_packet(*spec[:4], packet_id=index + 1)
        for index, spec in enumerate(packet_specs)
    ]
    timestamped_frames = [
        (spec[4], frame)
        for spec, frame in zip(packet_specs, udp_frames)
    ]
    timestamped_frames.append(
        (
            1_500_000,
            build_ipv4_icmp_unreachable_frame(
                udp_frames[0],
                destination_ip="192.0.2.10",
                code=3,
            ),
        )
    )
    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            timestamped_frames,
            "horizontal-udp-with-icmp.pcap",
        )
    )
    findings = detect_udp_horizontal_port_scans(capture)

    assert len(findings) == 1
    assert len(findings[0].icmp_responses) == 1
    assert findings[0].icmp_responses[0].description == "Port unreachable"


def test_cli_renders_and_serializes_udp_icmp_evidence(
    monkeypatch, capsys, tmp_path
):
    import json
    import sys

    from pcap_sherlock.cli import main

    packet_specs = [
        udp_probe(20 + index, index * 100_000)
        for index in range(10)
    ]
    udp_frames = [
        build_udp_packet(*spec[:4], packet_id=index + 1)
        for index, spec in enumerate(packet_specs)
    ]
    timestamped_frames = [
        (spec[4], frame)
        for spec, frame in zip(packet_specs, udp_frames)
    ]
    timestamped_frames.append(
        (1_500_000, build_ipv4_icmp_unreachable_frame(udp_frames[0], code=3))
    )

    capture_path = create_capture_from_frames(
        tmp_path,
        timestamped_frames,
        "udp-icmp-cli.pcap",
    )
    report_path = tmp_path / "udp-icmp-report.json"

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "pcap-sherlock",
            str(capture_path),
            "--json-report",
            str(report_path),
        ],
    )
    main()

    output = capsys.readouterr().out
    assert "ICMP response evidence:" in output
    assert "ICMPv4 type 3, code 3: Port unreachable" in output

    report = json.loads(report_path.read_text(encoding="utf-8"))
    finding = report["findings"]["items"][0]
    assert finding["icmp_responses"][0]["protocol"] == "ICMPv4"
    assert finding["icmp_responses"][0]["description"] == "Port unreachable"



def test_dns_iterative_fanout_requires_correlated_nonrecursive_responses(
    tmp_path,
):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
        detect_udp_service_fanout_activity,
    )

    packets = horizontal_udp_test_packets(
        count=12,
        dst_port=53,
        src_ip="192.0.2.53",
    )
    capture = load_capture(create_udp_capture(tmp_path, packets))

    queries = []
    responses = []
    for index, probe in enumerate(capture.udp_probes):
        query_name = f"ns{index}.example.net"
        queries.append(
            DNSQuery(
                source_ip=probe.source_ip,
                destination_ip=probe.destination_ip,
                query_name=query_name,
                query_type=1,
                timestamp=probe.timestamp,
                packet_time=probe.packet_time,
                transaction_id=index + 1,
                recursion_desired=False,
            )
        )
        responses.append(
            DNSResponse(
                source_ip=probe.destination_ip,
                destination_ip=probe.source_ip,
                query_name=query_name,
                query_type=1,
                transaction_id=index + 1,
                response_code=0,
                answer_count=1,
                timestamp=probe.timestamp + Decimal("0.02"),
                packet_time=probe.packet_time,
                authoritative=True,
            )
        )

    capture = replace(
        capture,
        dns_queries=tuple(queries),
        dns_responses=tuple(responses),
    )

    activities = detect_udp_service_fanout_activity(capture)
    assert len(activities) == 1
    assert activities[0].service == "DNS iterative resolution"
    assert activities[0].matched_host_count == 12
    assert activities[0].response_match_ratio == 1.0
    assert detect_udp_horizontal_port_scans(capture) == ()

    non_authoritative_capture = replace(
        capture,
        dns_responses=tuple(
            replace(response, authoritative=False)
            for response in capture.dns_responses
        ),
    )
    assert detect_udp_service_fanout_activity(non_authoritative_capture) == ()
    assert len(detect_udp_horizontal_port_scans(non_authoritative_capture)) == 1

    # Recursive client queries, or non-recursive queries without matching
    # replies, remain eligible for the horizontal-scan detector.
    recursive_capture = replace(
        capture,
        dns_queries=tuple(
            replace(query, recursion_desired=True)
            for query in capture.dns_queries
        ),
    )
    assert detect_udp_service_fanout_activity(recursive_capture) == ()
    assert len(detect_udp_horizontal_port_scans(recursive_capture)) == 1

    refused_capture = replace(
        capture,
        dns_responses=tuple(
            replace(response, response_code=5)
            for response in capture.dns_responses
        ),
    )
    assert detect_udp_service_fanout_activity(refused_capture) == ()
    assert len(detect_udp_horizontal_port_scans(refused_capture)) == 1


def test_ntp_fanout_requires_valid_client_server_exchanges(tmp_path):
    from pcap_sherlock.detectors.udp_scan import (
        detect_udp_horizontal_port_scans,
        detect_udp_service_fanout_activity,
    )

    packets = [
        (
            source_ip,
            destination_ip,
            123,
            123,
            timestamp,
        )
        for source_ip, destination_ip, _, _, timestamp in horizontal_udp_test_packets(
            count=12,
            dst_port=123,
        )
    ]
    capture = load_capture(create_udp_capture(tmp_path, packets))

    first_round = tuple(
        replace(probe, ntp_mode=3, ntp_stratum=0)
        for probe in capture.udp_probes
    )
    repeat_round = tuple(
        replace(
            probe,
            timestamp=probe.timestamp + Decimal("3"),
            ntp_mode=3,
            ntp_stratum=0,
        )
        for probe in first_round
    )
    requests = first_round + repeat_round
    responses = tuple(
        UDPProbe(
            source_ip=probe.destination_ip,
            destination_ip=probe.source_ip,
            source_port=123,
            destination_port=123,
            timestamp=probe.timestamp + Decimal("0.02"),
            packet_time=probe.packet_time,
            ntp_mode=4,
            ntp_stratum=2,
        )
        for probe in requests
    )
    capture = replace(capture, udp_probes=requests + responses)

    single_round_capture = replace(
        capture,
        udp_probes=first_round + responses[:len(first_round)],
    )
    assert detect_udp_service_fanout_activity(single_round_capture) == ()
    assert len(detect_udp_horizontal_port_scans(single_round_capture)) == 1

    activities = detect_udp_service_fanout_activity(capture)
    assert len(activities) == 1
    assert activities[0].service == "NTP client synchronization"
    assert activities[0].matched_host_count == 12
    assert activities[0].response_match_ratio == 1.0
    assert detect_udp_horizontal_port_scans(capture) == ()

    # Client requests without valid server-mode responses stay suspicious.
    unmatched_capture = replace(capture, udp_probes=requests)
    assert detect_udp_service_fanout_activity(unmatched_capture) == ()
    assert len(detect_udp_horizontal_port_scans(unmatched_capture)) == 1


def test_capture_extracts_ntp_mode_and_stratum_from_udp_payload(tmp_path):
    ntp_payload = bytes([0x23, 0]) + (b"\x00" * 46)
    frame = build_udp_packet(
        "192.0.2.10",
        "198.51.100.20",
        123,
        123,
        1,
        payload=ntp_payload,
    )
    capture = load_capture(
        create_capture_from_frames(
            tmp_path,
            [(100_000, frame)],
            "ntp-client-mode.pcap",
        )
    )

    assert len(capture.udp_probes) == 1
    assert capture.udp_probes[0].ntp_mode == 3
    assert capture.udp_probes[0].ntp_stratum == 0
