"""Regression tests for excluding DNS replies from UDP scan probes."""

import socket
import struct

from pcap_sherlock.capture import load_capture
from pcap_sherlock.detectors.udp_scan import (
    detect_udp_horizontal_port_scans,
    detect_udp_port_scans,
)


def build_dns_packet(
    source_ip,
    destination_ip,
    source_port,
    destination_port,
    packet_id,
    *,
    response,
):
    """Build a minimal Ethernet/IPv4/UDP DNS query or response."""

    qname = b"\x03www\x07example\x03com\x00"
    flags = 0x8180 if response else 0x0100
    dns = (
        struct.pack("!HHHHHH", packet_id, flags, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )

    udp = struct.pack(
        "!HHHH",
        source_port,
        destination_port,
        8 + len(dns),
        0,
    ) + dns

    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp),
        packet_id,
        0x4000,
        64,
        17,
        0,
        socket.inet_aton(source_ip),
        socket.inet_aton(destination_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    return ethernet + ip + udp


def write_dns_capture(tmp_path, packets):
    """Write timestamped DNS packets to a classic PCAP file."""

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
    for index, (timestamp_us, packet) in enumerate(packets, start=1):
        seconds, microseconds = divmod(timestamp_us, 1_000_000)
        packet_header = struct.pack(
            "<IIII",
            1700000000 + seconds,
            microseconds,
            len(packet),
            len(packet),
        )
        records.append(packet_header + packet)

    path = tmp_path / "dns-traffic.pcap"
    path.write_bytes(global_header + b"".join(records))
    return path


def test_dns_responses_are_not_udp_scan_probes(tmp_path):
    """DNS replies to ephemeral client ports must not look like port scans."""

    packets = [
        (
            index * 100_000,
            build_dns_packet(
                "10.10.2.22",
                "10.20.57.3",
                53,
                33000 + index,
                index + 1,
                response=True,
            ),
        )
        for index in range(12)
    ]
    capture = load_capture(write_dns_capture(tmp_path, packets))

    # DNS replies remain represented in capture-wide statistics.
    assert capture.packet_count == 12
    assert capture.protocol_counts["DNS"] == 12
    assert capture.source_ports[53] == 12
    assert capture.dns_queries == ()

    # They are excluded only from the UDP probe stream used by scan detectors.
    assert capture.udp_probes == ()
    assert detect_udp_port_scans(capture) == ()
    assert detect_udp_horizontal_port_scans(capture) == ()


def test_dns_queries_remain_available_as_udp_probes(tmp_path):
    """Filtering DNS replies must not discard outbound DNS queries."""

    packet = build_dns_packet(
        "10.20.57.3",
        "10.10.2.22",
        53000,
        53,
        1,
        response=False,
    )
    capture = load_capture(
        write_dns_capture(tmp_path, [(0, packet)])
    )

    assert len(capture.udp_probes) == 1
    assert capture.udp_probes[0].source_port == 53000
    assert capture.udp_probes[0].destination_port == 53
    assert len(capture.dns_queries) == 1
