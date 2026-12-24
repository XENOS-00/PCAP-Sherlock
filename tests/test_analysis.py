"""Tests for PCAP-Sherlock capture reading and traffic analysis."""

import socket
import struct

import pytest

from pcap_sherlock.capture import load_capture
from pcap_sherlock.analyzer import analyze_capture


def build_ipv4_frame(src_ip, dst_ip, protocol, transport, packet_id):
    """Build a basic Ethernet/IPv4 frame."""

    ip_length = 20 + len(transport)

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_length,
        packet_id,
        0x4000,
        64,
        protocol,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )

    ethernet = bytes.fromhex("00112233445566778899aabb0800")

    return ethernet + ip_header + transport


def build_dns_packet():
    """Build a UDP DNS query."""

    dns_name = b"\x03www\x07example\x03com\x00"

    dns = (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + dns_name
        + struct.pack("!HH", 1, 1)
    )

    udp = struct.pack(
        "!HHHH",
        53000,
        53,
        8 + len(dns),
        0,
    ) + dns

    return build_ipv4_frame(
        "192.0.2.10",
        "198.51.100.53",
        17,
        udp,
        1,
    )


def build_tcp_packet(src_ip, dst_ip, src_port, dst_port, packet_id):
    """Build a basic TCP SYN packet."""

    tcp = struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        1000,
        0,
        0x5002,
        64240,
        0,
        0,
    )

    return build_ipv4_frame(
        src_ip,
        dst_ip,
        6,
        tcp,
        packet_id,
    )


@pytest.fixture
def sample_capture(tmp_path):
    """Create a three-packet PCAP capture for testing."""

    packets = [
        build_dns_packet(),
        build_tcp_packet(
            "192.0.2.20",
            "203.0.113.80",
            49152,
            443,
            2,
        ),
        build_tcp_packet(
            "203.0.113.80",
            "192.0.2.20",
            443,
            49152,
            3,
        ),
    ]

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

    for index, packet in enumerate(packets):
        packet_header = struct.pack(
            "<IIII",
            1700000000 + index,
            0,
            len(packet),
            len(packet),
        )

        records.append(packet_header + packet)

    path = tmp_path / "test-traffic.pcap"
    path.write_bytes(global_header + b"".join(records))

    return path


def test_load_capture_reads_all_packets(sample_capture):
    capture = load_capture(sample_capture)

    assert capture.packet_count == 3
    assert capture.path == sample_capture.resolve()


def test_analyzer_counts_protocols(sample_capture):
    capture = load_capture(sample_capture)
    stats = analyze_capture(capture)

    assert stats.packet_count == 3
    assert stats.protocol_counts["Ethernet"] == 3
    assert stats.protocol_counts["IPv4"] == 3
    assert stats.protocol_counts["TCP"] == 2
    assert stats.protocol_counts["UDP"] == 1
    assert stats.protocol_counts["DNS"] == 1


def test_analyzer_counts_ip_addresses(sample_capture):
    stats = analyze_capture(load_capture(sample_capture))

    assert stats.source_ips == {
        "192.0.2.10": 1,
        "192.0.2.20": 1,
        "203.0.113.80": 1,
    }

    assert stats.destination_ips == {
        "198.51.100.53": 1,
        "192.0.2.20": 1,
        "203.0.113.80": 1,
    }


def test_analyzer_counts_ports(sample_capture):
    stats = analyze_capture(load_capture(sample_capture))

    assert stats.source_ports == {
        53000: 1,
        49152: 1,
        443: 1,
    }

    assert stats.destination_ports == {
        53: 1,
        443: 1,
        49152: 1,
    }


def test_analyzer_groups_bidirectional_conversations(sample_capture):
    stats = analyze_capture(load_capture(sample_capture))

    assert len(stats.conversations) == 2

    tcp_conversation = next(
        item for item in stats.conversations
        if item.protocol == "TCP"
    )

    udp_conversation = next(
        item for item in stats.conversations
        if item.protocol == "UDP"
    )

    assert tcp_conversation.packet_count == 2
    assert udp_conversation.packet_count == 1


def test_missing_capture_file():
    with pytest.raises(FileNotFoundError):
        load_capture("does-not-exist.pcap")


def test_directory_is_not_a_capture_file(tmp_path):
    with pytest.raises(ValueError):
        load_capture(tmp_path)
