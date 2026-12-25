"""Detect potential UDP port scans."""

from dataclasses import dataclass
from decimal import Decimal

from pcap_sherlock.capture import CaptureData
from pcap_sherlock.detectors.common import (
    find_best_scan_window,
    iter_udp_probes,
    validate_scan_parameters,
)


@dataclass(frozen=True)
class UDPPortScanFinding:
    """Represent a potential UDP port scan."""

    source_ip: str
    destination_ip: str
    destination_ports: tuple[int, ...]
    udp_packet_count: int
    first_seen: str
    last_seen: str
    duration_seconds: float


def detect_udp_port_scans(
    capture: CaptureData,
    min_unique_ports: int = 10,
    window_seconds: float = 10.0,
) -> tuple[UDPPortScanFinding, ...]:
    """Detect sources probing many UDP ports on one destination.

    UDP has no TCP-style handshake, so this detector counts UDP
    datagrams sent to distinct destination ports within a time window.
    Findings indicate potential scanning activity, not confirmed attacks.
    """

    window = validate_scan_parameters(
        min_unique_ports,
        "min_unique_ports",
        window_seconds,
    )

    probes: dict[
        tuple[str, str],
        list[tuple[Decimal, int, str]],
    ] = {}

    for probe in iter_udp_probes(capture):
        key = (probe.source_ip, probe.destination_ip)

        probes.setdefault(key, []).append(
            (
                probe.timestamp,
                probe.destination_port,
                probe.packet_time,
            )
        )

    findings = []

    for (source_ip, destination_ip), packets in sorted(probes.items()):
        best_result = find_best_scan_window(
            packets,
            min_unique_ports,
            window,
        )

        if best_result is None:
            continue

        ports, packet_count, first_seen, last_seen, duration = best_result

        findings.append(
            UDPPortScanFinding(
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_ports=ports,
                udp_packet_count=packet_count,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
            )
        )

    return tuple(findings)



@dataclass(frozen=True)
class HorizontalUDPPortScanFinding:
    """Represent a potential horizontal UDP port scan."""

    source_ip: str
    destination_port: int
    destination_ips: tuple[str, ...]
    udp_packet_count: int
    first_seen: str
    last_seen: str
    duration_seconds: float


def detect_udp_horizontal_port_scans(
    capture: CaptureData,
    min_unique_hosts: int = 10,
    window_seconds: float = 10.0,
) -> tuple[HorizontalUDPPortScanFinding, ...]:
    """Detect one source sending UDP to the same port on many hosts.

    UDP has no TCP-style handshake. Each datagram is treated as a probe,
    so findings represent potential scanning behavior rather than proof.
    """

    window = validate_scan_parameters(
        min_unique_hosts,
        "min_unique_hosts",
        window_seconds,
    )

    probes: dict[
        tuple[str, int],
        list[tuple[Decimal, str, str]],
    ] = {}

    for probe in iter_udp_probes(capture):
        key = (probe.source_ip, probe.destination_port)
        probes.setdefault(key, []).append(
            (probe.timestamp, probe.destination_ip, probe.packet_time)
        )

    findings = []

    for (source_ip, destination_port), packets in sorted(probes.items()):
        best_result = find_best_scan_window(
            packets,
            min_unique_hosts,
            window,
        )
        if best_result is None:
            continue

        hosts, packet_count, first_seen, last_seen, duration = best_result
        findings.append(
            HorizontalUDPPortScanFinding(
                source_ip=source_ip,
                destination_port=destination_port,
                destination_ips=hosts,
                udp_packet_count=packet_count,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
            )
        )

    return tuple(findings)
