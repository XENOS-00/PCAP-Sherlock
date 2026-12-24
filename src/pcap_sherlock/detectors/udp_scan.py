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
