"""Detect potential TCP SYN port scans."""

from dataclasses import dataclass
from decimal import Decimal

from pcap_sherlock.capture import CaptureData
from pcap_sherlock.detectors.common import (
    find_best_scan_window,
    iter_initial_tcp_syn_probes,
    validate_scan_parameters,
)


@dataclass(frozen=True)
class PortScanFinding:
    """Represent a potential TCP SYN port scan."""

    source_ip: str
    destination_ip: str
    destination_ports: tuple[int, ...]
    syn_packet_count: int
    first_seen: str
    last_seen: str
    duration_seconds: float


def detect_tcp_port_scans(
    capture: CaptureData,
    min_unique_ports: int = 10,
    window_seconds: float = 10.0,
) -> tuple[PortScanFinding, ...]:
    """Detect sources probing many TCP ports on one destination.

    Only initial TCP SYN packets (SYN set; ACK, FIN, and RST unset) are considered.
    Returns the strongest qualifying window for each source/destination pair.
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

    for probe in iter_initial_tcp_syn_probes(capture):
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
            PortScanFinding(
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_ports=ports,
                syn_packet_count=packet_count,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
            )
        )

    return tuple(findings)


@dataclass(frozen=True)
class HorizontalPortScanFinding:
    """Represent a potential horizontal TCP SYN port scan."""

    source_ip: str
    destination_port: int
    destination_ips: tuple[str, ...]
    syn_packet_count: int
    first_seen: str
    last_seen: str
    duration_seconds: float


def detect_tcp_horizontal_port_scans(
    capture: CaptureData,
    min_unique_hosts: int = 10,
    window_seconds: float = 10.0,
) -> tuple[HorizontalPortScanFinding, ...]:
    """Detect one source probing the same TCP port on many hosts."""

    window = validate_scan_parameters(
        min_unique_hosts,
        "min_unique_hosts",
        window_seconds,
    )

    probes: dict[
        tuple[str, int],
        list[tuple[Decimal, str, str]],
    ] = {}

    for probe in iter_initial_tcp_syn_probes(capture):
        key = (probe.source_ip, probe.destination_port)

        probes.setdefault(key, []).append(
            (
                probe.timestamp,
                probe.destination_ip,
                probe.packet_time,
            )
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
            HorizontalPortScanFinding(
                source_ip=source_ip,
                destination_port=destination_port,
                destination_ips=hosts,
                syn_packet_count=packet_count,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
            )
        )

    return tuple(findings)
