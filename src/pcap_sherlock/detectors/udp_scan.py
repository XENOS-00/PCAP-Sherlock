"""Detect potential UDP port scans."""

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal

from pcap_sherlock.capture import CaptureData
from pcap_sherlock.detectors.common import (
    CorrelatedUDPICMPResponse,
    UDPICMPResponse,
    UDPProbe,
    correlate_udp_icmp_responses,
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
    icmp_responses: tuple[UDPICMPResponse, ...] = ()


@dataclass(frozen=True)
class UDPScanContext:
    """Shared UDP probes and their ICMP correlations for one capture."""

    udp_probes: tuple[UDPProbe, ...]
    icmp_correlations: tuple[CorrelatedUDPICMPResponse, ...]


def build_udp_scan_context(capture: CaptureData) -> UDPScanContext:
    """Extract UDP probes and correlate ICMP responses once."""

    probes = tuple(iter_udp_probes(capture))
    correlations = (
        correlate_udp_icmp_responses(capture, list(probes))
        if probes
        else ()
    )
    return UDPScanContext(
        udp_probes=probes,
        icmp_correlations=correlations,
    )


def _responses_for_scan_window(
    correlations: tuple[CorrelatedUDPICMPResponse, ...],
    source_ip: str,
    first_seen: str,
    last_seen: str,
    destination_ip: str | None = None,
    destination_ports: tuple[int, ...] | None = None,
    destination_port: int | None = None,
    destination_ips: tuple[str, ...] | None = None,
) -> tuple[UDPICMPResponse, ...]:
    """Select response evidence for UDP probes included in one scan finding."""

    window_start = datetime.fromisoformat(first_seen)
    window_end = datetime.fromisoformat(last_seen)
    destination_ip_set = set(destination_ips or ())
    responses = []

    for correlation in correlations:
        probe = correlation.probe
        probe_time = datetime.fromisoformat(probe.packet_time)

        if (
            probe.source_ip != source_ip
            or not window_start <= probe_time <= window_end
        ):
            continue

        if destination_ip is not None and probe.destination_ip != destination_ip:
            continue

        if (
            destination_ports is not None
            and probe.destination_port not in destination_ports
        ):
            continue

        if (
            destination_port is not None
            and probe.destination_port != destination_port
        ):
            continue

        if (
            destination_ips is not None
            and probe.destination_ip not in destination_ip_set
        ):
            continue

        responses.append(correlation.response)

    return tuple(dict.fromkeys(responses))


def detect_udp_port_scans(
    capture: CaptureData,
    min_unique_ports: int = 10,
    window_seconds: float = 10.0,
    *,
    context: UDPScanContext | None = None,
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

    scan_context = context or build_udp_scan_context(capture)
    udp_probes = scan_context.udp_probes
    icmp_correlations = scan_context.icmp_correlations

    for probe in udp_probes:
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

        ports, packet_count, first_seen, last_seen, duration, _, _ = best_result

        findings.append(
            UDPPortScanFinding(
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_ports=ports,
                udp_packet_count=packet_count,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
                icmp_responses=_responses_for_scan_window(
                    icmp_correlations,
                    source_ip,
                    first_seen,
                    last_seen,
                    destination_ip=destination_ip,
                    destination_ports=ports,
                ),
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
    icmp_responses: tuple[UDPICMPResponse, ...] = ()


def detect_udp_horizontal_port_scans(
    capture: CaptureData,
    min_unique_hosts: int = 10,
    window_seconds: float = 10.0,
    *,
    context: UDPScanContext | None = None,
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

    scan_context = context or build_udp_scan_context(capture)
    udp_probes = scan_context.udp_probes
    icmp_correlations = scan_context.icmp_correlations

    for probe in udp_probes:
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

        hosts, packet_count, first_seen, last_seen, duration, _, _ = best_result
        findings.append(
            HorizontalUDPPortScanFinding(
                source_ip=source_ip,
                destination_port=destination_port,
                destination_ips=hosts,
                udp_packet_count=packet_count,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
                icmp_responses=_responses_for_scan_window(
                    icmp_correlations,
                    source_ip,
                    first_seen,
                    last_seen,
                    destination_port=destination_port,
                    destination_ips=hosts,
                ),
            )
        )

    return tuple(findings)
