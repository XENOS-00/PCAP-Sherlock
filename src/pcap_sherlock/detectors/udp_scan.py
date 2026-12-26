"""Detect potential UDP port scans."""

from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal

from pcap_sherlock.capture import CaptureData
from pcap_sherlock.detectors.common import (
    MAX_ICMP_RESPONSE_DELAY_SECONDS,
    CorrelatedUDPICMPResponse,
    UDPICMPResponse,
    UDPProbe,
    correlate_udp_icmp_responses,
    find_best_scan_window,
    iter_udp_probes,
    parse_quoted_udp_flow,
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
class UDPTracerouteFinding:
    """Represent UDP traffic with strong traceroute characteristics."""

    source_ip: str
    destination_ip: str
    destination_ports: tuple[int, ...]
    udp_packet_count: int
    first_seen: str
    last_seen: str
    duration_seconds: float
    hop_limits: tuple[int, ...]
    time_exceeded_responses: int


@dataclass(frozen=True)
class UDPScanContext:
    """Shared UDP probes and their ICMP correlations for one capture."""

    udp_probes: tuple[UDPProbe, ...]
    icmp_correlations: tuple[CorrelatedUDPICMPResponse, ...]
    time_exceeded_probe_keys: frozenset[
        tuple[str, str, int, int, Decimal]
    ] = frozenset()


def _udp_probe_key(
    probe: UDPProbe,
) -> tuple[str, str, int, int, Decimal]:
    return (
        probe.source_ip,
        probe.destination_ip,
        probe.source_port,
        probe.destination_port,
        probe.timestamp,
    )


def _correlate_time_exceeded_probes(
    capture: CaptureData,
    probes: tuple[UDPProbe, ...],
) -> frozenset[tuple[str, str, int, int, Decimal]]:
    """Match ICMP Time Exceeded messages to the UDP probes they quote."""

    probes_by_flow: dict[
        tuple[str, str, int, int],
        list[UDPProbe],
    ] = {}
    for probe in probes:
        flow = (
            probe.source_ip,
            probe.destination_ip,
            probe.source_port,
            probe.destination_port,
        )
        probes_by_flow.setdefault(flow, []).append(probe)

    timestamps_by_flow = {}
    for flow, flow_probes in probes_by_flow.items():
        flow_probes.sort(key=lambda item: item.timestamp)
        timestamps_by_flow[flow] = [item.timestamp for item in flow_probes]

    matched = set()
    for packet in capture.icmp_packets:
        is_time_exceeded = (
            packet.protocol == "ICMPv4" and packet.icmp_type == 11
        ) or (
            packet.protocol == "ICMPv6" and packet.icmp_type == 3
        )
        if not is_time_exceeded or packet.icmp_code != 0:
            continue

        flow = parse_quoted_udp_flow(packet.data)
        if flow is None or packet.destination_ip != flow[0]:
            continue

        flow_probes = probes_by_flow.get(flow)
        if not flow_probes:
            continue

        probe_index = bisect_right(
            timestamps_by_flow[flow],
            packet.timestamp,
        ) - 1
        if probe_index < 0:
            continue

        probe = flow_probes[probe_index]
        response_delay = packet.timestamp - probe.timestamp
        if Decimal("0") <= response_delay <= MAX_ICMP_RESPONSE_DELAY_SECONDS:
            matched.add(_udp_probe_key(probe))

    return frozenset(matched)


def build_udp_scan_context(capture: CaptureData) -> UDPScanContext:
    """Extract UDP probes and correlate ICMP responses once."""

    probes = tuple(iter_udp_probes(capture))
    correlations = (
        correlate_udp_icmp_responses(capture, list(probes))
        if probes
        else ()
    )
    time_exceeded_probe_keys = _correlate_time_exceeded_probes(
        capture,
        probes,
    )
    return UDPScanContext(
        udp_probes=probes,
        icmp_correlations=correlations,
        time_exceeded_probe_keys=time_exceeded_probe_keys,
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


def _traceroute_evidence(
    probes: list[UDPProbe],
    time_exceeded_probe_keys: frozenset[
        tuple[str, str, int, int, Decimal]
    ],
    minimum_unique_ports: int,
) -> tuple[tuple[int, ...], tuple[int, ...], int] | None:
    """Return traceroute evidence for one UDP probe window, if strong."""

    ordered = sorted(probes, key=lambda item: item.timestamp)
    ports_in_order = [probe.destination_port for probe in ordered]
    unique_ports = tuple(sorted(set(ports_in_order)))

    # Common UDP traceroute implementations allocate sequential destination
    # ports from this range. The port pattern alone is never sufficient.
    if (
        len(unique_ports) < minimum_unique_ports
        or unique_ports[0] < 33434
        or unique_ports[-1] > 33534
        or ports_in_order != sorted(ports_in_order)
        or any(
            right - left != 1
            for left, right in zip(unique_ports, unique_ports[1:])
        )
    ):
        return None

    hop_limits = tuple(
        probe.hop_limit
        for probe in ordered
        if probe.hop_limit is not None
    )
    increasing_hop_limit = (
        len(set(hop_limits)) >= 3
        and all(
            left <= right
            for left, right in zip(hop_limits, hop_limits[1:])
        )
        and hop_limits[-1] - hop_limits[0] >= 2
    )

    time_exceeded_count = sum(
        _udp_probe_key(probe) in time_exceeded_probe_keys
        for probe in ordered
    )
    if not increasing_hop_limit and time_exceeded_count == 0:
        return None

    return unique_ports, tuple(sorted(set(hop_limits))), time_exceeded_count


def _find_traceroute_finding(
    probes: list[UDPProbe],
    minimum_unique_ports: int,
    window: Decimal,
    time_exceeded_probe_keys: frozenset[
        tuple[str, str, int, int, Decimal]
    ],
) -> UDPTracerouteFinding | None:
    """Build an informational traceroute finding for the best scan window."""

    best_result = find_best_scan_window(
        [
            (probe.timestamp, probe.destination_port, probe.packet_time)
            for probe in probes
        ],
        minimum_unique_ports,
        window,
    )
    if best_result is None:
        return None

    _, packet_count, first_seen, last_seen, duration, start, end = best_result
    window_probes = [
        probe
        for probe in probes
        if start <= probe.timestamp <= end
    ]
    evidence = _traceroute_evidence(
        window_probes,
        time_exceeded_probe_keys,
        minimum_unique_ports,
    )
    if evidence is None:
        return None

    ports, hop_limits, time_exceeded_count = evidence
    return UDPTracerouteFinding(
        source_ip=window_probes[0].source_ip,
        destination_ip=window_probes[0].destination_ip,
        destination_ports=ports,
        udp_packet_count=packet_count,
        first_seen=first_seen,
        last_seen=last_seen,
        duration_seconds=duration,
        hop_limits=hop_limits,
        time_exceeded_responses=time_exceeded_count,
    )


def detect_udp_traceroute_activity(
    capture: CaptureData,
    min_unique_ports: int = 10,
    window_seconds: float = 10.0,
    *,
    context: UDPScanContext | None = None,
) -> tuple[UDPTracerouteFinding, ...]:
    """Identify UDP traceroute patterns separately from scan findings."""

    window = validate_scan_parameters(
        min_unique_ports,
        "min_unique_ports",
        window_seconds,
    )
    scan_context = context or build_udp_scan_context(capture)
    probes_by_flow: dict[tuple[str, str], list[UDPProbe]] = {}
    for probe in scan_context.udp_probes:
        probes_by_flow.setdefault(
            (probe.source_ip, probe.destination_ip),
            [],
        ).append(probe)

    findings = []
    for _, probes in sorted(probes_by_flow.items()):
        finding = _find_traceroute_finding(
            probes,
            min_unique_ports,
            window,
            scan_context.time_exceeded_probe_keys,
        )
        if finding is not None:
            findings.append(finding)

    return tuple(findings)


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
    Strong traceroute patterns are reported separately as informational
    activity rather than as potential port scans.
    """

    window = validate_scan_parameters(
        min_unique_ports,
        "min_unique_ports",
        window_seconds,
    )

    scan_context = context or build_udp_scan_context(capture)
    probes_by_flow: dict[tuple[str, str], list[UDPProbe]] = {}
    for probe in scan_context.udp_probes:
        probes_by_flow.setdefault(
            (probe.source_ip, probe.destination_ip),
            [],
        ).append(probe)

    findings = []
    for (source_ip, destination_ip), flow_probes in sorted(
        probes_by_flow.items()
    ):
        best_result = find_best_scan_window(
            [
                (probe.timestamp, probe.destination_port, probe.packet_time)
                for probe in flow_probes
            ],
            min_unique_ports,
            window,
        )
        if best_result is None:
            continue

        traceroute_finding = _find_traceroute_finding(
            flow_probes,
            min_unique_ports,
            window,
            scan_context.time_exceeded_probe_keys,
        )
        if traceroute_finding is not None:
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
                    scan_context.icmp_correlations,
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
class UDPServiceFanoutActivity:
    """Represent UDP fan-out supported by matched application responses."""

    service: str
    source_ip: str
    destination_port: int
    destination_ips: tuple[str, ...]
    udp_packet_count: int
    matched_host_count: int
    response_match_ratio: float
    first_seen: str
    last_seen: str
    duration_seconds: float
    evidence: str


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


def detect_udp_service_fanout_activity(
    capture: CaptureData,
    min_unique_hosts: int = 10,
    window_seconds: float = 10.0,
    *,
    context: UDPScanContext | None = None,
) -> tuple[UDPServiceFanoutActivity, ...]:
    """Identify DNS/NTP fan-out with matching application-level replies.

    A service port alone is never enough to suppress a scan finding. DNS
    activity must be non-recursive and match DNS responses by reversed
    endpoints, transaction ID, question name, and type. NTP activity must
    match client-mode requests with server-mode replies and valid strata.
    """

    window = validate_scan_parameters(
        min_unique_hosts,
        "min_unique_hosts",
        window_seconds,
    )
    scan_context = context or build_udp_scan_context(capture)
    probes_by_key: dict[
        tuple[str, int],
        list[tuple[Decimal, str, str]],
    ] = {}
    for probe in scan_context.udp_probes:
        probes_by_key.setdefault(
            (probe.source_ip, probe.destination_port),
            [],
        ).append((probe.timestamp, probe.destination_ip, probe.packet_time))

    activities = []
    max_response_delay = Decimal("5")

    for (source_ip, destination_port), packets in sorted(probes_by_key.items()):
        if destination_port not in (53, 123):
            continue
        best_result = find_best_scan_window(
            packets,
            min_unique_hosts,
            window,
        )
        if best_result is None:
            continue

        hosts, packet_count, first_seen, last_seen, duration, start, end = best_result
        host_set = set(hosts)
        matched_hosts: set[str] = set()

        if destination_port == 53:
            authoritative_hosts: set[str] = set()
            for query in capture.dns_queries:
                if (
                    query.source_ip != source_ip
                    or query.destination_ip not in host_set
                    or not start <= query.timestamp <= end
                    or query.recursion_desired is not False
                    or query.transaction_id is None
                ):
                    continue

                matching_responses = [
                    response
                    for response in capture.dns_responses
                    if (
                        response.source_ip == query.destination_ip
                        and response.destination_ip == query.source_ip
                        and response.transaction_id == query.transaction_id
                        and response.query_name == query.query_name
                        and response.query_type == query.query_type
                        and response.response_code in (0, 3)
                        and Decimal("0")
                        <= response.timestamp - query.timestamp
                        <= max_response_delay
                    )
                ]
                if matching_responses:
                    matched_hosts.add(query.destination_ip)
                    if any(
                        response.authoritative is True
                        for response in matching_responses
                    ):
                        authoritative_hosts.add(query.destination_ip)

            # Iterative resolution should reach authoritative servers, not
            # merely receive arbitrary replies on UDP/53.
            if len(authoritative_hosts) < (len(hosts) + 1) // 2:
                continue

            service = "DNS iterative resolution"
            evidence = (
                "Non-recursive DNS queries received matching NOERROR/NXDOMAIN "
                f"responses from {len(matched_hosts)}/{len(hosts)} destinations, "
                f"including authoritative answers from "
                f"{len(authoritative_hosts)}/{len(hosts)} destinations."
            )
        else:
            observation_end = end + Decimal("15")
            requests = [
                probe
                for probe in scan_context.udp_probes
                if (
                    probe.source_ip == source_ip
                    and probe.destination_ip in host_set
                    and probe.destination_port == 123
                    and probe.source_port == 123
                    and probe.ntp_mode == 3
                    and start <= probe.timestamp <= observation_end
                )
            ]
            responses_by_host: dict[str, list[UDPProbe]] = {}
            for response in scan_context.udp_probes:
                if (
                    response.ntp_mode == 4
                    and response.ntp_stratum is not None
                    and 1 <= response.ntp_stratum <= 15
                    and response.source_port == 123
                    and response.destination_port == 123
                    and response.destination_ip == source_ip
                ):
                    responses_by_host.setdefault(
                        response.source_ip,
                        [],
                    ).append(response)
            for host_responses in responses_by_host.values():
                host_responses.sort(key=lambda item: item.timestamp)

            response_indexes: dict[str, int] = {}
            matched_exchange_counts: dict[str, int] = {}
            for request in sorted(requests, key=lambda item: item.timestamp):
                host_responses = responses_by_host.get(
                    request.destination_ip,
                    [],
                )
                response_index = response_indexes.get(
                    request.destination_ip,
                    0,
                )
                while (
                    response_index < len(host_responses)
                    and host_responses[response_index].timestamp < request.timestamp
                ):
                    response_index += 1

                if response_index >= len(host_responses):
                    response_indexes[request.destination_ip] = response_index
                    continue

                response = host_responses[response_index]
                response_delay = response.timestamp - request.timestamp
                if Decimal("0") <= response_delay <= max_response_delay:
                    matched_exchange_counts[request.destination_ip] = (
                        matched_exchange_counts.get(request.destination_ip, 0) + 1
                    )
                    response_index += 1

                response_indexes[request.destination_ip] = response_index

            # A single response can also be produced by an NTP service scan.
            # Require repeated successful polling of the same peers before
            # treating broad NTP fan-out as routine client synchronization.
            matched_hosts = {
                host
                for host, exchange_count in matched_exchange_counts.items()
                if exchange_count >= 2
            }

            service = "NTP client synchronization"
            evidence = (
                "Repeated NTP client-mode requests received valid server-mode "
                "responses from most of the same destinations."
            )

        match_ratio = len(matched_hosts) / len(hosts)
        if match_ratio < 0.8:
            continue

        activities.append(
            UDPServiceFanoutActivity(
                service=service,
                source_ip=source_ip,
                destination_port=destination_port,
                destination_ips=hosts,
                udp_packet_count=packet_count,
                matched_host_count=len(matched_hosts),
                response_match_ratio=match_ratio,
                first_seen=first_seen,
                last_seen=last_seen,
                duration_seconds=duration,
                evidence=evidence,
            )
        )

    return tuple(activities)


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
    service_activity_keys = {
        (activity.source_ip, activity.destination_port)
        for activity in detect_udp_service_fanout_activity(
            capture,
            min_unique_hosts=min_unique_hosts,
            window_seconds=window_seconds,
            context=scan_context,
        )
    }

    for probe in udp_probes:
        key = (probe.source_ip, probe.destination_port)
        probes.setdefault(key, []).append(
            (probe.timestamp, probe.destination_ip, probe.packet_time)
        )

    findings = []

    for (source_ip, destination_port), packets in sorted(probes.items()):
        if (source_ip, destination_port) in service_activity_keys:
            continue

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
