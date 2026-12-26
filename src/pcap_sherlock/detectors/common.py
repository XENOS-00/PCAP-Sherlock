"""Shared utilities for TCP/UDP scan detection and ICMP correlation."""

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from ipaddress import ip_address
from typing import Iterator, TypeVar

from pcap_sherlock.capture import CaptureData, TCPProbe, UDPProbe


ScanKey = TypeVar("ScanKey", int, str)


def iter_initial_tcp_syn_probes(
    capture: CaptureData,
) -> Iterator[TCPProbe]:
    """Yield compact initial TCP SYN probes collected during capture loading."""

    yield from capture.tcp_probes


def validate_scan_parameters(
    minimum: int,
    parameter_name: str,
    window_seconds: float,
) -> Decimal:
    """Validate scan thresholds and time windows."""

    if (
        not isinstance(minimum, int)
        or isinstance(minimum, bool)
        or minimum < 2
    ):
        raise ValueError(
            f"{parameter_name} must be an integer of at least 2"
        )

    try:
        window = Decimal(str(window_seconds))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(
            "window_seconds must be a positive finite number"
        ) from None

    if not window.is_finite() or window <= 0:
        raise ValueError(
            "window_seconds must be a positive finite number"
        )

    return window


def find_best_scan_window(
    packets: list[tuple[Decimal, ScanKey, str]],
    minimum: int,
    window: Decimal,
) -> tuple[
    tuple[ScanKey, ...],
    int,
    str,
    str,
    float,
    Decimal,
    Decimal,
] | None:
    """Find the strongest qualifying scan window."""

    packets.sort(key=lambda item: item[0])

    key_counts: Counter[ScanKey] = Counter()
    left = 0
    best_result = None
    best_unique_count = 0
    best_duration = None

    for right, (timestamp, key, _) in enumerate(packets):
        key_counts[key] += 1

        while timestamp - packets[left][0] > window:
            old_key = packets[left][1]
            key_counts[old_key] -= 1
            if key_counts[old_key] == 0:
                del key_counts[old_key]
            left += 1

        while left < right and key_counts[packets[left][1]] > 1:
            old_key = packets[left][1]
            key_counts[old_key] -= 1
            left += 1

        unique_count = len(key_counts)
        if unique_count < minimum:
            continue

        duration = timestamp - packets[left][0]

        if (
            unique_count > best_unique_count
            or (
                unique_count == best_unique_count
                and (
                    best_duration is None
                    or duration < best_duration
                )
            )
        ):
            best_unique_count = unique_count
            best_duration = duration
            best_result = (
                tuple(sorted(key_counts)),
                right - left + 1,
                packets[left][2],
                packets[right][2],
                float(duration),
                packets[left][0],
                packets[right][0],
            )

    return best_result


def iter_udp_probes(capture: CaptureData) -> Iterator[UDPProbe]:
    """Yield compact UDP probes collected during capture loading."""

    yield from capture.udp_probes


@dataclass(frozen=True)
class UDPICMPResponse:
    """Describe an ICMP Destination Unreachable response to a UDP packet."""

    protocol: str
    icmp_type: int
    icmp_code: int
    description: str
    responder_ip: str
    quoted_source_ip: str
    quoted_destination_ip: str
    quoted_source_port: int
    quoted_destination_port: int
    response_time: str


@dataclass(frozen=True)
class CorrelatedUDPICMPResponse:
    """Pair an ICMP response with the UDP probe quoted by that response."""

    probe: UDPProbe
    response: UDPICMPResponse


ICMPV4_UNREACHABLE_DESCRIPTIONS = {
    0: "Network unreachable",
    1: "Host unreachable",
    2: "Protocol unreachable",
    3: "Port unreachable",
    4: "Fragmentation needed",
    5: "Source route failed",
    9: "Network administratively prohibited",
    10: "Host administratively prohibited",
    13: "Communication administratively prohibited",
}

ICMPV6_UNREACHABLE_DESCRIPTIONS = {
    0: "No route to destination",
    1: "Communication administratively prohibited",
    2: "Beyond scope of source address",
    3: "Address unreachable",
    4: "Port unreachable",
    5: "Source address failed ingress/egress policy",
    6: "Reject route to destination",
}

MAX_ICMP_RESPONSE_DELAY_SECONDS = Decimal("10")


def _parse_quoted_udp_flow(
    packet: bytes,
) -> tuple[str, str, int, int] | None:
    """Extract IP addresses and UDP ports from a quoted IP packet."""

    if not packet:
        return None

    version = packet[0] >> 4

    if version == 4:
        if len(packet) < 20:
            return None

        header_length = (packet[0] & 0x0F) * 4
        if (
            header_length < 20
            or len(packet) < header_length + 8
            or packet[9] != 17
            or (int.from_bytes(packet[6:8], "big") & 0x1FFF) != 0
        ):
            return None

        source_ip = str(ip_address(packet[12:16]))
        destination_ip = str(ip_address(packet[16:20]))
        udp_offset = header_length

    elif version == 6:
        if len(packet) < 40:
            return None

        source_ip = str(ip_address(packet[8:24]))
        destination_ip = str(ip_address(packet[24:40]))
        next_header = packet[6]
        udp_offset = 40

        while next_header != 17:
            if next_header in (0, 43, 60):
                if len(packet) < udp_offset + 2:
                    return None
                extension_length = (packet[udp_offset + 1] + 1) * 8

            elif next_header == 44:
                if len(packet) < udp_offset + 8:
                    return None
                fragment_field = int.from_bytes(
                    packet[udp_offset + 2:udp_offset + 4],
                    "big",
                )
                fragment_offset = (fragment_field >> 3) & 0x1FFF
                if fragment_offset:
                    return None
                extension_length = 8

            elif next_header == 51:
                if len(packet) < udp_offset + 2:
                    return None
                extension_length = (packet[udp_offset + 1] + 2) * 4

            else:
                return None

            if len(packet) < udp_offset + extension_length:
                return None

            next_header = packet[udp_offset]
            udp_offset += extension_length

        if len(packet) < udp_offset + 8:
            return None

    else:
        return None

    source_port = int.from_bytes(packet[udp_offset:udp_offset + 2], "big")
    destination_port = int.from_bytes(
        packet[udp_offset + 2:udp_offset + 4],
        "big",
    )
    return source_ip, destination_ip, source_port, destination_port


def _numeric_protocol_field(value) -> int | None:
    """Convert an integer or integer-valued protocol enum to an int."""

    value = getattr(value, "value", value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def correlate_udp_icmp_responses(
    capture: CaptureData,
    udp_probes: list[UDPProbe],
) -> tuple[CorrelatedUDPICMPResponse, ...]:
    """Match ICMP unreachable messages to their captured UDP probes.

    The quoted original addresses and ports must match. A response must be
    addressed to the quoted probe source and arrive no more than ten seconds
    after the closest preceding matching probe.
    """

    probes_by_flow: dict[
        tuple[str, str, int, int],
        list[UDPProbe],
    ] = {}

    for probe in udp_probes:
        flow = (
            probe.source_ip,
            probe.destination_ip,
            probe.source_port,
            probe.destination_port,
        )
        probes_by_flow.setdefault(flow, []).append(probe)

    probe_timestamps: dict[tuple[str, str, int, int], list[Decimal]] = {}
    for flow, probes in probes_by_flow.items():
        probes.sort(key=lambda item: item.timestamp)
        probe_timestamps[flow] = [item.timestamp for item in probes]

    correlations = []

    for packet in capture.icmp_packets:
        if packet.protocol == "ICMPv4":
            expected_type = 3
            descriptions = ICMPV4_UNREACHABLE_DESCRIPTIONS
        elif packet.protocol == "ICMPv6":
            expected_type = 1
            descriptions = ICMPV6_UNREACHABLE_DESCRIPTIONS
        else:
            continue

        if packet.icmp_type != expected_type:
            continue

        quoted_flow = _parse_quoted_udp_flow(packet.data)
        if quoted_flow is None:
            continue

        source_ip, destination_ip, source_port, destination_port = quoted_flow

        if packet.destination_ip != source_ip:
            continue

        matching_probes = probes_by_flow.get(quoted_flow)
        if not matching_probes:
            continue

        response_timestamp = packet.timestamp
        timestamps = probe_timestamps[quoted_flow]
        probe_index = bisect_right(timestamps, response_timestamp) - 1
        if probe_index < 0:
            continue

        matching_probe = matching_probes[probe_index]
        response_delay = response_timestamp - matching_probe.timestamp
        if (
            response_delay < 0
            or response_delay > MAX_ICMP_RESPONSE_DELAY_SECONDS
        ):
            continue

        description = descriptions.get(
            packet.icmp_code,
            f"Destination unreachable (code {packet.icmp_code})",
        )

        correlations.append(
            CorrelatedUDPICMPResponse(
                probe=matching_probe,
                response=UDPICMPResponse(
                    protocol=packet.protocol,
                    icmp_type=packet.icmp_type,
                    icmp_code=packet.icmp_code,
                    description=description,
                    responder_ip=packet.responder_ip,
                    quoted_source_ip=source_ip,
                    quoted_destination_ip=destination_ip,
                    quoted_source_port=source_port,
                    quoted_destination_port=destination_port,
                    response_time=packet.packet_time,
                ),
            )
        )

    return tuple(correlations)
