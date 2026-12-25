"""Shared utilities for network scan detection."""

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from ipaddress import ip_address
from typing import Iterator, TypeVar

from pcap_sherlock.capture import CaptureData


ScanKey = TypeVar("ScanKey", int, str)


@dataclass(frozen=True)
class TCPProbe:
    """Represent an initial TCP SYN probe."""

    source_ip: str
    destination_ip: str
    destination_port: int
    timestamp: Decimal
    packet_time: str


def iter_initial_tcp_syn_probes(
    capture: CaptureData,
) -> Iterator[TCPProbe]:
    """Yield initial TCP SYN probes from a capture."""

    for frame in capture.extraction.frame:
        aliases = frame.protochain.aliases

        if "TCP" not in aliases:
            continue

        if "IPv4" in aliases:
            ip_info = frame["IP"].info
        elif "IPv6" in aliases:
            ip_info = frame["IPv6"].info
        else:
            continue

        tcp_info = frame["TCP"].info

        flags = tcp_info.flags

        if (
            not flags.syn
            or flags.ack
            or flags.fin
            or flags.rst
        ):
            continue

        frame_info = frame.info

        timestamp_value = getattr(frame_info, "time_epoch", None)

        if timestamp_value is None:
            timestamp_value = getattr(
                frame_info,
                "timestamp_epoch",
                None,
            )

        packet_datetime = getattr(frame_info, "time", None)

        if packet_datetime is None:
            packet_datetime = getattr(
                frame_info,
                "timestamp",
                None,
            )

        if timestamp_value is None or packet_datetime is None:
            raise ValueError("Packet timestamp is unavailable")

        yield TCPProbe(
            source_ip=str(ip_info.src),
            destination_ip=str(ip_info.dst),
            destination_port=int(tcp_info.dstport.port),
            timestamp=Decimal(str(timestamp_value)),
            packet_time=packet_datetime.isoformat(),
        )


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
) -> tuple[tuple[ScanKey, ...], int, str, str, float] | None:
    """Find the strongest qualifying scan window."""

    packets.sort(key=lambda item: item[0])

    key_counts: Counter[ScanKey] = Counter()
    left = 0

    best_result = None
    best_unique_count = 0
    best_duration = None

    for right, (timestamp, key, _) in enumerate(packets):
        key_counts[key] += 1

        # Remove packets outside the detection time window.
        while timestamp - packets[left][0] > window:
            old_key = packets[left][1]
            key_counts[old_key] -= 1

            if key_counts[old_key] == 0:
                del key_counts[old_key]

            left += 1

        # Remove redundant leading packets while preserving
        # every unique destination port or host.
        while (
            left < right
            and key_counts[packets[left][1]] > 1
        ):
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
            )

    return best_result

@dataclass(frozen=True)
class UDPProbe:
    """Represent a UDP packet used for scan detection."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    timestamp: Decimal
    packet_time: str


def iter_udp_probes(
    capture: CaptureData,
) -> Iterator[UDPProbe]:
    """Yield UDP packets from a capture."""

    for frame in capture.extraction.frame:
        aliases = frame.protochain.aliases

        if "UDP" not in aliases:
            continue

        if "IPv4" in aliases:
            ip_info = frame["IP"].info
        elif "IPv6" in aliases:
            ip_info = frame["IPv6"].info
        else:
            continue

        udp_info = frame["UDP"].info
        frame_info = frame.info

        timestamp_value = getattr(frame_info, "time_epoch", None)

        if timestamp_value is None:
            timestamp_value = getattr(
                frame_info,
                "timestamp_epoch",
                None,
            )

        packet_datetime = getattr(frame_info, "time", None)

        if packet_datetime is None:
            packet_datetime = getattr(
                frame_info,
                "timestamp",
                None,
            )

        if timestamp_value is None or packet_datetime is None:
            raise ValueError("Packet timestamp is unavailable")

        yield UDPProbe(
            source_ip=str(ip_info.src),
            destination_ip=str(ip_info.dst),
            source_port=int(udp_info.srcport.port),
            destination_port=int(udp_info.dstport.port),
            timestamp=Decimal(str(timestamp_value)),
            packet_time=packet_datetime.isoformat(),
        )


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
    """Extract the IP addresses and UDP ports from a quoted IP packet."""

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

        # Walk common IPv6 extension headers to locate the UDP header.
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

                # A non-initial fragment does not carry the UDP header.
                if fragment_offset:
                    return None

                extension_length = 8

            elif next_header == 51:
                if len(packet) < udp_offset + 2:
                    return None
                extension_length = (packet[udp_offset + 1] + 2) * 4

            else:
                # ESP and unknown extension chains cannot be safely decoded.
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
    """Match ICMP Destination Unreachable messages to captured UDP probes.

    Matching uses the quoted original IP addresses and both UDP ports. The
    ICMP response must be addressed to the quoted probe source and arrive
    within ten seconds after the closest preceding matching UDP probe.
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

    probe_timestamps = {}
    for flow, probes in probes_by_flow.items():
        probes.sort(key=lambda item: item.timestamp)
        probe_timestamps[flow] = [item.timestamp for item in probes]

    correlations = []

    for frame in capture.extraction.frame:
        aliases = frame.protochain.aliases

        # PyPCAPKit 1.12.x uses ICMPv4; retain the earlier ICMP alias too.
        if "ICMPv4" in aliases or "ICMP" in aliases:
            protocol = "ICMPv4"
            expected_type = 3
            descriptions = ICMPV4_UNREACHABLE_DESCRIPTIONS
            layer_name = "ICMPv4" if "ICMPv4" in aliases else "ICMP"
            icmp_info = frame[layer_name].info
            outer_ip = frame["IP"].info

        elif "ICMPv6" in aliases:
            protocol = "ICMPv6"
            expected_type = 1
            descriptions = ICMPV6_UNREACHABLE_DESCRIPTIONS
            icmp_info = frame["ICMPv6"].info
            outer_ip = frame["IPv6"].info

        else:
            continue

        icmp_type = _numeric_protocol_field(icmp_info.type)
        icmp_code = _numeric_protocol_field(icmp_info.code)
        if icmp_type != expected_type or icmp_code is None:
            continue

        quoted_packet = getattr(icmp_info, "data", None)
        if not isinstance(quoted_packet, (bytes, bytearray, memoryview)):
            continue

        quoted_flow = _parse_quoted_udp_flow(bytes(quoted_packet))
        if quoted_flow is None:
            continue

        source_ip, destination_ip, source_port, destination_port = quoted_flow

        # The error must be sent back to the source of the quoted packet.
        if str(outer_ip.dst) != source_ip:
            continue

        matching_probes = probes_by_flow.get(quoted_flow)
        if not matching_probes:
            continue

        frame_info = frame.info
        timestamp_value = getattr(frame_info, "time_epoch", None)
        if timestamp_value is None:
            timestamp_value = getattr(frame_info, "timestamp_epoch", None)

        packet_datetime = getattr(frame_info, "time", None)
        if packet_datetime is None:
            packet_datetime = getattr(frame_info, "timestamp", None)

        if timestamp_value is None or packet_datetime is None:
            continue

        response_timestamp = Decimal(str(timestamp_value))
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
            icmp_code,
            f"Destination unreachable (code {icmp_code})",
        )
        correlations.append(
            CorrelatedUDPICMPResponse(
                probe=matching_probe,
                response=UDPICMPResponse(
                    protocol=protocol,
                    icmp_type=icmp_type,
                    icmp_code=icmp_code,
                    description=description,
                    responder_ip=str(outer_ip.src),
                    quoted_source_ip=source_ip,
                    quoted_destination_ip=destination_ip,
                    quoted_source_port=source_port,
                    quoted_destination_port=destination_port,
                    response_time=packet_datetime.isoformat(),
                ),
            )
        )

    return tuple(correlations)
