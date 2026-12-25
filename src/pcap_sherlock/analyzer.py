"""Analyze network traffic statistics from parsed captures."""

from collections import Counter
from dataclasses import dataclass
from typing import Any

from pcap_sherlock.capture import CaptureData


@dataclass(frozen=True)
class ConversationStats:
    """Represent traffic between two network endpoints."""

    protocol: str
    endpoint_a: str
    endpoint_b: str
    packet_count: int


@dataclass(frozen=True)
class TrafficStatistics:
    """Store network traffic statistics."""

    capture_path: str
    packet_count: int
    protocol_counts: dict[str, int]
    source_ips: dict[str, int]
    destination_ips: dict[str, int]
    source_ports: dict[int, int]
    destination_ports: dict[int, int]
    conversations: tuple[ConversationStats, ...]


def _sorted_counts(counter: Counter[Any]) -> dict[Any, int]:
    """Sort counters by frequency, highest first."""
    return dict(
        sorted(
            counter.items(),
            key=lambda item: (-item[1], str(item[0])),
        )
    )


def _format_endpoint(address: str, port: int | None) -> str:
    """Format an IP address and optional port."""
    if port is None:
        return address

    if ":" in address:
        return f"[{address}]:{port}"

    return f"{address}:{port}"


def analyze_capture(capture: CaptureData) -> TrafficStatistics:
    """Calculate network traffic statistics for a capture."""

    protocol_counts: Counter[str] = Counter()
    source_ips: Counter[str] = Counter()
    destination_ips: Counter[str] = Counter()
    source_ports: Counter[int] = Counter()
    destination_ports: Counter[int] = Counter()
    conversations: Counter[tuple[str, str, str]] = Counter()

    frames = capture.extraction.frame

    for frame in frames:
        aliases = frame.protochain.aliases

        # Count every decoded protocol layer.
        protocol_counts.update(aliases)

        # Identify the network layer.
        if "IPv4" in aliases:
            ip_info = frame["IP"].info
        elif "IPv6" in aliases:
            ip_info = frame["IPv6"].info
        else:
            continue

        src_ip = str(ip_info.src)
        dst_ip = str(ip_info.dst)

        source_ips[src_ip] += 1
        destination_ips[dst_ip] += 1

        # Identify the transport layer.
        transport = next(
            (name for name in ("TCP", "UDP") if name in aliases),
            None,
        )

        src_port = None
        dst_port = None

        if transport:
            transport_info = frame[transport].info

            src_port = int(transport_info.srcport.port)
            dst_port = int(transport_info.dstport.port)

            source_ports[src_port] += 1
            destination_ports[dst_port] += 1

        # Group both directions into one conversation.
        endpoint_a = _format_endpoint(src_ip, src_port)
        endpoint_b = _format_endpoint(dst_ip, dst_port)

        endpoint_a, endpoint_b = sorted((endpoint_a, endpoint_b))

        if transport:
            conversation_protocol = transport
        else:
            ip_layer = "IPv4" if "IPv4" in aliases else "IPv6"
            ip_index = aliases.index(ip_layer)

            decoded_protocols = aliases[ip_index + 1:]

            conversation_protocol = (
                decoded_protocols[0] if decoded_protocols else "IP"
            )

        conversations[
            (conversation_protocol, endpoint_a, endpoint_b)
        ] += 1

    conversation_results = tuple(
        ConversationStats(
            protocol=protocol,
            endpoint_a=endpoint_a,
            endpoint_b=endpoint_b,
            packet_count=count,
        )
        for (protocol, endpoint_a, endpoint_b), count in sorted(
            conversations.items(),
            key=lambda item: (
                -item[1],
                item[0][0],
                item[0][1],
                item[0][2],
            ),
        )
    )

    return TrafficStatistics(
        capture_path=str(capture.path),
        packet_count=len(frames),
        protocol_counts=_sorted_counts(protocol_counts),
        source_ips=_sorted_counts(source_ips),
        destination_ips=_sorted_counts(destination_ips),
        source_ports=_sorted_counts(source_ports),
        destination_ports=_sorted_counts(destination_ports),
        conversations=conversation_results,
    )
