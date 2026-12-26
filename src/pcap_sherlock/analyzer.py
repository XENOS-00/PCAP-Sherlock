"""Build traffic statistics from the compact capture summary."""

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


def analyze_capture(capture: CaptureData) -> TrafficStatistics:
    """Return statistics collected during the single capture-reading pass."""

    conversation_results = tuple(
        ConversationStats(
            protocol=protocol,
            endpoint_a=endpoint_a,
            endpoint_b=endpoint_b,
            packet_count=count,
        )
        for (protocol, endpoint_a, endpoint_b), count in sorted(
            capture.conversations.items(),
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
        packet_count=capture.packet_count,
        protocol_counts=_sorted_counts(Counter(capture.protocol_counts)),
        source_ips=_sorted_counts(Counter(capture.source_ips)),
        destination_ips=_sorted_counts(Counter(capture.destination_ips)),
        source_ports=_sorted_counts(Counter(capture.source_ports)),
        destination_ports=_sorted_counts(Counter(capture.destination_ports)),
        conversations=conversation_results,
    )
