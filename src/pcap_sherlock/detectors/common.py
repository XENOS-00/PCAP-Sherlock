"""Shared utilities for network scan detection."""

from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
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
            destination_port=int(udp_info.dstport.port),
            timestamp=Decimal(str(timestamp_value)),
            packet_time=packet_datetime.isoformat(),
        )