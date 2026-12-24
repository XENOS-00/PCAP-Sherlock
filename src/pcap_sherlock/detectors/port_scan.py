"""Detect potential TCP SYN port scans."""

from collections import Counter
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from math import isfinite

from pcap_sherlock.capture import CaptureData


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

    Only initial TCP SYN packets (SYN set, ACK unset) are considered.
    Returns the strongest qualifying window for each source/destination pair.
    """

    if (
        not isinstance(min_unique_ports, int)
        or isinstance(min_unique_ports, bool)
        or min_unique_ports < 2
    ):
        raise ValueError("min_unique_ports must be an integer of at least 2")

    try:
        window = Decimal(str(window_seconds))
    except (InvalidOperation, ValueError):
        raise ValueError("window_seconds must be a positive finite number") from None

    if not window.is_finite() or window <= 0:
        raise ValueError("window_seconds must be a positive finite number")

    probes: dict[
        tuple[str, str],
        list[tuple[Decimal, int, str]],
    ] = {}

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

        # Ignore SYN-ACK packets and other TCP traffic.
        if not flags.syn or flags.ack:
            continue

        source_ip = str(ip_info.src)
        destination_ip = str(ip_info.dst)
        destination_port = int(tcp_info.dstport.port)

        timestamp = Decimal(str(frame.info.time_epoch))

        packet_time = frame.info.time.isoformat()

        key = (source_ip, destination_ip)

        probes.setdefault(key, []).append(
            (timestamp, destination_port, packet_time)
        )

    findings = []

    for (source_ip, destination_ip), packets in sorted(probes.items()):
        packets.sort(key=lambda item: item[0])

        port_counts: Counter[int] = Counter()
        left = 0

        best_result = None
        best_unique_count = 0
        best_duration = None

        for right, (timestamp, port, _) in enumerate(packets):
            port_counts[port] += 1

            while timestamp - packets[left][0] > window:
                old_port = packets[left][1]
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

                left += 1

            unique_count = len(port_counts)

            if unique_count < min_unique_ports:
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
                    tuple(sorted(port_counts)),
                    right - left + 1,
                    packets[left][2],
                    packets[right][2],
                    float(duration),
                )

        if best_result is not None:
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
