"""Read PCAP and PCAPNG files into compact, reusable analysis data."""

import warnings
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

from pcapkit import extract
from pcapkit.utilities.warnings import (
    ExtractionWarning,
    ProtocolWarning,
    SchemaWarning,
)


class CaptureReadError(Exception):
    """Raised when a capture file cannot be parsed."""


@dataclass(frozen=True, slots=True)
class TCPProbe:
    """Compact initial SYN probe with matched connection-outcome evidence."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    timestamp: Decimal
    packet_time: str
    syn_ack_received: bool = False
    handshake_completed: bool = False
    payload_packet_count: int = 0


@dataclass(slots=True)
class _TCPFlowState:
    """Mutable per-flow state used while a capture is being read."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    sequence: int
    timestamp: Decimal
    syn_ack_sequence: int | None = None
    syn_ack_received: bool = False
    handshake_completed: bool = False
    payload_packet_count: int = 0


@dataclass(frozen=True, slots=True)
class UDPProbe:
    """Compact representation of a UDP datagram usable as a scan probe."""

    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    timestamp: Decimal
    packet_time: str
    hop_limit: int | None = None
    ntp_mode: int | None = None
    ntp_stratum: int | None = None


@dataclass(frozen=True, slots=True)
class DNSQuery:
    """Compact representation of a decoded DNS question."""

    source_ip: str
    destination_ip: str
    query_name: str
    query_type: int
    timestamp: Decimal
    packet_time: str
    transaction_id: int | None = None
    recursion_desired: bool | None = None


@dataclass(frozen=True, slots=True)
class DNSResponse:
    """Compact representation of one DNS response question and its metadata."""

    source_ip: str
    destination_ip: str
    query_name: str
    query_type: int
    transaction_id: int
    response_code: int
    answer_count: int
    timestamp: Decimal
    packet_time: str
    authoritative: bool | None = None


@dataclass(frozen=True, slots=True)
class ICMPPacket:
    """Compact ICMP error record containing a quoted packet, when available."""

    protocol: str
    icmp_type: int
    icmp_code: int
    responder_ip: str
    destination_ip: str
    data: bytes
    timestamp: Decimal
    packet_time: str


@dataclass(frozen=True, slots=True)
class CaptureData:
    """Store aggregate statistics and compact detection records."""

    path: Path
    packet_count: int
    protocol_counts: dict[str, int]
    source_ips: dict[str, int]
    destination_ips: dict[str, int]
    source_ports: dict[int, int]
    destination_ports: dict[int, int]
    conversations: dict[tuple[str, str, str], int]
    tcp_probes: tuple[TCPProbe, ...]
    udp_probes: tuple[UDPProbe, ...]
    dns_queries: tuple[DNSQuery, ...]
    icmp_packets: tuple[ICMPPacket, ...]
    dns_responses: tuple[DNSResponse, ...] = ()


def _frame_linktype(frame: Any) -> int | None:
    """Return the link type for a PCAPNG packet's interface, when available."""

    try:
        interface_id = int(frame.info.interface_id)
        interface = frame.section_context.interfaces[interface_id]
        return _numeric_protocol_field(interface.linktype)
    except Exception:
        return None


def _decode_ethernet_ip(frame: Any, *, mpacket: bool = False) -> tuple[Any | None, tuple[str, ...]]:
    """Decode IP carried by Ethernet, MPLS, or Ethernet-mPacket frames.

    PyPCAPKit 1.12.1 has no link-type mapping for Ethernet mPackets and does
    not walk an MPLS label stack to its inner IP packet. The original PCAPNG
    packet bytes remain available on the frame, so decode only these
    encapsulations and leave the normal parser responsible for all other
    protocols.
    """

    packet = bytes(frame.packet.payload)
    aliases = ["Ethernet"]

    if mpacket:
        preamble_length = next(
            (
                length
                for length in (7, 6)
                if packet.startswith(b"\x55" * length + b"\xd5")
            ),
            None,
        )
        if preamble_length is None:
            return None, tuple(aliases)
        packet = packet[preamble_length + 1:]

    if len(packet) < 14:
        return None, tuple(aliases)

    ethertype = int.from_bytes(packet[12:14], "big")
    offset = 14

    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(packet) < offset + 4:
            return None, tuple(aliases)
        aliases.append("VLAN")
        ethertype = int.from_bytes(packet[offset + 2:offset + 4], "big")
        offset += 4

    if ethertype in (0x8847, 0x8848):
        aliases.append("MPLS")
        bottom_of_stack = False
        while offset + 4 <= len(packet):
            label = int.from_bytes(packet[offset:offset + 4], "big")
            offset += 4
            if label & 0x100:
                bottom_of_stack = True
                break
        if not bottom_of_stack:
            return None, tuple(aliases)
    elif ethertype not in (0x0800, 0x86DD):
        if ethertype == 0x0806:
            aliases.append("ARP")
        elif ethertype == 0x8035:
            aliases.append("RARP")
        return None, tuple(aliases)

    ip_packet = packet[offset:]
    if not ip_packet:
        return None, tuple(aliases)

    version = ip_packet[0] >> 4
    try:
        if version == 4:
            from pcapkit.protocols.internet.ipv4.protocol import IPv4

            return IPv4(ip_packet, len(ip_packet)), tuple(aliases)
        if version == 6:
            from pcapkit.protocols.internet.ipv6.protocol import IPv6

            return IPv6(ip_packet, len(ip_packet)), tuple(aliases)
    except Exception:
        # A malformed inner packet should not make the entire capture unreadable.
        return None, tuple(aliases)

    return None, tuple(aliases)


def _packet_timestamp(frame: Any) -> tuple[Decimal, str] | None:
    """Return a frame timestamp in numeric and display form."""

    frame_info = frame.info
    timestamp_value = getattr(frame_info, "time_epoch", None)

    if timestamp_value is None:
        timestamp_value = getattr(frame_info, "timestamp_epoch", None)

    packet_datetime = getattr(frame_info, "time", None)

    if packet_datetime is None:
        packet_datetime = getattr(frame_info, "timestamp", None)

    if timestamp_value is None or packet_datetime is None:
        return None

    return Decimal(str(timestamp_value)), packet_datetime.isoformat()


def _numeric_protocol_field(value: Any) -> int | None:
    """Convert a protocol enum or integer to an integer."""

    value = getattr(value, "value", value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def load_capture(file_path: str | Path) -> CaptureData:
    """Parse a capture once without retaining full decoded packet objects.

    PyPCAPKit is driven manually with auto=False and store=False. Each decoded
    frame is converted immediately into aggregate counters or a compact probe
    record, then released before the next frame is read.
    """

    path = Path(file_path).expanduser()

    if not path.exists():
        raise FileNotFoundError(f"Capture file not found: {path}")

    if not path.is_file():
        raise ValueError(f"Input path is not a file: {path}")

    protocol_counts: Counter[str] = Counter()
    source_ips: Counter[str] = Counter()
    destination_ips: Counter[str] = Counter()
    source_ports: Counter[int] = Counter()
    destination_ports: Counter[int] = Counter()
    conversations: Counter[tuple[str, str, str]] = Counter()

    tcp_probe_records: list[tuple[_TCPFlowState, Decimal, str]] = []
    tcp_flow_states: dict[
        tuple[str, str, int, int],
        _TCPFlowState,
    ] = {}
    udp_probes: list[UDPProbe] = []
    dns_queries: list[DNSQuery] = []
    dns_responses: list[DNSResponse] = []
    icmp_packets: list[ICMPPacket] = []
    packet_count = 0

    try:
        with warnings.catch_warnings():
            # Normal end-of-file is expected after the final packet.
            warnings.filterwarnings(
                "ignore",
                message="^EOF reached$",
                category=ExtractionWarning,
            )

            # Reject PCAP records whose declared captured length exceeds
            # the bytes actually available in the file.
            warnings.filterwarnings(
                "error",
                message=r"^PCAP: \[Frame \d+\] captured length \d+ runs past the data",
                category=ProtocolWarning,
            )

            warnings.filterwarnings(
                "error",
                message=r"^packet length < 0:",
                category=SchemaWarning,
            )

            # Reject malformed or truncated PCAPNG blocks.
            warnings.filterwarnings(
                "error",
                message=(
                    r"^PCAP-NG: \[Block \d+\].*(?:"
                    r"block length mismatch:|"
                    r"captured length .* runs past the block|"
                    r"block length .* exceeds .* left in the file; block truncated|"
                    r"block truncated; kept as captured"
                    r")"
                ),
                category=ProtocolWarning,
            )

            with extract(
                str(path.resolve()),
                auto=False,
                store=False,
                verbose=False,
            ) as extraction:
                for frame in extraction:
                    packet_count += 1
                    analysis_frame = frame
                    aliases = frame.protochain.aliases
                    linktype = _frame_linktype(frame)

                    if linktype == 274 or (
                        "MPLS" in aliases
                        and "IPv4" not in aliases
                        and "IPv6" not in aliases
                    ):
                        decoded_frame, encapsulation_aliases = _decode_ethernet_ip(
                            frame,
                            mpacket=(linktype == 274),
                        )
                        if decoded_frame is not None:
                            analysis_frame = decoded_frame
                            aliases = (
                                *encapsulation_aliases,
                                *decoded_frame.protochain.aliases,
                            )
                        elif linktype == 274:
                            aliases = encapsulation_aliases

                    protocol_counts.update(aliases)

                    if "IPv4" in aliases:
                        ip_info = (
                            analysis_frame.info
                            if analysis_frame is not frame
                            else frame["IP"].info
                        )
                    elif "IPv6" in aliases:
                        ip_info = (
                            analysis_frame.info
                            if analysis_frame is not frame
                            else frame["IPv6"].info
                        )
                    else:
                        continue

                    src_ip = str(ip_info.src)
                    dst_ip = str(ip_info.dst)
                    source_ips[src_ip] += 1
                    destination_ips[dst_ip] += 1

                    transport = next(
                        (name for name in ("TCP", "UDP") if name in aliases),
                        None,
                    )

                    src_port = None
                    dst_port = None

                    if transport is not None:
                        transport_info = analysis_frame[transport].info
                        src_port = int(transport_info.srcport.port)
                        dst_port = int(transport_info.dstport.port)
                        source_ports[src_port] += 1
                        destination_ports[dst_port] += 1

                        if transport == "TCP":
                            flags = transport_info.flags
                            flow_key = (src_ip, dst_ip, src_port, dst_port)
                            reverse_key = (dst_ip, src_ip, dst_port, src_port)
                            flow_state = tcp_flow_states.get(flow_key)
                            is_reverse = False

                            if flow_state is None:
                                flow_state = tcp_flow_states.get(reverse_key)
                                is_reverse = flow_state is not None

                            timestamp = (
                                _packet_timestamp(frame)
                                if (
                                    (
                                        flags.syn
                                        and not flags.ack
                                        and not flags.fin
                                        and not flags.rst
                                    )
                                    or flow_state is not None
                                )
                                else None
                            )

                            if (
                                flags.syn
                                and not flags.ack
                                and not flags.fin
                                and not flags.rst
                            ):
                                if timestamp is None:
                                    raise ValueError(
                                        "Packet timestamp is unavailable"
                                    )

                                timestamp_value, packet_time = timestamp
                                sequence = int(transport_info.seq)
                                flow_state = tcp_flow_states.get(flow_key)

                                # A new sequence number on the same 4-tuple
                                # indicates a new connection rather than a
                                # retransmission of the original SYN.
                                if (
                                    flow_state is None
                                    or flow_state.sequence != sequence
                                ):
                                    flow_state = _TCPFlowState(
                                        source_ip=src_ip,
                                        destination_ip=dst_ip,
                                        source_port=src_port,
                                        destination_port=dst_port,
                                        sequence=sequence,
                                        timestamp=timestamp_value,
                                    )
                                    tcp_flow_states[flow_key] = flow_state

                                tcp_probe_records.append(
                                    (flow_state, timestamp_value, packet_time)
                                )
                            elif flow_state is not None and timestamp is not None:
                                packet_timestamp, _ = timestamp
                                elapsed = packet_timestamp - flow_state.timestamp

                                if Decimal("0") <= elapsed <= Decimal("10"):
                                    acknowledgement = int(transport_info.ack)
                                    sequence = int(transport_info.seq)

                                    if (
                                        is_reverse
                                        and flags.syn
                                        and flags.ack
                                        and acknowledgement
                                        == ((flow_state.sequence + 1) & 0xFFFFFFFF)
                                    ):
                                        flow_state.syn_ack_received = True
                                        flow_state.syn_ack_sequence = sequence
                                    elif (
                                        not is_reverse
                                        and flow_state.syn_ack_sequence is not None
                                        and flags.ack
                                        and not flags.syn
                                        and acknowledgement
                                        == ((flow_state.syn_ack_sequence + 1) & 0xFFFFFFFF)
                                        and sequence
                                        == ((flow_state.sequence + 1) & 0xFFFFFFFF)
                                    ):
                                        flow_state.handshake_completed = True

                                    if flow_state.handshake_completed:
                                        tcp_payload = analysis_frame["TCP"].packet.payload
                                        if isinstance(
                                            tcp_payload,
                                            (bytes, bytearray, memoryview),
                                        ):
                                            flow_state.payload_packet_count += (
                                                len(tcp_payload) > 0
                                            )
                        elif transport == "UDP":
                            # DNS replies travel from the resolver to a
                            # client's ephemeral port. They are responses,
                            # not outbound UDP scan probes.
                            is_dns_response = (
                                "DNS" in aliases
                                and bool(analysis_frame["DNS"].info.flags.qr)
                            )
                            if not is_dns_response:
                                timestamp = _packet_timestamp(frame)
                                if timestamp is None:
                                    raise ValueError(
                                        "Packet timestamp is unavailable"
                                    )
                                timestamp_value, packet_time = timestamp
                                hop_limit_field = (
                                    getattr(ip_info, "ttl", None)
                                    if "IPv4" in aliases
                                    else getattr(ip_info, "limit", None)
                                )
                                ntp_mode = None
                                ntp_stratum = None
                                if src_port == 123 and dst_port == 123:
                                    udp_payload = analysis_frame["UDP"].packet.payload
                                    if isinstance(udp_payload, (bytes, bytearray, memoryview)):
                                        ntp_payload = bytes(udp_payload)
                                        if len(ntp_payload) >= 48:
                                            ntp_mode = ntp_payload[0] & 0x07
                                            ntp_stratum = ntp_payload[1]
                                if hasattr(hop_limit_field, "total_seconds"):
                                    hop_limit = int(
                                        hop_limit_field.total_seconds()
                                    )
                                else:
                                    hop_limit = _numeric_protocol_field(
                                        hop_limit_field
                                    )
                                udp_probes.append(
                                    UDPProbe(
                                        source_ip=src_ip,
                                        destination_ip=dst_ip,
                                        source_port=src_port,
                                        destination_port=dst_port,
                                        timestamp=timestamp_value,
                                        packet_time=packet_time,
                                        hop_limit=hop_limit,
                                        ntp_mode=ntp_mode,
                                        ntp_stratum=ntp_stratum,
                                    )
                                )

                    if "DNS" in aliases:
                        dns_info = analysis_frame["DNS"].info
                        timestamp = _packet_timestamp(frame)
                        transaction_id = _numeric_protocol_field(dns_info.id)
                        if timestamp is not None and transaction_id is not None:
                            timestamp_value, packet_time = timestamp
                            if dns_info.flags.qr:
                                response_code = _numeric_protocol_field(
                                    dns_info.flags.rcode
                                )
                                answer_count = _numeric_protocol_field(
                                    dns_info.ancount
                                )
                                if response_code is not None and answer_count is not None:
                                    for question in dns_info.question:
                                        query_name = question.name.name
                                        query_type = _numeric_protocol_field(
                                            question.type
                                        )
                                        if query_name and query_type is not None:
                                            dns_responses.append(
                                                DNSResponse(
                                                    source_ip=src_ip,
                                                    destination_ip=dst_ip,
                                                    query_name=query_name.rstrip(".").lower(),
                                                    query_type=query_type,
                                                    transaction_id=transaction_id,
                                                    response_code=response_code,
                                                    answer_count=answer_count,
                                                    timestamp=timestamp_value,
                                                    packet_time=packet_time,
                                                    authoritative=bool(dns_info.flags.aa),
                                                )
                                            )
                            elif dns_info.question:
                                for question in dns_info.question:
                                    query_name = question.name.name
                                    query_type = _numeric_protocol_field(
                                        question.type
                                    )
                                    if query_name and query_type is not None:
                                        dns_queries.append(
                                            DNSQuery(
                                                source_ip=src_ip,
                                                destination_ip=dst_ip,
                                                query_name=query_name.rstrip(".").lower(),
                                                query_type=query_type,
                                                timestamp=timestamp_value,
                                                packet_time=packet_time,
                                                transaction_id=transaction_id,
                                                recursion_desired=bool(dns_info.flags.rd),
                                            )
                                        )

                    endpoint_a = src_ip
                    endpoint_b = dst_ip

                    if src_port is not None:
                        if ":" in src_ip:
                            endpoint_a = f"[{src_ip}]:{src_port}"
                        else:
                            endpoint_a = f"{src_ip}:{src_port}"

                    if dst_port is not None:
                        if ":" in dst_ip:
                            endpoint_b = f"[{dst_ip}]:{dst_port}"
                        else:
                            endpoint_b = f"{dst_ip}:{dst_port}"

                    endpoint_a, endpoint_b = sorted((endpoint_a, endpoint_b))

                    if transport is not None:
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

                    icmp_layer = None
                    expected_icmp_types: tuple[int, ...] = ()

                    if "ICMPv4" in aliases:
                        icmp_layer = "ICMPv4"
                        expected_icmp_types = (3, 11)
                        icmp_protocol = "ICMPv4"
                    elif "ICMP" in aliases:
                        icmp_layer = "ICMP"
                        expected_icmp_types = (3, 11)
                        icmp_protocol = "ICMPv4"
                    elif "ICMPv6" in aliases:
                        icmp_layer = "ICMPv6"
                        expected_icmp_types = (1, 3)
                        icmp_protocol = "ICMPv6"

                    if icmp_layer is not None:
                        icmp_info = analysis_frame[icmp_layer].info
                        icmp_type = _numeric_protocol_field(icmp_info.type)
                        icmp_code = _numeric_protocol_field(icmp_info.code)
                        quoted_data = getattr(icmp_info, "data", None)

                        if (
                            icmp_type in expected_icmp_types
                            and icmp_code is not None
                            and isinstance(
                                quoted_data,
                                (bytes, bytearray, memoryview),
                            )
                        ):
                            timestamp = _packet_timestamp(frame)
                            if timestamp is not None:
                                timestamp_value, packet_time = timestamp
                                icmp_packets.append(
                                    ICMPPacket(
                                        protocol=icmp_protocol,
                                        icmp_type=icmp_type,
                                        icmp_code=icmp_code,
                                        responder_ip=src_ip,
                                        destination_ip=dst_ip,
                                        data=bytes(quoted_data),
                                        timestamp=timestamp_value,
                                        packet_time=packet_time,
                                    )
                                )

    except Exception as exc:
        raise CaptureReadError(
            f"Unable to parse capture file '{path.name}': {exc}"
        ) from exc

    return CaptureData(
        path=path.resolve(),
        packet_count=packet_count,
        protocol_counts=dict(protocol_counts),
        source_ips=dict(source_ips),
        destination_ips=dict(destination_ips),
        source_ports=dict(source_ports),
        destination_ports=dict(destination_ports),
        conversations=dict(conversations),
        tcp_probes=tuple(
            TCPProbe(
                source_ip=state.source_ip,
                destination_ip=state.destination_ip,
                source_port=state.source_port,
                destination_port=state.destination_port,
                timestamp=timestamp,
                packet_time=packet_time,
                syn_ack_received=state.syn_ack_received,
                handshake_completed=state.handshake_completed,
                payload_packet_count=state.payload_packet_count,
            )
            for state, timestamp, packet_time in tcp_probe_records
        ),
        udp_probes=tuple(udp_probes),
        dns_queries=tuple(dns_queries),
        icmp_packets=tuple(icmp_packets),
        dns_responses=tuple(dns_responses),
    )
