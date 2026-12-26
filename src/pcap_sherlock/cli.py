"""Command-line interface for PCAP-Sherlock."""

import argparse

from pcap_sherlock import __version__
from pcap_sherlock.analyzer import analyze_capture
from pcap_sherlock.capture import CaptureReadError, load_capture
from pcap_sherlock.detectors.dns_tunneling import detect_dns_tunneling
from pcap_sherlock.detectors.port_scan import (
    detect_tcp_horizontal_port_scans,
    detect_tcp_port_scans,
)
from pcap_sherlock.detectors.udp_scan import (
    build_udp_scan_context,
    detect_udp_horizontal_port_scans,
    detect_udp_port_scans,
    detect_udp_service_fanout_activity,
    detect_udp_traceroute_activity,
)
from pcap_sherlock.reporting.json_report import (
    ReportWriteError,
    write_json_report,
)


_DNS_QUERY_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL (experimental)",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    50: "NSEC3",
    51: "NSEC3PARAM",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}


def _format_dns_query_types(query_types: tuple[int, ...]) -> str:
    """Format DNS query types with known mnemonics and numeric codes."""

    formatted = []
    for value in query_types:
        name = _DNS_QUERY_TYPE_NAMES.get(value)
        if name is None:
            name = f"TYPE{value}"
        formatted.append(f"{name} ({value})")

    return ", ".join(formatted)


_DNS_RESPONSE_CODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def _format_dns_response_codes(response_code_counts: tuple[tuple[int, int], ...]) -> str:
    """Format captured DNS response codes and their counts."""

    return ", ".join(
        f"{_DNS_RESPONSE_CODE_NAMES.get(code, f'RCODE{code}')} ({code}): {count}"
        for code, count in response_code_counts
    )


def _format_udp_endpoint(address: str, port: int) -> str:
    """Format an IPv4 or IPv6 UDP endpoint."""

    if ":" in address:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def _print_icmp_response_evidence(responses) -> None:
    """Print ICMP response evidence attached to a UDP finding."""

    if not responses:
        print("  ICMP evidence: No correlated Destination Unreachable response.")
        return

    print("  ICMP response evidence:")
    for response in responses:
        print(
            f"    {response.protocol} type {response.icmp_type}, "
            f"code {response.icmp_code}: {response.description}"
        )
        print(f"      Responder: {response.responder_ip}")
        print(
            "      Quoted UDP: "
            f"{_format_udp_endpoint(response.quoted_source_ip, response.quoted_source_port)}"
            " -> "
            f"{_format_udp_endpoint(response.quoted_destination_ip, response.quoted_destination_port)}"
        )
        print(f"      Response time: {response.response_time}")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="pcap-sherlock",
        description="Analyze PCAP and PCAPNG files for suspicious network activity.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    parser.add_argument(
        "capture",
        nargs="?",
        help="Path to a PCAP or PCAPNG file.",
    )

    parser.add_argument(
        "-o",
        "--json-report",
        metavar="PATH",
        help="Save analysis results as a JSON report.",
    )

    args = parser.parse_args()

    if not args.capture:
        parser.print_help()
        return

    try:
        capture = load_capture(args.capture)
        stats = analyze_capture(capture)

        vertical_findings = detect_tcp_port_scans(capture)
        horizontal_findings = detect_tcp_horizontal_port_scans(capture)
        udp_context = build_udp_scan_context(capture)
        traceroute_findings = detect_udp_traceroute_activity(
            capture,
            context=udp_context,
        )
        udp_findings = detect_udp_port_scans(capture, context=udp_context)
        service_fanout_findings = detect_udp_service_fanout_activity(
            capture,
            context=udp_context,
        )
        horizontal_udp_findings = detect_udp_horizontal_port_scans(
            capture,
            context=udp_context,
        )
        dns_findings = detect_dns_tunneling(capture)

        report_path = None

        if args.json_report:
            report_path = write_json_report(
                stats,
                args.json_report,
                port_scan_findings=vertical_findings,
                horizontal_port_scan_findings=horizontal_findings,
                udp_port_scan_findings=udp_findings,
                horizontal_udp_port_scan_findings=horizontal_udp_findings,
                dns_tunneling_findings=dns_findings,
                udp_traceroute_findings=traceroute_findings,
                udp_service_fanout_findings=service_fanout_findings,
            )

    except (
        FileNotFoundError,
        ValueError,
        CaptureReadError,
        ReportWriteError,
    ) as exc:
        parser.exit(2, f"{parser.prog}: error: {exc}\n")

    print("\n========== PCAP-SHERLOCK ==========")
    print(f"Capture: {stats.capture_path}")
    print(f"Total packets: {stats.packet_count}")

    print("\n--- PROTOCOL STATISTICS ---")
    print(f"{'Protocol':<15} {'Packets':>8}")
    for protocol, count in stats.protocol_counts.items():
        print(f"{protocol:<15} {count:>8}")

    print("\n--- SOURCE IP ADDRESSES ---")
    print(f"{'Source IP':<25} {'Packets':>8}")
    for address, count in stats.source_ips.items():
        print(f"{address:<25} {count:>8}")

    print("\n--- DESTINATION IP ADDRESSES ---")
    print(f"{'Destination IP':<25} {'Packets':>8}")
    for address, count in stats.destination_ips.items():
        print(f"{address:<25} {count:>8}")

    print("\n--- PORT STATISTICS ---")
    print("Source ports:")
    print(f"  {'Port':<10} {'Packets':>8}")
    for port, count in stats.source_ports.items():
        print(f"  {port:<10} {count:>8}")

    print("Destination ports:")
    print(f"  {'Port':<10} {'Packets':>8}")
    for port, count in stats.destination_ports.items():
        print(f"  {port:<10} {count:>8}")

    print("\n--- NETWORK CONVERSATIONS ---")
    for conversation in stats.conversations:
        print(
            f"{conversation.protocol:<5} "
            f"{conversation.endpoint_a} <-> "
            f"{conversation.endpoint_b} "
            f"({conversation.packet_count} packets)"
        )

    if traceroute_findings:
        print("\n--- INFORMATIONAL ACTIVITY ---")
        for activity in traceroute_findings:
            print("Traceroute-like UDP activity")
            print(f"  Source IP:       {activity.source_ip}")
            print(f"  Destination IP:  {activity.destination_ip}")
            print(f"  UDP probes:      {activity.udp_packet_count}")
            print(
                "  Destination ports: "
                + ", ".join(map(str, activity.destination_ports))
            )
            if activity.hop_limits:
                print(
                    "  Observed TTL/hop limits: "
                    + ", ".join(map(str, activity.hop_limits))
                )
            if activity.time_exceeded_responses:
                print(
                    "  Matched ICMP Time Exceeded responses: "
                    f"{activity.time_exceeded_responses}"
                )
            print("  Classification: Informational; not counted as a UDP scan.")

    if service_fanout_findings:
        if not traceroute_findings:
            print("\n--- INFORMATIONAL ACTIVITY ---")
        for activity in service_fanout_findings:
            print(activity.service)
            print(f"  Source IP:       {activity.source_ip}")
            print(f"  Destination port: {activity.destination_port}")
            print(f"  Unique hosts:    {len(activity.destination_ips)}")
            print(f"  UDP packets:     {activity.udp_packet_count}")
            print(
                f"  Matched hosts:   {activity.matched_host_count}/"
                f"{len(activity.destination_ips)} "
                f"({activity.response_match_ratio:.0%})"
            )
            print(f"  First seen:      {activity.first_seen}")
            print(f"  Last seen:       {activity.last_seen}")
            print(f"  Evidence:        {activity.evidence}")
            print("  Classification: Informational; not counted as a UDP scan.")

    print("\n--- SECURITY FINDINGS ---")

    if (
        not vertical_findings
        and not horizontal_findings
        and not udp_findings
        and not horizontal_udp_findings
        and not dns_findings
    ):
        print("No supported suspicious traffic patterns detected.")

    finding_number = 1

    for finding in vertical_findings:
        print(f"\nFinding #{finding_number}: Potential TCP SYN port scan")
        print(f"  Source IP:       {finding.source_ip}")
        print(f"  Destination IP:  {finding.destination_ip}")
        print(f"  Unique ports:    {len(finding.destination_ports)}")
        print(f"  SYN packets:     {finding.syn_packet_count}")
        print(f"  Duration:        {finding.duration_seconds:.3f} seconds")
        print(f"  First seen:      {finding.first_seen}")
        print(f"  Last seen:       {finding.last_seen}")
        print(
            "  Destination ports: "
            + ", ".join(map(str, finding.destination_ports))
        )
        finding_number += 1

    for finding in horizontal_findings:
        if finding.classification == "connection_fanout":
            finding_title = (
                "Horizontal TCP connection fan-out "
                "(not classified as a SYN scan)"
            )
        else:
            finding_title = "Potential horizontal TCP SYN port scan"

        print(f"\nFinding #{finding_number}: {finding_title}")
        print(f"  Source IP:       {finding.source_ip}")
        print(f"  Destination port: {finding.destination_port}")
        print(f"  Unique hosts:    {len(finding.destination_ips)}")
        print(f"  SYN packets:     {finding.syn_packet_count}")
        print(f"  Hosts with SYN-ACK replies:       {finding.syn_ack_host_count}")
        print(f"  Hosts with completed handshakes:  {finding.handshake_host_count}")
        print(f"  Hosts with TCP payload:           {finding.payload_host_count}")
        print(f"  TCP payload packets:              {finding.payload_packet_count}")
        print(f"  Duration:        {finding.duration_seconds:.3f} seconds")
        print(f"  First seen:      {finding.first_seen}")
        print(f"  Last seen:       {finding.last_seen}")
        print(
            "  Destination IPs: "
            + ", ".join(finding.destination_ips)
        )
        finding_number += 1

    for finding in udp_findings:
        print(f"\nFinding #{finding_number}: Potential UDP port scan")
        print(f"  Source IP:       {finding.source_ip}")
        print(f"  Destination IP:  {finding.destination_ip}")
        print(f"  Unique ports:    {len(finding.destination_ports)}")
        print(f"  UDP packets:     {finding.udp_packet_count}")
        print(f"  Duration:        {finding.duration_seconds:.3f} seconds")
        print(f"  First seen:      {finding.first_seen}")
        print(f"  Last seen:       {finding.last_seen}")
        print(
            "  Destination ports: "
            + ", ".join(map(str, finding.destination_ports))
        )
        _print_icmp_response_evidence(finding.icmp_responses)
        finding_number += 1

    for finding in horizontal_udp_findings:
        print(
            f"\nFinding #{finding_number}: "
            "Potential horizontal UDP port scan"
        )
        print(f"  Source IP:       {finding.source_ip}")
        print(f"  Destination port: {finding.destination_port}")
        print(f"  Unique hosts:    {len(finding.destination_ips)}")
        print(f"  UDP packets:     {finding.udp_packet_count}")
        print(f"  Duration:        {finding.duration_seconds:.3f} seconds")
        print(f"  First seen:      {finding.first_seen}")
        print(f"  Last seen:       {finding.last_seen}")
        print(
            "  Destination IPs: "
            + ", ".join(finding.destination_ips)
        )
        _print_icmp_response_evidence(finding.icmp_responses)
        finding_number += 1

    for finding in dns_findings:
        print(
            f"\nFinding #{finding_number}: "
            "Potential DNS tunnelling-like activity"
        )
        print(f"  Source IP:             {finding.source_ip}")
        print(f"  Registrable domain:    {finding.registrable_domain}")
        print(f"  Unique long labels:    {finding.unique_label_count}")
        print(f"  DNS queries:           {finding.query_count}")
        print(f"  Duration:              {finding.duration_seconds:.3f} seconds")
        if finding.queries_per_second is None:
            print("  Query rate:             unavailable (zero observed duration)")
        else:
            print(f"  Query rate:             {finding.queries_per_second:.3f} queries/second")
        if finding.median_inter_query_interval_ms is not None:
            print(f"  Median query interval:  {finding.median_inter_query_interval_ms:.3f} ms")
        if finding.inter_query_interval_cv is not None:
            print(f"  Interval variability:  {finding.inter_query_interval_cv:.3f} (coefficient of variation)")
        print(f"  Average label entropy: {finding.average_label_entropy:.3f} bits/character")
        print(f"  Label length min/avg/max: {finding.minimum_label_length} / {finding.average_label_length:.1f} / {finding.max_label_length}")
        print(f"  Query type diversity:  {len(finding.query_types)} unique type(s)")
        print(f"  DNS responses matched: {finding.matched_response_count}/{finding.query_count}")
        print(f"  Response-match ratio:  {finding.response_match_ratio:.3f}")
        if finding.response_code_counts:
            print(f"  DNS response codes:    {_format_dns_response_codes(finding.response_code_counts)}")
            print(f"  Average answer records: {finding.average_response_answer_count:.3f}")
            print(f"  Median response latency: {finding.median_response_latency_ms:.3f} ms")
        else:
            print("  DNS response metadata: no matching responses captured")
        print("  Response caveat: unmatched queries can result from capture loss or asymmetric visibility.")
        print(f"  Resolver IPs:          {', '.join(finding.resolver_ips)}")
        print(f"  Query types:           {_format_dns_query_types(finding.query_types)}")
        print(f"  First seen:            {finding.first_seen}")
        print(f"  Last seen:             {finding.last_seen}")
        print("  Sample queries:")
        for query_name in finding.sample_queries:
            print(f"    {query_name}")
        finding_number += 1

    if (
        vertical_findings
        or horizontal_findings
        or udp_findings
        or horizontal_udp_findings
        or dns_findings
    ):
        print(
            "\nNote: These findings are heuristic indicators of potentially "
            "suspicious behavior, not confirmation of malicious activity."
        )

    if report_path:
        print(f"\nJSON report saved: {report_path}")

    print("\n===================================")


if __name__ == "__main__":
    main()
