"""Command-line interface for PCAP-Sherlock."""

import argparse
from collections import Counter

from pcap_sherlock import __version__
from pcap_sherlock.analyzer import analyze_capture
from pcap_sherlock.capture import CaptureReadError, load_capture
from pcap_sherlock.detectors.dns_tunneling import (
    detect_dns_tunneling,
    get_registrable_domain,
)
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


_DISPLAY_SECTIONS = (
    "summary",
    "protocols",
    "hosts",
    "ports",
    "conversations",
    "tcp",
    "udp",
    "dns",
    "findings",
)
_ALL_SECTIONS = set(_DISPLAY_SECTIONS)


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


def _print_limited_rows(
    title: str,
    label_heading: str,
    rows,
    limit: int,
    label_width: int = 40,
    count_heading: str = "Packets",
) -> None:
    """Print a count table, limiting long tables unless limit is zero."""

    print(f"\n--- {title} ---")
    print(f"  {label_heading:<{label_width}} {count_heading:>8}")

    visible_rows = rows if limit == 0 else rows[:limit]
    for label, count in visible_rows:
        print(f"  {str(label):<{label_width}} {count:>8}")

    omitted = len(rows) - len(visible_rows)
    if omitted:
        print(f"  ... {omitted} more not shown; use --max-rows NUMBER to display more (0 = all).")


def _print_conversations(title, conversations, limit, protocol=None) -> None:
    """Print the most active conversations, optionally filtered by protocol."""

    rows = [
        item for item in conversations
        if protocol is None or item.protocol.upper() == protocol
    ]
    print(f"\n--- {title} ---")

    if not rows:
        print("No conversations found.")
        return

    visible_rows = rows if limit == 0 else rows[:limit]
    for conversation in visible_rows:
        print(
            f"{conversation.protocol:<5} "
            f"{conversation.endpoint_a} <-> "
            f"{conversation.endpoint_b} "
            f"({conversation.packet_count} packets)"
        )

    omitted = len(rows) - len(visible_rows)
    if omitted:
        print(f"... {omitted} more not shown; use --max-rows NUMBER to display more (0 = all).")


def _dns_domain_counts(queries) -> Counter:
    """Count DNS questions by PSL registrable domain or local suffix."""

    domain_counts = Counter()
    for query in queries:
        query_name = query.query_name
        domain = get_registrable_domain(query_name)
        if domain is None:
            labels = query_name.rstrip(".").lower().split(".")
            domain = ".".join(labels[-2:]) if len(labels) >= 2 else query_name
        domain_counts[domain] += 1

    return domain_counts


def _print_dns_findings(findings, finding_number: int) -> int:
    """Print DNS tunnelling-like findings and return the next finding number."""

    for finding in findings:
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

    return finding_number


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="pcap-sherlock",
        description="Analyze a PCAP or PCAPNG capture for useful network activity and suspicious behavior.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  pcap-sherlock traffic.pcap
      Show the capture summary, protocol counts, and security findings.

  pcap-sherlock traffic.pcap -d
      Show DNS activity grouped by domain.

  pcap-sherlock traffic.pcap -d --dns-names
      Also list the individual DNS question names.

  pcap-sherlock traffic.pcap -t -u
      Show TCP and UDP activity.

  pcap-sherlock traffic.pcap --hosts --ports
      Show source/destination IP and port statistics.

  pcap-sherlock traffic.pcap -a
      Show every available analysis section.

When no display option is selected, the summary, protocol counts, and
security findings are shown. Selecting one or more display options shows
only the sections you selected.
""",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the installed version and exit.",
    )

    parser.add_argument(
        "capture",
        nargs="?",
        help="PCAP or PCAPNG file to analyze.",
    )

    parser.add_argument(
        "-o",
        "--json-report",
        metavar="PATH",
        help="Save the complete analysis to a JSON file.",
    )

    display_group = parser.add_argument_group(
        "Display options",
        "Choose which analysis results appear in the terminal. "
        "You can combine options, for example: -d -t.",
    )
    display_group.add_argument(
        "-s",
        "--summary",
        action="store_true",
        help="Show the capture filename and total packet count.",
    )
    display_group.add_argument(
        "-p",
        "--protocols",
        action="store_true",
        help="Show packet counts for each protocol.",
    )
    display_group.add_argument(
        "--hosts",
        action="store_true",
        help="Show source and destination IP address counts.",
    )
    display_group.add_argument(
        "--ports",
        action="store_true",
        help="Show source and destination port counts.",
    )
    display_group.add_argument(
        "-c",
        "--conversations",
        action="store_true",
        help="Show network conversations between hosts.",
    )
    display_group.add_argument(
        "-t",
        "--tcp",
        action="store_true",
        help="Show TCP conversations and TCP scan findings.",
    )
    display_group.add_argument(
        "-u",
        "--udp",
        action="store_true",
        help="Show UDP conversations, UDP activity, and UDP scan findings.",
    )
    display_group.add_argument(
        "-d",
        "--dns",
        action="store_true",
        help="Show DNS activity grouped by domain and DNS findings.",
    )
    display_group.add_argument(
        "-f",
        "--findings",
        action="store_true",
        help="Show all detected security findings.",
    )
    display_group.add_argument(
        "-a",
        "--all",
        dest="all_sections",
        action="store_true",
        help="Show every available analysis section.",
    )

    display_group.add_argument(
        "--dns-names",
        action="store_true",
        help="Also list individual DNS question names alongside domain counts.",
    )

    output_group = parser.add_argument_group("Output size")
    output_group.add_argument(
        "--max-rows",
        type=int,
        default=10,
        metavar="NUMBER",
        help=(
            "Maximum number of entries shown in tables and conversation lists (default: 10). "
            "Use 0 to show every entry."
        ),
    )

    args = parser.parse_args()

    if not args.capture:
        parser.print_help()
        return

    if args.max_rows < 0:
        parser.error("--max-rows must be 0 or greater")

    sections = set()
    if args.summary:
        sections.add("summary")
    if args.protocols:
        sections.add("protocols")
    if args.hosts:
        sections.add("hosts")
    if args.ports:
        sections.add("ports")
    if args.conversations:
        sections.add("conversations")
    if args.tcp:
        sections.add("tcp")
    if args.udp:
        sections.add("udp")
    if args.dns:
        sections.add("dns")
    if args.dns_names:
        sections.add("dns")
    if args.findings:
        sections.add("findings")

    if args.all_sections:
        sections = _ALL_SECTIONS
    elif not sections:
        sections = {"summary", "protocols", "findings"}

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

    if "summary" in sections:
        print(f"Capture: {stats.capture_path}")
        print(f"Total packets: {stats.packet_count}")

    if "protocols" in sections:
        print("\n--- PROTOCOL STATISTICS ---")
        print(f"{'Protocol':<15} {'Packets':>8}")
        for protocol, count in stats.protocol_counts.items():
            print(f"{protocol:<15} {count:>8}")

    if "hosts" in sections:
        _print_limited_rows(
            "SOURCE IP ADDRESSES",
            "Source IP",
            list(stats.source_ips.items()),
            args.max_rows,
            label_width=39,
        )
        _print_limited_rows(
            "DESTINATION IP ADDRESSES",
            "Destination IP",
            list(stats.destination_ips.items()),
            args.max_rows,
            label_width=39,
        )

    if "ports" in sections:
        _print_limited_rows(
            "SOURCE PORTS",
            "Port",
            list(stats.source_ports.items()),
            args.max_rows,
            label_width=12,
        )
        _print_limited_rows(
            "DESTINATION PORTS",
            "Port",
            list(stats.destination_ports.items()),
            args.max_rows,
            label_width=12,
        )

    if "conversations" in sections:
        _print_conversations(
            "NETWORK CONVERSATIONS",
            stats.conversations,
            args.max_rows,
        )
    else:
        if "tcp" in sections:
            _print_conversations(
                "TCP CONVERSATIONS",
                stats.conversations,
                args.max_rows,
                protocol="TCP",
            )
        if "udp" in sections:
            _print_conversations(
                "UDP CONVERSATIONS",
                stats.conversations,
                args.max_rows,
                protocol="UDP",
            )

    if "udp" in sections:
        if traceroute_findings or service_fanout_findings:
            print("\n--- UDP INFORMATIONAL ACTIVITY ---")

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

    if "dns" in sections:
        dns_question_counts = Counter(
            query.query_name for query in capture.dns_queries
        )
        domain_counts = _dns_domain_counts(capture.dns_queries)

        ordered_domains = sorted(
            domain_counts.items(),
            key=lambda item: (-item[1], item[0]),
        )
        print("\n--- DNS ACTIVITY ---")
        print(f"DNS questions:  {len(capture.dns_queries)}")
        print(f"DNS responses:  {len(capture.dns_responses)}")
        print(f"Unique names:   {len(dns_question_counts)}")
        print(f"Unique domains: {len(domain_counts)}")
        if ordered_domains:
            _print_limited_rows(
                "MOST QUERIED DOMAINS",
                "Domain",
                ordered_domains,
                args.max_rows,
                label_width=52,
                count_heading="Queries",
            )
        else:
            print("No DNS questions found.")

        if args.dns_names or args.all_sections:
            ordered_dns_questions = sorted(
                dns_question_counts.items(),
                key=lambda item: (-item[1], item[0]),
            )
            if ordered_dns_questions:
                _print_limited_rows(
                    "INDIVIDUAL DNS QUESTION NAMES",
                    "Query name",
                    ordered_dns_questions,
                    args.max_rows,
                    label_width=72,
                    count_heading="Queries",
                )

    show_all_findings = "findings" in sections
    show_tcp_findings = show_all_findings or "tcp" in sections
    show_udp_findings = show_all_findings or "udp" in sections
    show_dns_findings = show_all_findings or "dns" in sections

    selected_tcp_findings = (
        vertical_findings + horizontal_findings
        if show_tcp_findings else []
    )
    selected_udp_findings = (
        udp_findings + horizontal_udp_findings
        if show_udp_findings else []
    )
    selected_dns_findings = dns_findings if show_dns_findings else []
    selected_finding_count = (
        len(selected_tcp_findings)
        + len(selected_udp_findings)
        + len(selected_dns_findings)
    )

    if show_all_findings or "tcp" in sections or "udp" in sections or "dns" in sections:
        print("\n--- SECURITY FINDINGS ---")

        if selected_finding_count == 0:
            print("No supported suspicious traffic patterns detected.")
        else:
            finding_number = 1

            for finding in selected_tcp_findings:
                if finding in vertical_findings:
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
                else:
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

            for finding in selected_udp_findings:
                if finding in udp_findings:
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
                else:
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

            finding_number = _print_dns_findings(
                selected_dns_findings,
                finding_number,
            )

            print(
                "\nNote: These findings are heuristic indicators of potentially "
                "suspicious behavior, not confirmation of malicious activity."
            )

    if report_path:
        print(f"\nJSON report saved: {report_path}")

    print("\n===================================")


if __name__ == "__main__":
    main()
