"""Command-line interface for PCAP-Sherlock."""

import argparse

from pcap_sherlock import __version__
from pcap_sherlock.capture import CaptureReadError, load_capture
from pcap_sherlock.analyzer import analyze_capture
from pcap_sherlock.detectors.port_scan import detect_tcp_port_scans
from pcap_sherlock.reporting.json_report import (
    ReportWriteError,
    write_json_report,
)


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
        port_scan_findings = detect_tcp_port_scans(capture)

        report_path = None

        if args.json_report:
            report_path = write_json_report(
                stats,
                args.json_report,
                port_scan_findings=port_scan_findings,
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
    for protocol, count in stats.protocol_counts.items():
        print(f"{protocol:<15} {count}")

    print("\n--- SOURCE IP ADDRESSES ---")
    for address, count in stats.source_ips.items():
        print(f"{address:<25} {count}")

    print("\n--- DESTINATION IP ADDRESSES ---")
    for address, count in stats.destination_ips.items():
        print(f"{address:<25} {count}")

    print("\n--- PORT STATISTICS ---")
    print("Source ports:")
    for port, count in stats.source_ports.items():
        print(f"  {port:<10} {count}")

    print("Destination ports:")
    for port, count in stats.destination_ports.items():
        print(f"  {port:<10} {count}")

    print("\n--- NETWORK CONVERSATIONS ---")
    for conversation in stats.conversations:
        print(
            f"{conversation.protocol:<5} "
            f"{conversation.endpoint_a} <-> "
            f"{conversation.endpoint_b} "
            f"({conversation.packet_count} packets)"
        )

    print("\n--- SECURITY FINDINGS ---")

    if not port_scan_findings:
        print("No suspicious TCP SYN port-scan patterns detected.")
    else:
        for index, finding in enumerate(port_scan_findings, start=1):
            print(f"\nFinding #{index}: Potential TCP SYN port scan")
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

        print(
            "\nNote: These findings indicate potentially suspicious "
            "scanning behavior, not confirmed malicious activity."
        )

    if report_path:
        print(f"\nJSON report saved: {report_path}")

    print("\n===================================")


if __name__ == "__main__":
    main()
