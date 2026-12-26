"""Generate JSON reports from network traffic analysis."""

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from pcap_sherlock import __version__
from pcap_sherlock.analyzer import TrafficStatistics
from pcap_sherlock.detectors.port_scan import (
    HorizontalPortScanFinding,
    PortScanFinding,
)
from pcap_sherlock.detectors.udp_scan import (
    HorizontalUDPPortScanFinding,
    UDPPortScanFinding,
    UDPServiceFanoutActivity,
    UDPTracerouteFinding,
)
from pcap_sherlock.detectors.dns_tunneling import DNSTunnelingFinding


class ReportWriteError(Exception):
    """Raised when a JSON report cannot be written."""


def build_json_report(
    stats: TrafficStatistics,
    port_scan_findings: tuple[PortScanFinding, ...] = (),
    horizontal_port_scan_findings: tuple[
        HorizontalPortScanFinding, ...
    ] = (),
    udp_port_scan_findings: tuple[UDPPortScanFinding, ...] = (),
    horizontal_udp_port_scan_findings: tuple[
        HorizontalUDPPortScanFinding, ...
    ] = (),
    dns_tunneling_findings: tuple[DNSTunnelingFinding, ...] = (),
    udp_traceroute_findings: tuple[UDPTracerouteFinding, ...] = (),
    udp_service_fanout_findings: tuple[UDPServiceFanoutActivity, ...] = (),
) -> dict[str, Any]:
    """Build a structured JSON report."""

    findings = [
        {
            "type": "tcp_syn_port_scan",
            **asdict(finding),
        }
        for finding in port_scan_findings
    ]

    findings.extend(
        {
            "type": "tcp_syn_horizontal_port_scan",
            **asdict(finding),
        }
        for finding in horizontal_port_scan_findings
    )

    findings.extend(
        {
            "type": "udp_port_scan",
            **asdict(finding),
        }
        for finding in udp_port_scan_findings
    )

    findings.extend(
        {
            "type": "udp_horizontal_port_scan",
            **asdict(finding),
        }
        for finding in horizontal_udp_port_scan_findings
    )

    findings.extend(
        {
            "type": "dns_tunneling_heuristic",
            **asdict(finding),
        }
        for finding in dns_tunneling_findings
    )

    informational_activity = [
        {
            "type": "udp_traceroute_activity",
            **asdict(finding),
        }
        for finding in udp_traceroute_findings
    ]

    informational_activity.extend(
        {
            "type": "udp_service_fanout_activity",
            **asdict(finding),
        }
        for finding in udp_service_fanout_findings
    )

    return {
        "tool": {
            "name": "PCAP-Sherlock",
            "version": __version__,
        },
        "report_schema_version": "1.6",
        "capture": {
            "filename": Path(stats.capture_path).name,
            "packet_count": stats.packet_count,
        },
        "statistics": {
            "protocol_counts": stats.protocol_counts,
            "source_ips": stats.source_ips,
            "destination_ips": stats.destination_ips,
            "source_ports": stats.source_ports,
            "destination_ports": stats.destination_ports,
            "conversations": [
                asdict(conversation)
                for conversation in stats.conversations
            ],
        },
        "findings": {
            "count": len(findings),
            "items": findings,
        },
        "informational_activity": {
            "count": len(informational_activity),
            "items": informational_activity,
        },
    }


def write_json_report(
    stats: TrafficStatistics,
    output_path: str | Path,
    port_scan_findings: tuple[PortScanFinding, ...] = (),
    horizontal_port_scan_findings: tuple[
        HorizontalPortScanFinding, ...
    ] = (),
    udp_port_scan_findings: tuple[UDPPortScanFinding, ...] = (),
    horizontal_udp_port_scan_findings: tuple[
        HorizontalUDPPortScanFinding, ...
    ] = (),
    dns_tunneling_findings: tuple[DNSTunnelingFinding, ...] = (),
    udp_traceroute_findings: tuple[UDPTracerouteFinding, ...] = (),
    udp_service_fanout_findings: tuple[UDPServiceFanoutActivity, ...] = (),
) -> Path:
    """Write the analysis results to a JSON file."""

    path = Path(output_path).expanduser()
    capture_path = Path(stats.capture_path).expanduser()

    try:
        # Prevent overwriting the original capture file.
        if path.resolve() == capture_path.resolve():
            raise ReportWriteError(
                f"JSON report path '{path}' must not overwrite "
                "the input capture"
            )

        # Also detect different paths referring to the same file
        # through hard links.
        if (
            path.exists()
            and capture_path.exists()
            and path.samefile(capture_path)
        ):
            raise ReportWriteError(
                f"JSON report path '{path}' must not overwrite "
                "the input capture"
            )

        path.parent.mkdir(parents=True, exist_ok=True)

        report = build_json_report(
            stats,
            port_scan_findings,
            horizontal_port_scan_findings,
            udp_port_scan_findings,
            horizontal_udp_port_scan_findings,
            dns_tunneling_findings,
            udp_traceroute_findings,
            udp_service_fanout_findings,
        )

        path.write_text(
            json.dumps(report, indent=4),
            encoding="utf-8",
        )

    except (OSError, TypeError, ValueError) as exc:
        raise ReportWriteError(
            f"Unable to write JSON report '{path}': {exc}"
        ) from exc

    return path.resolve()