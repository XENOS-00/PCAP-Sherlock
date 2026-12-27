"""Tests for JSON report generation."""
from dataclasses import replace

import json

import pytest

from pcap_sherlock import __version__

from pcap_sherlock.analyzer import (
    ConversationStats,
    TrafficStatistics,
)
from pcap_sherlock.reporting.json_report import (
    ReportWriteError,
    build_json_report,
    write_json_report,
)


@pytest.fixture
def sample_stats():
    return TrafficStatistics(
        capture_path="/private/captures/sample.pcap",
        packet_count=1,
        protocol_counts={
            "Ethernet": 1,
            "IPv4": 1,
            "UDP": 1,
            "DNS": 1,
        },
        source_ips={"192.0.2.10": 1},
        destination_ips={"198.51.100.53": 1},
        source_ports={53000: 1},
        destination_ports={53: 1},
        conversations=(
            ConversationStats(
                protocol="UDP",
                endpoint_a="192.0.2.10:53000",
                endpoint_b="198.51.100.53:53",
                packet_count=1,
            ),
        ),
    )


def test_build_json_report_structure(sample_stats):
    report = build_json_report(sample_stats)

    assert report["tool"]["name"] == "PCAP-Sherlock"
    assert report["tool"]["version"] == __version__
    assert report["report_schema_version"] == "1.6"
    assert report["informational_activity"]["count"] == 0
    assert report["capture"]["filename"] == "sample.pcap"
    assert report["capture"]["packet_count"] == 1


def test_json_report_contains_statistics(sample_stats):
    report = build_json_report(sample_stats)
    statistics = report["statistics"]

    assert statistics["protocol_counts"]["DNS"] == 1
    assert statistics["source_ips"]["192.0.2.10"] == 1
    assert statistics["destination_ips"]["198.51.100.53"] == 1
    assert statistics["source_ports"][53000] == 1
    assert statistics["destination_ports"][53] == 1


def test_json_report_serializes_conversations(sample_stats):
    report = build_json_report(sample_stats)

    conversation = report["statistics"]["conversations"][0]

    assert conversation["protocol"] == "UDP"
    assert conversation["packet_count"] == 1
    assert conversation["endpoint_a"] == "192.0.2.10:53000"


def test_json_report_does_not_expose_full_capture_path(sample_stats):
    report = build_json_report(sample_stats)

    serialized = json.dumps(report)

    assert "/private/captures/" not in serialized
    assert "sample.pcap" in serialized


def test_write_json_report(sample_stats, tmp_path):
    output = tmp_path / "reports" / "analysis.json"

    result = write_json_report(sample_stats, output)

    assert result.exists()

    report = json.loads(result.read_text(encoding="utf-8"))

    assert report["capture"]["packet_count"] == 1
    assert report["tool"]["name"] == "PCAP-Sherlock"


def test_write_json_report_handles_invalid_directory(
    sample_stats, tmp_path
):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("test", encoding="utf-8")

    output = blocker / "report.json"

    with pytest.raises(ReportWriteError):
        write_json_report(sample_stats, output)


def test_json_report_includes_port_scan_findings(sample_stats, tmp_path):
    from pcap_sherlock.detectors.port_scan import PortScanFinding

    finding = PortScanFinding(
        source_ip="192.0.2.10",
        destination_ip="192.0.2.50",
        destination_ports=(20, 21, 22, 23, 24, 25, 26, 27, 28, 29),
        syn_packet_count=10,
        first_seen="2023-11-14T22:13:20+00:00",
        last_seen="2023-11-14T22:13:20.9+00:00",
        duration_seconds=0.9,
    )

    output = tmp_path / "port-scan-report.json"

    write_json_report(
        sample_stats,
        output,
        port_scan_findings=(finding,),
    )

    import json

    report = json.loads(output.read_text(encoding="utf-8"))

    assert report["findings"]["count"] == 1

    item = report["findings"]["items"][0]

    assert item["type"] == "tcp_syn_port_scan"
    assert item["source_ip"] == "192.0.2.10"
    assert item["destination_ip"] == "192.0.2.50"
    assert item["destination_ports"] == list(range(20, 30))
    assert item["syn_packet_count"] == 10


def test_json_report_includes_horizontal_port_scan_findings(sample_stats):
    from pcap_sherlock.detectors.port_scan import (
        HorizontalPortScanFinding,
    )

    finding = HorizontalPortScanFinding(
        source_ip="192.0.2.10",
        destination_port=22,
        destination_ips=tuple(
            f"192.0.2.{20 + index}"
            for index in range(10)
        ),
        syn_packet_count=10,
        first_seen="2023-11-14T22:13:20+00:00",
        last_seen="2023-11-14T22:13:20.9+00:00",
        duration_seconds=0.9,
    )

    report = build_json_report(
        sample_stats,
        horizontal_port_scan_findings=(finding,),
    )

    assert report["findings"]["count"] == 1

    item = report["findings"]["items"][0]

    assert item["type"] == "tcp_syn_horizontal_port_scan"
    assert item["source_ip"] == "192.0.2.10"
    assert item["destination_port"] == 22
    assert len(item["destination_ips"]) == 10
    assert item["syn_packet_count"] == 10

def test_json_report_includes_udp_port_scan_findings(sample_stats, tmp_path):
    from pcap_sherlock.detectors.udp_scan import UDPPortScanFinding

    finding = UDPPortScanFinding(
        source_ip="192.0.2.10",
        destination_ip="192.0.2.50",
        destination_ports=tuple(range(20, 30)),
        udp_packet_count=10,
        first_seen="2023-11-14T22:13:20+00:00",
        last_seen="2023-11-14T22:13:20.9+00:00",
        duration_seconds=0.9,
    )

    output = tmp_path / "udp-scan-report.json"

    write_json_report(
        sample_stats,
        output,
        udp_port_scan_findings=(finding,),
    )

    report = json.loads(output.read_text(encoding="utf-8"))

    assert report["findings"]["count"] == 1

    item = report["findings"]["items"][0]

    assert item["type"] == "udp_port_scan"
    assert item["source_ip"] == "192.0.2.10"
    assert item["destination_ip"] == "192.0.2.50"
    assert item["destination_ports"] == list(range(20, 30))
    assert item["udp_packet_count"] == 10
    assert item["duration_seconds"] == 0.9



def test_json_report_includes_udp_traceroute_as_informational_activity(
    sample_stats,
):
    from pcap_sherlock.detectors.udp_scan import UDPTracerouteFinding

    finding = UDPTracerouteFinding(
        source_ip="192.0.2.10",
        destination_ip="192.0.2.50",
        destination_ports=tuple(range(33434, 33444)),
        udp_packet_count=10,
        first_seen="2023-11-14T22:13:20+00:00",
        last_seen="2023-11-14T22:13:20.9+00:00",
        duration_seconds=0.9,
        hop_limits=tuple(range(1, 11)),
        time_exceeded_responses=0,
    )

    report = build_json_report(
        sample_stats,
        udp_traceroute_findings=(finding,),
    )

    assert report["findings"]["count"] == 0
    assert report["informational_activity"]["count"] == 1
    item = report["informational_activity"]["items"][0]
    assert item["type"] == "udp_traceroute_activity"
    assert item["destination_ports"] == tuple(range(33434, 33444))
    assert item["hop_limits"] == tuple(range(1, 11))


def test_write_json_report_does_not_overwrite_capture(
    sample_stats, tmp_path
):
    capture_path = tmp_path / "original.pcap"
    original_content = b"original PCAP capture data"

    capture_path.write_bytes(original_content)

    stats = replace(
        sample_stats,
        capture_path=str(capture_path),
    )

    with pytest.raises(
        ReportWriteError,
        match="must not overwrite",
    ):
        write_json_report(stats, capture_path)

    assert capture_path.read_bytes() == original_content

def test_write_json_report_does_not_overwrite_capture_through_symlink(
    sample_stats, tmp_path
):
    capture_path = tmp_path / "original.pcap"
    original_content = b"original PCAP capture data"
    capture_path.write_bytes(original_content)

    report_link = tmp_path / "report.json"
    report_link.symlink_to(capture_path)

    stats = replace(sample_stats, capture_path=str(capture_path))

    with pytest.raises(ReportWriteError, match="must not overwrite"):
        write_json_report(stats, report_link)

    assert capture_path.read_bytes() == original_content


def test_write_json_report_does_not_overwrite_capture_through_hardlink(
    sample_stats, tmp_path
):
    capture_path = tmp_path / "original.pcap"
    original_content = b"original PCAP capture data"
    capture_path.write_bytes(original_content)

    report_link = tmp_path / "report.json"
    report_link.hardlink_to(capture_path)

    stats = replace(sample_stats, capture_path=str(capture_path))

    with pytest.raises(ReportWriteError, match="must not overwrite"):
        write_json_report(stats, report_link)

    assert capture_path.read_bytes() == original_content


def test_json_report_includes_udp_service_fanout_as_informational(
    sample_stats,
):
    from pcap_sherlock.detectors.udp_scan import UDPServiceFanoutActivity

    activity = UDPServiceFanoutActivity(
        service="NTP client synchronization",
        source_ip="192.0.2.10",
        destination_port=123,
        destination_ips=tuple(
            f"198.51.100.{10 + index}"
            for index in range(10)
        ),
        udp_packet_count=10,
        matched_host_count=10,
        response_match_ratio=1.0,
        first_seen="2023-11-14T22:13:20+00:00",
        last_seen="2023-11-14T22:13:20.9+00:00",
        duration_seconds=0.9,
        evidence="Matched NTP client/server exchanges.",
    )

    report = build_json_report(
        sample_stats,
        udp_service_fanout_findings=(activity,),
    )

    assert report["findings"]["count"] == 0
    assert report["informational_activity"]["count"] == 1
    item = report["informational_activity"]["items"][0]
    assert item["type"] == "udp_service_fanout_activity"
    assert item["service"] == "NTP client synchronization"
    assert item["matched_host_count"] == 10
    assert item["response_match_ratio"] == 1.0
