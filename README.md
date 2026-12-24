# PCAP-Sherlock

**PCAP-Sherlock** is a Python-based network traffic analysis tool designed to inspect packet capture files, summarize network activity, and identify potentially suspicious network behavior.

It provides a command-line interface for analyzing captured network traffic, detecting basic network reconnaissance activity, and generating structured JSON reports.

**Project status:** Early Development — v0.1.0

## Features

### Network Traffic Analysis

- Read and parse PCAP files.
- Calculate total packet counts.
- Identify decoded protocol layers.
- Analyze source and destination IP addresses.
- Analyze TCP and UDP source and destination ports.
- Group network conversations by endpoints and transport protocol.
- Support IPv4 and IPv6 address analysis.

### Security Detection

**TCP SYN Port-Scan Detection**

Identify potential vertical TCP SYN port scans based on:

- Source IP address.
- Destination IP address.
- Number of unique destination ports.
- Initial TCP SYN packets (SYN set, ACK unset).
- Detection time window.

Default detection configuration:

| Parameter | Default |
|---|---:|
| Minimum unique destination ports | 10 |
| Detection time window | 10 seconds |

Detection results include the source IP, destination IP, destination ports, packet count, first-seen timestamp, last-seen timestamp, and scan duration.

### Reporting

- Human-readable terminal output.
- Structured JSON reports.
- Protocol and network statistics.
- Security findings with supporting evidence.
- Capture filename and packet count.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| PyPCAPKit | Packet capture parsing |
| argparse | Command-line interface |
| pytest | Automated testing |
| JSON | Structured reporting |

## Requirements

- Python 3.10 or later.
- pip.
- Git.

## Installation

Clone the repository:

```bash
git clone https://github.com/XENOS-00/PCAP-Sherlock.git
cd PCAP-Sherlock
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Linux:

```bash
source .venv/bin/activate
```

Install PCAP-Sherlock and its development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Verify the installation:

```bash
pcap-sherlock --version
```

Expected output:

```text
pcap-sherlock 0.1.0
```

## Usage

### Display Help

```bash
pcap-sherlock --help
```

### Analyze a PCAP File

```bash
pcap-sherlock samples/smoke-test.pcap
```

The tool displays:

- Total packet count.
- Protocol statistics.
- Source and destination IP addresses.
- Source and destination ports.
- Network conversations.
- Security findings.

### Generate a JSON Report

Using the short option:

```bash
pcap-sherlock samples/smoke-test.pcap -o reports/analysis.json
```

Using the long option:

```bash
pcap-sherlock samples/smoke-test.pcap --json-report reports/analysis.json
```

Both options generate a JSON report containing the traffic statistics and security findings.

## Example: TCP SYN Port-Scan Detection

PCAP-Sherlock includes a synthetic packet capture demonstrating TCP SYN port-scan detection.

Analyze the sample:

```bash
pcap-sherlock samples/port-scan-test.pcap -o reports/port-scan-report.json
```

Example detection output:

```text
--- SECURITY FINDINGS ---

Finding #1: Potential TCP SYN port scan
  Source IP:       192.0.2.10
  Destination IP:  192.0.2.50
  Unique ports:    10
  SYN packets:     10
  Duration:        0.900 seconds
  First seen:      2023-11-14T22:13:20+00:00
  Last seen:       2023-11-14T22:13:20.900000+00:00
  Destination ports: 20, 21, 22, 23, 24, 25, 26, 27, 28, 29
```

The included capture is synthetic and is intended for testing and demonstration.

## JSON Reporting

Generated reports contain the following information:

**Tool information**
- Tool name.
- Tool version.
- Report schema version.

**Capture information**
- Capture filename.
- Total packet count.

**Traffic statistics**
- Protocol counts.
- Source IP addresses.
- Destination IP addresses.
- Source ports.
- Destination ports.
- Network conversations.

**Security findings**
- Finding type.
- Source and destination IP addresses.
- Unique destination ports.
- SYN packet count.
- First-seen and last-seen timestamps.
- Detection duration.

The report avoids exposing the full local filesystem path of the analyzed capture.

## Running Tests

Install the development dependencies:

```bash
python -m pip install -e ".[dev]"
```

Run the complete automated test suite:

```bash
pytest -v
```

The current development test suite contains 35 passing tests covering:

- Capture file reading.
- Traffic statistics.
- IP address and port analysis.
- Network conversation grouping.
- CLI behavior.
- JSON report generation.
- TCP SYN port-scan detection.
- Detection thresholds and time windows.
- Error handling.

## Project Structure

```text
PCAP-Sherlock/
│
├── src/
│   └── pcap_sherlock/
│       ├── __init__.py
│       ├── cli.py
│       ├── capture.py
│       ├── analyzer.py
│       │
│       ├── detectors/
│       │   ├── __init__.py
│       │   └── port_scan.py
│       │
│       └── reporting/
│           ├── __init__.py
│           └── json_report.py
│
├── tests/
│   ├── test_analysis.py
│   ├── test_cli.py
│   ├── test_port_scan.py
│   └── test_reporting.py
│
├── samples/
│   ├── smoke-test.pcap
│   └── port-scan-test.pcap
│
├── pyproject.toml
├── README.md
├── LICENSE
└── .gitignore
```

## Current Limitations

PCAP-Sherlock is under active development.

Current limitations include:

- PCAP file reading has been tested; PCAPNG compatibility still requires dedicated validation.
- Port-scan detection currently focuses on vertical TCP SYN scans.
- No horizontal port-scan detection yet.
- No TCP stream reconstruction.
- DNS anomaly detection is not yet implemented.
- Beaconing detection is not yet implemented.
- No graphical interface.
- Detection results require human interpretation.

## Development Roadmap

Planned improvements include:

- PCAPNG compatibility testing.
- DNS anomaly detection.
- Repeated-connection and beaconing detection.
- Horizontal port-scan detection.
- Improved security findings and severity classification.
- Enhanced JSON reporting.
- More comprehensive testing with real-world packet captures.

## Disclaimer

PCAP-Sherlock is intended for educational purposes, authorized security assessments, and defensive network traffic analysis.

Only analyze packet captures that you own or have permission to inspect.

Detection results represent potentially suspicious behavior and should not be treated as definitive proof of malicious activity.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
