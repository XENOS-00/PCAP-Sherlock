# PCAP-Sherlock

**PCAP-Sherlock** is a Python-based network traffic analysis tool designed to inspect packet capture files, summarize network activity, and identify potentially suspicious network behavior.

It provides a command-line interface for analyzing captured network traffic, detecting basic network reconnaissance activity, and generating structured JSON reports.

**Project status:** Initial release — v0.1.1

## Features

### Network Traffic Analysis

- Read and parse PCAP and PCAPNG files.
- Calculate total packet counts.
- Identify decoded protocol layers.
- Analyze source and destination IP addresses.
- Analyze TCP and UDP source and destination ports.
- Group network conversations by endpoints and decoded protocol.
- Support IPv4 and IPv6 address analysis.

### Security Detection

**1. Vertical TCP SYN Port-Scan Detection**

Identifies potential TCP SYN scans based on:

- Source IP address.
- Destination IP address.
- Number of unique destination ports.
- Initial TCP SYN packets (SYN set; ACK, FIN, and RST unset).
- Detection time window.

**2. Horizontal TCP SYN Port-Scan Detection**

Identifies a source probing the same TCP destination port across multiple destination hosts within a time window. The finding also reports observed SYN-ACK replies, completed handshakes, and payload-bearing hosts. When at least 80% of destination hosts complete a handshake and exchange TCP payload, the activity is labelled connection fan-out rather than a SYN scan. This is an evidence-based classification, not proof that the traffic is benign.

Detection considers:

- Source IP address.
- Destination TCP port.
- Number of unique destination hosts.
- Initial TCP SYN packets (SYN set; ACK, FIN, and RST unset).
- Detection time window.

**3. Vertical UDP Port-Scan Detection**

Identifies a source sending UDP datagrams to multiple unique destination ports on the same destination host within a time window.

Detection considers:

- Source IP address.
- Destination IP address.
- Number of unique destination ports.
- UDP datagrams.
- Detection time window.

**4. Horizontal UDP Port-Scan Detection**

Identifies a source sending UDP datagrams to the same destination port across multiple destination hosts within a time window.

Detection considers:

- Source IP address.
- Destination UDP port.
- Number of unique destination hosts.
- UDP datagrams.
- Detection time window.

UDP scan findings are heuristic because UDP has no TCP-style handshake. They are indicators for investigation, not confirmation of malicious activity.

When a captured ICMPv4 or ICMPv6 Destination Unreachable message quotes a UDP packet from a detected scan window, PCAP-Sherlock attaches it as supporting evidence. Matching uses both quoted IP addresses and UDP ports; the response must arrive within 10 seconds of the matching probe.

**5. DNS tunnelling-like activity detection**

Identifies a burst of distinct, long, high-entropy DNS subdomain labels from one client under the same registrable domain, derived from the Public Suffix List (PSL).

The initial heuristic requires:
- At least 8 distinct candidate labels.
- A 60-second detection window.
- A candidate label length of at least 24 characters.
- Shannon entropy of at least 3.5 bits per character.
- At least two trailing labels after the candidate label.

The reported `registrable_domain` is derived from the Public Suffix List (PSL). This keeps queries grouped when their nested subdomains change. Private PSL suffixes are included so unrelated tenants on shared hosting providers are not merged into one group. The parser uses the bundled PSL snapshot and does not make network requests during capture analysis; upgrading `tldextract` updates that snapshot.

A single long query is not enough to trigger a finding. Results include the client, domain suffix, resolver addresses, query count, unique-label count, entropy measurements, query rate, median inter-query interval, timing variability, minimum/average/maximum candidate-label length, timestamps, and up to five sample query names. Where matching DNS replies are captured, the finding also reports matched-response coverage, response-code counts, answer-record counts, and median response latency. Matching uses reversed client/resolver addresses, DNS transaction ID, question name, and question type. Missing matches may reflect capture loss or asymmetric visibility. These measurements describe observed behavior; they are not a calibrated confidence score or proof of tunnelling.

This is a heuristic for investigation. Long, high-entropy DNS labels can also occur in legitimate services, and the detector does not prove DNS tunnelling or data exfiltration.

**Default detection configuration**

| Detector | Minimum unique items | Detection window |
|---|---:|---:|
| Vertical TCP scan | 10 destination ports | 10 seconds |
| Horizontal TCP scan | 10 destination hosts | 10 seconds |
| Vertical UDP scan | 10 destination ports | 10 seconds |
| Horizontal UDP scan | 10 destination hosts | 10 seconds |
| DNS tunnelling-like activity | 8 distinct high-entropy labels | 60 seconds |

Detection results include relevant source and destination addresses, ports or hosts, packet counts, timestamps, and scan duration.

All findings represent potentially suspicious behavior, not confirmed malicious activity.

### Reporting

- Human-readable terminal output.
- Structured JSON reports.
- Protocol and network statistics.
- Security findings with supporting evidence, including correlated ICMP responses for UDP scans and query samples for DNS anomaly findings.
- Capture filename and packet count.
- Protection against accidentally overwriting the original capture when saving JSON reports.
- Detection of output paths referring to the input capture through symbolic links and hard links.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| PyPCAPKit | Packet capture parsing |
| tldextract | Offline Public Suffix List domain grouping |
| argparse | Command-line interface |
| pytest | Automated testing |
| JSON | Structured reporting |

## Requirements

- Python 3.10 or later.
- Git.
- pipx (installed once on your system).

## Installation

PCAP-Sherlock is a command-line application. The recommended installation uses **pipx**, which installs the application and its dependencies and makes the `pcap-sherlock` command available from your terminal. You do not need to create or activate a virtual environment yourself. pipx manages the isolated environment automatically, avoiding conflicts with your system Python.

### 1. Install pipx (one time)

**Kali Linux, Debian, or Ubuntu:**

```bash
sudo apt update
sudo apt install -y pipx
pipx ensurepath
```

If pipx is already installed, you can skip the package installation. Run `pipx ensurepath` once, then open a new terminal if your PATH was updated.

**Windows:**

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
```

Restart your terminal after setting up the PATH.

**macOS:**

```bash
brew install pipx
pipx ensurepath
```

For other installation methods, see the [official pipx installation guide](https://pipx.pypa.io/stable/how-to/install-pipx.html).

### 2. Clone and install PCAP-Sherlock

```bash
git clone https://github.com/XENOS-00/PCAP-Sherlock.git
cd PCAP-Sherlock
pipx install .
```

pipx reads the project dependencies from `pyproject.toml` and installs them automatically. You do not need to install a separate requirements file.

### 3. Verify and use

```bash
pcap-sherlock --version
pcap-sherlock --help
```

Expected version output:

```text
pcap-sherlock 0.1.1
```

### Updating an existing clone

After pulling the latest changes, reinstall the local project with:

```bash
git pull
pipx install --force .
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

### Analyze a PCAPNG File

```bash
pcap-sherlock samples/smoke-test.pcapng
```

By default, the terminal shows a concise capture overview, protocol counts, and security findings. Detailed sections are opt-in so large captures do not flood the terminal.

Choose the information you want to see with a short option. You can combine options in one command:

| Option | What it displays |
|---|---|
| `-s`, `--summary` | Capture filename and total packet count |
| `-p`, `--protocols` | Packet counts for each protocol |
| `--hosts` | Source and destination IP address counts |
| `--ports` | Source and destination port counts |
| `-c`, `--conversations` | Network conversations between hosts |
| `-t`, `--tcp` | TCP conversations and TCP scan findings |
| `-u`, `--udp` | UDP conversations, UDP activity, and UDP scan findings |
| `-d`, `--dns` | DNS activity grouped by queried domain and DNS findings |
| `--dns-names` | Also show individual DNS question names when inspecting DNS |
| `-f`, `--findings` | All security findings |

DNS names are grouped using the bundled Public Suffix List. For internal or unknown suffixes, such as `.local`, PCAP-Sherlock groups by the final two labels.
| `-a`, `--all` | Every available analysis section |

Examples:

```bash
# Show DNS activity grouped by domain
pcap-sherlock capture.pcapng -d

# Also list the individual DNS question names
pcap-sherlock capture.pcapng -d --dns-names

# Show TCP and DNS activity together
pcap-sherlock capture.pcapng -t -d

# Show source/destination IP and port statistics
pcap-sherlock capture.pcapng --hosts --ports

# Show every section and every table entry
pcap-sherlock capture.pcapng -a --max-rows 0
```

If you do not choose a display option, PCAP-Sherlock shows a short overview, protocol counts, and security findings. When you choose one or more display options, it shows only those sections. Tables show up to 10 entries by default; use `--max-rows 25` to show more or `--max-rows 0` to show every entry.

Display options affect the terminal only. All detectors still run, and a JSON report always contains the complete analysis.

### Generate a JSON Report

Using the short option:

```bash
pcap-sherlock samples/smoke-test.pcap -o reports/analysis.json
```

Using the long option:

```bash
pcap-sherlock samples/smoke-test.pcap --json-report reports/analysis.json
```

Both options generate a JSON report containing traffic statistics and security findings.

## Detection Examples

The included packet captures are synthetic examples intended for testing and demonstration.

### 1. Vertical TCP SYN Port Scan

Analyze the sample:

```bash
pcap-sherlock samples/port-scan-test.pcap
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

### 2. Horizontal TCP SYN Port Scan

Analyze the sample:

```bash
pcap-sherlock samples/horizontal-scan-test.pcap
```

The synthetic capture demonstrates one source probing TCP port 22 across ten different destination hosts.

### 3. Vertical UDP Port Scan

The UDP detector identifies a source probing multiple UDP destination ports on one destination host.

General usage:

```bash
pcap-sherlock path/to/udp-capture.pcap
```

The detector reports:

- Source IP address.
- Destination IP address.
- Number of unique destination ports.
- Number of UDP packets.
- First-seen and last-seen timestamps.
- Detection duration.

UDP scan detection is heuristic. UDP traffic alone does not establish whether a destination port is open, closed, or filtered.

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

Supported finding types:

| Finding type | Description |
|---|---|
| `tcp_syn_port_scan` | Vertical TCP SYN port scan |
| `tcp_syn_horizontal_port_scan` | Horizontal TCP SYN activity, with connection-outcome classification and evidence |
| `udp_port_scan` | Vertical UDP port scan |
| `udp_horizontal_port_scan` | Horizontal UDP port scan |
| `dns_tunneling_heuristic` | Burst of distinct long, high-entropy DNS subdomain labels |

Finding evidence includes:

- Source and destination IP addresses.
- Unique destination ports or destination hosts, where applicable.
- TCP SYN packet count or UDP packet count.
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

### DNS reference-capture validation

The GitHub Actions integration workflow checks multiple external DNS reference captures:

- A documented dnscat2 capture to preserve detection of known DNS tunnelling activity.
- Wireshark's `dns.cap` sample, catalogued as a set of "various DNS lookups", to check that ordinary DNS training traffic does not trigger the DNS tunnelling heuristic.

The Wireshark sample is downloaded during CI from the upstream attachment mirror and verified against a pinned SHA-256 digest before analysis. The digest pins the bytes used by this project; it is not an upstream-published checksum. The sample is kept out of the repository and is not treated as a representative production-network baseline.

Three labelled benign DNS-only captures from the Stratosphere Malware Capture Facility Project are checked in CI:

- [CTU-Normal-4-only-DNS](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-4-only-DNS/): a 1.9-hour home-network capture with 5,966 packets, filtered to DNS.
- [CTU-Normal-6-filtered](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-6-filtered/): a 4.5-hour university-network capture filtered to DNS.
- [CTU-Normal-12](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-12/): a 21-minute DNS-only capture from a normal Debian Linux notebook using Deluge P2P, `mtr`, and Chrome browsing in an xDSL/home-network setting.

All three captures are downloaded during CI, verified against pinned SHA-256 digests, analyzed, and checked for decoded DNS traffic and absence of DNS tunnelling heuristic findings. The original PCAP files are not stored in this repository. The CTU-Normal-12 listing does not publish a SHA-256 checksum; CI pins the digest calculated from the downloaded source file. The Normal-7 and Normal-12 descriptions appear to share the same device/workload lineage, so Normal-12 is treated as another workload capture, not another independent network cohort.

These are useful labelled test cases, not an exhaustive representation of benign DNS behavior. For Normal-4 and Normal-6, the Stratosphere host's directory listings do not publish SHA-256 checksums; CI uses digest values from an independently published [capture manifest](https://github.com/TRXAlpha/ghostwall/blob/04339e49af851c217c48995694794f4cd3e3210d/agents/dga_eval/results_real_malware.md) and verifies the exact downloaded bytes before analysis.

CI also samples two immutable PCAP segments from the [DNS-Tunnel-Datasets research repository](https://github.com/ggyggy666/DNS-Tunnel-Datasets). Its authors describe the `normal` collection as benign DNS traffic sourced from the top one million Cloudflare domains, generated in a simulated network environment, with 2,012,494 records across the dataset. PCAP segments are pinned to an upstream Git commit and verified using their Git blob IDs before analysis. These controlled domain-sweep samples complement, but do not replace, the real-user CTU captures.

The workflow also generates a `dns-feature-baseline.json` artifact from the five benign references and the dnscat2 positive control. It reports percentile distributions for eligible subdomain-label lengths and Shannon entropy, plus candidate-query counts and per-client/registrable-domain burst sizes, query rates, median inter-query intervals, and interval variability. The profiler reads the detector's current default thresholds and grouping rules, while retaining below-threshold windows to show how close benign groups came to the trigger. This is descriptive evidence from a limited reference set, not a calibrated false-positive rate or an automatic threshold-tuning mechanism.

A compact summary of the measured capture-level results and their limitations is available in [the DNS feature baseline report](docs/dns-feature-baseline.md). The complete per-capture distributions are retained in the CI artifact.
The search for additional independent benign sources, including dataset provenance and exclusion reasons, is recorded in [the DNS reference-dataset screening notes](docs/dns-reference-dataset-screening.md).

The automated test suite covers:

- PCAP and PCAPNG capture reading.
- Traffic statistics and protocol analysis.
- IP address and port analysis.
- Network conversation grouping.
- Vertical TCP SYN port-scan detection.
- Horizontal TCP SYN port-scan detection.
- Vertical UDP port-scan detection.
- Horizontal UDP port-scan detection.
- Detection thresholds and time windows.
- DNS query extraction and tunnelling-like burst heuristics.
- DNS baseline feature distributions and below-threshold burst profiling.
- CLI behavior.
- JSON report generation.
- Capture-format compatibility.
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
│       │   ├── common.py
│       │   ├── port_scan.py
│       │   └── udp_scan.py
│       │
│       └── reporting/
│           ├── __init__.py
│           └── json_report.py
│
├── tests/
│   ├── test_analysis.py
│   ├── test_capture_formats.py
│   ├── test_cli.py
│   ├── test_port_scan.py
│   ├── test_reporting.py
│   └── test_udp_scan.py
│
├── samples/
│   ├── smoke-test.pcap
│   ├── smoke-test.pcapng
│   ├── port-scan-test.pcap
│   ├── port-scan-test.pcapng
│   ├── horizontal-scan-test.pcap
│   └── horizontal-scan-test.pcapng
│
├── pyproject.toml
├── README.md
├── LICENSE
└── .gitignore
```

## Current Limitations

PCAP-Sherlock is under active development.

Current limitations include:

- PCAP and PCAPNG parsing and detection have been validated using synthetic captures, a dnscat2 reference capture, Wireshark DNS samples, two labelled real-user DNS captures from Stratosphere MCFP, and controlled benign DNS domain-sweep samples. Broader testing against diverse real-world networks and DNS applications remains necessary.
- TCP scan detection currently covers vertical and horizontal initial SYN patterns only.
- ICMP correlation is limited to Destination Unreachable messages with a matching quoted UDP four-tuple and a response delay of up to 10 seconds. NAT address/port translation is not handled; malformed or truncated quotations are ignored.
- Scan detection does not establish whether a destination port is open, closed, or filtered.
- IPv6 scan detection has dedicated synthetic tests, but broader validation against diverse real-world captures remains necessary.
- No TCP stream reconstruction.
- DNS tunnelling-like detection uses a conservative long-label/entropy burst heuristic with PSL-based domain grouping and exact DNS request/response matching where both directions are captured; it does not detect every tunnelling method and may produce false positives.
- Beaconing detection is not yet implemented.
- No graphical interface.
- Detection results require human interpretation and may produce false positives.

## Development Roadmap

Planned improvements include:

- Broader testing with diverse real-world PCAP and PCAPNG captures.
- More comprehensive IPv6 testing.
- Broader DNS anomaly coverage, including response payload characteristics and additional response-code patterns.
- Repeated-connection and beaconing detection.
- Improved security findings and severity classification.
- Configurable detection thresholds.
- Enhanced JSON reporting.
- Performance and memory-use improvements for larger captures.

## Disclaimer

PCAP-Sherlock is intended for educational purposes, authorized security assessments, and defensive network traffic analysis.

Only analyze packet captures that you own or have permission to inspect.

Detection results represent potentially suspicious behavior and should not be treated as definitive proof of malicious activity.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
