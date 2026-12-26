# DNS feature baseline validation

**Snapshot date:** 2026-12-26  
**Branch:** `feature/initial-pcap-analysis`  
**Profiler:** `src/pcap_sherlock/dns_baseline.py`  
**CI evidence:** [Successful DNS tunnelling integration run 13 and its uploaded baseline artifact](https://github.com/XENOS-00/PCAP-Sherlock/actions/runs/51907840133/artifacts/17896566378).

This report summarizes the DNS feature profile generated in CI from six benign reference captures and one dnscat2 positive-control capture. The input PCAPs are downloaded and checksum-verified during the workflow; they are not committed to this repository. The full machine-readable output is uploaded as `dns-feature-baseline.json` in the workflow artifact.

## Detector settings under test

The profiler reads the live defaults from `detect_dns_tunneling`, rather than maintaining a separate copy of the settings:

| Setting | Value |
|---|---:|
| Minimum candidate-label length | 24 characters |
| Minimum Shannon entropy | 3.5 bits/character |
| Minimum distinct candidate labels | 8 |
| Sliding-window duration | 60 seconds |

Candidates are grouped by source IP and PSL-derived registrable domain. The maximum burst is the largest number of distinct candidate labels in any 60-second window for one such group. Repeated questions for the same label do not increase the distinct-label count.

## Capture-level results

| Capture | DNS questions | Candidate queries | Client/domain groups | Maximum distinct labels in 60 s | Findings |
|---|---:|---:|---:|---:|---:|
| Wireshark DNS training sample | 19 | 1 | 1 | 1 | 0 |
| CTU-Normal-4-only-DNS | 3,029 | 0 | 0 | 0 | 0 |
| CTU-Normal-6-filtered | 860 | 10 | 2 | 3 | 0 |
| CTU-Normal-12 P2P only-DNS | 1,075 | 0 | 0 | 0 | 0 |
| Cloudflare normal segment 00000 | 15,000 | 1 | 1 | 1 | 0 |
| Cloudflare normal segment 00045 | 15,000 | 4 | 4 | 1 | 0 |
| dnscat2 positive control | 7,245 | 5,556 | 1 | 106 | 1 |

Across the six benign references, the workflow observed **34,983 DNS questions** and **16 candidate queries**, with no DNS tunnelling findings. The largest benign client/domain burst contained **3 distinct labels**, five below the configured trigger of 8.

The CTU-Normal-6 capture is the most informative benign near-case. It contained ten candidate queries whose individual labels met the length and entropy checks, but the largest client/domain window held only three distinct labels. This is why the burst aggregation matters: the individual length and entropy features are not sufficient evidence of tunnelling on their own.

CTU-Normal-12 contributes a DNS-only capture from a normal Debian Linux notebook using Deluge P2P, `mtr`, and Chrome web browsing in an xDSL/home-network setting. The source lists a 21-minute capture and provides the DNS-filtered PCAP separately; CI observed 2,147 decoded DNS packets and 1,075 DNS questions. It produced no candidate labels that met both the 24-character and 3.5-bit/character cutoffs. See the [official CTU-Normal-12 listing](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-12/).

The CTU-Normal-12 and CTU-Normal-7 catalogue descriptions both refer to a Debian home-network P2P workload on 2013-12-17 and the same host address (10.0.0.46). They may share device/workload lineage, so CTU-Normal-12 is treated as an additional capture workload, **not** as evidence of another independent user or network cohort. See the [CTU-Normal-7 listing](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-7/) and [CTU-Normal-12 listing](https://mcfp.felk.cvut.cz/publicDatasets/CTU-Normal-12/).
## Individual label features

The following ranges describe only labels that passed both candidate filters in each capture. They demonstrate that benign traffic can occasionally contain long, high-entropy labels.

| Capture | Candidate label length | Candidate-label entropy |
|---|---:|---:|
| Wireshark DNS training sample | 36 | 3.729 |
| CTU-Normal-4-only-DNS | No candidates | No candidates |
| CTU-Normal-6-filtered | 24–53 | 3.772–4.676 |
| CTU-Normal-12 P2P only-DNS | No candidates | No candidates |
| Cloudflare normal segment 00000 | 26 | 3.581 |
| Cloudflare normal segment 00045 | 24–28 | 3.533–3.887 |
| dnscat2 positive control | 34 | 3.502–3.918 |

Entropy values are in bits per character. The dnscat2 candidate-label entropy median was 3.654 bits/character (p95: 3.812).

## Positive-control comparison

The dnscat2 capture produced one DNS tunnelling heuristic finding. Its selected 60-second window contained:

- **106 distinct candidate labels** in **59.9349 seconds**.
- **1.7686 candidate queries per second**.
- **856.155 ms median inter-query interval**.
- **0.687 inter-query interval coefficient of variation**.

The capture also retained matching DNS responses for the previously validated finding (106 of 106 selected queries).

## Interpretation and limitations

The sampled benign captures did not approach the eight-distinct-label threshold: their maximum was three. The dnscat2 reference produced 106 distinct labels in the same window definition. This is encouraging separation in this labelled reference set, but it is **not** a calibrated false-positive rate, sensitivity estimate, or proof that the threshold is appropriate for all networks.

The CTU captures represent specific normal-user workloads and are not all independent user/network cohorts. CTU-Normal-12's source listing does not publish a SHA-256 checksum; CI pins the digest calculated from the downloaded file. The Cloudflare-domain samples are controlled/simulated domain-sweep traffic, not additional real-user captures. Wireshark's training capture is small. Additional benign DNS applications, encrypted-DNS environments, enterprise networks, and diverse malware/tunnelling implementations still need evaluation.

For that reason, this validation does not tune or relax the detector thresholds. It records reproducible evidence to guide future testing.
