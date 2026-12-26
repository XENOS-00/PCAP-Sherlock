# DNS reference-dataset screening

**Screened:** 2026-12-26  
**Project:** PCAP-Sherlock  
**Scope:** additional plaintext-DNS PCAPs for validating the DNS tunnelling heuristic.

## Acceptance criteria

A candidate should have:

1. Raw PCAP/PCAPNG bytes with enough application payload to decode DNS questions.
2. A defensible normal/benign label and a documented collection context.
3. Privacy safeguards suitable for public research use.
4. A stable public source and a digest that CI can verify.
5. A download and processing cost that is proportionate to a regression workflow.

A capture is not called benign merely because it contains ordinary-looking traffic. Mixed backbone traffic, attack-lab captures, and unlabelled traffic must be kept distinct from labelled benign references.

## Best next candidate: ECU-MALNETT V2 baseline archive

**Source:** [Edith Cowan University repository, ECU-MALNETT V2](https://ro.ecu.edu.au/datasets/164/); related analysis code: [Construct](https://github.com/MatthewGaber/Construct).

The official dataset page lists `baseline.zip` at **3,406 kB** (about 3.4 MB), separately from `Benign.zip` at about 864,618 kB. The dataset describes raw host-level PCAPs captured from systems with Internet access and a baseline-aware labeling method. The public Construct code refers to a baseline capture path named `Baseline/NoSample-Background.pcap`, suggesting the small baseline archive may contain a capture suitable for initial inspection. This is a promising lead, not proof of the archive's contents.

The dataset is licensed under **Creative Commons Attribution-NonCommercial 4.0 (CC BY-NC 4.0)**. Any use must preserve attribution and remain within the licence's non-commercial terms. This project must not present the source as unrestricted or commercially reusable.

**Status: archive and PCAP manually inspected; not included in CI.** The uploaded `baseline.zip` is 3,487,806 bytes. Its SHA-256, calculated from the user-provided download (not published by ECU), is `09579e042b9cc9ff4d4ab21f5d11f7282259e82460254de46cf66728c4a4bbee`. The ZIP contains exactly two members: `NoSample-Background.pcap` (6,608,161 bytes) and `baseline_cache.json` (95,147 bytes); ZIP CRC validation passed. The extracted PCAP SHA-256 is `82d403dbdee3beca2cc08842cb2ae96cea0cfb02e304a57ea736cba9aa87ea54`. The official repository page lists this archive as 3,406 kB and documents that Construct uses a baseline capture to establish DNS QNAME, HTTP host, TLS SNI, and socket endpoint reference sets.

The capture contains 15,115 packet records across 695.245 seconds. Independent packet parsing found 2,425 UDP DNS messages and 8 DNS-over-TCP messages. PCAP-Sherlock 0.1.0 decoded 2,433 DNS protocol-layer packets and 747 DNS query questions. The DNS feature profiler found 1,502 eligible subdomain labels, a maximum label length of 14 characters, a maximum label entropy of 3.3788 bits/character, zero candidate queries, and zero DNS-tunnelling findings. No query label met both the detector's 24-character minimum and 3.5-bit/character entropy threshold. There were 43 distinct names in query question sections and 56 unique names across query and response question sections (13 additional names appeared only in response question sections). One record is truncated (4 captured bytes of 60 original bytes); the capture timestamps are relative to a zero-based clock, not usable wall-clock time. The included cache lists the same 56 names decoded from query and response question sections. The local profiler emitted a non-fatal PyPCAPKit HTTP/2 warning (`[Type 224] invalid format`); it nevertheless completed and wrote its JSON report.

PCAP-Sherlock's JSON report contains one finding: `tcp_syn_horizontal_port_scan` from `192.168.1.106` to destination port 443, covering 11 destination IPs and 21 initial SYN packets from capture-relative time 32.076737 to 38.300045 seconds (6.223308 seconds). A separate inspection of the original TCP frames confirmed 21 distinct 4-tuples, not just SYN retransmissions. Twenty of the 21 SYNs had a matching SYN-ACK, completed the three-way handshake, and were followed by TCP payload. Those 20 flows account for 570 payload-bearing packets and 254,403 captured payload bytes (packet-byte sum; retransmissions are not deduplicated). Ten of the eleven destination IPs also appear in the supplied `baseline_cache.json` field `benign_ips_from_whitelisted_dns`; this is supporting baseline metadata, not independent proof of benign ownership. The remaining destination IP was not present in the cache's DNS answer list.

This is a strong likely false-positive case for the horizontal TCP SYN detector: the current detector counts outbound initial SYNs by source IP and destination port, then counts unique destination hosts in a ten-second window. It does not consider whether the remote host replies, whether the TCP handshake completes, or whether application payload follows. A background client opening many HTTPS sessions can therefore match the current scan rule. The evidence does not prove every connection is benign, so the finding is retained as an investigation lead rather than re-labelled as definitely harmless. No scan or DNS thresholds have been changed.

The capture represents one baseline LAN cohort with multiple private client IPs, not a diverse multi-user or multi-network sample, and its label is not independently established ground truth for every flow. It is useful evidence from a different institution, but results must not be interpreted as a calibrated false-positive rate. The source is CC BY-NC 4.0; retain attribution and do not use this capture in a commercial context without separate permission.

An integration-workflow attempt used the official file endpoint, but GitHub Actions received HTTP 403 on every retry. The download step was removed rather than leaving the DNS workflow dependent on an inaccessible source. The PCAP was successfully analyzed locally with PCAP-Sherlock, but it remains a manually inspected research reference, not an automated regression case. The archive and PCAP are not committed to Git. Do not substitute an unofficial mirror or upload the archive to another host without checking provenance and licence terms.

## Other promising or limited candidates

### CIC-Bell-DNS-EXF-2021

**Source:** [Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/dns-exf-2021.html), in collaboration with Bell Canada.

The official dataset page reports 270.8 MB of DNS traffic overall. It describes benign traffic generated from Alexa top-one-million domains: a Python script sent HTTP requests to web servers and captured packets with successful responses. Benign domains differed across capture days. The page reports 102.5 MB of benign DNS packets in the original collection and documents a first-day benign-only interval containing 35,636 domains. The dataset also includes light and heavy DNS-exfiltration traffic, so only a verified benign-only capture should be considered for the reference baseline.

The dataset's stated terms permit redistribution and mirroring when the dataset and its associated paper are cited. However, the official download link opens a registration form asking for personal and organization details, and the form returned a server error during this screening. The CIC FAQ says it does not provide file-level information for datasets and advises users to contact the original researchers when that metadata is unavailable. The individual raw-PCAP manifest, per-file sizes, and SHA-256 values have not been verified.

**Status: secondary candidate; not yet part of CI.** The first-day benign-only capture is conceptually useful, but the download route is currently blocked and no independently verifiable PCAP manifest is available. Do not treat the 270.8 MB total dataset size as the benign-only archive size.

### ETF IoT Botnet Dataset

**Source:** [Mendeley Data, DOI 10.17632/nbs66kvx6n.1](https://data.mendeley.com/datasets/nbs66kvx6n/1)

The University of Belgrade School of Electrical Engineering dataset documents a separate benign corpus named `benign.zip`. Its maintainers describe it as several hours of traffic recorded on a personal computer, split into two files, with local network addresses anonymized. The dataset is distributed under CC BY 4.0. The download UI showed the single `benign.zip` archive at **2.21 GB** on 2026-12-26.

**Status: excluded from CI for now.** The archive is too large to justify as a routine workflow dependency, and the individual PCAP manifest and SHA-256 values remain unverified. Do not ask contributors to download the full archive solely for this project. Reconsider only if the maintainers provide individually downloadable files or a smaller verifiable subset.

### ISOT HTTP Botnet Dataset — benign application-DNS subset

**Source:** [ISOT Research Lab, University of Victoria](https://onlineacademiccommunity.uvic.ca/isot/2022/11/27/botnet-and-ransomware-detection-datasets/)

The official technical description identifies three benign application-DNS PCAPs: `applicationDNS.pcap`, `dns_application_2017_1.pcap`, and `dns_application_2017.pcap`. The captures came from known applications running in Windows 7 virtual machines, with the resolver pointed to a lab DNS server. The document names 19 application hosts and gives a collection period from 2017-06-14 through 2017-06-21. This is a distinct controlled application workload, not ordinary unscripted user browsing.

The official download is a combined ZIP described as containing both malicious botnet DNS and benign application DNS captures. Its file size, internal manifest, and reuse licence were not exposed by the public page during this screening. The download destination is Google Drive.

**Status: promising but blocked pending metadata.** Do not download or add the combined archive until its size, contents, and dataset-specific reuse terms are verified. If the benign PCAPs are individually available, assess those files separately from the malware captures.

### Tiny synthetic PCAP smoke test

**Source:** [SampleFiles.com PCAP sample](https://samplefiles.com/data/pcap/)

A 1,646-byte synthetic capture contains one DNS lookup plus HTTP and ICMP traffic, has a published SHA-256, and is offered under CC0. It is small enough for a smoke test, but 18 packets are not a meaningful benign DNS workload and must not be counted in the detector's benign reference baseline.

## Other sources screened

| Source | What it offers | Decision |
|---|---|---|
| [Benign Network Traffic PCAP Dataset for Reproducibility](https://zenodo.org/records/19206234) — University of Málaga | 45 PCAP/PCAPNG runs across Regular, Gamer, and Administrator profiles; 5-, 15-, and 60-minute durations; five repetitions per profile/duration. The single archive is listed at 6.9 GB. | Interesting independent workload set, but not CI-ready: the archive is very large and the public record does not expose an explicit reuse licence in its indexed metadata. A selective sample could be reconsidered only after checking the licence, archive manifest, DNS payload visibility, and individual capture hashes. |
| [10 Days DNS Network Traffic](https://data.mendeley.com/datasets/zh3wnddzxy/2) — Thapar University | Campus DNS PCAPs representing more than 4,000 active users in peak hours. | **Do not use as-is:** the dataset catalogue explicitly marks it as not anonymized. Exclude unless the data owner provides a suitable anonymized version or permission and privacy review are completed. |
| [MAWI/WIDE Traffic Archive](https://mawi.wide.ad.jp/mawi/) | Real backbone traffic with prefix-preserving IP anonymization. Some published traces report a 96-byte capture length. | Not suitable for this DNS-question baseline: the short snap length truncates most application payload, and the archive describes a mixture of commodity and research traffic rather than a labelled benign-only corpus. |
| [CAIDA anonymized Internet traces](https://www.caida.org/catalog/datasets/passive_dataset/) | Large, anonymized backbone traces. | Not suitable for DNS question parsing: CAIDA documents that payloads are removed after the layer-4 headers. |
| [Active Countermeasures encrypted-DNS comparison](https://www.activecountermeasures.com/malware-of-the-day-encrypted-dns-comparison-detecting-c2-when-you-cant-see-the-queries/) | Full PCAPs from a lab comparing plain DNS, DoH, DoT, and DoQ. | Exclude from the benign baseline: the article identifies a custom DNS C2 simulator and a C2 agent in the lab. It may be useful as a separate malicious/DoH research reference. |
| [DNS-360 / UFU-Do53-EXF and UFU-DoH-EXF](https://github.com/CborgesUFU/DNS-360-Dataset) | Controlled benign and exfiltration captures for conventional DNS and DoH. | Not a practical CI source: the raw Do53 PCAP archive alone is split across 34 parts of approximately 25 MiB each, the DoH archive is substantially larger, the repository declares no standard open-source licence, and the project documents substantial compute/storage requirements. |
| [GraphTunnel DNS-Tunnel-Datasets](https://github.com/ggyggy666/DNS-Tunnel-Datasets) | Controlled benign Cloudflare-domain resolution traffic and multiple DNS tunnelling tools; 70 normal PCAP segments are published. | **Not an independent new source for this project:** the existing Cloudflare `normal_00000` and `normal_00045` references in CI come from this same corpus. More segments could add workload coverage within that dataset, but they must not be counted as another institution or independent network cohort. |
| [PUF DNS anomaly dataset](https://www.sciencedirect.com/science/article/pii/S1877050918308111) | Labeled benign and anomalous DNS flows from Panjab University's campus network. | Useful literature/flow-feature reference, but it is flow-based rather than a directly usable raw-PCAP source. |

## Research interpretation

The current CI baseline is useful but still concentrated in a small number of sources and workload families. Adding many more captures from the same lab would increase packet counts without necessarily adding independent evidence.

The priority is to inspect ECU-MALNETT V2's 3.4 MB baseline archive, because it may provide a small PCAP from a different institution. This remains only a manually inspected research reference: the official endpoint returned HTTP 403 to GitHub Actions, and PCAP-Sherlock's own parser has not yet been run against the uploaded file. Its preliminary PCAP statistics and checksum are documented above, but it is not part of automated CI. CIC-Bell remains a secondary candidate with a 102.5 MB original benign traffic volume but a currently failing registration download flow and no public file-level manifest. GraphTunnel is already represented by the two Cloudflare domain-sweep segments in CI, so further segments from that corpus add workload coverage but not source independence. ETF remains excluded because its benign archive alone is 2.21 GB. Do not add any candidate to CI until the exact PCAP bytes, DNS payload visibility, provenance, licence, and digest are checked.

No detector thresholds are changed by this screening.
