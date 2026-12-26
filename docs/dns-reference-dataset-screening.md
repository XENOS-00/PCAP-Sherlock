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

## Best next candidate: CIC-Bell-DNS-EXF-2021

**Source:** [Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/dns-exf-2021.html), in collaboration with Bell Canada.

The official dataset page reports 270.8 MB of DNS traffic overall. It describes benign traffic generated from Alexa top-one-million domains: a Python script sent HTTP requests to web servers and captured packets with successful responses. Benign domains differed across capture days. The page reports 102.5 MB of benign DNS packets in the original collection and documents a first-day benign-only interval containing 35,636 domains. The dataset also includes light and heavy DNS-exfiltration traffic, so only a verified benign-only capture should be considered for the reference baseline.

The dataset's stated terms permit redistribution and mirroring when the dataset and its associated paper are cited. However, the official download link opens a registration form asking for personal and organization details, and the form returned a server error during this screening. The published page describes the traffic and overall volume, but the individual raw-PCAP manifest, per-file sizes, and SHA-256 values have not yet been verified.

**Status: leading candidate; not yet part of CI.** This is a substantially more practical target than the 2.21 GB ETF archive, but 270.8 MB is the overall traffic volume, not a verified benign-only download size. Prefer a separately available first-day benign PCAP if the official download provides one. Do not build CI around the entire archive until the archive layout and download stability are confirmed.

## Other promising or limited candidates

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
| [ECU-MALNETT V2](https://ro.ecu.edu.au/datasets/164/) — Edith Cowan University | Real host-level PCAPs and baseline-aware benign/malicious flow labels. The baseline archive is listed at about 3.4 MB; the benign archive is about 864.6 MB. CC BY-NC 4.0. | Worth inspecting after ETF. The benign archive is large; first determine whether the small baseline archive contains suitable labelled PCAPs. Non-commercial terms must be preserved. |
| [Benign Network Traffic PCAP Dataset for Reproducibility](https://zenodo.org/records/19206234) — University of Málaga | 45 PCAP/PCAPNG runs across Regular, Gamer, and Administrator profiles; 5-, 15-, and 60-minute durations; five repetitions per profile/duration. The single archive is listed at 6.9 GB. | Interesting independent workload set, but not CI-ready: the archive is very large and the public record does not expose an explicit reuse licence in its indexed metadata. A selective sample could be reconsidered only after checking the licence, archive manifest, DNS payload visibility, and individual capture hashes. |
| [10 Days DNS Network Traffic](https://data.mendeley.com/datasets/zh3wnddzxy/2) — Thapar University | Campus DNS PCAPs representing more than 4,000 active users in peak hours. | **Do not use as-is:** the dataset catalogue explicitly marks it as not anonymized. Exclude unless the data owner provides a suitable anonymized version or permission and privacy review are completed. |
| [MAWI/WIDE Traffic Archive](https://mawi.wide.ad.jp/mawi/) | Real backbone traffic with prefix-preserving IP anonymization. Some published traces report a 96-byte capture length. | Not suitable for this DNS-question baseline: the short snap length truncates most application payload, and the archive describes a mixture of commodity and research traffic rather than a labelled benign-only corpus. |
| [CAIDA anonymized Internet traces](https://www.caida.org/catalog/datasets/passive_dataset/) | Large, anonymized backbone traces. | Not suitable for DNS question parsing: CAIDA documents that payloads are removed after the layer-4 headers. |
| [Active Countermeasures encrypted-DNS comparison](https://www.activecountermeasures.com/malware-of-the-day-encrypted-dns-comparison-detecting-c2-when-you-cant-see-the-queries/) | Full PCAPs from a lab comparing plain DNS, DoH, DoT, and DoQ. | Exclude from the benign baseline: the article identifies a custom DNS C2 simulator and a C2 agent in the lab. It may be useful as a separate malicious/DoH research reference. |
| [DNS-360 / UFU-Do53-EXF and UFU-DoH-EXF](https://github.com/CborgesUFU/DNS-360-Dataset) | Controlled benign and exfiltration captures for conventional DNS and DoH. | Not a practical CI source: the raw Do53 PCAP archive alone is split across 34 parts of approximately 25 MiB each, the DoH archive is substantially larger, the repository declares no standard open-source licence, and the project documents substantial compute/storage requirements. |
| [PUF DNS anomaly dataset](https://www.sciencedirect.com/science/article/pii/S1877050918308111) | Labeled benign and anomalous DNS flows from Panjab University's campus network. | Useful literature/flow-feature reference, but it is flow-based rather than a directly usable raw-PCAP source. |

## Research interpretation

The current CI baseline is useful but still concentrated in a small number of sources and workload families. Adding many more captures from the same lab would increase packet counts without necessarily adding independent evidence.

The priority is to validate one genuinely different source with a small, independently retrievable benign-only PCAP. CIC-Bell-DNS-EXF-2021 is the leading candidate because its overall published traffic volume is 270.8 MB and it explicitly describes a benign-only capture day, but its gated download and individual file manifest still need verification. ISOT is a secondary candidate pending ZIP size and reuse terms. ETF remains excluded because its benign archive alone is 2.21 GB. Do not add any candidate to CI until the exact PCAP bytes, DNS payload visibility, provenance, licence, and digest are checked.

No detector thresholds are changed by this screening.
