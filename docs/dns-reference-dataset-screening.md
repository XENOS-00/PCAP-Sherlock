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

## Best next candidate: ETF IoT Botnet Dataset

**Source:** [Mendeley Data, DOI 10.17632/nbs66kvx6n.1](https://data.mendeley.com/datasets/nbs66kvx6n/1)

The University of Belgrade School of Electrical Engineering dataset documents a separate benign corpus named `benign.zip`. Its maintainers describe it as several hours of traffic recorded on a personal computer, split into two files, with local network addresses anonymized. The dataset is distributed under CC BY 4.0. The Mendeley download listing showed the single `benign.zip` archive at **2.21 GB** (observed in the download UI on 2026-12-26).

This is a genuinely different institutional source and ordinary-PC workload, but its archive size makes it a poor default dependency for routine CI. Requiring every workflow run to retrieve 2.21 GB would add substantial network, storage, and runtime cost.

**Status: research candidate; explicitly excluded from CI for now.** The public dataset page identifies the benign archive, but the downloadable file manifest and per-PCAP SHA-256 values have not yet been retrieved and independently verified. Do not ask contributors to download the full archive solely for this project. Reconsider only if the maintainers provide individually downloadable captures, a smaller defensible subset, or another reproducible way to retrieve selected PCAPs. Any selected files still need DNS payload visibility checks, file-level provenance, pinned digests, and successful PCAP-Sherlock analysis before CI use. Do not infer packet counts or detector outcomes from the dataset description.

## Other sources screened

| Source | What it offers | Decision |
|---|---|---|
| [ECU-MALNETT V2](https://ro.ecu.edu.au/datasets/164/) — Edith Cowan University | Real host-level PCAPs and baseline-aware benign/malicious flow labels. The baseline archive is listed at about 3.4 MB; the benign archive is about 864.6 MB. CC BY-NC 4.0. | Worth inspecting after ETF. The benign archive is large; first determine whether the small baseline archive contains suitable labelled PCAPs. Non-commercial terms must be preserved. |
| [Benign Network Traffic PCAP Dataset for Reproducibility](https://zenodo.org/records/19206234) — University of Málaga | 45 PCAP/PCAPNG runs across Regular, Gamer, and Administrator profiles; 5-, 15-, and 60-minute durations; five repetitions per profile/duration. The single archive is listed at 6.9 GB. | Interesting independent workload set, but not CI-ready: the archive is very large and the public record does not expose an explicit reuse licence in its indexed metadata. A selective sample could be reconsidered only after checking the licence, archive manifest, DNS payload visibility, and individual capture hashes. |
| [10 Days DNS Network Traffic](https://data.mendeley.com/datasets/zh3wnddzxy/2) — Thapar University | Campus DNS PCAPs representing more than 4,000 active users in peak hours. | **Do not use as-is:** the dataset catalogue explicitly marks it as not anonymized. Exclude unless the data owner provides a suitable anonymized version or permission and privacy review are completed. |
| [MAWI/WIDE Traffic Archive](https://mawi.wide.ad.jp/mawi/) | Real backbone traffic with prefix-preserving IP anonymization. Some published traces report a 96-byte capture length. | Not suitable for this DNS-question baseline: the short snap length truncates most application payload, and the archive describes a mixture of commodity and research traffic rather than a labelled benign-only corpus. |
| [CAIDA anonymized Internet traces](https://www.caida.org/catalog/datasets/passive_dataset/) | Large, anonymized backbone traces. | Not suitable for DNS question parsing: CAIDA documents that payloads are removed after the layer-4 headers. |
| [Active Countermeasures encrypted-DNS comparison](https://www.activecountermeasures.com/malware-of-the-day-encrypted-dns-comparison-detecting-c2-when-you-cant-see-the-queries/) | Full PCAPs from a lab comparing plain DNS, DoH, DoT, and DoQ. | Exclude from the benign baseline: the article identifies a custom DNS C2 simulator and a C2 agent in the lab. It may be useful as a separate malicious/DoH research reference. |
| [DNS-360 / UFU-Do53-EXF and UFU-DoH-EXF](https://github.com/CborgesUFU/DNS-360-Dataset) | Controlled benign and exfiltration captures for conventional DNS and DoH. | Potential controlled positive/negative reference in a separate test tier, but not an independent real-user cohort. The PCAP archives are split into many large parts and the project documents substantial compute/storage requirements. |
| [PUF DNS anomaly dataset](https://www.sciencedirect.com/science/article/pii/S1877050918308111) | Labeled benign and anomalous DNS flows from Panjab University's campus network. | Useful literature/flow-feature reference, but it is flow-based rather than a directly usable raw-PCAP source. |

## Research interpretation

The current CI baseline is useful but still concentrated in a small number of sources and workload families. Adding many more captures from the same lab would increase packet counts without necessarily adding independent evidence.

The priority is to validate one genuinely different, privacy-reviewed source first. ETF is the best candidate identified so far. If its benign archive cannot be retrieved and verified reproducibly, leave it out rather than substituting an unverified mirror.

No detector thresholds are changed by this screening.
