"""Detect DNS query patterns that may indicate tunnelling-like activity."""

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from math import log2
from statistics import mean, median, pstdev

import tldextract

from pcap_sherlock.capture import CaptureData, DNSQuery, DNSResponse


# Use the bundled Public Suffix List snapshot; capture analysis must not
# perform network requests to discover or refresh suffix data.
_DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)


@dataclass(frozen=True, slots=True)
class DNSTunnelingFinding:
    """Describe a burst of distinct, long, high-entropy DNS labels."""

    source_ip: str
    registrable_domain: str
    resolver_ips: tuple[str, ...]
    query_types: tuple[int, ...]
    query_count: int
    unique_label_count: int
    first_seen: str
    last_seen: str
    duration_seconds: float
    queries_per_second: float | None
    median_inter_query_interval_ms: float | None
    inter_query_interval_cv: float | None
    matched_response_count: int
    response_match_ratio: float
    response_code_counts: tuple[tuple[int, int], ...]
    average_response_answer_count: float | None
    median_response_latency_ms: float | None
    average_label_entropy: float
    minimum_label_length: int
    average_label_length: float
    max_label_length: int
    sample_queries: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Candidate:
    """A DNS question containing one suspicious-looking subdomain label."""

    query: DNSQuery
    label: str
    entropy: float
    domain_suffix: str


def _shannon_entropy(value: str) -> float:
    """Return Shannon entropy in bits per character."""

    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * log2(count / length)
        for count in counts.values()
    )


def get_registrable_domain(query_name: str) -> str | None:
    """Return the PSL-based registrable domain, if the suffix is known."""

    hostname = query_name.rstrip(".").lower()
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    extracted = _DOMAIN_EXTRACTOR(hostname)
    domain = extracted.top_domain_under_public_suffix
    return domain.lower() if domain else None


def _candidate_for_query(
    query: DNSQuery,
    minimum_label_length: int,
    minimum_entropy: float,
) -> _Candidate | None:
    """Find a long, high-entropy subdomain label with a two-label suffix."""

    labels = query.query_name.rstrip(".").lower().split(".")
    if len(labels) < 3:
        return None

    # Leave at least two labels to identify the queried domain suffix.
    for index, label in enumerate(labels[:-2]):
        if len(label) < minimum_label_length:
            continue

        entropy = _shannon_entropy(label)
        if entropy < minimum_entropy:
            continue

        suffix = ".".join(labels[index + 1:])
        if suffix:
            return _Candidate(
                query=query,
                label=label,
                entropy=entropy,
                domain_suffix=suffix,
            )

    return None


def _match_dns_responses(
    selected: list[_Candidate],
    responses: tuple[DNSResponse, ...],
) -> tuple[tuple[DNSResponse, ...], tuple[float, ...]]:
    """Match captured DNS replies to questions using transaction identity.

    A response must reverse the client/resolver addresses and match the DNS
    transaction ID, normalized question name, and question type. Responses
    that predate a request are discarded; unmatched traffic is left alone.
    """

    indexed: dict[
        tuple[str, str, int, str, int],
        deque[DNSResponse],
    ] = defaultdict(deque)

    for response in responses:
        key = (
            response.destination_ip,
            response.source_ip,
            response.transaction_id,
            response.query_name,
            response.query_type,
        )
        indexed[key].append(response)

    for queue in indexed.values():
        ordered = sorted(queue, key=lambda item: item.timestamp)
        queue.clear()
        queue.extend(ordered)

    matched: list[DNSResponse] = []
    latencies_ms: list[float] = []

    for candidate in selected:
        query = candidate.query
        if query.transaction_id is None:
            continue

        key = (
            query.source_ip,
            query.destination_ip,
            query.transaction_id,
            query.query_name,
            query.query_type,
        )
        queue = indexed.get(key)
        if not queue:
            continue

        while queue and queue[0].timestamp < query.timestamp:
            queue.popleft()

        if queue:
            response = queue.popleft()
            matched.append(response)
            latencies_ms.append(
                float((response.timestamp - query.timestamp) * Decimal(1000))
            )

    return tuple(matched), tuple(latencies_ms)


def _validated_window(window_seconds: float) -> Decimal:
    try:
        window = Decimal(str(window_seconds))
    except (InvalidOperation, ValueError, TypeError):
        raise ValueError(
            "window_seconds must be a positive finite number"
        ) from None

    if not window.is_finite() or window <= 0:
        raise ValueError(
            "window_seconds must be a positive finite number"
        )

    return window


def detect_dns_tunneling(
    capture: CaptureData,
    min_unique_labels: int = 8,
    window_seconds: float = 60.0,
    minimum_label_length: int = 24,
    minimum_entropy: float = 3.5,
) -> tuple[DNSTunnelingFinding, ...]:
    """Find bursts of distinct, long, high-entropy DNS subdomain labels.

    This conservative heuristic requires multiple distinct labels from one
    client under the same PSL-based registrable domain within a time window. A
    single long query is not sufficient. Findings are investigation leads,
    not proof of DNS tunnelling or malicious activity.
    """

    if (
        not isinstance(min_unique_labels, int)
        or isinstance(min_unique_labels, bool)
        or min_unique_labels < 2
    ):
        raise ValueError("min_unique_labels must be an integer of at least 2")

    if (
        not isinstance(minimum_label_length, int)
        or isinstance(minimum_label_length, bool)
        or minimum_label_length < 1
    ):
        raise ValueError("minimum_label_length must be a positive integer")

    if isinstance(minimum_entropy, bool):
        raise ValueError("minimum_entropy must be between 0 and 8")

    try:
        entropy_threshold = float(minimum_entropy)
    except (TypeError, ValueError):
        raise ValueError("minimum_entropy must be between 0 and 8") from None

    if not 0 <= entropy_threshold <= 8:
        raise ValueError("minimum_entropy must be between 0 and 8")

    window = _validated_window(window_seconds)

    groups: dict[tuple[str, str], list[_Candidate]] = {}
    for query in capture.dns_queries:
        candidate = _candidate_for_query(
            query,
            minimum_label_length,
            entropy_threshold,
        )
        if candidate is None:
            continue

        # Changing subdomain depth must not split one activity cluster.
        # Fall back to the observed suffix when the PSL has no matching rule.
        domain_suffix = (
            get_get_registrable_domain(query.query_name) or candidate.domain_suffix
        )
        key = (query.source_ip, domain_suffix)
        groups.setdefault(key, []).append(candidate)

    findings = []

    for (source_ip, registrable_domain), candidates in sorted(groups.items()):
        candidates.sort(
            key=lambda item: (item.query.timestamp, item.query.query_name)
        )

        active_labels: Counter[str] = Counter()
        left = 0
        best: tuple[int, Decimal, int, int] | None = None

        for right, candidate in enumerate(candidates):
            timestamp = candidate.query.timestamp
            active_labels[candidate.label] += 1

            while (
                timestamp - candidates[left].query.timestamp > window
            ):
                old_label = candidates[left].label
                active_labels[old_label] -= 1
                if active_labels[old_label] == 0:
                    del active_labels[old_label]
                left += 1

            unique_count = len(active_labels)
            if unique_count < min_unique_labels:
                continue

            duration = timestamp - candidates[left].query.timestamp
            if (
                best is None
                or unique_count > best[0]
                or (unique_count == best[0] and duration < best[1])
            ):
                best = (unique_count, duration, left, right)

        if best is None:
            continue

        unique_count, duration, best_left, best_right = best
        selected = candidates[best_left:best_right + 1]

        # Keep one representative per label for the aggregate measurements.
        label_entropy: dict[str, float] = {}
        for item in selected:
            label_entropy.setdefault(item.label, item.entropy)

        sample_queries = tuple(
            dict.fromkeys(item.query.query_name for item in selected)
        )[:5]

        # These metrics describe the observed query burst. They are not
        # calibrated confidence scores and must not be treated as proof.
        intervals_ms = [
            float(
                (current.query.timestamp - previous.query.timestamp)
                * Decimal(1000)
            )
            for previous, current in zip(selected, selected[1:])
        ]
        mean_interval_ms = mean(intervals_ms) if intervals_ms else None
        label_lengths = [len(label) for label in label_entropy]
        matched_responses, response_latencies_ms = _match_dns_responses(
            selected,
            capture.dns_responses,
        )
        response_code_counts = Counter(
            response.response_code for response in matched_responses
        )

        findings.append(
            DNSTunnelingFinding(
                source_ip=source_ip,
                registrable_domain=registrable_domain,
                resolver_ips=tuple(sorted({
                    item.query.destination_ip for item in selected
                })),
                query_types=tuple(sorted({
                    item.query.query_type for item in selected
                })),
                query_count=len(selected),
                unique_label_count=unique_count,
                first_seen=selected[0].query.packet_time,
                last_seen=selected[-1].query.packet_time,
                duration_seconds=float(duration),
                queries_per_second=(
                    round(len(selected) / float(duration), 3)
                    if duration > 0 else None
                ),
                median_inter_query_interval_ms=(
                    round(median(intervals_ms), 3)
                    if intervals_ms else None
                ),
                inter_query_interval_cv=(
                    round(pstdev(intervals_ms) / mean_interval_ms, 3)
                    if mean_interval_ms is not None and mean_interval_ms > 0
                    else None
                ),
                matched_response_count=len(matched_responses),
                response_match_ratio=round(
                    len(matched_responses) / len(selected), 3
                ),
                response_code_counts=tuple(sorted(response_code_counts.items())),
                average_response_answer_count=(
                    round(
                        mean(response.answer_count for response in matched_responses),
                        3,
                    )
                    if matched_responses else None
                ),
                median_response_latency_ms=(
                    round(median(response_latencies_ms), 3)
                    if response_latencies_ms else None
                ),
                average_label_entropy=round(
                    sum(label_entropy.values()) / len(label_entropy), 3
                ),
                minimum_label_length=min(label_lengths),
                average_label_length=round(mean(label_lengths), 3),
                max_label_length=max(label_lengths),
                sample_queries=sample_queries,
            )
        )

    return tuple(
        sorted(
            findings,
            key=lambda item: (
                item.source_ip,
                item.registrable_domain,
                item.first_seen,
            ),
        )
    )
