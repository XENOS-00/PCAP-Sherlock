"""Read and parse PCAP and PCAPNG capture files."""

import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pcapkit import extract
from pcapkit.utilities.warnings import (
    ExtractionWarning,
    ProtocolWarning,
    SchemaWarning,
)


class CaptureReadError(Exception):
    """Raised when a capture file cannot be parsed."""


@dataclass(frozen=True)
class CaptureData:
    """Store parsed capture information."""

    path: Path
    extraction: Any

    @property
    def packet_count(self) -> int:
        """Return the number of parsed packets."""
        return len(self.extraction.frame)


def load_capture(file_path: str | Path) -> CaptureData:
    """Load and parse a PCAP or PCAPNG file."""

    path = Path(file_path).expanduser()

    if not path.exists():
        raise FileNotFoundError(f"Capture file not found: {path}")

    if not path.is_file():
        raise ValueError(f"Input path is not a file: {path}")

    try:
        with warnings.catch_warnings():
            # Normal end-of-file is expected after the final packet.
            warnings.filterwarnings(
                "ignore",
                message="^EOF reached$",
                category=ExtractionWarning,
            )

            # Reject PCAP records whose declared captured length
            # exceeds the bytes actually available in the file.
            warnings.filterwarnings(
                "error",
                message=r"^PCAP: \[Frame \d+\] captured length \d+ runs past the data",
                category=ProtocolWarning,
            )

            # Reject invalid PCAPNG packet lengths.
            warnings.filterwarnings(
                "error",
                message=r"^packet length < 0:",
                category=SchemaWarning,
            )

            # Reject malformed or truncated PCAPNG blocks.
            warnings.filterwarnings(
                "error",
                message=(
                    r"^PCAP-NG: \[Block \d+\].*(?:"
                    r"block length mismatch:|"
                    r"captured length .* runs past the block|"
                    r"block length .* exceeds .* left in the file; block truncated|"
                    r"block truncated; kept as captured"
                    r")"
                ),
                category=ProtocolWarning,
            )

            extraction = extract(
                str(path.resolve()),
                store=True,
                verbose=False,
            )

    except Exception as exc:
        raise CaptureReadError(
            f"Unable to parse capture file '{path.name}': {exc}"
        ) from exc

    return CaptureData(
        path=path.resolve(),
        extraction=extraction,
    )