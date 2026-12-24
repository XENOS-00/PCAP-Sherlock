"""Read and parse PCAP and PCAPNG capture files."""

import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pcapkit import extract
from pcapkit.utilities.warnings import ExtractionWarning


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
            warnings.filterwarnings(
                "ignore",
                message="^EOF reached$",
                category=ExtractionWarning,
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