"""rag-poison-guard: Knowledge-base & RAG ingestion sanitizer."""

from .sanitizer import (
    CleanChunk,
    CorpusSanitizer,
    QuarantineRecord,
    SanitizeResult,
)
from .scanner import (
    DocumentScanner,
    PoisonFinding,
    ScanReport,
    Severity,
    VectorType,
    scan_document,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CleanChunk",
    "CorpusSanitizer",
    "DocumentScanner",
    "PoisonFinding",
    "QuarantineRecord",
    "SanitizeResult",
    "ScanReport",
    "Severity",
    "VectorType",
    "scan_document",
]
