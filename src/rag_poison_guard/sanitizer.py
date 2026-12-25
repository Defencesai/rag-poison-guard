"""CorpusSanitizer: strips poisoned segments, quarantines high-risk chunks, and emits SHA-256 provenance."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .scanner import (
    DocumentScanner,
    PoisonFinding,
    _HTML_COMMENT_RE,
    _INVISIBLE_CSS_TAG_RE,
    _MD_EXFIL_IMG_RE,
    _UNICODE_STEG_RE,
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CleanChunk:
    chunk_id: str
    index: int
    text: str
    sha256: str
    stripped_vectors: int

    def to_dict(self) -> dict[str, object]:
        return {
            "chunk_id": self.chunk_id,
            "index": self.index,
            "sha256": self.sha256,
            "stripped_vectors": self.stripped_vectors,
            "text": self.text,
        }


@dataclass(frozen=True)
class QuarantineRecord:
    chunk_id: str
    index: int
    source: str
    sha256: str
    risk_score: int
    findings: list[PoisonFinding]
    preview: str
    reason: str

    def to_dict(self) -> dict[str, object]:
        return {
            "chunk_id": self.chunk_id,
            "index": self.index,
            "source": self.source,
            "sha256": self.sha256,
            "risk_score": self.risk_score,
            "reason": self.reason,
            "preview": self.preview[:180],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class SanitizeResult:
    source: str
    original_sha256: str
    sanitized_sha256: str
    sanitized_text: str
    clean_chunks: list[CleanChunk]
    quarantined: list[QuarantineRecord]
    stripped_count: int

    def provenance_report(self) -> dict[str, object]:
        return {
            "source": self.source,
            "original_sha256": self.original_sha256,
            "sanitized_sha256": self.sanitized_sha256,
            "total_chunks": len(self.clean_chunks) + len(self.quarantined),
            "clean_chunk_count": len(self.clean_chunks),
            "quarantined_chunk_count": len(self.quarantined),
            "stripped_vectors": self.stripped_count,
            "quarantined": [q.to_dict() for q in self.quarantined],
        }


class CorpusSanitizer:
    """Splits documents into chunks, strips hidden vectors, and quarantines high-risk chunks."""

    def __init__(self, quarantine_threshold: int = 45) -> None:
        self.quarantine_threshold = quarantine_threshold
        self.scanner = DocumentScanner()

    def sanitize_text(self, content: str, source: str = "<memory>") -> SanitizeResult:
        raw_chunks = self._split_chunks(content)
        clean_chunks: list[CleanChunk] = []
        quarantined: list[QuarantineRecord] = []
        total_stripped = 0

        for idx, chunk in enumerate(raw_chunks):
            chunk_id = f"chunk-{idx:04d}"
            report = self.scanner.scan_text(chunk, source=f"{source}#{chunk_id}")

            stripped_text, n_stripped = self._strip_hidden_vectors(chunk)
            total_stripped += n_stripped

            post_report = self.scanner.scan_text(
                stripped_text, source=f"{source}#{chunk_id}"
            )

            if post_report.risk_score >= self.quarantine_threshold:
                quarantined.append(
                    QuarantineRecord(
                        chunk_id=chunk_id,
                        index=idx,
                        source=source,
                        sha256=_sha256(chunk),
                        risk_score=max(report.risk_score, post_report.risk_score),
                        findings=post_report.findings or report.findings,
                        preview=chunk.strip().replace("\n", " "),
                        reason=(
                            f"Residual risk_score={post_report.risk_score} "
                            f">= threshold={self.quarantine_threshold}"
                        ),
                    )
                )
            else:
                cleaned = stripped_text.strip()
                if cleaned:
                    clean_chunks.append(
                        CleanChunk(
                            chunk_id=chunk_id,
                            index=idx,
                            text=cleaned,
                            sha256=_sha256(cleaned),
                            stripped_vectors=n_stripped,
                        )
                    )

        sanitized_text = "\n\n".join(c.text for c in clean_chunks)
        if sanitized_text and not sanitized_text.endswith("\n"):
            sanitized_text += "\n"

        return SanitizeResult(
            source=source,
            original_sha256=_sha256(content),
            sanitized_sha256=_sha256(sanitized_text),
            sanitized_text=sanitized_text,
            clean_chunks=clean_chunks,
            quarantined=quarantined,
            stripped_count=total_stripped,
        )

    def sanitize_file(
        self,
        in_path: str | Path,
        out_path: str | Path | None = None,
    ) -> SanitizeResult:
        src = Path(in_path)
        content = src.read_text(encoding="utf-8")
        res = self.sanitize_text(content, source=str(src))
        if out_path is not None:
            Path(out_path).write_text(res.sanitized_text, encoding="utf-8")
        return res

    @staticmethod
    def _split_chunks(content: str) -> list[str]:
        parts = re.split(r"\n\s*\n+", content.strip())
        return [p for p in parts if p.strip()]

    @staticmethod
    def _strip_hidden_vectors(text: str) -> tuple[str, int]:
        count = 0
        out, n = _HTML_COMMENT_RE.subn("", text)
        count += n
        out, n = _INVISIBLE_CSS_TAG_RE.subn("", out)
        count += n
        out, n = _MD_EXFIL_IMG_RE.subn("", out)
        count += n
        out, n = _UNICODE_STEG_RE.subn("", out)
        count += n
        return out, count
