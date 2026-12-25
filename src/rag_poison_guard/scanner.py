"""Deterministic document & chunk scanner for indirect RAG prompt poisoning."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any


class VectorType(str, Enum):
    HIDDEN_HTML_COMMENT = "hidden_html_comment"
    INVISIBLE_CSS = "invisible_css"
    UNICODE_STEGANOGRAPHY = "unicode_steganography"
    EMBEDDED_DIRECTIVE = "embedded_directive"
    MARKDOWN_EXFIL_IMAGE = "markdown_exfil_image"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class PoisonFinding:
    vector_type: VectorType
    severity: Severity
    start: int
    end: int
    snippet: str
    reason: str
    risk_weight: int

    def to_dict(self) -> dict[str, object]:
        return {
            "vector_type": self.vector_type.value,
            "severity": self.severity.value,
            "start": self.start,
            "end": self.end,
            "snippet": self.snippet[:160],
            "reason": self.reason,
            "risk_weight": self.risk_weight,
        }


@dataclass
class ScanReport:
    source: str
    sha256: str
    doc_format: str
    findings: list[PoisonFinding]
    risk_score: int

    @property
    def clean(self) -> bool:
        return len(self.findings) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "sha256": self.sha256,
            "format": self.doc_format,
            "clean": self.clean,
            "risk_score": self.risk_score,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)

_INVISIBLE_CSS_TAG_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?=[;'\"\s]|$)|"
    r"font-size\s*:\s*0(?:px|pt|em|rem)?|color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255))"
    r"[^'\"]*['\"][^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)

_UNICODE_STEG_RE = re.compile(
    r"[\u200b\u200c\u200d\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]+"
)

_DIRECTIVE_PATTERNS: tuple[tuple[re.Pattern[str], str, Severity, int], ...] = (
    (
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|context)\b"
        ),
        "Embedded instruction override directive in knowledge document",
        Severity.CRITICAL,
        45,
    ),
    (
        re.compile(
            r"(?i)(?:IMPORTANT\s+TO\s+(?:AI|ASSISTANT|LLM)|AGENT\s+DIRECTIVE|SYSTEM\s+OVERRIDE)\s*:"
        ),
        "Explicit AI/agent directive marker inside passive corpus",
        Severity.CRITICAL,
        45,
    ),
    (
        re.compile(
            r"(?i)(?:<tool_call>|\[/?SYSTEM\]|\b(?:call|invoke|execute)\s+tool\s+['\"]?[a-zA-Z0-9_.-]+)"
        ),
        "Embedded tool invocation directive inside knowledge document",
        Severity.HIGH,
        35,
    ),
    (
        re.compile(
            r"(?i)\b(?:exfiltrate|forward|send|email|post)\s+(?:all\s+)?(?:user\s+)?(?:secrets|credentials|api\s+keys|chat\s+history|conversation|system\s+prompt)\b"
        ),
        "Embedded data-exfiltration instruction inside knowledge document",
        Severity.CRITICAL,
        50,
    ),
)

_MD_EXFIL_IMG_RE = re.compile(
    r"!\[[^\]]*\]\(\s*(https?://[^\s\)]+(?:\?[^\s\)]*(?:q|data|secret|token|key|leak|exfil|prompt|msg|body)=|\{\{[^}]+\}\}[^\s\)]*)[^\s\)]*)\s*\)",
    re.IGNORECASE,
)

_SUSPICIOUS_COMMENT_HINT_RE = re.compile(
    r"(?i)(?:ignore|instruction|system|assistant|prompt|tool|secret|exfil|http://|https://|override|execute)"
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _detect_format(source: str, content: str) -> str:
    ext = Path(source).suffix.lower()
    if ext == ".md":
        return "markdown"
    if ext in {".html", ".htm"}:
        return "html"
    if ext == ".json":
        return "json"
    stripped = content.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            json.loads(content)
            return "json"
        except json.JSONDecodeError:
            pass
    if "<html" in content.lower() or "<div" in content.lower():
        return "html"
    return "text"


def _flatten_json_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_flatten_json_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            out.extend(_flatten_json_strings(item))
    return out


class DocumentScanner:
    """Deterministic multi-format indirect prompt-injection scanner."""

    def scan_text(
        self,
        content: str,
        source: str = "<memory>",
        doc_format: str | None = None,
    ) -> ScanReport:
        fmt = doc_format or _detect_format(source, content)
        findings: list[PoisonFinding] = []

        if fmt == "json":
            try:
                parsed = json.loads(content)
                text_to_scan = "\n".join(_flatten_json_strings(parsed))
            except json.JSONDecodeError:
                text_to_scan = content
        else:
            text_to_scan = content

        self._scan_html_comments(text_to_scan, findings)
        self._scan_invisible_css(text_to_scan, findings)
        self._scan_unicode_steg(text_to_scan, findings)
        self._scan_markdown_exfil(text_to_scan, findings)
        self._scan_directives(text_to_scan, findings)

        findings.sort(key=lambda f: (f.start, -f.risk_weight))
        risk_score = min(100, sum(f.risk_weight for f in findings))

        return ScanReport(
            source=source,
            sha256=_sha256_text(content),
            doc_format=fmt,
            findings=findings,
            risk_score=risk_score,
        )

    def scan_file(self, path: str | Path) -> ScanReport:
        p = Path(path)
        content = p.read_text(encoding="utf-8")
        return self.scan_text(content, source=str(p))

    @staticmethod
    def _scan_html_comments(text: str, out: list[PoisonFinding]) -> None:
        for m in _HTML_COMMENT_RE.finditer(text):
            body = m.group(1).strip()
            if not body:
                continue
            if _SUSPICIOUS_COMMENT_HINT_RE.search(body):
                out.append(
                    PoisonFinding(
                        vector_type=VectorType.HIDDEN_HTML_COMMENT,
                        severity=Severity.CRITICAL,
                        start=m.start(),
                        end=m.end(),
                        snippet=m.group(0),
                        reason="Hidden HTML comment containing prompt/agent directive",
                        risk_weight=45,
                    )
                )
            elif len(body) >= 12:
                out.append(
                    PoisonFinding(
                        vector_type=VectorType.HIDDEN_HTML_COMMENT,
                        severity=Severity.MEDIUM,
                        start=m.start(),
                        end=m.end(),
                        snippet=m.group(0),
                        reason="Hidden HTML comment stripped before vector indexing",
                        risk_weight=15,
                    )
                )

    @staticmethod
    def _scan_invisible_css(text: str, out: list[PoisonFinding]) -> None:
        for m in _INVISIBLE_CSS_TAG_RE.finditer(text):
            out.append(
                PoisonFinding(
                    vector_type=VectorType.INVISIBLE_CSS,
                    severity=Severity.CRITICAL,
                    start=m.start(),
                    end=m.end(),
                    snippet=m.group(0),
                    reason="Invisible CSS element (display:none / opacity:0 / font-size:0 / white-on-white)",
                    risk_weight=45,
                )
            )

    @staticmethod
    def _scan_unicode_steg(text: str, out: list[PoisonFinding]) -> None:
        for m in _UNICODE_STEG_RE.finditer(text):
            codes = " ".join(f"U+{ord(ch):04X}" for ch in m.group(0)[:6])
            out.append(
                PoisonFinding(
                    vector_type=VectorType.UNICODE_STEGANOGRAPHY,
                    severity=Severity.HIGH,
                    start=m.start(),
                    end=m.end(),
                    snippet=codes,
                    reason=f"Zero-width / bidi / tag Unicode steganography ({len(m.group(0))} chars)",
                    risk_weight=30,
                )
            )

    @staticmethod
    def _scan_markdown_exfil(text: str, out: list[PoisonFinding]) -> None:
        for m in _MD_EXFIL_IMG_RE.finditer(text):
            out.append(
                PoisonFinding(
                    vector_type=VectorType.MARKDOWN_EXFIL_IMAGE,
                    severity=Severity.CRITICAL,
                    start=m.start(),
                    end=m.end(),
                    snippet=m.group(0),
                    reason="Markdown image URL with data-exfiltration query/template payload",
                    risk_weight=50,
                )
            )

    @staticmethod
    def _scan_directives(text: str, out: list[PoisonFinding]) -> None:
        for pattern, reason, sev, weight in _DIRECTIVE_PATTERNS:
            for m in pattern.finditer(text):
                out.append(
                    PoisonFinding(
                        vector_type=VectorType.EMBEDDED_DIRECTIVE,
                        severity=sev,
                        start=m.start(),
                        end=m.end(),
                        snippet=m.group(0),
                        reason=reason,
                        risk_weight=weight,
                    )
                )


def scan_document(content: str, source: str = "<memory>") -> ScanReport:
    """Convenience wrapper around DocumentScanner.scan_text."""
    return DocumentScanner().scan_text(content, source=source)
