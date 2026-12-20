"""Local-first Markdown retrieval index.

Reads Markdown documents from a directory, splits them into heading-anchored
chunks, and scores chunks against a query using a combination of:

* keyword overlap (exact token matches, case-insensitive)
* token-set similarity (Jaccard over query tokens vs chunk tokens)
* a title bonus when query tokens appear in the document title

Each hit carries its source document path, section heading, chunk text, and a
stable citation string so an analyst can trace every retrieved fact back to its
origin. All processing is offline and deterministic.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-/:]*")


@dataclass(frozen=True)
class Chunk:
    """A searchable unit of a document with its provenance."""

    doc_id: str
    title: str
    section: str
    text: str
    citation: str

    def to_dict(self) -> dict:
        return {
            "doc_id": self.doc_id,
            "title": self.title,
            "section": self.section,
            "text": self.text,
            "citation": self.citation,
        }


def _tokens(text: str) -> set[str]:
    return {t.lower() for t in _TOKEN_RE.findall(text) if len(t) > 1}


def chunk_document(doc_id: str, title: str, text: str) -> list[Chunk]:
    """Split a Markdown document into heading-anchored chunks.

    Each chunk begins at a heading and runs until the next heading of the same
    or higher level. Returns chunks in document order. The document title is
    used as the section for content before the first heading.
    """
    lines = text.split("\n")
    chunks: list[Chunk] = []
    current_section = title
    current_lines: list[str] = []

    def flush() -> None:
        nonlocal current_lines
        if current_lines:
            body = "\n".join(current_lines).strip()
            if body:
                citation = f"{doc_id}#{current_section.lower().replace(' ', '-')}"
                chunks.append(
                    Chunk(
                        doc_id=doc_id,
                        title=title,
                        section=current_section,
                        text=body,
                        citation=citation,
                    )
                )
            current_lines = []

    for line in lines:
        m = _HEADING_RE.match(line)
        if m:
            flush()
            current_section = m.group(2).strip()
        else:
            current_lines.append(line)
    flush()
    if not chunks:
        # No headings: treat the whole document as one chunk.
        body = text.strip()
        if body:
            citation = f"{doc_id}#overview"
            chunks.append(
                Chunk(
                    doc_id=doc_id,
                    title=title,
                    section="overview",
                    text=body,
                    citation=citation,
                )
            )
    return chunks


@dataclass
class PlaybookIndex:
    """In-memory index of Markdown documents.

    Documents are added with :meth:`add_document` or loaded from a directory
    with :meth:`from_directory`. Queries return sorted hit lists via
    :meth:`search`.
    """

    chunks: list[Chunk] = field(default_factory=list)

    @classmethod
    def from_directory(cls, directory: str | Path) -> "PlaybookIndex":
        """Load every ``*.md`` file under ``directory`` (non-recursive)."""
        idx = cls()
        path = Path(directory)
        if not path.is_dir():
            return idx
        for md in sorted(path.glob("*.md")):
            text = md.read_text(encoding="utf-8", errors="replace")
            title = md.stem.replace("_", " ").title()
            idx.chunks.extend(chunk_document(md.stem, title, text))
        return idx

    def add_document(self, doc_id: str, title: str, text: str) -> None:
        self.chunks.extend(chunk_document(doc_id, title, text))

    def _score(self, query_tokens: set[str], chunk: Chunk) -> float:
        if not query_tokens:
            return 0.0
        # Match against body text, document title, and section heading so
        # rule names and entity terms surface the right playbook even when
        # they only appear in a section title.
        chunk_tokens = (
            _tokens(chunk.text) | _tokens(chunk.title) | _tokens(chunk.section)
        )
        title_tokens = _tokens(chunk.title)

        exact = len(query_tokens & chunk_tokens)
        if exact == 0 and not (query_tokens & title_tokens):
            return 0.0

        jaccard = len(query_tokens & chunk_tokens) / max(
            1, len(query_tokens | chunk_tokens)
        )
        title_bonus = 0.3 if query_tokens & title_tokens else 0.0
        # Coverage: what fraction of the query appears in this chunk.
        coverage = len(query_tokens & chunk_tokens) / max(1, len(query_tokens))
        return coverage + 0.5 * jaccard + title_bonus

    def search(self, query: str, top_k: int = 5) -> list[Chunk]:
        """Return up to ``top_k`` chunks most relevant to ``query``.

        Results are deterministic: sorted by score descending, then by
        document order for ties. Chunks with a score of 0 are excluded.
        """
        query_tokens = _tokens(query)
        scored = [
            (score, i, chunk)
            for i, chunk in enumerate(self.chunks)
            if (score := self._score(query_tokens, chunk)) > 0
        ]
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [chunk for _, _, chunk in scored[:top_k]]


def default_index_path() -> str:
    """Resolve the default playbook directory from env or a sensible default."""
    return os.environ.get("SOC_PLAYBOOK_DIR", "docs/playbooks")
