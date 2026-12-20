"""Local-first retrieval index for security playbooks and incident reports.

MiniRAG-inspired but dependency-free: keyword scoring plus token-set
similarity over Markdown chunks, returning each hit with its source document
and a stable citation. No embeddings, no network, no heavy dependencies.
"""
from .index import PlaybookIndex, chunk_document

__all__ = ["PlaybookIndex", "chunk_document"]
