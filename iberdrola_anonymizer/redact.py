"""
Redaction engine.

Applies Finding rectangles to the PDF using PyMuPDF's built-in redaction API
(add_redact_annot + apply_redactions), then scrubs metadata / links / widgets
and saves a hardened output file.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Dict

import fitz

from .detect import Finding


# Black fill colour used for all redaction rectangles.
_REDACT_FILL = (0.0, 0.0, 0.0)


def apply_redactions(doc: fitz.Document, findings: List[Finding]) -> None:
    """
    Add redaction annotations for every Finding and apply them in-place.

    Images are handled with mode 1 (remove overlapping images) so that
    barcode images whose bboxes we explicitly flag are deleted from the
    content stream — not just blacked out.
    """
    # Group findings by page index.
    by_page: Dict[int, List[Finding]] = {}
    for f in findings:
        by_page.setdefault(f.page_idx, []).append(f)

    for page_idx, page_findings in by_page.items():
        page = doc[page_idx]

        for f in page_findings:
            # Inflate rect by 1 pt on each side to avoid hair-line remnants.
            r = f.rect + (-1, -1, 1, 1)
            # Clip to page bounds.
            r = r & page.rect
            if r.is_empty:
                continue
            page.add_redact_annot(r, fill=_REDACT_FILL)

        # images=1  → remove images whose bbox overlaps any redact annotation
        # graphics=0 → leave vector graphics untouched (charts, pie slices, etc.)
        # text=0    → remove underlying text glyphs
        page.apply_redactions(images=1, graphics=0, text=0)


def scrub_and_save(doc: fitz.Document, out_path: str | os.PathLike) -> None:
    """
    Scrub the document (metadata, links, widgets, hidden text, …) and save
    it with maximum garbage-collection and re-compression.
    """
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    doc.scrub(
        attached_files=True,
        clean_pages=True,
        embedded_files=True,
        hidden_text=True,
        javascript=True,
        metadata=True,
        redactions=True,
        redact_images=0,     # images already handled by apply_redactions
        remove_links=True,   # removes all URI/GoTo link annotations
        reset_fields=True,   # clears widget form fields
        reset_responses=True,
        thumbnails=True,
        xml_metadata=True,
    )

    # garbage=4: collect unused objects + remove duplicate streams
    # deflate=True: re-compress streams
    # clean=True: sanitise content streams
    doc.save(
        str(out_path),
        garbage=4,
        deflate=True,
        clean=True,
    )
