"""
PII detection engine.

Returns a list of Finding objects — each one carries the page index, the
bounding-box rect to redact, a category label and the matched text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Any

import fitz

from . import rules


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    page_idx: int
    rect: fitz.Rect
    category: str
    value: str

    def __repr__(self) -> str:
        return (
            f"Finding(p={self.page_idx + 1} cat={self.category!r} "
            f"rect={list(map(lambda x: round(x, 1), self.rect))} val={self.value!r})"
        )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def detect(doc: fitz.Document) -> List[Finding]:
    """
    Detect all PII in *doc* and return a flat list of Finding objects.

    Two-phase approach:
    1. Extract dynamic data (name, address, contract number) from page 0.
    2. Scan every page for barcode spans/images, regex matches, labeled
       field values and occurrences of the dynamic data.
    """
    dynamic = _extract_dynamic(doc[0])
    findings: List[Finding] = []

    for page_idx in range(len(doc)):
        page = doc[page_idx]
        all_spans = _collect_spans(page)
        findings += _detect_barcode_fonts(page_idx, all_spans)
        findings += _detect_regex_patterns(page_idx, all_spans)
        findings += _detect_labeled_fields(page, page_idx, all_spans)
        findings += _detect_dynamic_data(page, page_idx, dynamic)
        findings += _detect_barcode_images(doc, page, page_idx)

    return findings


# ---------------------------------------------------------------------------
# Dynamic data extraction (phase 1)
# ---------------------------------------------------------------------------

def _extract_dynamic(page: fitz.Page) -> Dict[str, Any]:
    """
    Extract contract-holder specific data from the contract-summary section
    on page 1 so we can search for them on every page.

    Uses span-level matching (not word-clip) to avoid pulling in text from
    adjacent columns that share the same y-coordinates.
    """
    result: Dict[str, Any] = {
        "full_name": "",
        "first_name": "",
        "address_lines": [],
        "contract_number": "",
        "invoice_number": "",
    }

    all_spans = _collect_spans(page)

    def _spans_in_box(x0, y0, x1, y1):
        """Spans whose LEFT edge falls inside the box (allows right overflow)."""
        found = []
        for rect, text, font in all_spans:
            if text.strip() and x0 <= rect.x0 <= x1 and y0 <= rect.y0 <= y1:
                found.append((rect, text, font))
        return sorted(found, key=lambda s: (s[0].y0, s[0].x0))

    def _value_after_label(label_rect: fitz.Rect, max_x_dist: float = 150.0):
        """
        Return value spans that immediately follow *label_rect* on the same
        line (x > label.x1, within *max_x_dist* pt) or on the very next line
        at the same x column (within ±10 pt).
        """
        lx0, ly0, lx1, ly1 = label_rect
        line_h = max(ly1 - ly0, 6.0)
        mid_y = (ly0 + ly1) / 2.0
        same, nxt = [], []
        for rect, text, font in all_spans:
            if not text.strip():
                continue
            span_mid = (rect.y0 + rect.y1) / 2.0
            # Same line: vertically aligned with label AND to the right AND
            # not excessively far (avoids picking up text from other columns).
            if (abs(span_mid - mid_y) <= line_h * 0.4
                    and rect.x0 >= lx1 - 2
                    and rect.x0 <= lx1 + max_x_dist):
                same.append((rect, text, font))
            # Next line: just below the label, same horizontal column.
            elif (rect.y0 >= ly1 - 1
                    and rect.y0 <= ly1 + line_h * 1.5
                    and abs(rect.x0 - lx0) < 10):
                nxt.append((rect, text, font))
        return same or nxt

    # --- Name (directly below the "Titular" header in the left column) ----
    # Left column spans: x0 < 152 pt (right column starts at ~153 pt with "Potencia:")
    titular_hits = page.search_for("Titular")
    if titular_hits:
        tr = titular_hits[0]
        name_spans = _spans_in_box(tr.x0 - 3, tr.y1, 152, tr.y1 + 25)
        if name_spans:
            # All name parts should be on a single line; take the first line.
            first_y = name_spans[0][0].y0
            line_parts = [s[1].strip() for s in name_spans if abs(s[0].y0 - first_y) < 4]
            result["full_name"] = " ".join(line_parts)
            result["first_name"] = result["full_name"].split()[0] if result["full_name"] else ""

    # --- Supply address (below "Dirección de suministro:", left column) ----
    dir_hits = page.search_for("Dirección de suministro:")
    if dir_hits:
        dr = dir_hits[0]
        # Left column: x0 between dr.x0-3 and 152
        addr_spans = _spans_in_box(dr.x0 - 3, dr.y1, 152, dr.y1 + 44)
        lines: Dict[int, List[str]] = {}
        for rect, text, _ in addr_spans:
            bucket = round(rect.y0 / 4)
            lines.setdefault(bucket, []).append(text.strip())
        result["address_lines"] = [" ".join(parts) for _, parts in sorted(lines.items())]

    # --- Contract number (right of or below "Nº DE CONTRATO:") --------------
    for label in ("Nº DE CONTRATO:",):
        hits = page.search_for(label)
        if hits:
            value_spans = _value_after_label(hits[0])
            if value_spans:
                result["contract_number"] = " ".join(
                    s[1].strip() for s in sorted(value_spans, key=lambda s: s[0].x0)
                )

    # --- Invoice number (right of or below "Nº FACTURA:") -------------------
    for label in ("Nº FACTURA:",):
        hits = page.search_for(label)
        if hits:
            value_spans = _value_after_label(hits[0])
            if value_spans:
                result["invoice_number"] = " ".join(
                    s[1].strip() for s in sorted(value_spans, key=lambda s: s[0].x0)
                )

    return result


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def _collect_spans(page: fitz.Page) -> List[Tuple[fitz.Rect, str, str]]:
    """Return [(rect, text, font_name)] for every text span on the page."""
    spans = []
    for block in page.get_text("dict", flags=0)["blocks"]:
        if block.get("type") != 0:
            continue
        for line in block["lines"]:
            for span in line["spans"]:
                rect = fitz.Rect(span["bbox"])
                spans.append((rect, span["text"], span["font"]))
    return spans


def _detect_barcode_fonts(
    page_idx: int, spans: List[Tuple[fitz.Rect, str, str]]
) -> List[Finding]:
    """Flag every span whose font is a known barcode glyph font."""
    findings = []
    for rect, text, font in spans:
        base = font.split("+")[-1]  # strip subset prefix like "DNOODH+"
        if base in rules.BARCODE_FONTS:
            findings.append(Finding(page_idx, rect, "barcode_font", text[:40]))
    return findings


def _detect_regex_patterns(
    page_idx: int, spans: List[Tuple[fitz.Rect, str, str]]
) -> List[Finding]:
    """Apply each regex from rules.REGEX_PATTERNS to every span."""
    findings = []
    for rect, text, font in spans:
        stripped = text.strip()
        if not stripped:
            continue
        if _is_whitelisted(stripped):
            continue
        for category, pattern in rules.REGEX_PATTERNS:
            for m in pattern.finditer(stripped):
                matched = m.group()
                if _is_whitelisted(matched):
                    continue
                # Map the match back to a sub-rect using character offsets.
                sub_rect = _match_rect(rect, stripped, m.start(), m.end())
                findings.append(Finding(page_idx, sub_rect, category, matched))
    return findings


def _detect_labeled_fields(
    page: fitz.Page,
    page_idx: int,
    all_spans: List[Tuple[fitz.Rect, str, str]],
) -> List[Finding]:
    """
    For each labeled field definition, locate the label on the page and
    redact the value that follows it (same line to the right, or next line
    in the same column).
    """
    findings = []

    for label_text, redact_label, max_extra_lines in rules.LABELED_FIELDS:
        hits = page.search_for(label_text)
        for label_rect in hits:
            if redact_label:
                findings.append(Finding(page_idx, label_rect, "labeled_field_label", label_text))

            lx0, ly0, lx1, ly1 = label_rect
            line_h = max(ly1 - ly0, 6.0)
            mid_y = (ly0 + ly1) / 2.0

            same_line_spans = []
            next_line_spans_by_row: List[List[Tuple[fitz.Rect, str, str]]] = []

            for extra in range(1, max_extra_lines + 1):
                next_line_spans_by_row.append([])

            for rect, text, font in all_spans:
                if not text.strip():
                    continue
                rx0, ry0, rx1, ry1 = rect
                span_mid_y = (ry0 + ry1) / 2.0

                # Same line: centre within ±40% of line height from label centre
                if abs(span_mid_y - mid_y) <= line_h * 0.4 and rx0 >= lx1 - 2:
                    same_line_spans.append((rect, text, font))
                    continue

                # Subsequent lines: within 1.5× line height below label bottom,
                # and horizontally close to the label start (same column layout)
                if max_extra_lines > 0:
                    for extra_idx in range(max_extra_lines):
                        row_y0 = ly1 + extra_idx * line_h
                        row_y1 = ly1 + (extra_idx + 1) * line_h * 1.6
                        if row_y0 <= ry0 < row_y1 and abs(rx0 - lx0) < 30:
                            next_line_spans_by_row[extra_idx].append((rect, text, font))
                            break

            for rect, text, _ in same_line_spans:
                if not _looks_like_pii_value(text):
                    continue
                findings.append(Finding(page_idx, rect, f"labeled_value:{label_text[:30]}", text))

            for row in next_line_spans_by_row:
                for rect, text, _ in row:
                    findings.append(
                        Finding(page_idx, rect, f"labeled_value_cont:{label_text[:30]}", text)
                    )

    return findings


def _detect_dynamic_data(
    page: fitz.Page, page_idx: int, dynamic: Dict[str, Any]
) -> List[Finding]:
    """
    Search every page for the dynamically extracted name, first name, and
    each address line.  Also catches the postal block and the promotional
    "FIRSTNAME, tienes…" span.
    """
    findings = []

    def search(text: str, category: str) -> None:
        if not text:
            return
        for r in page.search_for(text):
            findings.append(Finding(page_idx, r, category, text))

    # Full name (postal block + contract section)
    search(dynamic["full_name"], "full_name")

    # First name alone — catches "<FIRSTNAME>, tienes 6,68 €" loyalty promo span
    if dynamic["first_name"] and len(dynamic["first_name"]) >= 4:
        for r in page.search_for(dynamic["first_name"]):
            findings.append(Finding(page_idx, r, "first_name", dynamic["first_name"]))

    # Each address line
    for addr_line in dynamic["address_lines"]:
        if len(addr_line) >= 5:
            search(addr_line, "address_line")

    # Contract number (also appears in postal routing strings)
    search(dynamic["contract_number"], "contract_number")

    # Invoice number
    search(dynamic["invoice_number"], "invoice_number")

    # Postal franking code (Dialog font, "ind-AY-ele-008 …")
    for rect, text, font in _collect_spans(page):
        if "Dialog" in font and rules.POSTAL_FRANKING_RE.search(text):
            findings.append(Finding(page_idx, rect, "postal_franking", text[:60]))

    return findings


def _detect_barcode_images(
    doc: fitz.Document, page: fitz.Page, page_idx: int
) -> List[Finding]:
    """
    Flag images that are very likely barcodes or QR codes:
      1. Grayscale images (colorspace n == 1 in extract_image)
      2. Large colour images with a high aspect ratio (postal barcode strip)
    """
    findings = []
    for img_info in page.get_images(full=True):
        xref = img_info[0]
        orig_w, orig_h = img_info[2], img_info[3]
        try:
            extracted = doc.extract_image(xref)
        except Exception:
            continue

        colorspace_n = extracted.get("colorspace", 3)
        is_grayscale = colorspace_n == rules.BARCODE_COLORSPACE_N

        pixel_area = orig_w * orig_h
        aspect = max(orig_w, orig_h) / max(min(orig_w, orig_h), 1)
        is_large_barcode = (
            pixel_area >= rules.POSTAL_BARCODE_MIN_PIXELS
            and aspect >= rules.POSTAL_BARCODE_MIN_ASPECT
        )

        if is_grayscale or is_large_barcode:
            try:
                bbox = page.get_image_bbox(img_info)
            except Exception:
                continue
            label = "barcode_image_gray" if is_grayscale else "barcode_image_wide"
            findings.append(Finding(page_idx, bbox, label, f"xref={xref}"))

    return findings


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def _is_whitelisted(text: str) -> bool:
    """Return True if *text* overlaps with any whitelisted value."""
    for wl in rules.TEXT_WHITELIST:
        if wl in text or text in wl:
            return True
    return False


def _get_words_in_clip(
    page: fitz.Page, clip: fitz.Rect
) -> List[Tuple[float, float, float, float, str]]:
    """
    Return words found inside *clip*, each as (x0, y0, x1, y1, word_text),
    sorted left-to-right.
    """
    words = page.get_text("words", clip=clip)
    return sorted(words, key=lambda w: w[0])


def _group_words_into_lines(
    words: List[Tuple[float, float, float, float, str]]
) -> List[str]:
    """Group word tuples into text lines using y-bucketing."""
    if not words:
        return []
    lines: Dict[int, List[str]] = {}
    for w in words:
        bucket = round(w[1] / 4)  # 4-pt bucket
        lines.setdefault(bucket, []).append(w[4])
    return [" ".join(lines[k]) for k in sorted(lines)]


_NOT_PII_RE = re.compile(
    r"^\d+[,.]\d+\s*%$"    # decimal percentage:  61,7%  /  47.9%
    r"|^\d+\s*%$"           # integer percentage:  47%
    r"|^\d+[,.]\d+\s*€?$"  # decimal amount:      12,43  /  12,43 €
    r"|^\*+$"               # asterisk mask only:  ****
)


def _looks_like_pii_value(text: str) -> bool:
    """
    Return True if the text could plausibly be a PII value (name, ID, address…).
    Returns False for numeric-only/percentage values that come from bill tables.
    """
    t = text.strip()
    if not t:
        return False
    # Pure numeric / percentage / decimal content is not PII.
    if _NOT_PII_RE.match(t):
        return False
    # Very short values (1-2 chars) are not worth redacting.
    if len(t) < 3:
        return False
    return True


def _match_rect(
    span_rect: fitz.Rect, text: str, start: int, end: int
) -> fitz.Rect:
    """
    Estimate the bounding rect of a substring [start:end] within *span_rect*
    by linear interpolation of character positions.
    If the text is empty or the match covers the whole span, return the
    full span rect.
    """
    n = len(text)
    if n == 0 or (start == 0 and end == n):
        return span_rect

    x0 = span_rect.x0 + (span_rect.x1 - span_rect.x0) * start / n
    x1 = span_rect.x0 + (span_rect.x1 - span_rect.x0) * end / n
    return fitz.Rect(x0, span_rect.y0, x1, span_rect.y1)
