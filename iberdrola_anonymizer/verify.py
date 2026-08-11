"""
Post-redaction verification.

Re-opens the saved output PDF and checks that:
  1. None of the originally detected PII strings appear in the text layer.
  2. No link/URI annotations remain (scrub should have removed them all).
  3. Regex patterns for NIF, CUPS, IBAN, BIC yield no matches.

Returns a list of VerificationError objects — an empty list means clean.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import List

import fitz

from . import rules
from .detect import Finding


@dataclass
class VerificationError:
    page: int          # 1-based
    kind: str          # "pii_text" | "link_annot" | "regex_match"
    detail: str


def verify(
    out_path: str | os.PathLike,
    original_findings: List[Finding],
) -> List[VerificationError]:
    """
    Open *out_path* and verify that no PII survived redaction.

    *original_findings* is used to build the set of literal strings to check.
    Additional regex checks are always run regardless of the findings list.
    """
    errors: List[VerificationError] = []
    out_path = Path(out_path)

    doc = fitz.open(str(out_path))

    # Build set of non-trivial PII strings from the findings.
    # Exclude values that cannot be PII: percentages, decimals-only, etc.
    _not_pii_re = re.compile(
        r"^\d+[,.]\d+\s*%$"    # decimal percentage:  61,7%  /  47.9%
        r"|^\d+\s*%$"           # integer percentage:  47%
        r"|^\d+[,.]\d+\s*€?$"  # decimal amount:      12,43  /  12,43 €
        r"|^\*+$"               # asterisk mask only:  ****
    )

    pii_strings = {
        f.value.strip()
        for f in original_findings
        if len(f.value.strip()) >= 5
        and f.value.strip().isprintable()
        and not f.value.startswith("xref=")
        and not _not_pii_re.match(f.value.strip())
    }

    for page_idx in range(len(doc)):
        page = doc[page_idx]
        page_no = page_idx + 1

        # --- 1. Literal PII strings ----------------------------------------
        full_text = page.get_text("text")
        for pii in pii_strings:
            if pii in full_text:
                errors.append(VerificationError(page_no, "pii_text", f"Found: {pii!r}"))

        # --- 2. Regex patterns -----------------------------------------------
        words_text = " ".join(w[4] for w in page.get_text("words"))
        for category, pattern in rules.REGEX_PATTERNS:
            for m in pattern.finditer(words_text):
                matched = m.group()
                if not _is_whitelisted(matched) and len(matched) >= 6:
                    errors.append(
                        VerificationError(page_no, "regex_match", f"{category}: {matched!r}")
                    )

        # --- 3. Link / URI annotations ----------------------------------------
        for annot in page.annots():
            if annot.type[1] in ("Link", "Widget"):
                uri = annot.get_uri() or ""
                errors.append(
                    VerificationError(
                        page_no, "link_annot", f"{annot.type[1]} uri={uri[:120]!r}"
                    )
                )

    doc.close()
    return errors


def _is_whitelisted(text: str) -> bool:
    for wl in rules.TEXT_WHITELIST:
        if wl in text or text in wl:
            return True
    return False
