#!/usr/bin/env python3
"""
anonymize.py — Iberdrola Bill Anonymizer
=========================================

Usage examples
--------------
# Anonymise a single bill
python3 anonymize.py factura.pdf

# Anonymise all bills in a folder, write output to ./salida/
python3 anonymize.py ~/Downloads/facturas_luz_quart -o ./salida

# Inspect PII without writing any output
python3 anonymize.py factura.pdf --inspect

# Generate PNG previews of the anonymised pages alongside the PDF
python3 anonymize.py factura.pdf --preview

# Keep the invoice number (Nº FACTURA) visible — useful for book-keeping
python3 anonymize.py factura.pdf --keep-invoice-number
"""
# ---------------------------------------------------------------------------
# Auto-bootstrap: if PyMuPDF (fitz) is not importable with the current
# interpreter, re-exec this script using the .venv inside the project folder.
# This lets you run  `python3 anonymize.py …`  without activating the venv.
# ---------------------------------------------------------------------------
import os as _os, sys as _sys

try:
    import fitz as _fitz_check  # noqa: F401
except ModuleNotFoundError:
    _here = _os.path.dirname(_os.path.abspath(__file__))
    for _candidate in (
        _os.path.join(_here, ".venv", "bin", "python3"),
        _os.path.join(_here, ".venv", "bin", "python"),
    ):
        if _os.path.isfile(_candidate):
            _os.execv(_candidate, [_candidate] + _sys.argv)
    _sys.exit(
        "ERROR: PyMuPDF (fitz) not found and no .venv detected.\n"
        "Run:  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
    )
# ---------------------------------------------------------------------------

import argparse
import json
import sys
import time
from pathlib import Path
from typing import List, Optional

import fitz

from iberdrola_anonymizer.detect import detect, Finding
from iberdrola_anonymizer.redact import apply_redactions, scrub_and_save
from iberdrola_anonymizer.verify import verify, VerificationError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _billing_period(doc: fitz.Document) -> str:
    """
    Derive a safe billing-period string (e.g. "2026-07") from the first page.
    Falls back to "unknown" if not found.
    """
    try:
        page = doc[0]
        hits = page.search_for("PERIODO DE FACTURACIÓN:")
        if hits:
            r = hits[0]
            # Look for the date line just below (within 20 pt)
            clip = fitz.Rect(r.x0 - 5, r.y1, r.x0 + 250, r.y1 + 20)
            words = page.get_text("words", clip=clip)
            if words:
                # Expect "dd/mm/yyyy - dd/mm/yyyy"  →  pick the end-date year/month
                full = " ".join(w[4] for w in sorted(words, key=lambda w: w[0]))
                # Extract last date in the string: d/m/yyyy pattern
                import re
                dates = re.findall(r"\d{2}/\d{2}/(\d{4})", full)
                months = re.findall(r"\d{2}/(\d{2})/\d{4}", full)
                if dates and months:
                    return f"{dates[-1]}-{months[-1]}"
    except Exception:
        pass
    return "unknown"


def _safe_output_name(doc: fitz.Document, suffix: str = "_anon") -> str:
    """Return a filename like 'factura_2026-07_anon.pdf' (no contract number)."""
    period = _billing_period(doc)
    return f"factura_{period}{suffix}.pdf"


def _filter_findings(
    findings: List[Finding],
    keep_invoice: bool,
    anonymize_address: bool,
) -> List[Finding]:
    out = findings
    if keep_invoice:
        out = [
            f for f in out
            if "invoice_number" not in f.category
            and "labeled_value:Nº FACTURA:" not in f.category
        ]
    if not anonymize_address:
        # Keep the supply address visible by default so the bill can be
        # identified by its property address.
        # Note: the fiscal address (Dirección fiscal) is always redacted
        # because it may be the owner's personal home address.
        out = [f for f in out if f.category != "address_line"]
    return out


def _dump_inspect(findings: List[Finding], pdf_path: Path) -> None:
    """Print an inspect report to stdout (JSON)."""
    data = []
    for f in findings:
        data.append(
            {
                "page": f.page_idx + 1,
                "category": f.category,
                "value": f.value,
                "rect": [round(x, 2) for x in f.rect],
            }
        )
    print(json.dumps({"source": str(pdf_path), "findings": data}, indent=2, ensure_ascii=False))


def _generate_previews(out_pdf: Path) -> None:
    """Render each page of *out_pdf* to a PNG next to it."""
    doc = fitz.open(str(out_pdf))
    for page_idx in range(len(doc)):
        page = doc[page_idx]
        mat = fitz.Matrix(2, 2)   # 2× zoom → ~144 DPI
        pix = page.get_pixmap(matrix=mat, alpha=False)
        png_path = out_pdf.parent / f"{out_pdf.stem}_page{page_idx + 1}.png"
        pix.save(str(png_path))
        print(f"  preview → {png_path}")
    doc.close()


# ---------------------------------------------------------------------------
# Core processing
# ---------------------------------------------------------------------------

def process_one(
    pdf_path: Path,
    out_dir: Path,
    inspect_only: bool = False,
    generate_preview: bool = False,
    keep_invoice: bool = False,
    anonymize_address: bool = False,
) -> bool:
    """
    Anonymise *pdf_path* and write results to *out_dir*.

    Returns True on success (or inspect-only), False if verification fails.
    """
    print(f"\n{'─' * 60}")
    print(f"  Input : {pdf_path}")

    t0 = time.monotonic()
    doc = fitz.open(str(pdf_path))

    findings = detect(doc)
    findings = _filter_findings(findings, keep_invoice, anonymize_address)

    print(f"  Found : {len(findings)} PII regions across {len(doc)} pages")
    for cat, count in _count_by_category(findings).items():
        print(f"          {count:3d}×  {cat}")

    if inspect_only:
        _dump_inspect(findings, pdf_path)
        doc.close()
        return True

    # Determine output path
    out_pdf = out_dir / _safe_output_name(doc)
    # Avoid clobbering if multiple bills share the same period
    if out_pdf.exists():
        stem = out_pdf.stem
        out_pdf = out_dir / f"{stem}_{pdf_path.stem[-4:]}.pdf"

    # Apply redactions in-place on the open doc
    apply_redactions(doc, findings)
    scrub_and_save(doc, out_pdf)
    doc.close()

    elapsed = time.monotonic() - t0
    print(f"  Output: {out_pdf}  ({elapsed:.1f}s)")

    # Save report JSON
    report_path = out_pdf.with_suffix(".report.json")
    _write_report(findings, pdf_path, out_pdf, report_path)
    print(f"  Report: {report_path}")

    # Verification
    errors = verify(out_pdf, findings)
    if errors:
        print(f"  ⚠  VERIFICATION FAILED — {len(errors)} issue(s):")
        for e in errors:
            print(f"     page {e.page}: [{e.kind}] {e.detail}")
        return False
    else:
        print("  ✓  Verification passed — no PII detected in output")

    # Preview
    if generate_preview:
        _generate_previews(out_pdf)

    return True


# ---------------------------------------------------------------------------
# Auxiliary helpers
# ---------------------------------------------------------------------------

def _count_by_category(findings: List[Finding]) -> dict:
    counts: dict = {}
    for f in findings:
        counts[f.category] = counts.get(f.category, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def _write_report(
    findings: List[Finding], src: Path, out: Path, report_path: Path
) -> None:
    data = {
        "source": str(src),
        "output": str(out),
        "total_findings": len(findings),
        "findings": [
            {
                "page": f.page_idx + 1,
                "category": f.category,
                "value": f.value,
                "rect": [round(x, 2) for x in f.rect],
            }
            for f in findings
        ],
    }
    report_path.write_text(
        json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Anonymise personal data in Iberdrola electricity bills (PDF).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("input", help="PDF file or folder containing PDFs")
    p.add_argument(
        "-o", "--output-dir",
        default="./anonymised",
        help="Directory for output files (default: ./anonymised)",
    )
    p.add_argument(
        "--inspect",
        action="store_true",
        help="Print detected PII as JSON and exit without writing any PDF",
    )
    p.add_argument(
        "--preview",
        action="store_true",
        help="Generate PNG previews of each anonymised page",
    )
    p.add_argument(
        "--keep-invoice-number",
        action="store_true",
        dest="keep_invoice",
        help="Do not redact the invoice number (Nº FACTURA)",
    )
    p.add_argument(
        "--anonymize-address",
        action="store_true",
        dest="anonymize_address",
        help=(
            "Also redact the supply address (Dirección de suministro). "
            "By default the supply address is kept visible so the bill "
            "can be identified by its property. "
            "The fiscal address (Dirección fiscal) is always redacted."
        ),
    )
    return p


def main(argv: Optional[List] = None) -> int:
    args = _build_parser().parse_args(argv)

    input_path = Path(args.input).expanduser().resolve()
    out_dir = Path(args.output_dir).expanduser().resolve()

    if not args.inspect:
        out_dir.mkdir(parents=True, exist_ok=True)

    # Collect input files
    if input_path.is_dir():
        pdf_files = sorted(input_path.glob("*.pdf"))
        if not pdf_files:
            print(f"No PDF files found in {input_path}", file=sys.stderr)
            return 1
    elif input_path.is_file() and input_path.suffix.lower() == ".pdf":
        pdf_files = [input_path]
    else:
        print(f"Input must be a PDF file or a folder: {input_path}", file=sys.stderr)
        return 1

    print(f"Processing {len(pdf_files)} file(s)…")

    all_ok = True
    for pdf in pdf_files:
        ok = process_one(
            pdf,
            out_dir,
            inspect_only=args.inspect,
            generate_preview=args.preview,
            keep_invoice=args.keep_invoice,
            anonymize_address=args.anonymize_address,
        )
        if not ok:
            all_ok = False

    print("\nDone.")
    return 0 if all_ok else 2


if __name__ == "__main__":
    sys.exit(main())
