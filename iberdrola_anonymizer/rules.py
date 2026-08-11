"""
Detection rules: barcode fonts, labeled-field definitions, regex patterns and whitelist.
"""

import re

# --------------------------------------------------------------------------
# Barcode / glyph-font names — any span rendered in these fonts is a barcode.
# --------------------------------------------------------------------------
BARCODE_FONTS: frozenset = frozenset({"AllAndNone"})

# --------------------------------------------------------------------------
# Labeled fields
# Each entry:  (label_text, redact_label_itself, max_extra_lines_below)
#
# "max_extra_lines_below" covers multi-line values (e.g. postal address after
# "Dirección fiscal:").  Set to 0 when the value is always on the same line.
# --------------------------------------------------------------------------
LABELED_FIELDS: list = [
    # Page 2 — detail block
    ("NIF titular del contrato:",                   False, 0),
    ("Nº contador:",                                False, 0),
    ("IBAN:",                                       False, 0),
    ("BIC:",                                        False, 0),
    ("Código de mandato:",                          False, 0),
    ("Número de contrato de acceso:",               False, 0),
    ("Identificación punto de suministro (CUPS):", False, 0),
    # Page 1 — contract summary box
    ("Nº DE CONTRATO:",                             False, 1),
    ("Nº FACTURA:",                                 False, 1),
    # Fiscal address (label + up to 2 continuation lines)
    ("Dirección fiscal:",                           True,  2),
    # Postal routing header (tiny font on right of page 1)
    # The "DY 910 M S" + contract routing code span follows on the same line.
    # The label itself is the routing prefix — redact everything.
    ("DY 910 M S",                                  True,  0),
]

# --------------------------------------------------------------------------
# Regex patterns applied to every span.
# Tuple: (category_name, compiled_pattern)
# --------------------------------------------------------------------------
REGEX_PATTERNS: list = [
    # Spanish NIF / NIE
    ("NIF_NIE",       re.compile(r"\b\d{8}[A-Z]\b")),
    # CUPS (ES + 16 digits + 2 letters, with optional spaces)
    ("CUPS",          re.compile(r"\bES[\s\d]{16,22}\s*[A-Z]{2}\b")),
    # Spanish IBAN (ES + 2 digits + up to 20 digits/spaces/asterisks)
    ("IBAN_ES",       re.compile(r"\bES\d{2}[\s\d\*]{16,28}\b")),
    # SWIFT BIC for Spanish banks (XXXX + ES + 2 + optional 3)
    ("BIC_SWIFT",     re.compile(r"\b[A-Z]{4}ES[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b")),
    # Long numeric postal routing identifier (≥18 consecutive digits)
    ("POSTAL_NUM",    re.compile(r"\b\d{18,}\b")),
]

# --------------------------------------------------------------------------
# Exact strings / substrings that must NEVER be redacted, even if a regex
# matches them.  Covers Iberdrola corporate data and public phone numbers.
# --------------------------------------------------------------------------
TEXT_WHITELIST: frozenset = frozenset({
    # Iberdrola / i-DE corporate identifiers
    "A-95758389",
    "CIF A-95758389",
    "IBERDROLA",
    "i-DE",
    # Public telephone numbers
    "900 225 235",
    "900171171",
    "900 22 45 22",
    "960 88 24 67",
    "960 88 24 68",
    "963866000",
    # Iberdrola postal boxes / Madrid / Bilbao zips
    "61175",
    "61090",
    "28080",
    "28033",
    "48009",
    # Web addresses
    "www.iberdrola.es",
    "www.i-de.es",
    "gdo.cnmc.es",
    "comparador.cnmc.gob.es",
    "clientes@tuiberdrola.es",
    # Registro Mercantil folio numbers that appear near Iberdrola CIF
    "5448",
    "BI-63981",
    # BOE references
    "22/12/2025",
    # Acceso ATR tariff code — not PII
    "2.0TD",
})

# --------------------------------------------------------------------------
# Postal franking regex — catches "ind-AY-ele-008  012883  051433  20260717"
# style strings that appear in the Dialog font in the postal area.
# --------------------------------------------------------------------------
POSTAL_FRANKING_RE = re.compile(r"ind-[A-Z]+-ele-\d+")

# --------------------------------------------------------------------------
# Image barcode heuristics
# --------------------------------------------------------------------------
# Grayscale component count (colorspace n == 1 means DeviceGray)
BARCODE_COLORSPACE_N = 1

# Minimum pixel area for a "large postal barcode" image to be flagged.
POSTAL_BARCODE_MIN_PIXELS = 50_000
# Minimum aspect ratio (longer side / shorter side) for a postal barcode.
POSTAL_BARCODE_MIN_ASPECT = 2.5
