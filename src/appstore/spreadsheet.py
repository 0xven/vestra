"""CSV cells that a spreadsheet shows as text instead of running as a formula.

Any CSV NullExpert exports (reports, questionnaires) passes its cells through
`spreadsheet_safe`, so a record titled "=HYPERLINK(...)" cannot become a live
formula when a reviewer opens the file.
"""

from typing import Any

#  A spreadsheet treats a cell starting with one of these as a formula.
FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")


def spreadsheet_safe(value: Any) -> Any:
    """Prefixes a formula-looking string with a single quote. Numbers, booleans,
    and other non-strings pass through unchanged; None becomes an empty cell."""
    if value is None:
        return ""
    if isinstance(value, str) and value.startswith(FORMULA_LEADS):
        return "'" + value
    return value
