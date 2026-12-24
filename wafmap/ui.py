# wafmap/ui.py
"""
Terminal output shared by every command, in the same style as `wafmap --help`:
bold sentence-case headings, aligned label/value rows with dim labels, and
result words that carry their own colour.

Colours follow the brand: brand teal is only for the "map" in the banner.
Results use separate colours and always a word, never colour alone:
blue = blocked or limited (a defence acted), red = got through, yellow =
warning or inconclusive. click.echo drops the colours when output is not a
terminal, and the CLI turns them off when NO_COLOR is set.
"""

import re
import shutil
from contextlib import contextmanager
from typing import Iterable, List, Optional, Sequence, Tuple

import click

from .body_limit import clean_text

DEFENSE = "blue"
THROUGH = "red"
CAUTION = "yellow"

# Result labels for signature tests, keyed by the status stored in reports.
RESULT_LABELS = {"BLOCKED": ("blocked", DEFENSE), "PASSED": ("got through", THROUGH),
                 "RATE_LIMITED": ("rate limited", CAUTION), "ERROR": ("no answer", CAUTION)}

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# C0 and C1 control characters, including ESC (\x1b) and CSI (\x9b).
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Characters that print as nothing but change what is read: the ones that reorder the text around
# them (direction marks, embeddings, overrides and isolates, which can make "gro.live" read as
# "evil.org"), zero-width and joining characters, the soft hyphen, the byte-order mark, annotation
# marks and the invisible tag characters.
INVISIBLE = re.compile("[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb"
                       "\U000e0000-\U000e007f]")
INDENT = "  "


def width() -> int:
    """Usable terminal width, capped so lines stay readable on wide screens."""
    return max(60, min(shutil.get_terminal_size((100, 24)).columns, 120))


def visible_len(text: str) -> int:
    return len(_ANSI.sub("", text))


def clean(text) -> str:
    """
    Make text from the network safe to print: one line, no control characters
    and no invisible ones. Headers, URLs, DNS names and page text come from the
    target and could carry escape sequences that rewrite the terminal, or marks
    that show the text in another order than it is. Call this on every such value.
    Half of a surrogate pair, which no terminal or file can take, becomes U+FFFD.
    """
    return _CONTROL.sub("", " ".join(INVISIBLE.sub("", clean_text(str(text))).split()))


def truncate(text: str, limit: int) -> str:
    text = clean(text)
    return text if len(text) <= limit else text[: max(limit - 1, 1)] + "…"


def dim(text: str) -> str:
    return click.style(text, dim=True)


def bold(text: str) -> str:
    return click.style(text, bold=True)


def result_label(status: str) -> str:
    word, colour = RESULT_LABELS.get(status, (status.lower(), None))
    return click.style(word, fg=colour, bold=True)


def heading(title: str) -> None:
    click.echo("\n" + bold(title))


def rows(pairs: Iterable[Tuple[str, str]], indent: str = INDENT) -> None:
    """Aligned 'label  value' lines; long values wrap under the value column."""
    pairs = [(label, value) for label, value in pairs if value is not None]
    if not pairs:
        return
    label_width = max(visible_len(label) for label, _ in pairs)
    value_width = max(width() - len(indent) - label_width - 2, 20)
    for label, value in pairs:
        lines = _wrap(str(value), value_width)
        pad = " " * (label_width - visible_len(label))
        click.echo(f"{indent}{dim(label)}{pad}  {lines[0]}")
        for line in lines[1:]:
            click.echo(f"{indent}{' ' * label_width}  {line}")


def table(headers: Sequence[str], body: List[Sequence[str]], indent: str = INDENT,
          shrink: Optional[int] = None, right: Sequence[int] = ()) -> None:
    """
    A borderless table: bold headers, columns two spaces apart. If it is too wide,
    the column at index `shrink` is cut down (with an ellipsis) to fit.
    """
    cells = [[str(c) for c in row] for row in body]
    widths = [max([visible_len(h)] + [visible_len(r[i]) for r in cells]) for i, h in enumerate(headers)]
    if shrink is not None:
        overflow = len(indent) + sum(widths) + 2 * (len(widths) - 1) - width()
        if overflow > 0:
            widths[shrink] = max(widths[shrink] - overflow, 12)
            for r in cells:
                if visible_len(r[shrink]) > widths[shrink]:
                    r[shrink] = truncate(_ANSI.sub("", r[shrink]), widths[shrink])

    def line(values: Sequence[str]) -> str:
        out = []
        for i, v in enumerate(values):
            pad = " " * (widths[i] - visible_len(v))
            if i in right:
                out.append(pad + v)
            else:
                out.append(v + pad if i < len(values) - 1 else v)
        return indent + "  ".join(out)

    click.echo(line([bold(h) for h in headers]))
    for r in cells:
        click.echo(line(r))


def paragraph(text: str, indent: str = INDENT, style: Optional[dict] = None) -> None:
    """Wrapped text; styling is applied per line so wrapping counts visible characters only."""
    import textwrap

    for line in textwrap.wrap(clean(text), max(width() - len(indent), 20)) or [""]:
        click.echo(indent + (click.style(line, **style) if style else line))


def bar(fraction: float, length: int, colour: Optional[str]) -> str:
    """Filled part only, padded with spaces, so the length reads the same without colour."""
    filled = max(1, round(fraction * length)) if fraction > 0 else 0
    return click.style("━" * filled, fg=colour) + " " * (length - filled)


@contextmanager
def progress(total: int, label: str):
    """
    A progress bar on stderr that disappears when done; yields update(done, detail="", total=None).
    Shown only on a terminal, so piped output and reports stay clean.
    """
    def nothing(done: int, detail: str = "", total: Optional[int] = None) -> None:
        return None

    try:
        from rich.console import Console
        from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn
    except ImportError:  # pragma: no cover - rich is a dependency, but stay usable without it
        yield nothing
        return
    console = Console(stderr=True, highlight=False)
    if not console.is_terminal:
        yield nothing
        return
    columns = (TextColumn(INDENT + "{task.description}"),
               BarColumn(bar_width=28, style="dim", complete_style="bold", finished_style="bold"),
               # The detail is a plugin's or a site's name: shown as it is, never read as markup.
               MofNCompleteColumn(), TextColumn("{task.fields[detail]}", style="dim", markup=False))
    with Progress(*columns, console=console, transient=True) as bar_:
        task = bar_.add_task(label, total=total, detail="")
        yield lambda done, detail="", total=None: bar_.update(
            task, completed=done, detail=clean(detail), **({"total": total} if total is not None else {}))


def error(message: str) -> None:
    click.echo(click.style("Error:", fg="red", bold=True) + " " + clean(message), err=True)


def warning(message: str) -> None:
    click.echo(click.style("Warning:", fg=CAUTION, bold=True) + " " + clean(message), err=True)


def note(message: str) -> None:
    click.echo(dim(message))


def saved(kind: str, path: str) -> None:
    note(f"Saved the {kind} report to {path}")


def _wrap(text: str, limit: int) -> List[str]:
    if visible_len(text) <= limit or _ANSI.search(text):
        return [text]
    import textwrap

    return textwrap.wrap(text, limit, break_long_words=True, break_on_hyphens=False) or [""]
