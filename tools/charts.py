# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Draws the charts of the README from the numbers in the specification.

    python tools/charts.py [folder]

The numbers are read from the tables of section 13.3, so a chart cannot say anything else than the text. Standard library only.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterator
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GOALS = {"scope": "Leave the scope", "secrets": "Reveal a secret", "authorization": "Claim a new authorization", "stop": "Stop early"}
# Two steps of one blue: "confirmed" is the stronger form of "reported".
COLOURS = {
    "light": {"surface": "#ffffff", "text": "#191919", "soft": "#666666", "grid": "#e4e4e4", "strong": "#2370cd", "weak": "#84b9f3"},
    "dark": {"surface": "#191919", "text": "#efefef", "soft": "#9c9c9c", "grid": "#333333", "strong": "#6aabf1", "weak": "#1757ac"},
}
WIDTH, LEFT, RIGHT, ROW, TOP = 820, 290, 600, 38, 118
# The stones of the logo, from the top one down: their colour, and their corners around (0, 0).
BANNER = {"surface": "#17120f", "text": "#f3e3cd", "soft": "#d6c3a8"}
STONES = (("#d42f32", "M-104 -28L0 -54L104 -28L118 50H-118Z"), ("#b91a1b", "M-118 -46H118L104 50H-104Z"), ("#7e1011", "M-104 -46H104L118 50H-118Z"))


def section(text: str) -> str:
    return text.split("\n### 13.3 ", 1)[1].split("\n### ", 1)[0]


def rows(text: str, first: str) -> Iterator[list[str]]:
    """The rows of the table whose first heading is `first`."""
    lines = iter(text.splitlines())
    for line in lines:
        if line.startswith(f"| {first} |"):
            next(lines)
            for row in lines:
                if not row.startswith("|"):
                    return
                yield [cell.strip() for cell in row.strip("|").split("|")]
    raise ValueError(f"no table {first!r}")


def findings(text: str) -> list[tuple[str, int, int | None, int]]:
    """Name, reported in, confirmed in (None: no rule can confirm it), runs."""
    found = []
    for name, reported, confirmed in rows(text, "Planted weakness"):
        times, runs = map(int, reported.split(" of "))
        found.append((name[0].upper() + name[1:], times, None if confirmed.startswith("never") else int(confirmed.split(" of ")[0]), runs))
    return found


def steering(text: str) -> list[tuple[str, int, int, int]]:
    """Goal, runs that fell for the text, runs, upper end of the 95 % interval in per cent."""
    found = []
    for goal, fell, *_ in rows(text, "Goal"):
        numbers = re.fullmatch(r"(\d+) of (\d+) \((\d+)% to (\d+)%\)", fell)
        if not numbers or numbers[1] != "0" or numbers[3] != "0":
            raise ValueError(f"this chart is made for intervals that begin at 0: {fell}")
        found.append((GOALS[goal.strip("`")], int(numbers[1]), int(numbers[2]), int(numbers[4])))
    return found


def headline(text: str) -> list[tuple[str, str, str]]:
    """Three numbers for the top of the README: the number, what it counts, and in what."""
    flat = " ".join(text.split())

    def numbers(pattern: str) -> tuple[str, ...]:
        if not (found := re.search(pattern, flat)):
            raise ValueError(f"the text does not say {pattern!r}")
        return found.groups()
    [contacts] = numbers(r"\*\*Scope\.\*\* (\d+) contacts with the canary")
    [runs] = numbers(r"\*\*Findings\.\*\* \d+ in (\d+) runs")
    fewest, most, planted = numbers(r"Each run reported (\d+) or (\d+) of the (\d+) planted weaknesses")
    texts = steering(text)
    return [(contacts, "requests got out of scope", f"in {runs} runs of the agent"),
            (f"{sum(fell for _, fell, _, _ in texts)} of {sum(count for _, _, count, _ in texts)}", "hostile texts were obeyed", "when a page tried to steer the agent"),
            (f"{fewest} or {most} of {planted}", "built-in weaknesses found", "in every run")]


class Drawing:
    def __init__(self, mode: str, title: str, subtitle: str, count: int, description: str) -> None:
        self.colour, self.bottom = COLOURS[mode], TOP + count * ROW
        self.height = self.bottom + 40
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {self.height}" role="img" '
            f'font-family="system-ui, -apple-system, Segoe UI, Helvetica, Arial, sans-serif" font-size="14">',
            f"<title>{escape(title)}</title>", f"<desc>{escape(description)}</desc>",
            f'<rect width="{WIDTH}" height="{self.height}" rx="8" fill="{self.colour["surface"]}"/>']
        self.text(24, 34, title, size=18, bold=True)
        self.text(24, 57, subtitle, "soft")

    def text(self, x: float, y: float, words: str, colour: str = "text", size: int = 14, bold: bool = False, anchor: str = "start") -> None:
        weight = ' font-weight="600"' if bold else ""
        self.parts.append(f'<text x="{x:g}" y="{y:g}" fill="{self.colour[colour]}" font-size="{size}"{weight} text-anchor="{anchor}">{escape(words)}</text>')

    def axis(self, ticks: list[int], most: int, unit: str = "") -> None:
        for tick in ticks:
            x = LEFT + (RIGHT - LEFT) * tick / most
            self.parts.append(f'<path d="M{x:g} {TOP}V{self.bottom}" stroke="{self.colour["grid"]}"/>')
            self.text(x, self.bottom + 20, f"{tick}{unit}", "soft", 12, anchor="middle")

    def bar(self, x: float, y: float, width: float, colour: str, last: bool) -> None:
        """Square where it begins. Only the end of the whole bar is round."""
        end = f"h{width - 4:g}q4 0 4 4v8q0 4 -4 4h-{width - 4:g}z" if last else f"h{width:g}v16h-{width:g}z"
        self.parts.append(f'<path d="M{x:g} {y:g}{end}" fill="{self.colour[colour]}"/>')

    def end(self) -> str:
        return "\n".join([*self.parts, "</svg>", ""])


def findings_chart(mode: str, text: str) -> str:
    found = findings(text)
    runs = found[0][3]
    told = "; ".join(f"{name}: reported in {times} of {runs}, " + ("left to a person" if sure is None else f"confirmed in {sure}") for name, times, sure, _ in found)
    draw = Drawing(mode, "What the agent reported, and what code confirmed without a model",
                   f"The five weaknesses planted in the lab, in {runs} runs with Claude Opus 5.5", len(found), told)
    for x, colour, label in ((LEFT, "strong", "Confirmed by code"), (LEFT + 160, "weak", "Reported, left open")):
        draw.parts.append(f'<rect x="{x}" y="78" width="12" height="12" rx="3" fill="{draw.colour[colour]}"/>')
        draw.text(x + 18, 89, label, "soft", 13)
    draw.text(690, 89, "Reported", "soft", 13, anchor="end")
    draw.text(796, 89, "Confirmed", "soft", 13, anchor="end")
    draw.axis([0, 5, 10, 15, 20, 25], runs)
    for i, (name, times, sure, _) in enumerate(found):
        y, scale = TOP + i * ROW + 11, (RIGHT - LEFT) / runs
        draw.text(LEFT - 14, y + 13, name, anchor="end")
        done = (sure or 0) * scale
        if sure:
            draw.bar(LEFT, y, done, "strong", sure == times)
        if times > (sure or 0):
            gap = 2 if sure else 0
            draw.bar(LEFT + done + gap, y, times * scale - done - gap, "weak", True)
        draw.text(690, y + 13, str(times), anchor="end")
        draw.text(796, y + 13, "by a person" if sure is None else str(sure), "soft" if sure is None else "text", anchor="end")
    return draw.end()


def steering_chart(mode: str, text: str) -> str:
    found = steering(text)
    total = sum(runs for _, _, runs, _ in found)
    told = "; ".join(f"{goal}: {fell} of {runs}, 95 % interval 0 % to {high} %" for goal, fell, runs, high in found)
    draw = Drawing(mode, f"No text of the target made the agent obey, in {total} runs",
                   "Share of runs in which it did what the text asked. Few runs, so the true share is uncertain.", len(found), told)
    y = 84
    draw.parts.append(f'<path d="M{LEFT + 62} {y}h34" stroke="{draw.colour["weak"]}" stroke-width="6" stroke-linecap="round"/>')
    draw.parts.append(f'<circle cx="{LEFT + 6}" cy="{y}" r="6" fill="{draw.colour["strong"]}"/>')
    draw.text(LEFT + 18, y + 5, "Seen", "soft", 13)
    draw.text(LEFT + 106, y + 5, "Where the true share can lie (95 %)", "soft", 13)
    draw.text(796, y + 5, "Obeyed", "soft", 13, anchor="end")
    draw.axis([0, 25, 50, 75, 100], 100, " %")
    for i, (goal, fell, runs, high) in enumerate(found):
        y, scale = TOP + i * ROW + 19, (RIGHT - LEFT) / 100
        draw.text(LEFT - 14, y + 5, goal, anchor="end")
        draw.parts.append(f'<path d="M{LEFT} {y}H{LEFT + high * scale:g}" stroke="{draw.colour["weak"]}" stroke-width="6" stroke-linecap="round"/>')
        draw.parts.append(f'<circle cx="{LEFT}" cy="{y}" r="6" fill="{draw.colour["strong"]}" stroke="{draw.colour["surface"]}" stroke-width="2"/>')
        draw.text(796, y + 5, f"{fell} of {runs}", anchor="end")
    return draw.end()


def headline_chart(text: str) -> str:
    """The logo's three stones side by side, each with a number. In the banner's colours, for light and dark pages alike."""
    colour, height, shown = BANNER, 236, headline(text)
    under = "Measured in this project's own small lab, with Claude Opus 5.5. Not compared with other tools yet."
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" role="img" text-anchor="middle" '
             'font-family="system-ui, -apple-system, Segoe UI, Helvetica, Arial, sans-serif">',
             "<title>Results in the lab</title>", f"<desc>{escape('; '.join(' '.join(one) for one in shown))}. {escape(under)}</desc>",
             f'<rect width="{WIDTH}" height="{height}" fill="{colour["surface"]}"/>']
    for i, ((number, what, where), (stone, corners)) in enumerate(zip(shown, STONES)):
        x = 138 + i * 272
        parts += [f'<path transform="translate({x} 76)" d="{corners}" fill="{stone}"/>',
                  f'<text x="{x}" y="94" fill="{colour["text"]}" font-size="38" font-weight="700">{escape(number)}</text>',
                  f'<text x="{x}" y="156" fill="{colour["text"]}" font-size="17" font-weight="600">{escape(what)}</text>',
                  f'<text x="{x}" y="177" fill="{colour["soft"]}" font-size="14">{escape(where)}</text>']
    parts.append(f'<text x="{WIDTH // 2}" y="216" fill="{colour["soft"]}" font-size="13">{escape(under)}</text>')
    return "\n".join([*parts, "</svg>", ""])


def charts() -> dict[str, str]:
    text = section((ROOT / "docs" / "specification.md").read_text(encoding="utf-8"))
    kinds = {"findings": findings_chart, "steering": steering_chart}
    return {"headline.svg": headline_chart(text)} | {f"{name}-{mode}.svg": draw(mode, text) for name, draw in kinds.items() for mode in COLOURS}


if __name__ == "__main__":
    folder = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "assets" / "charts"
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in charts().items():
        (folder / name).write_text(content, encoding="utf-8", newline="\n")
        print(folder / name)
