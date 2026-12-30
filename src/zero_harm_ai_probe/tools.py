"""Preflight check for the external tools the workflow phases shell out to.

Each component declares the executables it needs in ``required_tools``. Before
any phase runs, zhai-probe looks each one up on ``PATH`` and reports a
found/missing table. By default a missing tool is only a warning: the phase
still runs and records an ``inconclusive`` finding when it gets there, so a
partial toolchain still produces a report. A tool becomes blocking when it is
listed in the engagement's ``required_tools`` or when the run is ``--strict``.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

Which = Callable[[str], "str | None"]


@dataclass(frozen=True)
class ToolStatus:
    name: str
    path: str | None
    needed_by: tuple[str, ...]
    required: bool

    @property
    def found(self) -> bool:
        return self.path is not None


def check_tools(
    components: Iterable[Any],
    *,
    required: Iterable[str] = (),
    strict: bool = False,
    which: Which | None = None,
) -> list[ToolStatus]:
    """Look up every tool the components declare, plus any extra ``required`` ones.

    ``components`` may be component classes or instances; only their ``phase``
    and ``required_tools`` attributes are read. A tool is marked required when
    ``strict`` is set or it appears in ``required``.
    """
    which = which or shutil.which
    needed: dict[str, list[str]] = {}
    for component in components:
        for tool in getattr(component, "required_tools", ()):
            phases = needed.setdefault(tool, [])
            if component.phase not in phases:
                phases.append(component.phase)
    required_set = {tool.strip() for tool in required}
    for tool in required_set:
        needed.setdefault(tool, [])
    return [
        ToolStatus(name, which(name), tuple(phases), strict or name in required_set)
        for name, phases in sorted(needed.items())
    ]


def tool_problems(statuses: Iterable[ToolStatus]) -> tuple[list[str], list[str]]:
    """Return ``(blocking problems, warnings)`` for the missing tools."""
    problems: list[str] = []
    warnings: list[str] = []
    for status in statuses:
        if status.found:
            continue
        phases = ", ".join(status.needed_by) or "engagement config"
        if status.required:
            problems.append(f"Required tool {status.name!r} not found on PATH (needed by: {phases}).")
        else:
            warnings.append(
                f"Tool {status.name!r} not found on PATH; {phases} will record inconclusive findings."
            )
    return problems, warnings


def format_tool_table(statuses: list[ToolStatus]) -> str:
    """Render the statuses as a plain-text table for the terminal and audit log."""
    if not statuses:
        return "External tools: none needed by the enabled phases."
    header = ("TOOL", "STATUS", "REQUIRED", "NEEDED BY", "PATH")
    rows = [
        (
            s.name,
            "found" if s.found else "MISSING",
            "yes" if s.required else "no",
            ", ".join(s.needed_by) or "-",
            s.path or "-",
        )
        for s in statuses
    ]
    widths = [max(len(row[i]) for row in (header, *rows)) for i in range(len(header))]
    lines = ["External tools:"]
    for row in (header, *rows):
        cells = (cell.ljust(width) for cell, width in zip(row, widths, strict=True))
        lines.append(("  " + "  ".join(cells)).rstrip())
    return "\n".join(lines)
