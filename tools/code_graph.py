# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Writes a map of the code as one HTML file: modules, functions, who calls whom, and which tests call what.

    python tools/code_graph.py [output.html]

Reads the source without running it. Standard library only; the page loads nothing from the internet.

A link is "certain" when the name leads to one definition. The type of a variable is taken from its annotation, or from
the class it was made with. If the type is unknown or a protocol, the link is "likely": it goes to every method that fits
by name. Functions that are handed over as callbacks and called through a variable are not seen.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "red_totems"
# Methods of common built-in types. Linking these by name alone would mostly be wrong.
COMMON = {"add", "all", "append", "close", "get", "items", "join", "pop", "read", "remove", "run", "start", "values", "write"}


@dataclass
class Unit:
    """A function, method or class."""

    id: str
    module: str
    name: str
    line: int
    source: str
    doc: str
    node: ast.AST
    owner: str = ""  # the class it is defined in
    calls: dict[str, bool] = field(default_factory=dict)  # id -> is it certain
    types: dict[str, str] = field(default_factory=dict)  # a variable, or for a class one of its attributes -> class id


@dataclass
class Module:
    name: str
    path: Path
    tree: ast.Module
    text: str
    names: dict[str, str] = field(default_factory=dict)  # a name in this file -> module or "module.unit"
    units: list[Unit] = field(default_factory=list)
    first: set[str] = field(default_factory=set)  # what it imports as soon as it is loaded, and not only inside a function


def load(path: Path, name: str) -> Module:
    text = path.read_text(encoding="utf-8")
    module = Module(name, path, ast.parse(text), text)
    for node in ast.walk(module.tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == PACKAGE:
            for alias in node.names:
                inside = node.module.removeprefix(PACKAGE).lstrip(".")
                module.names[alias.asname or alias.name] = target = f"{inside}.{alias.name}" if inside else alias.name
                if node in module.tree.body:
                    module.first.add(target)
    collect(module, module.tree.body, "")
    return module


def collect(module: Module, body: list[ast.stmt], owner: str) -> None:
    for node in body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        name = f"{owner}.{node.name}" if owner else node.name
        doc = (ast.get_docstring(node) or "").split("\n\n")[0]
        module.units.append(Unit(f"{module.name}.{name}", module.name, name, node.lineno,
                                 ast.get_source_segment(module.text, node) or "", doc, node, owner))
        if isinstance(node, ast.ClassDef):
            collect(module, node.body, name)


class Linker:
    def __init__(self, package: list[Module]) -> None:
        self.modules = {module.name for module in package}
        self.known = {unit.id: unit for module in package for unit in module.units}
        self.methods: dict[str, list[str]] = {}
        for unit in self.known.values():
            if unit.owner:
                self.methods.setdefault(unit.name.rsplit(".", 1)[1], []).append(unit.id)

    def name(self, module: Module, node: ast.AST | None) -> str:
        """The definition that a name such as `Lease` or `signing.Engagement` leads to, or an empty string."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):  # an annotation in quotes
            node = ast.parse(node.value, mode="eval").body
        if isinstance(node, ast.BinOp):  # X | None
            return self.name(module, node.left) or self.name(module, node.right)
        if isinstance(node, ast.Name):
            found = module.names.get(node.id) or f"{module.name}.{node.id}"
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            found = f"{module.names.get(node.value.id, '?')}.{node.attr}"
        else:
            return ""
        return found if found in self.known else ""

    def find_types(self, module: Module) -> None:
        for unit in module.units:
            if isinstance(unit.node, ast.ClassDef):
                continue
            arguments = unit.node.args  # type: ignore[attr-defined]
            for argument in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs):
                self._note(unit, module, argument.arg, self.name(module, argument.annotation))
            for node in ast.walk(unit.node):
                if isinstance(node, ast.AnnAssign):
                    self._assign(unit, module, node.target, None, self.name(module, node.annotation))
                elif isinstance(node, ast.Assign):
                    for target in node.targets:
                        if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                            for one, value in zip(target.elts, node.value.elts):
                                self._assign(unit, module, one, value)
                        else:
                            self._assign(unit, module, target, node.value)

    def _assign(self, unit: Unit, module: Module, target: ast.expr, value: ast.expr | None, kind: str = "") -> None:
        if isinstance(value, ast.Call):
            kind = self.name(module, value.func)
            made = self.known.get(kind)
            if made and not isinstance(made.node, ast.ClassDef):
                kind = self.name(module, getattr(made.node, "returns", None))
        elif isinstance(value, ast.Name):
            kind = unit.types.get(value.id, "")
        if isinstance(target, ast.Name):
            self._note(unit, module, target.id, kind)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
            self._note(self.known.get(f"{module.name}.{unit.owner}"), module, target.attr, kind)

    def _note(self, unit: Unit | None, module: Module, name: str, kind: str) -> None:
        if unit and kind and isinstance(self.known[kind].node, ast.ClassDef):
            unit.types[name] = kind

    def link(self, module: Module) -> None:
        for unit in module.units:
            # A class stands for what its body does; its methods are units of their own.
            parts = [part for part in unit.node.body if not isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))] \
                if isinstance(unit.node, ast.ClassDef) else [unit.node]
            for node in (node for part in parts for node in ast.walk(part)):
                called = isinstance(node, ast.Call)
                target = node.func if isinstance(node, ast.Call) else node
                if isinstance(target, (ast.Name, ast.Attribute)) and isinstance(target.ctx, ast.Load):
                    for found, certain in self._resolve(module, unit, target, called):
                        if found != unit.id:
                            unit.calls[found] = unit.calls.get(found, False) or certain

    def _resolve(self, module: Module, unit: Unit, node: ast.Name | ast.Attribute, called: bool) -> list[tuple[str, bool]]:
        if found := self.name(module, node):
            return [(found, True)]
        if isinstance(node, ast.Name):
            return []
        kind = self._type(module, unit, node.value)
        if kind:
            return self._method(kind, node.attr)
        if not called or node.attr in COMMON or node.attr.startswith("__"):
            return []
        if isinstance(node.value, ast.Name) and node.value.id in module.names:
            return []
        return [(found, False) for found in self.methods.get(node.attr, [])]

    def _type(self, module: Module, unit: Unit, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            own = f"{module.name}.{unit.owner}"
            return own if node.id in ("self", "cls") and own in self.known else unit.types.get(node.id, "")
        if isinstance(node, ast.Attribute):
            holder = self.known.get(self._type(module, unit, node.value))
            return holder.types.get(node.attr, "") if holder else ""
        if isinstance(node, ast.Call):
            made = self.known.get(self.name(module, node.func))
            if made:
                return made.id if isinstance(made.node, ast.ClassDef) else self.name(module, getattr(made.node, "returns", None))
        return ""

    def _method(self, kind: str, name: str) -> list[tuple[str, bool]]:
        found = f"{kind}.{name}"
        if found not in self.known:
            return []
        if not any(isinstance(base, ast.Name) and base.id == "Protocol" for base in self.known[kind].node.bases):  # type: ignore[attr-defined]
            return [(found, True)]
        needed = {unit.name.rsplit(".", 1)[1] for unit in self.known.values() if unit.id.startswith(kind + ".")}
        others = [unit.id for unit in self.known.values() if isinstance(unit.node, ast.ClassDef) and unit.id != kind
                  and all(f"{unit.id}.{method}" in self.known for method in needed)]
        return [(found, True), *((f"{other}.{name}", False) for other in others)]


def graph() -> dict[str, object]:
    root = ROOT / "src" / PACKAGE
    package = [load(path, ".".join(path.relative_to(root).with_suffix("").parts).removesuffix(".__init__"))
               for path in sorted(root.rglob("*.py")) if (path.parent != root or not path.stem.startswith("__"))
               and (path.parent / "__init__.py").exists()]  # and not the programs that are only copied into an image
    tests = [load(path, path.stem) for path in sorted((ROOT / "tests").rglob("*.py"))]
    linker = Linker(package)
    known, modules = linker.known, linker.modules
    for module in package + tests:
        linker.find_types(module)
    for module in package + tests:
        linker.link(module)
    imports = {module.name: sorted({owner(target, modules) for target in module.names.values()} & modules - {module.name})
               for module in package}
    first = {module.name: sorted({owner(target, modules) for target in module.first} & modules - {module.name}) for module in package}
    return {
        "commit": commit(),
        "modules": [{"name": module.name, "path": module.path.relative_to(ROOT).as_posix(), "imports": imports[module.name],
                     "doc": (ast.get_docstring(module.tree) or "").split("\n\n")[0], "layer": layer(module.name, first),
                     "lines": len(module.text.splitlines())} for module in package],
        "units": [{"id": unit.id, "module": unit.module, "name": unit.name, "line": unit.line, "doc": unit.doc,
                   "source": unit.source, "class": isinstance(unit.node, ast.ClassDef), "calls": unit.calls}
                  for unit in known.values()],
        "tests": [{"name": unit.name, "path": module.path.relative_to(ROOT).as_posix(), "line": unit.line, "calls": unit.calls}
                  for module in tests for unit in module.units if unit.calls],
    }


def owner(target: str, modules: set[str]) -> str:
    """The module that a target such as `models.claude_api.ClaudeApi` is in."""
    while target and target not in modules:
        target = target.rpartition(".")[0]
    return target


def layer(name: str, imports: dict[str, list[str]]) -> int:
    """0 for modules that import nothing here; the others stand one above the highest they import."""
    return max((layer(other, imports) + 1 for other in imports[name]), default=0)


def commit() -> str:
    def git(*arguments: str) -> str:
        return subprocess.run(["git", "-C", str(ROOT), *arguments], capture_output=True, text=True, check=True).stdout.strip()
    try:
        return git("rev-parse", "--short", "HEAD") + (" with local changes" if git("status", "--porcelain", "--", "src", "tests") else "")
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def main() -> None:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "code-graph.html"
    data = graph()
    page = (Path(__file__).with_name("code_graph.html")).read_text(encoding="utf-8")
    # "<" is escaped, so that no text in the source can end the script element.
    output.write_text(page.replace("/*DATA*/null", json.dumps(data).replace("<", "\\u003c")), encoding="utf-8", newline="\n")
    print(f"{output}: {len(data['modules'])} modules, {len(data['units'])} functions and classes, "  # type: ignore[arg-type]
          f"{sum(len(unit['calls']) for unit in data['units'])} links, {len(data['tests'])} tests")  # type: ignore[arg-type, attr-defined]


if __name__ == "__main__":
    main()
