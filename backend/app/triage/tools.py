"""The two tools of the triage agent, read_file and find_definition (docs/interfaces.md, Triage
API).

Both read only from the scanned checkout, through its CheckoutReader, so no path can leave it.
The lines an adapter masks stay masked for every finding of the scan in the file, hidden ones
too, as in the triage item's code (app.context.items), so a secret that Gitleaks found can't
reach a prompt through a tool either. A path is compared with the findings' paths after it is
resolved, so "./settings.py" is masked like "settings.py".

A tool's result goes back to the model in a data block, like the item's code, so text from the
repository never reaches it as an instruction. The comments and strings in the returned code that
look like instructions to an AI (app.context.injection) are listed in the result as
suspected_instructions, as in the item's data block, and in injection_lines for the verdict. A
request the tools can't run, such as a path outside the checkout or an unknown tool, gets an error
the model can read and correct.

find_definition looks for functions, methods, classes and variables named like the symbol in
the checkout's Python, Java, JavaScript and TypeScript files, with tree-sitter. Its first call
reads each of those files once to note the words in it, and it parses only the files that
contain the name, each of them once.
"""

import os
import re
import threading
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from tree_sitter import Language, Node, Parser, Query, QueryCursor

from app.adapters import AdapterRegistry
from app.checkout import CheckoutError, CheckoutReader
from app.context.functions import CLASSES, GRAMMARS, language_of
from app.context.injection import InjectionScanner
from app.context.items import Flagged, Lines, cut_line, injections_in, listed
from app.llm.types import CodeBlock

MAX_READ_LINES = 200
MAX_DEFINITIONS = 3
MAX_DEFINITION_LINES = 80
MAX_SOURCE_FILES = 10000
MAX_SYMBOL_LENGTH = 200
# Folders that hold no code of the repository's own, or someone else's.
SKIPPED_FOLDERS = {".git", "node_modules"}
NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
# What separates the parts of a qualified name, such as views.login, User::save or User#save.
QUALIFIERS = re.compile(r"\.|::|#")

JAVASCRIPT_DEFINITIONS = """
(function_declaration name: (_) @name) @definition
(generator_function_declaration name: (_) @name) @definition
(class_declaration name: (_) @name) @definition
(method_definition name: (_) @name) @definition
(lexical_declaration (variable_declarator name: (identifier) @name)) @definition
(variable_declaration (variable_declarator name: (identifier) @name)) @definition
"""

TYPESCRIPT_DEFINITIONS = f"""
{JAVASCRIPT_DEFINITIONS}
(abstract_class_declaration name: (_) @name) @definition
(interface_declaration name: (_) @name) @definition
(type_alias_declaration name: (_) @name) @definition
(enum_declaration name: (_) @name) @definition
(public_field_definition name: (_) @name) @definition
"""

DEFINITION_QUERIES = {
    "python": """
(function_definition name: (identifier) @name) @definition
(class_definition name: (identifier) @name) @definition
(module (expression_statement (assignment left: (identifier) @name)) @definition)
(class_definition body: (block (expression_statement (assignment left: (identifier) @name))
  @definition))
""",
    "java": """
(method_declaration name: (identifier) @name) @definition
(constructor_declaration name: (identifier) @name) @definition
(class_declaration name: (identifier) @name) @definition
(interface_declaration name: (identifier) @name) @definition
(enum_declaration name: (identifier) @name) @definition
(record_declaration name: (identifier) @name) @definition
(field_declaration declarator: (variable_declarator name: (identifier) @name)) @definition
""",
    "javascript": JAVASCRIPT_DEFINITIONS,
    "typescript": TYPESCRIPT_DEFINITIONS,
    "tsx": TYPESCRIPT_DEFINITIONS,
}


@dataclass(frozen=True)
class ToolResult:
    """What goes back to the model in a data block: values and code."""

    values: dict[str, object]
    code: list[CodeBlock]
    injection_lines: list[Lines] = field(default_factory=list)
    """The comments and strings in code that look like instructions to an AI."""


@dataclass(frozen=True)
class Definition:
    name: str
    """The name with its class, such as Views.show, when it is a member of one."""
    kind: str
    """The tree-sitter node type, such as function_definition or method_declaration."""
    file: str
    start_line: int
    end_line: int


class AgentTools:
    """The tools for the items of one scan. flagged lists every finding of the scan, hidden
    ones too, with its adapter and lines, so they are masked in whatever a tool returns.
    A run with several workers calls them from several threads at once."""

    def __init__(
        self,
        reader: CheckoutReader,
        flagged: Sequence[Flagged] = (),
        adapters: AdapterRegistry | None = None,
    ):
        self._reader = reader
        self._adapters = adapters if adapters is not None else AdapterRegistry()
        self._flagged: dict[str, list[Flagged]] = defaultdict(list)
        for adapter, location in flagged:
            path = self.canonical(location.file)
            if path is not None:
                self._flagged[path].append((adapter, location))
        self._injections = InjectionScanner(reader)
        self._files_by_name: dict[str, list[str]] | None = None
        self._index_lock = threading.Lock()
        self._definitions: dict[str, list[Definition]] = {}

    def call(self, request: Mapping[str, object], near: str | None = None) -> ToolResult:
        """Runs the tool a model asked for, given as {"tool": name, ...its arguments}. near is
        the file of the item the model is deciding on, see find_definition."""
        tool = request.get("tool")
        if tool == "read_file":
            path, start, end = (
                request.get("path"),
                request.get("start_line"),
                request.get("end_line"),
            )
            if not isinstance(path, str) or not _is_int(start) or not _is_int(end):
                return _error(
                    "read_file", "read_file needs a path and whole numbers start_line and end_line"
                )
            return self.read_file(path, start, end)
        if tool == "find_definition":
            symbol = request.get("symbol")
            if not isinstance(symbol, str):
                return _error("find_definition", "find_definition needs a symbol")
            return self.find_definition(symbol, near)
        return _error(str(tool), "the tools are read_file and find_definition")

    def read_file(self, path: str, start_line: int, end_line: int) -> ToolResult:
        """Lines start_line to end_line of a file, at most MAX_READ_LINES of them. A range past
        the end of the file stops at its last line."""
        relative = self.canonical(path)
        lines = None if relative is None else self.lines(relative)
        if relative is None or lines is None:
            return _error("read_file", f"{path} is not a file of the repository that can be read")
        if start_line < 1 or end_line < start_line:
            return _error("read_file", "start_line is at least 1 and end_line at least start_line")
        if any("\x00" in line for line in lines):
            return _error("read_file", f"{relative} is a binary file")
        if start_line > len(lines):
            return _error("read_file", f"{relative} has only {len(lines)} lines")
        end = min(end_line, len(lines), start_line + MAX_READ_LINES - 1)
        values = {
            "tool": "read_file",
            "path": relative,
            "lines": f"{start_line}-{end}",
            "lines_in_file": len(lines),
        }
        text = "\n".join(cut_line(line) for line in lines[start_line - 1 : end])
        return self._result(values, [CodeBlock(relative, start_line, end, text)])

    def find_definition(self, symbol: str, near: str | None = None) -> ToolResult:
        """Where the functions, methods, classes or variables named like the symbol are defined,
        with their code, MAX_DEFINITIONS at most. A qualified name, such as Views.show, puts
        the definitions in that class first. Then come the ones in the file near, then the ones
        in its language, with JavaScript and TypeScript counted as one."""
        symbol = symbol.strip()
        name = QUALIFIERS.split(symbol)[-1] if symbol else ""
        if len(symbol) > MAX_SYMBOL_LENGTH or not NAME.fullmatch(name):
            return _error("find_definition", "the symbol is a name, such as get_user or User.save")
        qualified = ".".join(part for part in QUALIFIERS.split(symbol) if part)
        found = [
            definition
            for file in self._files_with(name)
            for definition in self._definitions_in(file)
            if definition.name.rpartition(".")[2] == name
        ]
        family = _family(near) if near else None
        found.sort(
            key=lambda d: (
                not _qualifies(d.name, qualified),
                d.file != near,
                _family(d.file) != family,
                d.file,
                d.start_line,
            )
        )
        shown = found[:MAX_DEFINITIONS]
        code = []
        for definition in shown:
            lines = self.lines(definition.file) or []
            end = min(definition.end_line, definition.start_line + MAX_DEFINITION_LINES - 1)
            text = "\n".join(cut_line(line) for line in lines[definition.start_line - 1 : end])
            code.append(CodeBlock(definition.file, definition.start_line, end, text))
        values = {
            "tool": "find_definition",
            "symbol": symbol,
            "found": [
                {
                    "name": d.name,
                    "kind": d.kind,
                    "path": d.file,
                    "lines": f"{d.start_line}-{d.end_line}",
                }
                for d in shown
            ],
            "more_found": len(found) - len(shown),
        }
        if not found:
            values["note"] = (
                f"no definition of {name} in the repository's Python, Java, JavaScript and "
                "TypeScript files"
            )
        return self._result(values, code)

    def injections(self, places: Iterable[Lines]) -> list[Lines]:
        """The comments and strings in the places that look like instructions to an AI, once
        each. The files are relative to the checkout, as canonical() gives them."""
        return injections_in(self._injections, places)

    def lines(self, relative: str) -> list[str] | None:
        """The file's lines with the scan's findings masked, or None if it can't be read. The
        path is relative to the checkout, as canonical() gives it."""
        lines = self._reader.read_lines(relative)
        if lines is None:
            return None
        for adapter, location in self._flagged.get(relative, ()):
            lines = self._adapters.get(adapter).mask(lines, location)
        return lines

    def line_count(self, relative: str) -> int | None:
        """The number of lines of a file of the checkout, or None if it can't be read. The path
        is relative to the checkout, as canonical() gives it."""
        lines = self._reader.read_lines(relative)
        return None if lines is None else len(lines)

    def canonical(self, path: str) -> str | None:
        """The path relative to the checkout after it is resolved, or None for a path that
        doesn't stay inside it."""
        try:
            resolved = self._reader.resolve(path)
        except CheckoutError:
            return None
        relative = resolved.relative_to(self._reader.root).as_posix()
        return None if relative == "." else relative

    def _result(self, values: dict[str, object], code: list[CodeBlock]) -> ToolResult:
        found = self.injections(Lines(b.path, b.start_line, b.end_line) for b in code)
        if found:
            values["suspected_instructions"] = listed(found)
        return ToolResult({"tool_result": values}, code, found)

    def _files_with(self, name: str) -> list[str]:
        """The source files that contain the name as a word. The first call reads every source
        file once, and later calls look the name up. A call from another thread meanwhile
        waits for the first one, instead of looking in a half-made index."""
        with self._index_lock:
            if self._files_by_name is None:
                files_by_name = defaultdict(list)
                for file in _source_files(self._reader.root):
                    lines = self._reader.read_lines(file)
                    words = (
                        set()
                        if lines is None
                        else {w for line in lines for w in NAME.findall(line)}
                    )
                    for word in words:
                        files_by_name[word].append(file)
                self._files_by_name = files_by_name
        return self._files_by_name.get(name, [])

    def _definitions_in(self, file: str) -> list[Definition]:
        if file not in self._definitions:
            self._definitions[file] = self._parse(file)
        return self._definitions[file]

    def _parse(self, file: str) -> list[Definition]:
        language = language_of(file)
        lines = self._reader.read_lines(file)
        if language is None or lines is None:
            return []
        grammar = _grammar(language)
        # Joined with \n, as in app.context.functions, so tree-sitter's rows are the lines.
        tree = Parser(grammar.language).parse("\n".join(lines).encode("utf-8"))
        definitions = []
        for _, captures in QueryCursor(grammar.query).matches(tree.root_node):
            (node,), (name,) = captures["definition"], captures["name"]
            definitions.append(_definition(node, name, file))
        return sorted(set(definitions), key=lambda d: (d.start_line, d.end_line, d.name))


@dataclass(frozen=True)
class _Grammar:
    language: Language
    query: Query


_grammars: dict[str, _Grammar] = {}


def _grammar(name: str) -> _Grammar:
    if name not in _grammars:
        language = Language(GRAMMARS[name]())
        _grammars[name] = _Grammar(language, Query(language, DEFINITION_QUERIES[name]))
    return _grammars[name]


def _definition(node: Node, name: Node, file: str) -> Definition:
    first = node
    # A decorated Python function or class starts at its first decorator.
    if node.parent is not None and node.parent.type == "decorated_definition":
        first = node.parent
    end_row, end_column = node.end_point
    if end_column == 0 and end_row > node.start_point[0]:
        end_row -= 1
    text = " ".join(_text(name).split())
    owner = _owner(node)
    return Definition(
        f"{owner}.{text}" if owner else text,
        node.type,
        file,
        first.start_point[0] + 1,
        end_row + 1,
    )


def _owner(node: Node) -> str | None:
    """The name of the innermost class around the definition, if there is one."""
    parent = node.parent
    while parent is not None:
        if parent.type in CLASSES:
            name = parent.child_by_field_name("name")
            return _text(name) if name is not None else None
        parent = parent.parent
    return None


def _qualifies(name: str, qualified: str) -> bool:
    """Whether a definition's name ends with the qualified symbol, part by part."""
    parts, wanted = name.split("."), qualified.split(".")
    return parts[-len(wanted) :] == wanted


def _family(file: str) -> str | None:
    language = language_of(file)
    return "javascript" if language in ("typescript", "tsx") else language


def _source_files(root: Path) -> list[str]:
    """The checkout's files in a language find_definition parses, relative to it, in sorted
    order and MAX_SOURCE_FILES at most. Links are left out, so every file is read by its own
    path and masked by it: a link only repeats a file that is there anyway."""
    files = []
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(f for f in folders if f not in SKIPPED_FOLDERS and f[0] != ".")
        for name in sorted(names):
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            if language_of(relative) is not None and not path.is_symlink():
                files.append(relative)
                if len(files) >= MAX_SOURCE_FILES:
                    return files
    return files


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _error(tool: str, message: str) -> ToolResult:
    return ToolResult({"tool_result": {"tool": tool, "error": message}}, [])


def _text(node: Node) -> str:
    return (node.text or b"").decode("utf-8", errors="replace")
