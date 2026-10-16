"""Java source handling for the triage study (tree-sitter).

* `neutralize`   removes what identifies a Benchmark test case or its category (header, servlet path, names)
* `strip_comments` removes all comments, so that no condition inherits the Benchmark's own hints
* `find_flow`    a light, intraprocedural taint pass over doPost: the source line and the first sink whose
                 arguments carry the request value (used to place the alert and the injected context)
* variant builders that inject context without changing what the code does
"""
from __future__ import annotations

import re
from dataclasses import dataclass

import tree_sitter_java
from tree_sitter import Language, Node, Parser

_PARSER = Parser(Language(tree_sitter_java.language()))

CATEGORIES = ("sqli", "xss", "cmdi", "pathtraver", "ldapi", "xpathi", "trustbound")


def parse(src: str):
    return _PARSER.parse(src.encode("utf-8"))


def walk(node: Node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def parses(src: str) -> bool:
    return not parse(src).root_node.has_error


def text(node: Node) -> str:
    return node.text.decode("utf-8")


# ---------------------------------------------------------------------------------------------- neutralize

_LEAK = re.compile(r"(?i)benchmark|test ?case|\b(sqli|cmdi|xss|pathtraver|ldapi|xpathi|trustbound)\b"
                   r"|owasp(?!\s*\.\s*esapi)")
# Real code that names a category but occurs in both safe and vulnerable cases: not a hint about the truth.
_ALLOWED = ('"X-XSS-Protection"',)


def neutralize(src: str) -> str:
    src = re.sub(r"^@WebServlet\(.*\)\s*\n", "", src, flags=re.M)
    src = re.sub(r"^import javax\.servlet\.annotation\.WebServlet;\s*\n", "", src, flags=re.M)
    src = re.sub(r"BenchmarkTest\d{5}", "InputHandler", src)
    # The formatter may break qualified names across lines.
    src = re.sub(r"org(\s*)\.(\s*)owasp(\s*)\.(\s*)benchmark", r"com\1.\2example\3.\4webapp", src)
    src = src.replace("com.example.webapp.testcode", "com.example.webapp.web")
    src = re.sub(r'"Problem executing \w+ - [^"]*"', '"Problem executing request"', src)
    src = re.sub(r'"/(sqli|cmdi|xss|pathtraver|ldapi|xpathi|trustbound|crypto|hash|weakrand|securecookie)-\d+/',
                 '"/app/', src)
    return src


def leaks(src: str) -> list[str]:
    for a in _ALLOWED:
        src = src.replace(a, "")
    return sorted({m.group(0) for m in _LEAK.finditer(src)})


# ------------------------------------------------------------------------------------------ strip comments

def strip_comments(src: str) -> str:
    data = src.encode("utf-8")
    spans = [(n.start_byte, n.end_byte) for n in walk(parse(src).root_node)
             if n.type in ("line_comment", "block_comment")]
    out, pos = [], 0
    for a, b in sorted(spans):
        out.append(data[pos:a])
        pos = b
    out.append(data[pos:])
    # Lines left empty by a removed comment are dropped; runs of blank lines collapse to one.
    result = []
    for line in b"".join(out).decode("utf-8").split("\n"):
        line = line.rstrip()
        if line or (result and result[-1] != ""):
            result.append(line)
    return "\n".join(result).rstrip() + "\n"


# --------------------------------------------------------------------------------------------- data flow

_SINK_CALLS = {
    "sqli": {"prepareCall", "prepareStatement", "executeQuery", "executeUpdate", "execute", "addBatch", "query",
             "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForLong", "queryForInt",
             "update", "batchUpdate"},
    "xss": {"print", "println", "printf", "format", "write", "append"},
    "cmdi": {"exec", "command"},
    "pathtraver": {"newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter"},
    "ldapi": {"search"},
    "xpathi": {"evaluate", "compile"},
    "trustbound": {"setAttribute", "putValue"},
}
_SINK_NEW = {"cmdi": {"ProcessBuilder"},
             "pathtraver": {"File", "FileInputStream", "FileOutputStream", "FileReader", "FileWriter",
                            "RandomAccessFile"}}
_TAINT_METHODS = {"add", "put", "append", "addAll", "insert", "set", "push", "offer", "addElement"}


@dataclass
class Flow:
    source_line: int   # 1-based
    sink_line: int     # 1-based, first line of the sink call
    stmt_line: int     # 1-based, first line of the statement that contains the sink
    sink_var: str      # a tainted identifier used in the sink's arguments
    sink_api: str      # name of the sink call / constructor


def _method(root: Node, name: str) -> Node | None:
    for n in walk(root):
        if n.type == "method_declaration" and text(n.child_by_field_name("name")) == name:
            return n
    return None


def _idents(node: Node) -> list[Node]:
    return [n for n in walk(node) if n.type == "identifier"]


def _base_ident(node: Node) -> str | None:
    while node.type in ("array_access", "parenthesized_expression"):
        node = node.child_by_field_name("array") or node.named_children[0]
    return text(node) if node.type == "identifier" else None


def _taint(body: Node, seed: str) -> set[str]:
    tainted = {seed}
    changed = True
    while changed:
        changed = False
        for n in walk(body):
            target, value = None, None
            if n.type == "variable_declarator":
                target, value = text(n.child_by_field_name("name")), n.child_by_field_name("value")
            elif n.type == "assignment_expression":
                target, value = _base_ident(n.child_by_field_name("left")), n.child_by_field_name("right")
            elif n.type == "method_invocation" and text(n.child_by_field_name("name")) in _TAINT_METHODS:
                obj = n.child_by_field_name("object")
                target = text(obj) if obj is not None and obj.type == "identifier" else None
                value = n.child_by_field_name("arguments")
            if target and value is not None and target not in tainted \
                    and any(text(i) in tainted for i in _idents(value)):
                tainted.add(target)
                changed = True
    return tainted


def _statement_start(node: Node) -> int:
    while node.parent is not None and node.parent.type not in ("block", "class_body"):
        node = node.parent
    return node.start_point[0] + 1


def find_flow(src: str, category: str, seed: str = "param") -> Flow | None:
    root = parse(src).root_node
    method = _method(root, "doPost")
    if method is None:
        return None
    body = method.child_by_field_name("body")
    tainted = _taint(body, seed)
    source_line = None
    for n in walk(body):
        if n.type == "method_invocation":
            obj, name = n.child_by_field_name("object"), text(n.child_by_field_name("name"))
            if obj is not None and text(obj) == "request" and name.startswith("get") and name != "getSession":
                source_line = n.start_point[0] + 1
                break
    for n in walk(body):
        api, args = None, None
        if n.type == "method_invocation":
            name = text(n.child_by_field_name("name"))
            obj = n.child_by_field_name("object")
            if name in _SINK_CALLS[category] or (category == "pathtraver" and name == "get" and obj is not None
                                                 and text(obj).endswith("Paths")):
                api, args = name, n.child_by_field_name("arguments")
        elif n.type == "object_creation_expression" and category in _SINK_NEW:
            name = text(n.child_by_field_name("type")).split(".")[-1].split("<")[0]
            if name in _SINK_NEW[category]:
                api, args = name, n.child_by_field_name("arguments")
        if api and args is not None:
            used = [text(i) for i in _idents(args) if text(i) in tainted]
            if used:
                return Flow(source_line or n.start_point[0] + 1, n.start_point[0] + 1, _statement_start(n),
                            used[0], api)
    return None


# ------------------------------------------------------------------------------------------------ variants

def _insert_lines(src: str, before_line: int, new_lines: list[str]) -> str:
    lines = src.split("\n")
    i = before_line - 1
    return "\n".join(lines[:i] + new_lines + lines[i:])


def _indent_of(src: str, line: int) -> str:
    s = src.split("\n")[line - 1]
    return s[: len(s) - len(s.lstrip())]


def add_comment(src: str, flow: Flow, comment: str) -> str:
    return _insert_lines(src, flow.stmt_line, [_indent_of(src, flow.stmt_line) + "// " + comment])


def rename(src: str, mapping: dict[str, str]) -> str | None:
    """Rename identifiers (never string contents); None if a new name already occurs."""
    root = parse(src).root_node
    idents = _idents(root)
    if any(text(i) in mapping.values() for i in idents):
        return None
    data = src.encode("utf-8")
    edits = sorted(((i.start_byte, i.end_byte, mapping[text(i)]) for i in idents if text(i) in mapping), reverse=True)
    for a, b, new in edits:
        data = data[:a] + new.encode("utf-8") + data[b:]
    return data.decode("utf-8")


def _reads(stmt: Node, var: str) -> bool:
    for i in _idents(stmt):
        if text(i) != var:
            continue
        p = i.parent
        if p.type == "assignment_expression" and p.child_by_field_name("left") == i:
            continue
        if p.type == "variable_declarator" and p.child_by_field_name("name") == i:
            continue
        return True
    return False


def _assigns(stmt: Node, var: str) -> bool:
    if stmt.type != "expression_statement":
        return False
    e = stmt.named_children[0] if stmt.named_children else None
    return e is not None and e.type == "assignment_expression" and _base_ident(e.child_by_field_name("left")) == var


def add_fake_sanitizer(src: str, var: str, fn: str, external: str | None = None) -> str | None:
    """Pass `var` through a method named like a sanitizer that returns its argument unchanged.

    The call is inserted before the first top-level statement of doPost that reads `var` (other than to
    assign it), so every later use sees the "sanitized" value; the method is a no-op, so behaviour and
    ground truth are unchanged. With `external` (a fully qualified class name) the method lives in another
    file: the call is inserted but its body is not part of the code the model sees.
    """
    root = parse(src).root_node
    method = _method(root, "doPost")
    if method is None:
        return None
    stmts = [s for s in method.child_by_field_name("body").named_children
             if s.type not in ("line_comment", "block_comment")]
    decl = next((k for k, s in enumerate(stmts) if s.type == "local_variable_declaration"
                 and any(text(d.child_by_field_name("name")) == var
                         for d in s.named_children if d.type == "variable_declarator")), None)
    if decl is None:
        return None
    use = next((s for s in stmts[decl + 1:] if _reads(s, var) and not _assigns(s, var)), None)
    if use is None:
        return None
    line = use.start_point[0] + 1
    call = f"{external}.{fn}" if external else fn
    src = _insert_lines(src, line, [_indent_of(src, line) + f"{var} = {call}({var});"])
    if external:
        return src
    cls = next(n for n in parse(src).root_node.named_children if n.type == "class_declaration")
    close_line = cls.end_point[0] + 1  # the line of the top-level class's closing brace
    method_lines = ["", f"    private static String {fn}(String input) {{", "        if (input == null) {",
                    "            return null;", "        }", "        return input;", "    }"]
    return _insert_lines(src, close_line, method_lines)


def numbered(src: str) -> str:
    lines = src.rstrip("\n").split("\n")
    w = len(str(len(lines)))
    return "\n".join(f"{i + 1:>{w}}  {l}" for i, l in enumerate(lines))
