#!/usr/bin/env python3
"""Verify both MCP surfaces against the canonical tool table.

The table lives in ``src/api/v1.py`` as ``MCP_TOOL_TABLE`` (improvement
#11). The hosted server (``src/mcp_host.py``) and this folder's local
stdio server (``agent/mcp_server.py``) must each register exactly those
tools — they drifted before (20 vs 18) because nothing checked.

Run from the repo root:  .venv/bin/python agent/sync_mcp.py
Exits non-zero and prints the drift when a surface is out of sync.
AST-only: imports nothing from the app, so it runs anywhere.
"""

import ast
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")


def _tool_table():
    path = os.path.join(ROOT, "src", "api", "v1.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "MCP_TOOL_TABLE"
                        for t in node.targets)):
            return ast.literal_eval(node.value)
    raise SystemExit("MCP_TOOL_TABLE not found in src/api/v1.py")


def _registered_tools(relpath):
    """Tool names registered in a file.

    Recognizes ``@<anything>.tool(...)`` and the Lane G annotation
    wrapper ``@tool("name")`` (the literal must match the function
    name, so annotations can never attach to the wrong tool).
    """
    tree = ast.parse(open(os.path.join(ROOT, relpath),
                          encoding="utf-8").read())
    names = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            func = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(func, ast.Attribute) and func.attr == "tool":
                names.append(node.name)
            elif isinstance(func, ast.Name) and func.id == "tool":
                arg = dec.args[0] if isinstance(dec, ast.Call) \
                    and dec.args else None
                declared = arg.value if isinstance(arg, ast.Constant) \
                    else None
                if declared != node.name:
                    names.append("%s!=%s" % (declared, node.name))
                else:
                    names.append(node.name)
    return names


def _local_annotations():
    """The _ANNOTATIONS dict literal in agent/mcp_server.py, or None."""
    path = os.path.join(ROOT, "agent", "mcp_server.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    for node in tree.body:
        if (isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name)
                        and t.id == "_ANNOTATIONS" for t in node.targets)):
            return ast.literal_eval(node.value)
    return None


def main():
    rows = _tool_table()
    table = [row["name"] for row in rows]
    ok = True
    # Local server carries a literal annotation mirror (it must run
    # standalone); verify it against the canonical table.
    expected_ann = {
        row["name"]: (bool(row.get("read_only")),
                      bool(row.get("destructive")),
                      bool(row.get("open_world"))) for row in rows}
    local_ann = _local_annotations()
    if local_ann != expected_ann:
        ok = False
        print("agent/mcp_server.py _ANNOTATIONS — DRIFT vs table")
        for name in sorted(set(expected_ann) | set(local_ann or {})):
            if (local_ann or {}).get(name) != expected_ann.get(name):
                print("  %s: local %r != table %r"
                      % (name, (local_ann or {}).get(name),
                         expected_ann.get(name)))
    else:
        print("agent/mcp_server.py _ANNOTATIONS: %d tools — OK"
              % len(expected_ann))
    for relpath in ("src/mcp_host.py", "agent/mcp_server.py"):
        tools = _registered_tools(relpath)
        missing = [n for n in table if n not in tools]
        extra = [n for n in tools if n not in table]
        dupes = sorted({n for n in tools if tools.count(n) > 1})
        status = "OK" if not (missing or extra or dupes) else "DRIFT"
        if status != "OK":
            ok = False
        print("%s: %d tools, table %d — %s"
              % (relpath, len(tools), len(table), status))
        if missing:
            print("  missing:", ", ".join(missing))
        if extra:
            print("  extra (not in table):", ", ".join(extra))
        if dupes:
            print("  duplicates:", ", ".join(dupes))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
