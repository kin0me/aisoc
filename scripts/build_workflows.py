#!/usr/bin/env python3
"""Build the importable n8n workflows from workflows/src.

Each workflow has a graph.json (nodes, connections, parameters) whose Code nodes point to
a file: "jsCode": "@response-policy.js". The file may pull in shared code from
workflows/src/lib with a line such as: // @include ip.js

  build_workflows.py          write workflows/*.json
  build_workflows.py --check  fail if they are out of date (used by CI)
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "workflows"
SRC = ROOT / "src"


def source(path):
    include = lambda m: (SRC / "lib" / m[1]).read_text().rstrip("\n")
    return re.sub(r"^// @include (\S+)$", include, path.read_text(), flags=re.M)


def build(directory):
    workflow = json.loads((directory / "graph.json").read_text())
    for node in workflow["nodes"]:
        for key in ("jsCode", "content"):
            value = node["parameters"].get(key, "")
            if value.startswith("@"):
                node["parameters"][key] = source(directory / value[1:])
    return json.dumps(workflow, ensure_ascii=False, indent=2) + "\n"


def main():
    check = "--check" in sys.argv[1:]
    stale = []
    for graph in sorted(SRC.glob("*/graph.json")):
        target = ROOT / f"{graph.parent.name}.json"
        built = build(graph.parent)
        if check:
            if not target.exists() or target.read_text() != built:
                stale.append(target.name)
        else:
            target.write_text(built)
            print(f"wrote workflows/{target.name}")
    if stale:
        sys.exit(f"out of date: {', '.join(stale)} (run scripts/build_workflows.py)")


if __name__ == "__main__":
    main()
