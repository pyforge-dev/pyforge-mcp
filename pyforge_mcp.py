#!/usr/bin/env python3
"""pyforge-mcp: stdlib MCP server wrapping PyForge lite audit tools.

Standard library only, Python 3.9+. Speaks MCP (JSON-RPC 2.0) over stdio,
newline-delimited messages. It wraps the free MIT lite tools that ship beside
this file (depcooldown-lite, agentconfig-audit-lite). It does not include
the paid tools.

Usage:
    python3 pyforge_mcp.py [--root DIR ...] [--self-check]
    pyforge-mcp --root /path/to/project

Environment (all optional):
    PYFORGE_MCP_ROOTS     os.pathsep-separated folders the agent may audit (default: cwd)
    PYFORGE_MCP_TIMEOUT   unused for in-process calls; kept for compatibility
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from typing import Any, Dict, List, Optional

import agentconfig_audit_lite as agentconfig_lite
import depcooldown_lite as depcooldown_lite

SERVER_NAME = "pyforge-mcp"
SERVER_VERSION = "0.1.0"
SUPPORTED_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"]

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = (
    -32700, -32600, -32601, -32602, -32603)

PRO_DEP = "https://py-forge.com/products/depcooldown-dependency-release-age-gate?utm_source=github&utm_medium=mcp&utm_campaign=pyforge-mcp"
PRO_AGENT = "https://py-forge.com/products/agentconfig-audit-mcp-and-rules-scanner?utm_source=github&utm_medium=mcp&utm_campaign=pyforge-mcp"
PASS_URL = "https://py-forge.com/pass?utm_source=github&utm_medium=mcp&utm_campaign=pyforge-mcp"


class ToolError(Exception):
    """A tool-level failure: reported to the model as isError, not as a protocol error."""


class Config:
    def __init__(self, roots: Optional[List[str]] = None) -> None:
        env_roots = os.environ.get("PYFORGE_MCP_ROOTS")
        raw_roots = roots or (env_roots.split(os.pathsep) if env_roots else [os.getcwd()])
        self.roots = [os.path.realpath(r) for r in raw_roots if r]

    def check_path(self, raw: Any, must_exist: bool = True) -> str:
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise ToolError("path must be a non-empty string")
        real = os.path.realpath(os.path.expanduser(raw))
        if not any(real == r or real.startswith(r.rstrip(os.sep) + os.sep) for r in self.roots):
            raise ToolError("path is outside the allowed roots (%s)" % ", ".join(self.roots))
        if must_exist and not os.path.exists(real):
            raise ToolError("path does not exist: %s" % raw)
        return real


def tool_depcooldown(cfg: Config, a: Dict[str, Any]) -> Dict[str, Any]:
    path = cfg.check_path(a.get("file"))
    days = a.get("cooldown_days", 7)
    if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 365:
        raise ToolError("cooldown_days must be an integer between 0 and 365")
    try:
        ecosystem, pins = depcooldown_lite.load_pins(path)
    except (OSError, ValueError) as err:
        raise ToolError(str(err))
    now = datetime.datetime.now(datetime.timezone.utc)
    results = depcooldown_lite.audit(pins, ecosystem, days, now, depcooldown_lite.fetch_upload_time)
    failed = [r for r in results if r["status"] == "FAIL"]
    unverified = [r for r in results if r["status"] == "UNVERIFIED"]
    return {
        "status": "cooldown_violation" if failed else "passed",
        "passed": not failed,
        "file": path,
        "ecosystem": ecosystem,
        "cooldown_days": days,
        "failed": len(failed),
        "unverified": len(unverified),
        "results": results,
        "note": "Lite check: requirements.txt or package-lock.json only. poetry.lock, uv.lock, pnpm, Yarn, offline cache and diff alerts are in the full DepCooldown: %s — or every tool: %s" % (PRO_DEP, PASS_URL),
    }


def tool_agentconfig(cfg: Config, a: Dict[str, Any]) -> Dict[str, Any]:
    paths = a.get("paths") or []
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
        raise ToolError("paths must be a non-empty array of strings")
    reals = [cfg.check_path(p) for p in paths]
    dirs = [p for p in reals if os.path.isdir(p)]
    files = [p for p in reals if os.path.isfile(p)]
    if files and not dirs:
        # Lite audit() needs a project directory; use the common parent if it is inside a root.
        parent = os.path.dirname(files[0])
        cfg.check_path(parent, must_exist=True)
        dirs = [parent]
    findings_out: List[Dict[str, str]] = []
    notes: List[str] = []
    inventory_out: List[Dict[str, str]] = []
    for d in dirs:
        extra = [f for f in files if f.startswith(d.rstrip(os.sep) + os.sep) or os.path.dirname(f) == d]
        inventory, findings, extra_notes = agentconfig_lite.audit(d, extra)
        for rel, kind in inventory:
            inventory_out.append({"path": rel, "kind": kind, "root": d})
        for f in findings:
            findings_out.append({"path": f.path, "check": f.check, "message": f.message, "root": d})
        notes.extend(extra_notes)
    return {
        "finding_count": len(findings_out),
        "inventory": inventory_out,
        "findings": findings_out,
        "notes": notes,
        "note": "Lite audit of one project tree. Machine-wide discovery, JSON/SARIF and fix commands are in the full AgentConfig Audit: %s — or every tool: %s" % (PRO_AGENT, PASS_URL),
    }


TOOLS: Dict[str, Dict[str, Any]] = {
    "depcooldown_check": {
        "handler": tool_depcooldown,
        "description": (
            "Lite check of a requirements.txt or package-lock.json: flag pinned PyPI or npm "
            "releases younger than the cooldown window (default 7 days). Read-only; queries "
            "the public registries. Does not read poetry.lock, uv.lock, pnpm or Yarn."
        ),
        "inputSchema": {"type": "object", "properties": {
            "file": {"type": "string", "description": "Path to requirements.txt or package-lock.json."},
            "cooldown_days": {"type": "integer", "minimum": 0, "maximum": 365, "default": 7,
                              "description": "Minimum release age in days."},
        }, "required": ["file"], "additionalProperties": False},
        "annotations": {"title": "DepCooldown lite release-age check", "readOnlyHint": True,
                        "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
    },
    "agentconfig_audit": {
        "handler": tool_agentconfig,
        "description": (
            "Lite, offline, read-only audit of MCP configs and agent rule files in a project "
            "directory (plaintext secrets, unpinned npx/uvx runners). Secrets in findings are masked."
        ),
        "inputSchema": {"type": "object", "properties": {
            "paths": {"type": "array", "items": {"type": "string"},
                      "description": "Project directory and/or config files to scan."},
        }, "required": ["paths"], "additionalProperties": False},
        "annotations": {"title": "AgentConfig Audit lite", "readOnlyHint": True, "destructiveHint": False,
                        "idempotentHint": True, "openWorldHint": False},
    },
}


def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_message(cfg: Config, msg: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _error(msg.get("id") if isinstance(msg, dict) else None, INVALID_REQUEST, "Invalid Request")
    method, params = msg["method"], msg.get("params") or {}
    is_notification = "id" not in msg
    req_id = msg.get("id")
    if is_notification:
        return None
    if not isinstance(params, dict):
        return _error(req_id, INVALID_PARAMS, "params must be an object")

    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": (
                "Read-only PyForge lite audit tools. Paths must be inside the roots the operator allowed. "
                "These are the free lite checks; the paid tools and the All-Access Pass are on py-forge.com."
            )}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        tools = [{"name": n, "description": t["description"], "inputSchema": t["inputSchema"],
                  "annotations": t["annotations"]} for n, t in TOOLS.items()]
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}
    if method == "tools/call":
        name = params.get("name")
        if name not in TOOLS:
            return _error(req_id, INVALID_PARAMS, "Unknown tool: %s" % name)
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _error(req_id, INVALID_PARAMS, "arguments must be an object")
        unknown = set(arguments) - set(TOOLS[name]["inputSchema"]["properties"])
        if unknown:
            return _error(req_id, INVALID_PARAMS, "Unknown argument(s): %s" % ", ".join(sorted(unknown)))
        try:
            data = TOOLS[name]["handler"](cfg, arguments)
            is_error = bool(data.pop("_is_error", False))
        except ToolError as exc:
            data, is_error = {"error": str(exc)}, True
        except Exception as exc:
            data, is_error = {"error": "internal error: %s" % exc}, True
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "content": [{"type": "text", "text": json.dumps(data, indent=2)}],
            "structuredContent": data, "isError": is_error}}
    return _error(req_id, METHOD_NOT_FOUND, "Method not found: %s" % method)


def serve(cfg: Config, stdin: Any = None, stdout: Any = None) -> None:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            out: Any = _error(None, PARSE_ERROR, "Parse error")
        else:
            if isinstance(msg, list):
                replies = [r for r in (handle_message(cfg, m) for m in msg) if r is not None]
                out = replies or None
            else:
                out = handle_message(cfg, msg)
        if out is not None:
            stdout.write(json.dumps(out) + "\n")
            stdout.flush()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="PyForge MCP lite server (stdio).")
    ap.add_argument("--root", action="append", help="Folder the agent may audit (repeatable). Default: cwd.")
    ap.add_argument("--self-check", action="store_true", help="Confirm the lite modules import, then exit.")
    args = ap.parse_args(argv)
    cfg = Config(args.root)
    if args.self_check:
        print("depcooldown-lite     %s" % getattr(depcooldown_lite, "__version__", "?"))
        print("agentconfig-audit-lite %s" % getattr(agentconfig_lite, "__version__", "?"))
        print("roots: %s" % ", ".join(cfg.roots))
        return 0
    sys.stderr.write("%s %s ready; roots=%s\n" % (SERVER_NAME, SERVER_VERSION, ", ".join(cfg.roots)))
    serve(cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
