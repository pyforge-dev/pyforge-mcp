# pyforge-mcp

<!-- mcp-name: io.github.pyforge-dev/pyforge-mcp -->

Stdlib-only MCP server (stdio, JSON-RPC 2.0, Python 3.9+) that gives an AI coding agent two read-only audit tools:

| MCP tool | What it does |
| --- | --- |
| `depcooldown_check` | Flags pinned releases in `requirements.txt` or `package-lock.json` that are younger than your cooldown window (default 7 days). |
| `agentconfig_audit` | Offline scan of a project's MCP configs and agent rule files for plaintext secrets and unpinned `npx`/`uvx` runners. Secrets in the findings are masked. |

Zero third-party dependencies. Paths the agent passes in must stay inside the folder you allow (`--root`).

This is the **free lite** server. It wraps [depcooldown-lite](https://github.com/pyforge-dev/depcooldown-lite) and [agentconfig-audit-lite](https://github.com/pyforge-dev/agentconfig-audit-lite). KeyScope and the full lockfile / SARIF / offline-cache features are in the paid tools.

mcp-name: io.github.pyforge-dev/pyforge-mcp

## Install

```bash
pip install pyforge-mcp
# or, from this repo, no install:
python3 pyforge_mcp.py --help
```

Python 3.9+, standard library only.

## Connect it to Cursor, Claude Desktop or another MCP client

```json
{
  "mcpServers": {
    "pyforge": {
      "command": "pyforge-mcp",
      "args": ["--root", "/path/to/your/project"]
    }
  }
}
```

Or, without installing:

```json
{
  "mcpServers": {
    "pyforge": {
      "command": "python3",
      "args": ["/path/to/pyforge_mcp.py", "--root", "/path/to/your/project"]
    }
  }
}
```

`--root` is repeatable. You can also set `PYFORGE_MCP_ROOTS` to a list of folders separated by `os.pathsep` (`:` on Linux and macOS). The server refuses paths (and symlink escapes) outside those roots.

## Lite vs the full PyForge tools

| Capability | pyforge-mcp (free) | Paid tools / [All-Access Pass](https://py-forge.com/pass?utm_source=github&utm_medium=readme&utm_campaign=pyforge-mcp) |
| --- | --- | --- |
| Dependency age check (`requirements.txt`, `package-lock.json`) | Yes | Yes, plus `pyproject.toml`, `poetry.lock`, `uv.lock`, `pnpm-lock.yaml`, `yarn.lock` |
| Suggest an older safe version, offline cache, `--diff-base`, allow-list | No | [DepCooldown](https://py-forge.com/products/depcooldown-dependency-release-age-gate?utm_source=github&utm_medium=readme&utm_campaign=pyforge-mcp) |
| Audit MCP configs and rule files in one project | Yes | Yes, plus machine-wide discovery, JSON/SARIF, remediation commands: [AgentConfig Audit](https://py-forge.com/products/agentconfig-audit-mcp-and-rules-scanner?utm_source=github&utm_medium=readme&utm_campaign=pyforge-mcp) |
| Find inherited LLM API keys (names and locations only) | No | [KeyScope](https://py-forge.com/products/keyscope-llm-key-inheritance-auditor?utm_source=github&utm_medium=readme&utm_campaign=pyforge-mcp) |
| Every current and future PyForge tool, one payment | — | [All-Access Pass](https://py-forge.com/pass?utm_source=github&utm_medium=readme&utm_campaign=pyforge-mcp) ($99, one payment, no subscription) |

## Tests

```bash
python3 -m unittest test_pyforge_mcp
```

The DepCooldown checks in the test suite never hit the live registries. A stdio handshake test talks to a real server process.

## Official MCP Registry

`server.json` in this repository is ready for the [official MCP Registry](https://modelcontextprotocol.io/registry). The package README includes `mcp-name: io.github.pyforge-dev/pyforge-mcp`, which the registry checks on PyPI. Publishing to the registry is a separate step after the package is on PyPI.

## Listed on Glama

[![pyforge-dev/pyforge-mcp MCP server](https://glama.ai/mcp/servers/pyforge-dev/pyforge-mcp/badges/score.svg)](https://glama.ai/mcp/servers/pyforge-dev/pyforge-mcp)

pyforge-mcp is listed on [Glama](https://glama.ai/mcp/servers/pyforge-dev/pyforge-mcp), where you can browse its tools, check its quality score and try it online with the [MCP Inspector](https://glama.ai/mcp/inspector).

## More free tools from the same author

- [depcooldown-lite](https://github.com/pyforge-dev/depcooldown-lite) — Fail CI when a pinned PyPI or npm package is newer than N days.
- [agentconfig-audit-lite](https://github.com/pyforge-dev/agentconfig-audit-lite) — Audit MCP config for secrets and unpinned runners.
- [pthguard-lite](https://github.com/pyforge-dev/pthguard-lite) — Scan a virtualenv for `.pth` startup backdoors.
- [secenv-lite](https://github.com/pyforge-dev/secenv-lite) — Find `.env` files committed to git or missing from `.gitignore`.

## License

MIT (this lite server and the vendored lite tools). The full DepCooldown, AgentConfig Audit and KeyScope tools are sold separately under their own license and are not in this repository.
