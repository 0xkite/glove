---
name: glove
description: Configure, run, and troubleshoot Glove sandboxes (`glove shell`, `glove exec`, `glove loop`, `glove run`), Pi credential mediation (`--share-credential`), launch profiles, and macOS/Linux containment flags.
license: MIT
metadata:
  scope: project
  project: 0xkite/glove
  tags: [glove, sandbox, pi, containment, cli]
---

# Glove operator guide

Use Glove to run coding agents (`pi`, `claude`, `codex`, `agy`) or arbitrary commands inside an OS sandbox with default-deny network, private `HOME`, and host-mediated credentials.

## Choose the right subcommand

| Subcommand | Use when | Credential mediation | Profiles / Saved envs |
|---|---|---|---|
| `glove shell` | Running an agent harness (`pi`, `claude`, `codex`, `agy`) interactively or non-interactively (`-- -p ...`) with auto-seeded guest home | `--share-credential <pi-provider>` (with `--agent pi`, never exposes host key) | `--profile <name>` OR `--save`/`--load`/`--last` (mutually exclusive) |
| `glove exec` | Running a raw self-driving command (`-- <argv>...`) without guest-home seeding | None (`--share-credential` refused); use `--egress-allow` + `--env` if needed | `--profile <name>` |
| `glove loop` | Running an automated prompt + offline `--verify <cmd>` feedback loop | None (`--share-credential` refused) | None |
| `glove run` | Running an MCP-client agent mediated by Glove's policy kernel (`--upstream`, `--allow`, `--allow-arg`) | None | `--profile <name>` |

## Running Pi (`pi`) inside Glove

Prefer `glove shell --agent pi --share-credential <provider>` so host API keys stay on the host and the sandbox receives only a session nonce bound to that provider's HTTPS origin:

```sh
WS=$(mktemp -d)
glove shell \
  --workspace "$WS" \
  --agent pi \
  --share-credential google \
  -- --no-session --provider google --model gemini-4-neon -p "Your prompt" </dev/null
```

Testing a local Pi extension build (e.g. `dist/index.js`):
- Mount the build directory read-only with `--read /path/to/dist`.
- Pass `-ne -e /path/to/dist/index.js` after `--` so the installed copy in `~/.pi/agent/npm` does not conflict with the local build.
- Pass `--mode json` to inspect tool calls (`tool_execution_start`, `tool_execution_end`, `message_end`).

### Credential mediation rules (`--share-credential`)
- Supported only on `glove shell --agent pi`.
- Reads `api_key` from `~/.pi/agent/auth.json`, `~/.pi/agent/models.json`, or `<PROVIDER>_API_KEY`.
- Refuses OAuth/subscription tokens and `!` command-sourced keys.
- Fails closed if combined with `--egress-allow` or `--env` forwarding `*API_KEY`, `*_TOKEN`, or `*_SECRET`.
- Automatically scrubs host `settings.json` and `models.json` into the private sandbox `HOME` (stripping non-loopback literal keys while preserving loopback endpoints and `$VAR` references).

## Network, services, and paths

By default on macOS, SBPL enforces `(deny network*)`, `(deny file-write*)`, and a minimal `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`).

- `--egress-allow <host>[:port]`: Enable the audited loopback CONNECT proxy (default port `443`; leading `.` matches subdomains) and set `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`. Without this (or `--share-credential`), outbound DNS/TCP fails with `ENOTFOUND` / connection errors.
- `--service-port <port>`: Allow plain `127.0.0.1:<port>` TCP (repeatable; works alongside `--share-credential`; auto-sets `NO_PROXY=127.0.0.1,localhost`). Use for local servers like `llama.cpp` (`8081`) or `ollama` (`11434`).
- `--unix-socket <path>`: Allow `connect()` to an exact canonical host Unix socket (repeatable, macOS only).
- `--path-dir <dir>`: Prepend a directory to sandbox `PATH` (repeatable, deduplicated).
- `--system-service <name>`: Opt-in from the vetted catalog only: `network-config` (`configd` Mach lookup) or `tls-config` (read `/private/etc/ssl`). Raw Mach names are rejected.
- `--read <path>` / `--write <path>`: Expose additional host paths. Glove refuses exposing `~/.config/glove` or its state roots.

## Launch profiles and saved environments

- **Profiles** live at `~/.config/glove/profiles/<name>.yaml` (`0600`, single-link, <=64 KiB). Manage with `glove profile list|new|edit|show|check|path`.
  - Supported YAML keys: `version: 1`, `workspace`, `agent`, `bridge_port`, `read`, `write`, `allow`, `service_ports`, `decoys`, `system_services`, `env`, `egress`, `mcp`, `allow_arg`, `secrets: { provider }`.
  - CLI flags override scalar keys and append to list keys.
- **Saved shell envs** live at `~/.config/glove/envs/<name>.json`. Manage with `glove shell --save <name>`, `glove shell <name>`, `glove shell --last`, `glove shell --list`.

## Common pitfalls

- **`overlapping filesystem rules are ambiguous`**: Never assign `TMPDIR=$(mktemp -d)` in the shell before passing `--workspace "$TMPDIR"` — Glove creates its own private temp dir under `$TMPDIR`, causing an overlap. Use a non-`TMPDIR` variable (e.g. `WS=$(mktemp -d)`).
- **`ENOTFOUND` on `glove exec`**: You forgot `--egress-allow <host>` (or used `glove exec` when you wanted `glove shell --agent pi --share-credential <provider>`).
- **`Tool "<X>" conflicts with ...` when testing a local Pi extension**: Pass `-ne -e <path/to/dist/index.js>` after `--`.
- **`env: node: No such file or directory` on `glove exec`**: Add `--path-dir /opt/homebrew/bin` (or the directory containing `node`) and `--read /opt/homebrew`.

## Setup, rebuild, and health check

```sh
cd ~/work/tools/glove
./setup.sh Release            # configure, build, ctest, install to ~/.local
glove setup --dry-run         # inspect config/runtime paths without modifying files
glove doctor                  # verify config, audit key, and daemon status
```
