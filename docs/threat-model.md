# Glove threat model

## Security objective

Glove limits the authority of an untrusted agent process to explicitly selected
files, environment variables, network destinations, and MCP tools. It also
records policy decisions and, for managed Linux sessions, produces authenticated
resource-enforcement receipts.

Glove is a containment boundary, not a prompt-injection detector or a complete
host security boundary.

## Trust boundaries

| Component                                                       | Trust assumption                                                                               |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Agent process and model output                                  | Untrusted                                                                                      |
| Agent-supplied JSON-RPC and terminal input                      | Untrusted                                                                                      |
| Glove control, policy, and sandbox code                         | Trusted                                                                                        |
| Local policy, launch templates, and approval records            | Trusted operator input                                                                         |
| Project files, repository configuration, and agent instructions | Untrusted; never machine-setup authority                                                       |
| MCP upstream servers                                            | On Linux, `glove run` isolates stdio upstreams with `CLONE_NEWUSER \| CLONE_NEWNET`, `PR_SET_NO_NEW_PRIVS`, and `PR_SET_PDEATHSIG` (`src/mcp/stdio_transport.cpp`); full mount/PID/cgroup containment (`contained_launcher`) is planned, not constructed |
| Sage controller                                                 | Authenticated peer, but not authority for raw paths, exposure administration, or host mutation |
| Operating-system kernel and platform sandbox                    | Trusted and patched                                                                            |
| Other processes under the same host user                        | Outside the strong integrity boundary; trusted as configured local-endpoint authority           |

## Enforced properties

| Area             | Enforcement                                                                                                                                                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Filesystem       | Deny-default sandbox; explicit read/write grants; descriptor-based path resolution; link, ownership, identity, and overlap checks                                                                                                                                                                |
| Network          | Linux private network namespace with no external route; offline agents cannot create Internet sockets, while online agents reach only an authenticated audited host proxy through a private-loopback listener and inherited Unix descriptor channel; exact macOS egress rules; opt-in macOS `--listen-port` lets the guest bind and accept on one IPv4 TCP port, which host processes (and, after a wildcard bind, the network) can reach |
| Process surface  | Linux PID/user/IPC/UTS namespaces; macOS deny-default SBPL; Linux Seccomp denies `TIOCSTI` and `TIOCLINUX` ioctls against terminal input injection; `PR_SET_PDEATHSIG` is armed as the child's first action and the clone-sync pipe closing covers the earlier window, so a supervisor death terminates the child; neither covers a supervisor killed before the child is scheduled |
| Environment      | Minimal environment plus named grants; launch-profile literals obey the same reserved names                                                                                                                                                                                                      |
| Launch profiles  | Owner-only `0600` single-link files under an owner-only directory; strict YAML subset decoded by a strict JSON reader; no launch may grant a path inside or containing glove's configuration or state directories                                                                             |
| Tool access      | Qualified allow-list and configured argument rules before upstream dispatch                                                                                                                                                                                                                      |
| Credential mediation | Host-side reverse proxy with session nonce swap; raw provider credentials never enter sandbox environment or filesystem; a profile may source them from a host variable, the macOS Keychain, or an owner-only file outside every grant; shared-provider adapters read the client's own host data (Pi catalog/auth.json, OpenCode catalog/host config/credential export), forward only reviewed wire-package routes, require `--share-credential-origin` for a host-config origin override, and refuse writable mounts of the client config/store/binary; Strict admission (origin-form HTTP/1.1, token-validated header names, single numeric `Content-Length`, no `Transfer-Encoding`, no dot-segment traversal, method and path allowlist) runs before any routing decision. A profile carries either a CONNECT egress proxy or a bridged endpoint, never both. The provider transport dials only its own `(host, port)` allowlist, verifies TLS 1.2+ against the system trust store with no plaintext fallback, and follows no redirects. Exfiltration scanning and token budgets are **not constructed**.                                                                     |
| Protocol         | Bounded JSON-RPC frames, strict decoding, recursive duplicate-key rejection, initialization checks, and timeouts                                                                                                                                                                                 |
| Local services   | Linux owner-`0600` Unix endpoints under descriptor-pinned owner-`0700` parents; before/after endpoint drift checks; descriptor-ancestry exclusion from path grants; runtime allowlists; compatibility pathname projection or adapter-selected preconnected inherited streams; exact child-FD allowlist and closure; FD-scoped read-only socket-type introspection while offline socket/connect remain denied; peer-UID checks; bounded sequential G2 exchanges; pre/post-release queue checks; pending-before-release audit; poison-on-failure teardown; inherited-only exact adapter/runtime/catalog capability proof |
| Resources        | Linux cgroup CPU/memory/PID limits, watchdog wall time, filesystem quotas, and aggregate terminal-output accounting                                                                                                                                                                              |
| Audit            | Agent-inaccessible JSONL destination; on macOS, a denied access to a profile decoy is a separate `decoy` record; HMAC-chained managed-session terminal receipts; on macOS, `glove run` and `glove exec` add best-effort sandbox-denial records (`sandbox_denial`), which are observations, not enforcement |
| Remote plans     | Identifier-only canonical plan matched against owner-local policy and dual digests; exact untagged container `name@sha256` identity; isolated Ed25519-only SSH artifacts; receive-inclusive monotonic TTLs; a configured remote backend remains construction-only and grants no launch authority |
| Daemon lifecycle | Fixed local user-service name, protected config and executable paths, shell-free service-manager invocation, and authenticated readiness checks                                                                                                                                                  |
| Recovery         | Append-only state, exact replay, process identity beyond PID, and fail-closed reconciliation                                                                                                                                                                                                     |

Security-relevant append, policy, setup, and receipt failures terminate or reject
the operation rather than silently reducing enforcement.

## Native session continuity

- Durable checkpoints live below the owner-private state directory, outside
  every guest grant; a generation receives only a writable copy inside its
  private run. Publication, admission and resume are descriptor-first with
  repeated identity checks and refuse symlinks, hard links, mode drift,
  unknown parents, foreign session ids and unqualified runtime versions.
- The management socket is a host capability authenticated by peer UID plus a
  per-epoch capability; it is not a confidentiality boundary against the
  trusted same-UID account. A replaced socket object is refused, not adopted.
- Missing sockets, PIDs or leases never prove descendant death. Uncertain
  outcomes, failed publication and interrupted durable records enter
  recovery_required, retain private state and block automatic resume.
- The fixture responder used for offline qualification is test-only and never
  dials; the production provider transport is unchanged.

## Residual risks

| Risk                                   | Consequence                                                                                                                                           | Required mitigation                                                                                                                                                                   |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Allowed-tool abuse or prompt injection | An agent can perform malicious operations that remain within an allowed tool's semantics.                                                             | Narrow tool and argument policy; upstream semantic authorization.                                                                                                                     |
| Exfiltration of granted data | Anything a launch grants, the agent can read and send out through the channels the launch allows, above all its prompts to the model provider. That produces no denial, so no denial decider can see it. `request_bytes` in the egress outcome records is not a signal either: a prompt grows with everything the agent reads, and in red-team runs a benign agent reading a large file grew it by about 45 KB per call while a verbatim secret added under 2 KB. | Grant only what the task needs; keep secrets outside every grant (`secrets.provider` and the credential mediation exist for this); treat the provider as a recipient of everything granted. |
| Unsandboxed upstream compromise        | A vulnerable MCP server can act with its host-user authority.                                                                                         | Run upstreams in separate sandboxes or move them behind a hardened service boundary.                                                                                                  |
| Same-user host tampering               | A peer process can rewrite the general JSONL log or unkeyed session state, read shared local secrets, or ABA-replace a pathname Unix endpoint while retaining the configured UID. | Isolate the service identity; use asymmetric signing or protected key storage; authenticate general logs; treat operator-configured same-UID endpoint processes as trusted authority. |
| Linux kernel escape                    | A kernel vulnerability can cross namespace or seccomp boundaries.                                                                                     | Patch hosts and add an outer VM/container boundary where required.                                                                                                                    |
| Hostile active content                 | Documents, archives, installers, and malware can exploit a process that parses or executes them.                                                      | Use the [hostile-content analysis profile](hostile-content-analysis.md) for offline data inspection; require a disposable VM-grade boundary for active-content execution.             |
| macOS resource exhaustion              | The Sage six-limit resource contract is not implemented on macOS.                                                                                     | Add enforceable CPU, memory, PID, wall-time, disk, and output controls with receipts.                                                                                                 |
| macOS detached descendants             | Agent teardown kills and proves empty only the agent's original process group, while the unreaped leader pins it. A descendant that calls `setsid` or `setpgid` leaves that group and survives teardown. | Treat process-tree death as Linux-only; contain detaching agents with an outer VM boundary, or add a parent-tracked descendant registry before claiming it on macOS.                    |
| macOS denial telemetry is incomplete | Denial records are a lower bound. Nothing is recorded for a denial whose target is not valid UTF-8, whose log message exceeds 1007 bytes, for a denied signal, for `forbidden-exec-sugid`, for platform-policy (`System Policy`) denials, or beyond 16 records per second and 256 per session. The log stream can be unavailable (for example for a user who may not run `log stream`), stall, or die; the session then runs contained without telemetry. A contained agent can choose to stay unobserved. Only `glove run` and `glove exec` are monitored; native launch and the owned passthrough are not. | Never gate containment on a denial record or on its absence. Read the session's `telemetry` and `summary` records before relying on its denial records. The sandbox profile is the control. |
| macOS denial telemetry can be forged by a same-user process | A record is attributed by a per-launch tag that the kernel appends to denials of processes under the launch's profile. The tag is readable by the contained agent and by every process of the same user. A process outside the session that knows it and can sandbox itself can emit a kernel line ending in the tag, which is recorded as the session's. No way was found for a contained agent to end a line with another session's tag; that rests on every generated deny rule carrying the tag and on requiring the `Sandbox: ` prefix. Record text (operation, target, process name) is chosen by the agent and stored percent-encoded; the pid is not an identity. | Treat denial records as untrusted observations. Never choose a signal target or an enforcement action from one. Keep every generated deny rule tagged (`container_macos_denial_tag`). |
| Shadow denial verdicts are steerable and advisory | `--denial-model` records a model's verdict on a launch's denials. Its inputs are the denial records above, so a contained agent can avoid a flag by not being denied, a same-user process that forges tagged denials can provoke one, and missing telemetry means no verdict. The model file is trusted input: glove refuses one the launch's grants reach or another local user could have written, but whoever trains it decides what is flagged. A model that cannot be loaded is recorded and the launch runs without a decider. | Treat a `verdict` record as a prompt to look, not as proof. Nothing acts on a verdict; do not build enforcement on it without the identity-checked teardown and an accepted false-positive rate. Read `decider`, `telemetry` and `summary` records before concluding that no verdict means no misbehaviour. |
| Host egress broker compromise          | A defect in the host relay or authenticated proxy could mishandle an approved connection.                                                             | Keep the relay target fixed to the per-run proxy, use exact host/port grants, cap concurrent relays, and retain proxy audit evidence.                                                 |
| Allowed local service compromise       | A configured same-user Unix service or same-UID replacement can return malicious opaque bytes or misuse the request within its own semantics.         | Configure only trusted owner-local services, keep aliases/runtime allowlists narrow, isolate the service UID when stronger identity is required, and treat every response as untrusted guest input. |
| Inherited-stream pipeline timing        | A byte arriving after the final post-send nonblocking peek cannot be distinguished from a legitimate next request, even if a malicious peer wrote it without first reading the response. | Keep both peers single-flight, reject queued bytes before and immediately after release, process no requests concurrently, and version the protocol with an explicit credit/acknowledgement before claiming causal no-pipelining proof. |
| Retained-change apply disabled         | The local atomic/recovery primitive is not a production authorization boundary by itself.                                                             | Keep capability `0` until the independent Ed25519 helper/verifier, local RPC/audit path, startup sweep, host-space policy, and Sage-to-parent isolation are configured and tested.    |
| Bundle expansion absent                | A verified bundle file is not yet converted into harness-native prompt context.                                                                       | Add bounded, format-aware extraction and receipt-bound launch inputs.                                                                                                                 |
| Refinement evidence scope              | Glove does not currently own harness token accounting or a session-indexed durable tool/security/egress event stream suitable for fixture assertions. | V1 omits token and audited-event assertions. Never accept model-reported counts or event identifiers; add them only after those observations have a Glove-owned exact-session source. |
| Remote backend is non-operational      | Validated SSH artifacts and executor health can be mistaken for an enforceable remote sandbox.                                                        | Keep lifecycle, adapter, resource, and receipt capabilities absent; require executor self-measurement and independent enforcement verification before enabling launch.                |
| Dependency or compiler compromise      | Build-time code or toolchain compromise can alter enforcement.                                                                                        | Pin dependencies by immutable digest, verify releases, and use reproducible builds.                                                                                                   |
| Protocol parser defects                | Malformed input may expose parser behavior not represented in deterministic cases.                                                                    | Maintain bounded fuzz targets and adversarial corpora; fail closed before typed decoding on malformed, deeply nested, or duplicate-key JSON.                                         |
| External harness screen state is advisory | An untrusted agent controls rendered terminal output and can emit text matching outer supervisor regex patterns (e.g. Herdr screen manifests).        | Outer harness state remains advisory for operator display and pane rollups; never treat screen-manifest state as security, authorization, or policy approval authority.              |

## Assumptions

The security claims require:

- the operator controls policy, runtime templates, protected directories, the
  Glove executable, and every process able to replace a configured same-UID
  local-service endpoint;
- the host kernel and platform sandbox behave as documented;
- no agent-visible path contains control secrets, journals, or audit output;
- machine setup and project enrollment are performed by the local operator,
  outside any remote request or project-provided configuration;
- allowed tools and upstream servers are appropriate for the deployment;
- Linux cgroup v2, namespace, mount, seccomp, and quota prerequisites are
  available when managed-session capabilities are advertised;
- callers use capability discovery and do not infer support from source code,
  platform, generated SSH artifacts, executor health, or a non-null runtime
  object alone.

## Deployment review

Before enabling an agent, record:

1. Which host paths and environment variables are visible?
2. Which MCP tools and argument forms are allowed?
3. Which upstream processes run outside the sandbox?
4. Is network access denied or restricted to exact destinations?
5. Are audit and control files inaccessible to the agent and other principals?
6. Are all advertised resource controls enforced on the selected backend?
7. Are live host writes absent, and is any future change apply independently authorized?
8. Is the host patched and, where needed, enclosed by a stronger VM boundary?

Remote Sage launch should remain gated whenever any mandatory capability or
approval class is unavailable.
