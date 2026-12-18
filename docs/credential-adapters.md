# Credential adapters

Status: initial OpenCode increment implemented on the `--listen-port` branch
(`glove exec --agent opencode --share-credential <provider>`). Pi behavior is
unchanged. See "Implemented limits" at the end.

## Purpose

`--share-credential <provider>` lets a sandboxed Pi use a host provider API key
without receiving the key. Glove reads the provider and key from Pi's own host
data, starts a host-only credentialed endpoint, and stages a guest `models.json`
that points at `http://127.0.0.1:<port>/p/<provider><base_path>` with an
ephemeral session nonce as the API key. The sandbox never sees the real key.

The same mechanism has to serve harnesses other than Pi. The first one is
OpenCode V2, whose server/client split needs `--listen-port` (see that section)
and whose provider configuration and credential store are not Pi's.

This document generalizes the Pi-specific parts into **credential adapters**.
An adapter is only a data source plus a staging step: the host-only endpoint,
nonce substitution, path allow-list, budgets and audit records are already
generic and stay unchanged.

## What stays generic

Already in `src/net/` and `src/run/provider_endpoint.cpp`:

- `net::credentialed_endpoint` with `endpoint_provider::client_placed`: the
  client presents the nonce wherever it normally places a key (header or key
  parameter); the host substitutes the real secret and forwards only to a fixed
  upstream origin over verified TLS.
- Strict admission before any routing decision (origin-form HTTP/1.1, method
  and path allow-list, bounded body).
- Per-launch nonce and `unsetenv` of any host variable the secret came from.
- Request/rate/token budgets and audit records with no secret bytes.
- One loopback bridge destination per launch; raw provider egress is refused
  while a credentialed endpoint is configured.

The adapter only answers two questions and performs one guest-side step:

1. **Where would this provider key be sent?** Resolve one HTTPS origin, optional
   base path and the exact method/path routes for the provider's wire protocol.
2. **What is the host secret?** Read one API key from the harness's own store;
   refuse OAuth/subscription credentials and anything not a plain API key.
3. **How does the guest reach it?** Write the mediated base URL and nonce into
   the guest's config or environment. The origin is never read from the guest.

## Invariants

- The real secret exists only on the host: in the harness store while reading,
  then in the endpoint's memory. It is never written to a guest path, argv,
  environment, audit record or error message.
- The upstream origin is decided from host-owned data only. Project files in
  the workspace are untrusted input and must never redirect a shared key.
- A host config that overrides a catalog provider's origin is a redirect: it
  requires `--share-credential-origin <host>` naming the resolved host, exactly
  as a Pi `models.json` redirect does.
- Any writable mount that overlaps the harness config or credential store (or
  the target of a symlink Glove reads) refuses the launch: a later launch would
  otherwise forward the key somewhere else.
- `--env` of a key/token/secret variable, and profile literal values equal to
  the secret, refuse the launch (already enforced for Pi).
- One provider, one HTTPS origin, at least one supported route. Loopback,
  templated, userinfo, query/fragment and multi-origin providers are refused.
- Only `api_key` credentials are shared. OAuth/subscription logins are refused
  by name.
- Fail closed when the harness's provider catalog or credential store is
  missing or unreadable, or when the provider's wire package has no reviewed
  route row.

## Adapter boundary

`pi_provider_share` is split into a generic `shared_provider` /
`shared_secret` pair and a harness-specific resolver:

```cpp
struct shared_provider {
    std::string name;
    std::string host;
    std::uint16_t port = 443;
    std::string base_path;              // "" or "/v1beta"
    std::vector<std::string> allowed_paths; // origin-form paths under base_path
    bool origin_overridden_by_host_config = false;
    std::vector<std::string> default_hosts; // catalog origins, for redirect check
};

struct shared_secret {
    std::string value;
    std::optional<std::string> environment_variable;
};

enum class credential_harness { pi, opencode };

// Pure resolution over host data already read by the caller.
auto resolve_shared_provider(credential_harness, std::string_view provider,
                             const adapter_inputs&)
    -> std::expected<shared_provider, std::string>;
auto resolve_shared_secret(credential_harness, std::string_view provider,
                           const adapter_inputs&)
    -> std::expected<shared_secret, std::string>;
```

The runner keeps the one existing `start_shared_*` flow: guard host paths
writable by the launch, resolve provider and secret, start the endpoint, stage
the guest, unset the host variable, and record on the endpoint's event sink.

The route table is keyed by **wire adapter**, not provider id, as it is today
for Pi's `api` types. New providers inherit routes from the adapter they use.

## OpenCode adapter (V2)

### Host data

1. **Provider catalog.** OpenCode keeps its resolved provider catalog in the
   local state database under a `models-dev:*:catalog` key in the `kv` table.
   The value is gzip-compressed, base64 JSON: a list of provider entries with
   `info.id`, `info.package` (the wire adapter, e.g.
   `@opencode/ai/providers/google/interactions`), `info.settings.baseURL` and
   `environment` (API-key variable names). Read it read-only; never write it.
   If the catalog entry is absent, an explicit
   `providers.<name>.settings.baseURL` in the host config is still enough; with
   neither, refuse and name the missing piece.
2. **Host config.** `$XDG_CONFIG_HOME/opencode/opencode.json` (falling back to
   `~/.config/opencode/opencode.json`). Both the V2 `providers` map and the
   normalized/legacy `provider` map are accepted. Only the host-level config is
   used; project config is ignored for origin and credential decisions.
3. **Credential store.** `opencode auth export <provider>` on the host, bounded
   in time and output size. The JSON list is filtered to the requested
   integration: an active entry whose `value.type == "api_key"` and whose
   `value.key` is a non-empty printable secret. OAuth entries are refused. The
   command's stdout is parsed in memory and never logged; a failure reports only
   that the export failed.

### Resolution rules

- `baseURL` from host config overrides the catalog `settings.baseURL`. If the
  resolved host differs from the catalog's host(s), mark the provider
  overridden; the launch then requires `--share-credential-origin <host>`.
- Custom providers without a catalog entry work when the host config gives a
  single HTTPS `settings.baseURL` and the provider's package has a reviewed
  route row.
- The provider name is validated with the existing safe-name rule (`[A-Za-z0-9]`
  first, `. _ -` allowed, no `..`, at most 64 bytes).
- Wire adapter routes. Initial reviewed rows (each added only with a live probe
  against the real upstream that pins method and path):

  | OpenCode package                              | Routes                                   |
  | --------------------------------------------- | ---------------------------------------- |
  | `@opencode/ai/providers/openai-compatible`    | `POST <base>/chat/completions`           |
  | `@opencode/ai/providers/deepseek`             | `POST <base>/chat/completions`           |
  | `@opencode/ai/providers/openai/responses`     | `POST <base>/responses`                  |
  | `@opencode/ai/providers/anthropic`            | `POST <base>/v1/messages`                |
  | `@opencode/ai/providers/google/interactions`  | `POST <base>/interactions`               |
  | `@opencode/ai/providers/openrouter`           | `POST <base>/chat/completions`           |

  Unknown packages are refused by name. There is no generic "allow every path"
  row.

### Guest staging

The runner already gives every launch a private HOME (`profile.home_dir`). For
OpenCode the adapter merges one provider entry into
`<guest HOME>/.config/opencode/opencode.json` (creating the file only in that
private HOME; existing guest entries are preserved):

```json
{
  "providers": {
    "<provider>": {
      "env": ["<HOST_KEY_VAR>"],
      "settings": { "baseURL": "http://127.0.0.1:<bridge port>/p/<provider><base_path>" }
    }
  }
}
```

and sets the provider's API-key environment variable(s) from the catalog
`environment` list to the session nonce in the profile environment. The file
never contains the real key. The origin used for forwarding stays the host-side
one; changing the guest file cannot widen it.

Non-secret OpenCode preferences (plugins, MCP servers, skills) are not copied by
this adapter. `glove exec --agent opencode` can later seed them from the host
the same way `glove shell --agent pi` seeds Pi's settings, but they are not part
of credential mediation.

### CLI surface

- `glove exec --agent opencode --share-credential <provider> -- <opencode args>`:
  new `opencode` preset for `glove exec`, the only entry point for OpenCode
  sharing in the first increment. `--share-credential` without that preset stays
  refused, as today.
- `--share-credential-origin <host>` applies to OpenCode redirects as it does
  for Pi.
- `--listen-port` is orthogonal and required for OpenCode's server/client mode.
  A listen port may not equal the credential bridge port; profile validation
  refuses the collision.
- `glove shell --agent opencode` is out of scope for this increment (no
  interactive OpenCode driver exists in Glove today).

## Why `--listen-port` stays

OpenCode 2.x always runs a server and a client: `opencode run` connects to a
server, and a standalone run spawns `opencode serve --port 0` and dials it over
TCP. Under the macOS sandbox that bind/listen is denied, so an OpenCode agent
cannot run contained without a listener. `--listen-port <port>` grants bind,
accept and connect on one exact IPv4 TCP port. The guest binds `127.0.0.1` and
requires `OPENCODE_PASSWORD`; docs and threat model record that macOS SBPL cannot
pin the bind address to `127.0.0.1` and that a wildcard bind would also listen on
the network. The credential adapter does not replace this; it removes the need
to also hand the sandbox the provider key.

## Tests (red first)

1. Pure resolver tests with fixture catalog/config JSON:
   - openai-compatible, google interactions and anthropic packages produce the
     expected origin, base path and exact route list;
   - a host-config `baseURL` override sets the redirect flag; a matching
     `--share-credential-origin` succeeds, a missing/wrong one refuses;
   - unknown package, two origins, loopback/TLS-less/templated base URL, custom
     provider without a route row all refuse;
   - provider names with path separators or `..` refuse.
2. Pure secret tests over fixture `auth export` JSON: active API key accepted;
   OAuth access/refresh entries, inactive entries, missing/empty keys refuse.
3. End-to-end `glove exec --agent opencode --share-credential google` fixture:
   - guest `opencode.json` has the nonce and loopback URL, never the host key;
   - environment and audit log contain no host key;
   - `--env GEMINI_API_KEY`, `--egress-allow`, writable host config/data dirs,
     wrong `--agent`, and `--bridge-port` refuse before launch;
   - the existing Pi e2e test still passes; a `glove exec` invocation without
     the opencode preset still refuses `--share-credential`.
4. Host smoke (not in public CI): `glove exec --agent opencode --share-credential
   google --listen-port <p> -- opencode serve ...` in a private HOME, with a
   live model call, then confirm no key bytes in the guest HOME, env or audit.

## Implemented limits

- The host OpenCode config must be `opencode.json`. A host `opencode.jsonc` is
  refused with a message, because OpenCode would prefer it and Glove cannot pin
  its provider origins without parsing JSONC.
- The host catalog is read from the local `models-dev:*:catalog` cache through
  the host `sqlite3` and `gunzip` helpers (no new library dependency) and is
  decoded in memory; `opencode auth export <provider>` is run through the host
  client binary. When the cache or a helper is unavailable, a provider with an
  explicit `package` and `settings.baseURL` in the host config still works;
  otherwise resolution fails closed.
- OpenCode uses the V2 `providers` map (and accepts the legacy `provider`
  spelling). Project-local OpenCode config is never read for origin decisions.
- Guest staging writes `/p/<provider><base_path>` plus the provider's key
  variable names into the private guest HOME. The nonce lives in the guest
  environment, not in the config file.

## Deferred

- OAuth/subscription credentials (token refresh lifetimes make this a separate
  design).
- Windows; Linux `--listen-port` (uses `--allow-loopback-listen` today).
- Per-request exfiltration scanning and token-budget accounting beyond the
  existing endpoint budgets.
- Host seeding of OpenCode's non-secret preferences and skills.
- Interactive `glove shell --agent opencode`.
