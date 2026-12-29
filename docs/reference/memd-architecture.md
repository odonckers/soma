# Architecture

`memd` is a standalone Blood 0.0.22 memory daemon. It stores private Markdown memories per agent mind, enforces scoped access on every request, serves the HTTP memory protocol over an owner-only Unix socket by default (with an explicit opt-in `--listen <ip:port>` TCP listener for NAS or container hosts), and exposes an open Model Context Protocol (MCP) stdio bridge.

## System and repository boundary

`memd` owns the on-disk store, single-writer locking, HTTP over Unix socket and opt-in TCP serving, offline backup and restore, and the `memd mcp` stdio bridge. `memlib` stays separate as the thin client SDK and protocol client library. Clients connect only through the owner-only Unix socket, an explicitly opted-in `memd serve --listen <ip:port>` TCP listener, or `memd mcp`, never by reading `memd` files directly.

```mermaid
flowchart LR
  subgraph Clients
    botd["botd / agent runtime"]
    mcpClient["MCP client (Claude, OpenCode, IDE)"]
    sdk["memlib client SDK"]
  end

  subgraph memd["memd repository (Blood 0.0.22)"]
    bridge["memd mcp (stdio JSON-RPC 2.0)"]
    daemon["memd serve (Unix socket HTTP/1.1)"]
    offline["memd backup / restore / reindex / dream"]
    store["store package (Markdown + flock + index cache)"]
  end

  subgraph Disk["Owner-only local filesystem (0700 / 0600)"]
    policy["access.json (0600)"]
    minds["minds/{agent}/*.md + forgotten/"]
    cache["cache/index/{agent}.idx (0600, rebuildable)"]
    clocks["state/clocks/{agent}.json (0600, active-day clock)"]
    workingSelf["state/working-self/{agent}.json (0600, active goals)"]
    log["primings.jsonl (0600)"]
    sock["memory.sock (0600)"]
  end

  mcpClient <-->|stdin/stdout JSON-RPC| bridge
  bridge <-->|HTTP/1.1 + Bearer token| sock
  botd --> sdk
  sdk <-->|HTTP/1.1 + Bearer token| sock
  sock <--> daemon
  daemon --> policy
  daemon --> store
  offline --> store
  store --> minds
  store --> clocks
  store --> log
```

## Blood workspace layout

The workspace at `workspace.blood` declares two Blood 0.0.22 packages with no Rust code and no external C database engine.

```mermaid
flowchart TB
  ws["workspace.blood (toolchain 0.0.22)"]

  subgraph storePkg["store/ (package store)"]
    owner["owner.blood<br/>Store linear handle, flock, path checks"]
    files["files.blood<br/>0600 reads, lossless dir scan, atomic save"]
    markdown["markdown.blood<br/>7 memory kinds, v1 + Phase 3A/3B TOML front matter, wire codec"]
    ops["operations.blood<br/>remember_record, patch, supersede, record_use_with_skill, fade_record, read, pin, forget, export, import"]
    clock["clock.blood<br/>per-mind 0600 active-day clock (holiday-invariant)"]
    wsMod["working_self.blood<br/>per-mind 0600 working-self goals"]
    indexCache["index_cache.blood<br/>rebuildable 0600 index cache v4 (BM25 + gist + cue postings)"]
    decisions["decisions.blood<br/>primings.jsonl append, sync, torn-line recovery"]
    backup["backup.blood<br/>preflighted, streaming, staged offline backup and restore"]
  end

  subgraph daemonPkg["daemon/ (package memd, entry memd.main)"]
    server["server.blood<br/>CLI dispatch (paths, serve, backup, restore, reindex, dream, mcp), Unix + opt-in TCP poll loop"]
    paths["paths.blood<br/>XDG path discovery (UTF-8 strict)"]
    policyMod["policy.blood<br/>access.json parsing and grant checks"]
    memoryModel["memory_model.blood<br/>pure FSRS DSR weights, never-lost rules, gist, triggers, skill demotion, goal bias, consolidation"]
    routes["routes.blood<br/>/v1/* routing, narrative grounding, dreaming, triggers, working-self"]
    list["list.blood<br/>chronological, BM25 + cue IDF pagination, faded search, and ablations"]
    ranking["ranking.blood<br/>BM25 + IDF cue scoring, DSR + goal-bias multiplier, 0.35 relevance floor"]
    priming["priming.blood<br/>standing + triggered + event/goal cued assembly, standing_hash, context_hash"]
    socket["socket.blood<br/>3s receive deadline + separate 3s send deadline"]
    mcpProto["mcp_protocol.blood<br/>pure JSON-RPC 2.0, endpoint & credentials validation, HTTP reply parsing"]
    mcpMod["mcp.blood<br/>stdio bridge (Unix socket or opt-in TCP endpoint) and credentials reader"]
  end

  ws --> storePkg
  ws --> daemonPkg
  daemonPkg -->|local path dep| storePkg
```

The `store` package holds linear ownership (`pub linear struct Store`) of the locked `minds/` directory and every durable file operation. The `daemon` package owns CLI subcommands, unified XDG path resolution (`paths`, `serve`, `backup`, `restore`, and `mcp` all resolve through `resolve_paths()`), socket framing, authentication, BM25 ranking, priming assembly, and MCP translation.

## Supported canonical Markdown memory subset

`store/markdown.blood` supports all 7 typed memory kinds (`fact`, `episode`, `intent`, `skill`, `trait`, `narrative`, `belief`) in strict canonical TOML-front-matter Markdown (UTF-8, max 1 MiB, trailing newline):

- **Plain agent-written facts** (`kind = "fact"`, `written_by = "agent"`, `source_type = "inferred"`, no extra metadata): exact legacy `+++` header order (`id`, `kind`, `recorded_at`, `written_by`, `source_type`, `pinned`, `subject_ids = []`) on `active_day == 0` (adding only `last_reviewed_day` on `active_day > 0` to anchor DSR retention), while always emitting the exact 13 v1 JSON keys (with `payload: {}`) on the wire across all active days unless `?include_weights=true` is passed or non-default Phase 3 metadata is set.
- **Typed, metadata-rich, and Phase 3A/3B weighted records**: canonical `+++` front matter with `id`, `kind`, `recorded_at`, `written_by`, `source_type`, `pinned`, `subject_ids` (up to 50 UUIDs), optional `channel_id` (UUID), optional `valid_to` (RFC 3339), optional Phase 3A human-memory fields (`status` in `active | superseded | faded | demoted`, `salience`, `stability`, `last_reviewed_day`, `use_count`, `supersedes`, `superseded_by`, `change_reason`, `change_note`), optional Phase 3B fields (`gist`, `trigger` up to 32 strings, `success_count`, `failure_count`, `derived_from` up to 50 episode UUIDs, `audience_id` printable non-empty tag up to 128 chars), optional `[cues]` table (`who`, `where`, `task`, `entities`, `topic` string arrays), and optional `[payload]` table encoding strings, booleans, signed 64-bit integers, floats, arrays, and inline tables (rejecting `null` and integers outside `i64`).
- **Person-written notes** (`written_by = "person"`, `source_type = "user_stated"`): `+++` front matter with `kind`, `id`, `recorded_at`, and optional `pinned`, closing `+++`, and UTF-8 content.
- **Minimal import notes** (`POST /v1/import`): `+++` front matter containing only `kind = "<kind>"` for any of the 7 valid kinds, assigned a deterministic RFC 9562 UUIDv5 ID from `botmemd:import/{agent}/{path}`.

Arbitrary extra TOML keys, TOML comments, invalid kinds, mismatched IDs, invalid RFC 3339 timestamps, and invalid payloads are rejected. Damaged files are omitted from reads and cause mutations on that mind to fail closed (`500 internal`).

## Human memory weights and Mechanisms 1–4

`daemon/memory_model.blood` (pure, VM-tested) and `store/clock.blood` implement FSRS DSR retention, write-once outcome salience, and Mechanisms 1–4:

- **Active-day clock**: `<XDG_STATE_HOME>/botd-mem/clocks/<agent>.json` (mode `0600`, atomic `.Synced` replace, `O_NOFOLLOW`, included in `memd backup` and `memd restore`) tracks `{active_days, last_calendar_day}` outside `minds/` so `minds/` stays 100% pure Markdown and idle holiday days with zero work never decay memories. `GET /v1/clock` and `POST /v1/clock/advance` expose and advance active days deterministically.
- **Weights & ranking**: the daemon computes write-once `salience` ($\sigma \in [0, 1]$) from caller-reported `outcome_signals` (`correction`, `high_stakes`, `surprise`, `confirmation`). It validates the signal names but cannot independently confirm the underlying events. Initial stability is $S_0 = 10^\sigma \in [1, 10]$; retrievability is $R = (1 + \frac{19}{81} \cdot \frac{t}{S})^{-0.5}$ ($R = 1.0$ when $t = 0$, or for pinned records and non-fading `change_note` records). Before goal bias, the rank score is $\text{relevance} \times (0.6 + 0.4 R + 0.3 \sigma)$.
- **Mechanism 1 (Supersession with change note)**: `POST /v1/memories/<id>/supersede` (and MCP `memory_supersede`) creates an active replacement record (`supersedes`, `change_reason`), writes a non-fading `Was / Now / Because` change note (`change_note = true`, merging cues from old and new), marks the old record `status = "superseded"` + `superseded_by` + `valid_to`, and drops superseded records from active `list` (unless `?include_superseded=true`) and always from `prime`.
- **Mechanism 2 (IDF-weighted cue recall + relevance floor)**: structured `cues` (`who`, `where`, `task`, `entities`, `topic`) are indexed by IDF ($\ln(\frac{N - df + 0.5}{df + 0.5} + 1)$) so rare cues outrank common cues, and a `0.35` relevance floor (`N >= 5`) abstains (`[]`) on weak incidental multi-term or ubiquitous-cue noise while preserving genuine single-term and full-query matches. Single-mechanism ablations are supported via `disable_mechanisms` on `POST /v1/prime` and `?disable=` on `GET /v1/memories`.
- **Mechanism 3 (Strength from spaced use)**: `POST /v1/memories/<id>/use` (and MCP `memory_use`) updates `stability`, `last_reviewed_day`, and `use_count` for `used`, `confirmed`, `corrected`, `succeeded`, or `failed` outcomes. Reading, listing, or priming never strengthens a memory.
- **Mechanism 4 (Outcome-only salience)**: `POST /v1/memories` computes write-once `salience` from `outcome_signals` and rejects direct `salience` writes on `POST` or `PATCH`.
- **Never-lost invariants & Mechanism 5 (Fade to gist, never delete)**: rule-enforced `is_never_lost_from_fade` ensures pinned records, `trait` and `narrative` records, active `intent` records, and `change_note` records never fade regardless of DSR weight. During `POST /v1/dream` or offline `memd dream`, non-protected active records below `fade_threshold` (default `0.35`) transition to `status = "faded"` with `gist = Some(make_gist(fact))` (`<= 240` chars) via atomic `save_verified` without ever deleting any file or modifying episode index fields (`id`, `recorded_at`, `cues`, `subject_ids`, `channel_id`, `audience_id`). Faded records drop out of automatic `POST /v1/prime` cued layers (unless `"fade"` is in `disable_mechanisms`), remain directly readable via `GET /v1/memories/<id>`, and remain directly searchable via `GET /v1/memories?q=...` (and `GET /v1/memories?include_faded=true`).
- **Mechanism 6 (Prospective/procedural triggers & automatic skill demotion)**: `POST /v1/triggers` (and MCP `memory_triggers`) fires active `intent` and active `skill` records matching `trigger` phrases/tokens and structured `cues`; `POST /v1/prime` injects fired intents/skills into `cued` with `why = "triggered"` unless `"triggers"` is disabled. On `kind == "skill"`, `POST /v1/memories/<id>/use` tracks `success_count` (`"succeeded"`) and `failure_count` (`"failed"` / `"corrected"`), transitioning to `status = "demoted"` once `failure_count >= 3 && failure_count > success_count` (dropping the demoted skill from triggers/priming and returning `409 conflict` on repeat `/use`).
- **Mechanism 7 (Dreaming consolidation & narrative grounding)**: `POST /v1/dream` (MCP `memory_dream`) and offline `memd dream [--agent <name>]` run the fade pass followed by per-mind, per-`audience_id` episode clustering over shared cues or `subject_ids`, writing idempotent consolidated records (`source_type = "consolidated"`, `kind = "belief"` for clusters of 2, `kind = "narrative"` for clusters of 3+) beside untouched source episodes with `derived_from` lineage and zero cross-mind or cross-audience leaks. Any `derived_from` UUID supplied on `POST /v1/memories` is verified to exist in the same mind with `kind == "episode"`.
- **Mechanism 8 (Working self)**: `store/working_self.blood` persists active per-mind goals under `<XDG_STATE_HOME>/botd-mem/working-self/<agent>.json` (mode `0600`, `O_NOFOLLOW`, included in `memd backup` and `memd restore`). `GET /v1/working-self` and `POST /v1/working-self` (MCP `memory_working_self`) read and update `0..=20` goals (`<= 500` chars each), and `POST /v1/prime` merges optional request `goals` with persisted working-self goals (unless `"working_self"` is disabled) to apply a bounded `[1.0, 1.45]` goal-bias multiplier and surface goal-relevant memories.

### Episode lineage and recall

Dreaming groups episodes by mind and audience. For clusters larger than 50, it uses the 50 most recent episodes. A superseded summary still counts as a completed consolidation of those IDs. Supersession preserves the audience and inherits triggers unless the caller supplies a replacement list.

Creation and import check source episode IDs against the same mind and audience. When a source is forgotten, superseded, or moved to another audience, the summary drops out of list, search, and prime. Its Markdown and direct ID remain available for history. Forgetting a source does not erase copies from summaries, change notes, or backups.

Editing or pinning a faded record returns it to active status and clears its old gist.

## Rebuildable local index cache

`store/index_cache.blood` maintains one disposable, owner-only cache file per agent at `<XDG_CACHE_HOME>/botd-mem/index/<agent>.idx` (mode `0600`, written atomically with fsync). Each cache stores format magic/version (`MEMDIDX1`, version `4`), a SHA-256 integrity `digest` covering all v1, Phase 3A, and Phase 3B fields plus postings, a directory fingerprint (`name`, `mtime_sec`, `mtime_nsec`, `ctime_sec`, `ctime_nsec`, `size`, `ino` for every non-hidden `*.md` file), sorted `records`, and precomputed BM25 (including `gist` terms) and structured cue postings (`lengths`, `total`, `postings`, `cue_postings`) using the shared `store.lexemes` tokenizer.

On reads (`list`, `prime`), `Store.load_index` validates the cache directory, `O_NOFOLLOW`, owner UID, `nlink == 1`, mode `0o100600`, magic/version, SHA-256 digest, and fingerprint. Any missing, stale, corrupt, symlinked, or wrong-mode cache fails safe and rebuilds transparently from `minds/<agent>/*.md`. Offline operators can rebuild and verify caches explicitly via `memd reindex [--agent <name>]` (which safely creates missing `0700` cache directories if absent, refusing symlinks).

## Request durability and security sequence

Default `memd serve` binds strictly one `0600` Unix socket and zero network listeners. When `--listen <ip:port>` is explicitly passed (`std.sys.SocketAddr.parse` with `port > 0`), `memd serve` binds the TCP listener (`std.os.tcp_listen_with`) only after acquiring both the runtime directory `flock` and the `Store` (`minds/`) `flock`, keeps the local `0600` Unix socket active alongside TCP by polling both nonblocking listener FDs in one `std.os.Libc.poll` loop (`PollBatch` with 2 slots), and emits `listening on tcp://<ip:port>` on stderr.

Unix socket accepts (`serve_unix_one`) verify `unix_peer(fd).uid() == current_euid()` before invoking `serve_fd`, while TCP accepts skip `unix_peer` and run the exact same `serve_fd` path: nonblocking I/O, header framing checks, constant-time SHA-256 `Policy.allows` pre-body authorization, 1 MiB body limit, and a second policy reload at dispatch before touching the store (anonymous requests are allowed only on `GET /v1/capabilities`). Header reading and body reading share one absolute 3-second receive deadline (partial progress never resets the clock), and sending the reply uses a separate absolute 3-second send deadline.

Storage mutations verify the locked `minds/` `dev+ino` on each operation. Duplicate active ID scans run on mutations (`edit`, `pin`, `forget`, and `import` validation), not on `read` or `list`. Content writes (`remember`, `edit`, `pin`, `import`) replace files atomically via `0600` synced staging files; `forget` renames the active file into `forgotten/` and syncs both directories; `prime` appends one `0600` JSON line to `primings.jsonl` and syncs both file and directory.

```mermaid
sequenceDiagram
  participant Client
  participant Server as daemon/server.blood
  participant Policy as access.json
  participant Store as store/operations.blood
  participant Disk as minds/{agent}/

  Client->>Server: Connect AF_UNIX (0600 socket)
  Server->>Server: Verify peer euid == process euid
  Server->>Server: Start 3s receive deadline; read headers (reject bare CR/LF, bad controls)
  Server->>Policy: Reload 0600 access.json and verify grant before reading body
  alt Unauthorized
    Server-->>Client: 403 forbidden (separate 3s send deadline) and close socket
  else Authorized
    Server->>Server: Read request body up to 1 MiB within the same 3s receive deadline
    Server->>Policy: Reload access.json at dispatch and check call + own mind
    Server->>Store: Dispatch operation with linear Store handle
    Store->>Disk: Verify minds/ dev+ino
    alt Read or list
      Store->>Disk: Read 0600 single-link files (skipping unreadable/damaged entries)
    else Mutation (remember / edit / pin / import)
      Store->>Disk: Lossless dir check + duplicate ID scan (edit/pin/import), atomic 0600 write+fsync+rename+sync_dir
    else Forget
      Store->>Disk: Duplicate ID scan, rename into forgotten/, sync_dir(forgotten) + sync_dir(mind)
    else Prime
      Store->>Disk: Append 0600 JSON line to primings.jsonl, fsync file + sync_dir
    end
    Store-->>Server: Return canonical Fact, ID, or Priming result
    Server-->>Client: HTTP/1.1 JSON reply within separate 3s send deadline
  end
```

## Open MCP bridge flow

`memd mcp` is a thin JSON-RPC 2.0 stdio translator supporting MCP `2025-06-18` (default), `2025-03-26` (including JSON-RPC batch arrays), and `2024-11-05`. It never opens `minds/` directly. Every tool call and resource read connects to `memd serve` over either the owner-only Unix socket (`--socket <path>`, default) or an explicit TCP endpoint (`--endpoint tcp://<ip>:<port>`, mutually exclusive with `--socket`, dialed with a 3s connect timeout and nonblocking 3s I/O deadlines) and validates HTTP response framing (`Content-Length`, `Content-Type: application/json`, no `Transfer-Encoding`, valid JSON) so truncated or malformed replies fail closed.

Anonymous capability calls (`resources/read` for `memd://capabilities` and `tools/call` for `memory_capabilities`) skip credential reading completely. Authenticated tool calls load credentials from the `0600` `BOTD_MEM_SOCKET_CREDENTIALS` file (bound via `"socket": "/abs/path"` for Unix or `"endpoint": "tcp://<ip>:<port>"` for TCP — mutually exclusive, exact match required, failing closed on mismatch or duplicate/ambiguous grants) or from `MEMD_MCP_TOKEN` / `MEMD_TEST_TOKEN`. Protected TCP calls always require a valid bearer token. `resources/read` returns `{contents: [{uri, mimeType, text}]}` on HTTP `200` and JSON-RPC error `-32000` on non-`200` or connection failure, while `tools/call` returns `{content: [{type: "text", text}], isError}` with `isError: true` on non-`2xx` or transport/credential errors.

```mermaid
sequenceDiagram
  participant Agent as MCP client (stdio)
  participant Proto as daemon/mcp_protocol.blood
  participant Bridge as daemon/mcp.blood
  participant Creds as BOTD_MEM_SOCKET_CREDENTIALS
  participant Daemon as memd serve (Unix socket)

  Agent->>Proto: JSON-RPC 2.0 line (single request or batch array)
  Proto-->>Bridge: Pure McpAction (Ignore / Respond / ReadCapabilities / CallTool / Batch)
  alt Local protocol response (initialize, ping, tools/list, resources/list, invalid envelope)
    Bridge-->>Agent: JSON-RPC result or error on stdout
  else Anonymous capabilities (resources/read memd://capabilities or memory_capabilities)
    Bridge->>Daemon: Verify 0600 socket + peer euid, send anonymous GET /v1/capabilities
    Daemon-->>Bridge: HTTP/1.1 JSON reply (strictly frame-validated)
    Bridge-->>Agent: resources/read -> {contents:[...]} (or -32000 on non-200) / tool -> {content:[...], isError}
  else Authenticated tool call (memory_remember / read / edit / pin / forget / recall / prime)
    Bridge->>Creds: Read 0600 token file (or MEMD_TEST_TOKEN)
    Bridge->>Daemon: Verify 0600 socket + peer euid, send HTTP/1.1 + Bearer token
    Daemon-->>Bridge: HTTP/1.1 JSON reply (or 204 empty on forget)
    Bridge-->>Agent: MCP tool result {content:[{type:"text",text}], isError}
  end
```

## Code ownership and agent integration rules

- Keep storage invariants, Markdown parsing, lossless directory scans, `primings.jsonl` writes, and offline backup inside `store/`.
- Keep HTTP parsing, XDG path resolution, policy validation, BM25 ranking, priming assembly, and MCP framing inside `daemon/`.
- Keep `daemon/mcp_protocol.blood` free of host effects so JSON-RPC routing and HTTP reply parsing stay testable under `blood test --engine vm`.
- Never allow an agent or MCP bridge process to read or mutate `minds/` directly while `memd serve` owns the store.
- Preserve the legacy `botmemd` path prefix (`botd-mem`), UUIDv5 import namespace (`botmemd:import/{agent}/{path}`), and `botmemd.one-reader.v1` policy identifier so existing stores remain compatible.
