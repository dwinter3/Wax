# Fork delta register

This repository is the production-authority fork of
[`christopherkarani/Wax`](https://github.com/christopherkarani/Wax) for the
claude-mux Wax integration. Upstream remains an import source, not a deployment
authority.

## Provenance

- Fork: `dwinter3/Wax`
- Upstream: `christopherkarani/Wax`
- Selected upstream base: `9a5163a77d069382891f43f165fc3ee8a7bcdb14`
- Upstream release at the selected base: `waxmcp-v0.1.37`
- Fork release line: `0.1.37-cmux.2`
- Authorization: `dwinter3/claude-mux#3483`, Phase 1 plus the operator-authorized
  synthetic Phase 2A identity/provenance work package recorded on 2026-08-31

The full provenance and rollback procedure live under [`Docs/Fork`](Docs/Fork).

## Active deltas

| ID | Divergence and reason | Required tests | Upstream status | Retirement condition |
|---|---|---|---|---|
| WAX-AUTH-001 | Enforce a configured bearer token on loopback HTTP; previously loopback bypassed the configured token. | Missing/wrong bearer denied; correct bearer initializes on IPv4 and IPv6 loopback. | Not proposed. | Retire after an imported upstream release provides equivalent configured-token enforcement and passes the unchanged test. |
| WAX-MODE-002 | Create Wax stores, locks, broker/session directories, manifests, logs, and corpus metadata with owner-only permissions. | Fresh artifacts under `umask 022` are directories 0700 and files 0600; owner read/write remains functional. | Not proposed. | Retire after upstream guarantees and tests the same modes on every supported POSIX host. |
| WAX-DELEGATE-WRITE-003 | Add a server-bound delegate capability that denies direct writes, promotion, structured mutation, exports, and caller-supplied role escalation. | Every durable-write spelling returns `forbidden`, frame count is unchanged, and pod-lead positive control writes. | Not proposed. | Retire after upstream has transport-bound capability profiles with an equivalent deny set. |
| WAX-SESSION-004 | Deny delegate session/handoff mutation and bind standing-member lifecycle mutation to the server-observed session. | Delegate close/end/handoff denied; foreign session ID denied; owning standing member closes once. | Not proposed. | Retire after upstream binds session ownership at the server and supplies equivalent role tests. |
| WAX-GLOBAL-005 | Disable global recall unless explicitly enabled and reject it for project-bound callers. | A project-bound caller cannot retrieve another project's canary through global or alias paths. | Not proposed. | Retire after upstream provides a hard project/pod boundary that global scope cannot bypass. |
| WAX-CORPUS-006 | Add a mandatory server-owned project/repository filter for corpus search and apply it to disk corpus, long-term memory, and live sessions. | Cross-project active/ended/durable canaries are absent while the bound project's observer canary remains visible. | Not proposed. | Retire after upstream corpus search accepts and enforces equivalent server-bound scope. |
| WAX-SCRATCH-007 | Add purge-on-close for ephemeral MCP sessions, deleting the store/event payload while retaining a payload-free tombstone. | Closed scratch is absent after rebuild, reopen, and restart; unrelated durable memory survives. | Not proposed. | Retire after upstream supplies immediate purge or demonstrably non-persistent scratch semantics. |
| WAX-PATH-008 | Resolve `~` and broker defaults from the process `HOME`, while retaining explicit `WAX_BROKER_DIR` precedence. | Synthetic HOME contains every default artifact; the OS account home is untouched; explicit root remains contained. | Not proposed. | Retire after upstream no longer bypasses process-home isolation on macOS. |
| WAX-LICENSE-009 | Reconcile npm and Homebrew metadata with the repository's Apache-2.0 license before any customized artifact is distributed. | Metadata checks report Apache-2.0 consistently and the package includes `LICENSE` and `NOTICE`. | Not proposed. | Retire after all imported upstream release channels carry consistent Apache-2.0 metadata. |
| WAX-PIN-010 | Produce only an exact-commit, immutable, digest-addressed claude-mux artifact with a recorded rollback twin; never resolve `latest`. | Rebuild receipt records source commit and SHA-256 values and reproduces the same archive. | Fork-only governance. | Retire only if claude-mux no longer distributes or runs Wax. |
| WAX-POD-ID-011 | Embed an issuer-signed pod/store claim in each restricted long-term store, verify it before broker service, reject foreign/tampered/unlabelled-populated stores, and stamp successful responses/results with server-verified provenance. The broker receives only the Ed25519 public key. | Valid store returns matching top-level and per-result provenance; foreign store, altered claim, and non-empty unlabelled store all fail before MCP initialization or content disclosure. | Not proposed. | Retire after upstream provides an equivalent cryptographically authenticated store tenant identity and fail-closed query boundary. |

## Fork-only boundaries

This fork does not contain pod registry resolution, delegate sidecars, rollout
configuration, or Jerry/Mercury enablement. It accepts an externally provisioned
signed identity and verifies it; mapping a pod registry entry to that identity
remains a claude-mux concern. No production enablement is authorized for this
release line.
