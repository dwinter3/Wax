# Design: the Wax store trust boundary

Status: **proposed, not implemented.** No storage-format code should be written until this
document is reviewed and accepted.

Scope: `dwinter3/Wax` (fork). Driving epic: `dwinter3/claude-mux#3483`.
Supersedes the mechanism in PR #2 (`cmux/phase2-store-identity`) and its companion
`Docs/Fork/STORE_IDENTITY.md`.

Everything in §1 was read in the source tree at `cmux/phase2-store-identity` (`7faf8e6`) and is
cited to file and line. Claims are marked **verified** (read the code), **measured** (an experiment
was run, with controls), or **inferred**. Where I could not establish something — or deliberately
did not measure it — it says so.

**Two corrections have been made since the first draft. Both are recorded rather than folded in
silently, because how each was found matters more than the fix.**

1. **The plaintext index exposure was narrowed** from a durable on-disk residue to a ~50–100 ms
   **race**: the copy is created on 5 of 5 rejected opens and read back in the clear, but survives
   0 of 5 clean exits. §1.1 has the measurement and controls. Proposal unchanged; justification
   sharpened.
2. **§3 signed the header, which is not what the reader trusts.** It cited `Wax.swift:673` as an
   already-implemented content binding; that citation does not say what it was said to say. The
   append-a-footer attack survived the redesign verbatim, with no key. Found by a reviewer
   **checking the citation rather than the argument**. §1.6 has the defect; the signature moved to
   the footer.
3. **§3 then still admitted attacker content through the write-ahead log** — the region *between*
   the two things it signed. One appended record, no header or footer byte touched, and the file
   does not even change size. §1.7 has it, and the project's own test asserts the sequence works.

4. **Round 4 found the map's own bound was unauthenticated.** §3.7 enumerated the regions of *the
   file* — but the broker opens **three store populations and authenticates one**, and the search
   index's authenticated bytes are read back through an unsigned temp copy that is the actual read
   path. Two rows added (R10, R11); the mechanism is unchanged.

**Rounds 2, 3 and 4 were the same defect at successively higher levels.** Each was a signed *start*
with an unauthenticated *stop*: the footer's location, then the log's extent, then the enumeration's
own scope. §2's **P6** names the class, and **§3.7 is a region-by-region map with a verdict for
each** — so "is there another one?" is answered by enumeration rather than by the next review. §3.8
closes the log. **Round 4's lesson is that P6 binds the enumeration too, not only the offsets.**

Every "already implemented" claim in this document was re-audited line by line after round 2, and
this round added a second audit pass for a different failure shape: **sentences that are true of one
component and invite the reader to assume coverage of its neighbour.** Two were found and removed;
both are recorded in place rather than quietly deleted.

---

## 0. What this document decides

Wax's published security claim is that a foreign store is *"rejected before any content is
disclosed"* and that a restricted broker *"fails closed."* Neither is true today. This design makes
both true by moving the identity from a **frame inside the store** to a **signature over the store's
file header**, and by binding that signature to the store's existing content-integrity root.

The single sentence that drives the whole design:

> **An identity stored as a frame can only be read by opening the store. Any check built on it is
> therefore a check that happens after the content has been taken.**

That is not an ordering bug. It is the design error, and it is why reordering the existing code
cannot produce the claimed property (§6 tests that assertion rather than assuming it).

---

## 1. The findings, verified

### 1.1 Finding 1 — the identity check runs after the content is taken

**Verdict: confirmed, and worse in detail than summarised.**

`AgentBrokerService.init` opens the store fully, assigns it, and only then verifies identity
(`Sources/Wax/Broker/AgentBrokerService.swift:116-148`):

```swift
openedLongTermMemory = try await EmbeddingReadinessBinding.openOrchestrator(at: longTermStoreURL, …)
self.longTermMemory = openedLongTermMemory
if let storeIdentityRequirement {
    do { self.storeIdentity = try await openedLongTermMemory.bindStoreIdentity(…) }
    catch { try? await openedLongTermMemory.close(); throw error }
}
```

What has already happened by the time `bindStoreIdentity` is called — all **verified**:

| Step | Where | Effect on a foreign store |
|---|---|---|
| File opened with `repair: true` | `WaxCore/Wax.swift:610-611` (`open(at:options:)` delegates to `open(at:repair:true)`) | — |
| Exclusive `flock` acquired | `Wax.swift:635-640` | the foreign store is locked by the rejecting process |
| Header pages A/B read, TOC decoded, WAL replayed | `Wax.swift:642-643`, `:673`, `:714` | attacker-controlled structure parsed before any authentication |
| **File truncated** | `Wax.swift:800-804` — `if repair, fileSize > requiredEnd { try file.truncate(to: requiredEnd); try file.fsync() }` | **a foreign store is written to before it is judged** |
| Read-write session opened | `Orchestrator/MemoryOrchestrator.swift:454` — `wax.openSession(.readWrite(.wait), …)` | writer lease taken (in-process only, no disk write — `Wax.swift:371-386`) |
| **Full-text index copied to a temp file on disk** | `WaxSession.swift:73-78` → `WaxTextSearch/FTS5SearchEngine.swift:81-86` → `:52-64` | a ~50–100 ms plaintext window, **measured** — see below |
| Vector index loaded into memory | `WaxSession.swift:83-96` | B's embeddings resident in A's process |

The index copy is the sharpest part, and it is the one claim in this document that has been
**measured rather than only read**. `FTS5SearchEngine.deserialize` writes the store's committed
lexical index straight to a new file:

```swift
let storeDirectory = FileManager.default.temporaryDirectory
    .appendingPathComponent("wax-fts5-\(UUID().uuidString)", isDirectory: true)
…
let dbURL = storeDirectory.appendingPathComponent("fts.sqlite")
FileManager.default.createFile(atPath: dbURL.path, contents: nil)
```

and the index is a **contentful** FTS5 table, not a postings-only one
(`WaxTextSearch/FTS5Schema.swift:8`):

```sql
CREATE VIRTUAL TABLE IF NOT EXISTS frames_fts USING fts5(content, tokenize = 'unicode61')
```

There is no `content=''` external-content option, so the full original text of every indexed frame
lives in the fts5 shadow tables. **The searchable index stores content, not identifiers** —
confirmed by reading, and confirmed again by reading canary strings back out of the copy.

#### What the experiment measured (n=5, with controls)

| scenario | copy created | survived process exit |
|---|---|---|
| foreign-pod rejected open | **5 of 5** | **0 of 5** |
| rejected open, real corpus store | 1 | 0 |
| matched identity, **no write at all** | 1 | 0 |
| no-op control, same window | **0** | 0 |

**Confirmed.** The store's plaintext text index *is* written before the identity check, and a
separate same-user process read the content back — all seeded canary strings in the clear, and on
the corpus store its actual text — on **every** attempt. The ordering is now established
behaviourally as well as by reading, and the *matched-identity, no-write* row is the load-bearing
one: an open that writes nothing still produces the copy, so **it is the open that writes it, not
the write path.**

**Narrowed — and this correction matters.** "A rejected foreign store leaves a plaintext copy on
disk" is **false as stated**. It does not, on a clean exit: the destructor runs on the rejection
path, and 0 of 5 survived. Persistence requires **abnormal termination**, which was demonstrated
separately — a kill during the window leaves the directory behind carrying the canary, and a kill
after roughly 100 ms does not, because cleanup has already run.

**So the honest statement is a live window, not a durable artifact:** roughly **50–100 ms** on the
stores tested, during which any same-user process can read another pod's memory in the clear. That
is still a real breach of the boundary this design exists to create — the adversary model is a
co-resident agent, and it succeeded 5 times out of 5 — but it is a **race, not a residue**, and the
two need different remedies. A reviewer who goes looking for plaintext lying around after the fact
will find nothing; nothing here should be read as predicting they will, and finding nothing would
wrongly discredit the finding.

**This changes the justification, not the proposal.** The remedy is *not* the cleanup path —
cleanup works. It is the eager index load in the session initializer running ahead of the identity
binding, which is exactly what §3.4's header-first sequence removes: under it the index is never
loaded until the store has been admitted, so the window never opens.

**Two limits, carried deliberately.**

- Whether the window scales with store size is **unmeasured**, and the evidence hints it may not —
  a 4.8 MB store produced a 143 KB index against 135 KB for a small one. Do not extrapolate that a
  bigger store means a longer exposure.
- The separate report of a **routine leak on every write** stands on its own and is a *different*
  finding from this one. Keeping them distinct matters: conflating a race with a leak would repeat
  the error this correction exists to fix.

**Why these numbers are worth anything.** The first probe isolated its own leaks by redirecting the
temp location, and this platform's file APIs ignore that redirection entirely — so its initial
readings were zeros from an observer that *could not have produced a positive*. The experimenter
caught that, rebuilt the probe, and proved the replacement by having it catch a
deliberately-created 150 ms transient before trusting it. Every figure above comes from the proven
probe. This is the same failure class the design is about, caught one layer up.

No explicit mode is set on the temp file (**verified** — `createFile(atPath:contents:)` with no
attributes), so it takes the process umask. On macOS `FileManager.default.temporaryDirectory` is
the per-user `$TMPDIR`, so this is not a cross-*user* exposure. It does not need to be: every agent
in this fleet runs as the **same** operating-system user, which is exactly the reader the 5-of-5
read-back used.

**The write half.** The rejection path is `try? await openedLongTermMemory.close()`, and
`MemoryOrchestrator.close()` (`MemoryOrchestrator.swift:2010-2044`) begins `try await flush()` and
can end by calling `promoteValidatedLiveSetCandidateIfNeeded`, which rewrites the source store.
Both are wrapped so their errors are discarded. Combined with the repair truncate at open, a
rejected foreign store can be modified twice on its way out.

**One thing the claim gets right:** the socket is not yet listening when the refusal happens, so
*"before the broker socket or MCP server becomes available"* is literally true. It is the phrase
*"before content disclosure"* that is false.

### 1.2 Finding 2 — the signature signs a name tag, not the contents

**Verdict: confirmed exactly as stated.**

The signed payload is a fixed string with five fields and nothing derived from the store
(`WaxCore/StoreIdentity.swift:180-186`):

```swift
Data("wax-store-identity\nv=\(version)\npod=\(podID)\nstore=\(storeID…)\nissued=\(issuedAtMs)\nissuer=\(issuerKeyID)\n".utf8)
```

No content hash. No generation. No revocation field, no expiry, no `not_after`.

The admission rule is claim equality, not content binding
(`Sources/Wax/StoreIdentityBinding.swift:44-55`): the store's embedded claim must verify, must carry
the expected pod id, must have the same `storeID`, and must be `==` the broker's configured claim.

That makes the transplant trivial and **needs no private key**. The claim is not secret — it is
written into the store as a system frame (`StoreIdentityBinding.swift:60-79`) and it is also a file
on disk that the broker is pointed at by path (`--store-identity-claim-file`). An attacker who can
read pod A's store or A's config directory has A's claim. Building a store that contains
attacker-chosen frames plus that exact claim produces a store A's own broker accepts as its own
memory. The failure is therefore worse than disclosure: it is **acceptance of attacker-chosen
content as trusted pod memory**, and the response is then stamped
`"scope_verified": true` (`AgentBrokerService.swift:328-346`).

**The empty-store branch makes it easier**, as stated (`StoreIdentityBinding.swift:29-38`): any
store with no live frames is branded with the configured claim and returned as verified.

**What does hold.** Pod ids are signed and checked, so B's claim cannot be replayed as A's —
`StoreIdentityAuthority.verify` raises `.foreign(expected:observed:)` on a pod mismatch
(`StoreIdentity.swift:143-148`). The synthetic lab's four-direction cross-pod rejection result is
real and this design keeps it.

**A related gap found while checking this.** `WaxTOC` already carries a `merkleRoot: Data` field
(`WaxCore/FileFormat/WaxTOC.swift:50`), documented as *"32-byte Merkle root for integrity
verification"* (`WaxCore.docc/Articles/FileFormat.md:71`). Grepping `Sources/` and `Tests/` finds
**no code that ever computes or assigns it** outside `emptyV1()`'s zero-fill and the decoder. It is
a declared-but-unenforced field. Called out because §3 needs the reader to know a content root does
*not* exist today, even though the format reserves a slot for one.

### 1.3 Finding 3 — the check is off unless explicitly enabled

**Verdict: confirmed, both halves, verbatim.**

MCP server (`Sources/WaxMCPServer/main.swift`):

```swift
@Option(name: .customLong("access-role"), …)
var accessRole = WaxMCPAccessRole.unrestricted.rawValue      // the product default
…
if role == .unrestricted { return .unrestricted }             // early return, no binding required
…
if podID == nil, claimFile == nil, publicKeyFile == nil { return nil }   // no identity requirement
```

CLI daemon (`Sources/WaxCLI/DaemonCommand.swift:101-104`):

```swift
let values = [expectedPodID, storeIdentityClaimFile, storeIdentityPublicKeyFile]
if values.allSatisfy({ $0 == nil }) { return nil }
```

`nil` flows to `AgentBrokerService(storeIdentityRequirement: nil)`, which sets
`self.storeIdentity = nil` and serves the store (`AgentBrokerService.swift:145-147`). And
`WaxMCPAccessPolicy.unrestricted` returns `true` from `allows(canonicalToolName:)` for every tool
and carries `allowGlobalRecall: true` (`WaxMCPAccessPolicy.swift:21-28, 63-70`).

The review's own caveat is also correct: `pod-lead` and `delegate` **do** require a bound pod id and
then require all three identity options together, so the *restricted* roles are right. The defect is
that the default is not one of them.

### 1.4 Two things I found that were not in the brief

**(a) A second unauthenticated production open path.** Only two non-test call sites construct
`AgentBrokerService`. One is the daemon. The other is
`WaxCLI/BrokerForwardingCommands.swift:350`, reached by the global `--direct-store` flag
(`WaxCLI/StoreOptions.swift:10-11`), which passes no identity requirement at all. `--direct-store`
is on the shared option group, so it is available on every command that takes store options. PR #3's
own description independently notes that `--direct-store` also bypasses the retention filter. It is
a shipped, documented, un-gated read path into the same file.

**(b) The MCP layer never checks the provenance it advertises.** The `provenance` /
`scope_verified` object is produced in the daemon
(`AgentBrokerService.swift:328-346`); grepping `Sources/WaxMCPServer/WaxMCPTools.swift` for
`provenance` or `scope_verified` returns nothing. The stamp is decoration on a response, not a gate
a client enforces.

### 1.5 One hypothesis I formed and then refuted

I expected an identity-configured `wax-mcp` to be able to attach to an already-running
identity-*less* daemon, because `AgentBrokerClient.ensureAvailable` returns early when a live
socket answers a `stats` ping (`AgentBrokerClient.swift:92-102`) and never compares configurations.

It cannot, because the socket *name* is a hash that already includes the identity configuration
(`Sources/Wax/Broker/AgentBrokerProtocol.swift:456-461`):

```swift
let identityKey = storeIdentity.map { "\($0.expectedPodID)|\(expandPath($0.claimFilePath))|\(expandPath($0.publicKeyFilePath))" } ?? "unbound"
let key = "\(expandedStore)|…|\(identityKey)|…"
let socketName = "\(stableHexHash(key)).sock"
```

Bound and unbound configurations land on different sockets. Recording the refutation because the
design below relies on that property — and because it exposes a smaller real issue: the key uses the
claim and public-key **file paths**, not their contents. Rotating a claim in place, without
restarting, leaves a running daemon serving under the superseded identity at the same socket
address. §4.4 fixes that by keying on digests.

### 1.6 The header is advisory; the footer is authoritative

**This section exists because the first version of this design was wrong, and it was wrong in a way
worth recording.** §3.4 claimed the header→TOC binding was "already implemented" and cited
`Wax.swift:673`. A reviewer checked the citation rather than the argument. The line does not say
what I said it said.

What is actually there, verified by reading the whole open path:

- **`:673`** — `guard header.tocChecksum == fastFooter.footer.tocHash else { return true }` sits
  inside a `-> Bool` closure named `shouldScanForNewerFooter`. A mismatch means **"go and look for a
  newer footer"**, not "refuse".
- **`:714`** — `header.tocChecksum = footerSlice.footer.tocHash`. **The field is overwritten from
  the footer before anything consumes it.**
- **`:710`** — the variable is named `selectedHeaderWasStale`. The architecture's own vocabulary
  says the header is a hint.

A grep of the whole file for `tocChecksum` returns exactly two open-path mentions: `:673`, a scan
predicate, and `:714`, an assignment. **There is no comparison anywhere on the open path that
refuses a store because the header disagrees with the footer.**

#### The attack that survived the first design, verbatim, still with no key

Copy the victim's genuinely-signed store — readable, same user, the adversary model this design
already assumes. Append attacker frames, an attacker TOC, and a footer carrying a higher generation
and a matching `tocHash`. **Do not touch the header page at all.**

Then, step by step against the code:

1. Steps 1–5 of the proposed admission sequence **pass**. The header checksum verifies and the
   signature verifies, because every signed input is byte-unchanged.
2. `fastFooter` resolves to the *original* footer at `header.footerOffset` (`:659`).
3. `shouldScanForNewerFooter` returns `true`, because `fileSize == expectedEnd` fails — the file
   grew (`:674-675`).
4. `findLastValidFooter` scans backwards from EOF and finds the **attacker's** footer; it passes
   `hashMatches` because the attacker made it self-consistent (`FooterScanner.swift:29-48`).
5. `newerFooter` reduces the candidates by generation and the attacker's wins (`:650-657`).
6. `WaxTOC.decode(from: footerSlice.tocBytes)` yields the **attacker's** TOC (`:707`).
7. Every frame then verifies correctly — against the attacker's checksums.

The store is admitted, and its content is the attacker's. Signing the header alone bought nothing,
because the header is not what the reader ends up trusting.

#### The same root, second instance: the signing payload was too narrow

The §3.2 payload covered `pod_id`, `store_id`, `epoch`, `file_generation`, `toc_checksum` and the
certificate digest — two of the pre-existing header's thirteen fields. Everything else stayed
attacker-controlled *after a passing signature*: `footerOffset`, `walOffset`, `walSize`,
`walWritePos`, `walCheckpointPos`, `walCommittedSeq`, and the entire seven-field replay snapshot —
**whose own `footerOffset` is fed in as a second footer candidate** (`:661-666`).

The first draft excused this by saying those bytes are "already covered by the existing header
checksum". That sentence was true and misleading in the same breath: `headerChecksum` is an
**unkeyed** SHA-256 (`WaxHeaderPage.swift:318-330`). It detects damage. It cannot detect forgery,
because anyone who edits the page simply recomputes it. An implementer would have read that sentence
as protection. It has been removed.

#### The lesson, recorded because it is the same class this document is about

The reviewer found this by **checking a citation, not by checking the reasoning**. The logic built
on `:673` was sound; the line did not support it. Accordingly I re-audited every remaining
"already implemented / already enforced / verified on read" claim in this document line by line
rather than in bulk — results in the appendix, including the ten checksum sites, which do hold.
A citation is an assertion about someone else's code, and it decays the same way a summary does.

### 1.7 The write-ahead log is authenticated by nothing

**Found in review of the *corrected* design.** Rounds two and three are the same defect at two
sites, and §2's P6 now names the class rather than the instances.

An attacker with the access this design already assumes appends **one record** to a cleanly closed,
genuinely signed store. No header byte changes. No footer byte changes. **The file does not even
change size**, because the WAL ring is preallocated between the header and data regions
(`Wax.swift:503-513` writes the TOC at `walOffset + walSize`, so the ring is a sparse hole inside
the file from creation — this is the same sparse region the epic measured as 256 MiB logical
against ~16 MB allocated).

Both signatures verify. The fast footer path matches the signed generation and checksum exactly,
and `fileSize == expectedEnd` still holds because the size did not move. The record is then replayed
as a **pending mutation** and applied to what the reader sees.

**The project's own test performs exactly that sequence and asserts it works.**
`Tests/WaxCoreTests/CrashRecoveryTests.swift:218` — *"Simulate crash window by appending WAL after
the persisted cursor without updating header/footer"* — appends a `deleteFrame(frameId: 0)` record
to a closed store and asserts on reopen that `meta.status == .deleted`.

#### Why the signed cursors do not help

The scan takes `checkpointPos` and `committedSeq` and returns `writePos` as an **output**
(`WALRingReader.swift:78-95`, `WALScanState`). The signed `walWritePos` is never passed in.

> **The cursors say where the scan starts. Nothing says where it stops except the bytes an attacker
> writes.**

The loop terminates on a sentinel, `sequence == 0`, a non-increasing sequence, a decode failure, or
a checksum mismatch (`:96-155`). Every one of those is a property of attacker-supplied bytes. And
the integrity check is self-referential: `let computed = SHA256Checksum.digest(payload); if computed
!= header.checksum { break }` — the checksum is carried **inside the record it validates**
(`:152-156`). An attacker computes it in one line.

Records with `sequence > committedSeq` become pending mutations, and `committedSeq` is readable from
the signed header.

#### It reaches further than the ring

`validatePendingPayloadChecksums` (`Wax.swift:2560-2582`) reads a pending frame's payload from
`put.payloadOffset` for `put.payloadLength` and compares it to `put.storedChecksum` — **all three
fields come from the attacker's WAL record.** So an attacker-authored WAL record can name a payload
*anywhere in the file*, including bytes appended past the footer, validated against a checksum the
attacker also supplied. The unsigned WAL region is therefore a capability to read and admit
attacker bytes from regions that would otherwise never be consulted.

That is why the answer below is a region map and a property, not a third signature.

---

## 2. The property to be established

Stated so that each clause is separately testable.

> **"The store" means every store population the broker opens — corrected in round 4.** The first
> three rounds used the singular throughout, and the broker opens **three**: the long-term store,
> the corpus store built by scanning the session directory, and the per-session stores. Only the
> first was authenticated; content from all three reaches the model. Every P below binds to all
> three, and to any population added later. Where a population cannot satisfy a clause, that is a
> decision to record (§8 Q8), never a silent exemption.

- **P1 — Authenticate before reading.** No byte of the table of contents, of any frame payload, of
  the lexical index, or of the vector index is read, and no derived artefact is written anywhere,
  until that store's identity has been verified from a self-contained, authenticated header. **And
  a derived copy of an authenticated region is not authenticated by its origin** — it must be
  verified against the digest the origin was authenticated by, at every use (R11).
- **P2 — Authenticate before writing.** A store that has not been admitted is never written to:
  not truncated, not repaired, not flushed, not compacted, not branded.
- **P3 — Bind the label to the bytes, in both directions.** A valid identity cannot be moved onto
  different content, **and different content cannot be appended to a valid identity**, without
  possession of a secret. Copying a public claim is not sufficient; neither is appending to a
  genuine store.
- **P4 — No off switch on a pod-facing path.** There is no flag, environment variable, default
  value, or omitted argument by which a pod-facing broker serves an unverified store — **of any of
  the three populations.** A population that is opened without an admission decision is an off
  switch whether or not anyone typed one.
- **P5 — Authenticate the transport.** A connection to the broker is authenticated, and its limits
  are stated rather than implied.
- **P6 — Closure: a signed start with an unsigned bound is unsigned.** Every byte the reader's
  output depends on is reachable from one signed root by a chain of *authenticated* references, and
  every offset, length, count and **terminator** the reader consults is itself an authenticated
  input. A region is authenticated only when the signed root determines where reading **stops**, not
  merely where it begins. **This binds the enumeration as well as the offsets:** the set of things
  enumerated must itself have an authenticated bound. Round 4 found the map's bound — "the file" —
  was assumed rather than established (§3.7, R10/R11).

P1 and P2 are what Finding 1 breaks. P3 is Finding 2. P4 is Finding 3. P5 is the requirement the
first review added. **P6 is the requirement the second and third reviews forced, and it is the one
that stops this document being a list of patches.**

**P6 exists because rounds two and three were one defect, not two.** Both had the identical shape:

| Round | Signed start | Unsigned bound | Result |
|---|---|---|---|
| 2 (§1.6) | `header.footerOffset` — where to look for the footer | "highest generation found by scanning backwards from EOF" | attacker's footer wins |
| 3 (§1.7) | `walCheckpointPos` / `walCommittedSeq` — where to start replay | "until the bytes stop looking like valid records" | attacker's mutations replay |
| 4 (§3.7) | the region map's own scope — "regions of the file" | "the file", assumed rather than established | two populations and a temp copy sat outside it |

Signing the next region each time would have found a third. §3.7 discharges P6 by enumerating
**every** region of the file with a verdict for each, so that "is there another one?" is answered by
construction rather than by the next review.

**P3's second clause is new, and it is why §3 was rewritten.** The first version of this design
satisfied only the first clause: it stopped a certificate being moved onto a foreign store, and did
nothing about content being appended to a genuine one. Both directions have to hold, because
whichever one is left open is the one that gets used. §1.6 is the worked example.

---

## 3. Design

### 3.1 The insight the design rests on

> **Rewritten after review.** The first version of this section said the enforced chain runs *from
> the header down*, and §3.4 rested on it. That was wrong, and it made the whole design forgeable —
> see §1.6. The chain is real, but it is rooted at the **footer**. Everything below is the corrected
> version.

Wax already has a complete, **enforced** integrity chain — from the **footer** down to every payload
byte. It is missing a signature at that root, and the header is not that root.

```
footer (64 B, located by backward scan from EOF)          [FooterScanner.swift:20-70]
  tocHash  — verified against the TOC bytes on every open  [WaxFooter.swift:69-83, hashMatches]
      └── TOC
            frames[].checksum / .storedChecksum   (32 B each)   [FrameMeta.swift:27,122-129]
            indexes.lex.checksum                  (the FTS index bytes) [IndexManifests.swift:4-9]
            indexes.vec.checksum                  (the vector index bytes)
            timeIndex.checksum, segmentCatalog entries

header page (4 KiB, A/B)  — ADVISORY. A hint about where the footer is.
  headerChecksum — unkeyed SHA-256 over the page          [WaxHeaderPage.swift:318-330]
  tocChecksum    — OVERWRITTEN from the footer at open    [Wax.swift:714]
```

Every checksum in the footer-rooted chain is **verified on read**, not merely recorded. I audited
all ten sites rather than citing them in bulk, and all ten are genuine `guard … else { throw }`
refusals: `Wax.swift:2510, 2528, 2555, 2579` (frames), `2709` (lex index), `2783` (vec index),
`2990, 2994, 3016` (frames on the maintenance path), `3038` (segments). The footer→TOC link is a
real refusal too (`hashMatches`, and `FooterScanner.swift:48` rejects any candidate that fails it).

**What is *not* enforced is the header→TOC link.** There is no comparison anywhere on the open path
that refuses a store because the header disagrees with the footer. §1.6 documents this in full.

**Consequence: no new Merkle tree is needed — but the signature has to go on the footer, not only
the header.** P3 is achieved by signing the root the reader actually trusts. That is the single
correction that separates this version of the design from the one that was blocked. The unused
`merkleRoot` field stays unused; adding a second tree would be work for a property the first one
already provides.

### 3.2 Format v1.1 — the Store Identity Block

The header page is 4096 bytes and currently uses offsets `0…208`
(`WaxHeaderPage.swift:5-19`, `:117-152`). Bytes `208…4096` are zero-filled and unread —
3888 bytes free, in a page that is already A/B-duplicated and already checksummed. The identity
goes there. Nothing moves; no offset of any existing field changes.

Proposed layout, inside each header page:

| Offset | Size | Field |
|---|---|---|
| 208 | 8 | `identity_magic` = `"WAXID001"` |
| 216 | 2 | `identity_version` (= 1) |
| 218 | 2 | `certificate_length` |
| 220 | 4 | reserved (zero) |
| 224 | 32 | `certificate_digest` — SHA-256 of the DER/JSON certificate bytes |
| 256 | 64 | `header_signature` — Ed25519 over the signing payload below |
| 320 | `certificate_length` | the embedded **store certificate** (see §3.3) |

`specMinor` moves `1.0 → 1.1`, so `specVersion` becomes `0x0101`. Both `encodeWithChecksum` and
`decodeUnchecked` currently require exact equality with `Constants.specVersion`
(`WaxHeaderPage.swift:107-109`, `:216-219`), so this is **fail-closed in both directions**: a stock
v1.0 binary refuses a v1.1 store rather than ignoring the identity block, and a v1.1 binary refuses
a v1.0 store except on the one explicitly-named legacy path in §5.

#### Remedy 1 — sign the whole page, not a field selection

> **Revised after review.** The first version signed six named values. That left eleven header
> fields malleable behind a passing signature, including `footerOffset` and the whole replay
> snapshot. See §1.6.

**The signature covers the entire 4096-byte header page, with the `header_signature` bytes and the
`headerChecksum` bytes zeroed, plus a domain-separation prefix:**

```
Ed25519_sign( "wax-store-header-v1\0" ‖ page[0..4096]
              with page[104..136]  (headerChecksum)   := 0
              and  page[256..320]  (header_signature) := 0 )
```

Nothing **in the page** stays malleable. `formatVersion`, `footerOffset`, `walOffset`, `walSize`,
the WAL cursors, `fileGeneration`, `tocChecksum`, `headerPageGeneration`, the seven-field replay
snapshot, the certificate, and every reserved byte are all inputs. A reserved byte that is zero
today is signed as zero, so a future field cannot be smuggled into an old signature.

> **Read that scope literally, and do not extend it.** The first version of this paragraph said
> "nothing in the page stays malleable" and listed `walOffset`, `walSize` and the WAL cursors among
> the inputs. Both halves are true. Together they invite the inference that **the write-ahead log is
> thereby pinned. It is not** — §1.7 is the attack that follows from believing it. Signing a pointer
> authenticates the pointer, never the region it points at. Every field above is a value in a 4 KiB
> page; not one of them constrains a byte outside it.

Three consequences an implementer needs, all load-bearing:

1. **`headerPageGeneration` is now signed.** §8 Q3 asked whether to exclude it so an A/B flip would
   not invalidate an unchanged signature. Whole-page signing answers the question by dissolving it:
   include everything, and accept that **every header write re-signs**. That is the correct
   trade — a rule with an exception is a rule an attacker aims at.
2. **Every header write must hold the writer key**, and there are three write sites, not one:
   `Wax.swift:534/538` (create), `:3115` `writeHeaderPage` (commit), and `:3107`
   `persistReplaySnapshotOnSelectedHeaderPage` — which writes the header **outside a commit**, and
   **in place on the selected page** rather than alternating. That third site is easy to miss and it
   is the one that would ship an unsigned header.
3. **The ordering is fixed and one-directional.** The signing payload excludes `headerChecksum`, and
   `headerChecksum` covers the signature. So: fill every field → sign → place the signature →
   compute the checksum over the finished page. On read, the mirror: checksum, then certificate,
   then signature. There is no circularity, but only in that order.

**What `headerChecksum` does and does not do.** It is an *unkeyed* SHA-256
(`WaxHeaderPage.swift:318-330`). It distinguishes damage from health, so a corrupted identity block
still fails cheaply and legibly before signature verification runs. **It is not protection against
an attacker**, who simply recomputes it. The first draft of this document said the identity block
was "already covered by the existing header checksum" and left it there; that phrasing invited
exactly the wrong inference and has been removed.

### 3.3 Two keys, two jobs

The reason today's design has no secret to steal is that it has no secret at all. Introducing one is
unavoidable for P3, so the question is which secret, held where.

**Issuer key — offline, per provisioning authority.** Signs a **store certificate**:

```
{ version, pod_id, store_id, store_writer_public_key, epoch, not_before_ms, not_after_ms, issuer_key_id }
```

This is the direct descendant of today's claim, with one change that carries the whole design: it
certifies a **key**, not a name. Private half never touches a pod host; identical operational model
to today (`Docs/Fork/STORE_IDENTITY.md` "Provisioning"), so the existing `wax-cli store-identity
keygen|issue|inspect` UX survives nearly intact.

**Store writer key — per store, on the pod host, mode 0600.** Signs the header page on every commit.
This is the secret an attacker must now obtain. It is per store, so compromising one pod's writer key
does not let the attacker forge another pod's store, and it can be rotated by re-issuing a
certificate with a higher `epoch` without touching the issuer key's trust anchor.

**What the boundary now costs an attacker.** Today: read a public claim, place it beside chosen
content. After: obtain a specific store's 0600 writer key. Under a single-UID fleet that is a lower
bar than it sounds, and §4.5 says so plainly rather than letting the claim imply otherwise. It is
nonetheless the difference between "no secret required" and "a secret required", which is the
difference the property needs.

### 3.4 Admission — the new open path

`Wax.open` gains a **required, un-defaulted** parameter:

```swift
package static func open(at url: URL, admission: StoreAdmissionPolicy, options: WaxOptions = .init()) async throws -> Wax
```

```swift
package enum StoreAdmissionPolicy {
    case authenticated(issuerPublicKey: Data, expectedPodID: String, minimumEpoch: UInt64, generationPin: GenerationPin?)
    case unauthenticated(reason: UnauthenticatedReason)   // named, greppable, refused on pod paths
}
```

No default value. An omitted argument becomes a **compile error**, not a runtime `nil`. That is the
structural answer to Finding 3: the mechanism that produced the default-off is the optional
parameter with the `nil` default (`AgentBrokerService.swift:40`), and removing the default is what
prevents it recurring.

Ordered open sequence. Steps 1–5 touch only the first 8192 bytes and are all reads:

1. `open(2)` **read-only**. Not read-write. Not `O_TRUNC`.
2. Read the 8192-byte header region. Verify `headerChecksum` on A and B; select by
   `headerPageGeneration` (existing logic, `WaxHeaderPage.swift:299-317`).
3. Parse the Store Identity Block. Absent, or `identity_magic` wrong → refuse
   (`store_identity_absent`).
4. Verify the embedded certificate against the configured issuer public key. Check `pod_id` equals
   the expected pod, `store_id` matches the certificate, `not_before ≤ now ≤ not_after`,
   `epoch ≥ minimumEpoch`.
5. Verify `header_signature` with the certificate's `store_writer_public_key` over the §3.2 payload.
   Check `file_generation` against the rollback pin (§3.9).
6. **Only now** re-open read-write (or upgrade the descriptor), take the `flock`, and select a
   footer — **under Remedy 2 below, which is the step the first draft got wrong.**
7. Decode the TOC from the accepted footer and verify it (`hashMatches`, already enforced —
   `WaxFooter.swift:69-83`, `FooterScanner.swift:48`).
8. **Only now** may repair truncate run.
9. **Only now** may a session open, the FTS index deserialize, or vectors load.

#### Remedy 2 — footer selection is constrained to the signed values

> **This replaces a claim that was simply false.** The first draft said step 6 was "already
> implemented" at `Wax.swift:673`. There is no such check; §1.6 has the detail. Today's selection
> logic takes the highest-generation valid footer found by a backward scan and then *overwrites the
> header* to match it (`:707-714`). A signed header that can be overridden by a backward scan is
> not an anchor.

A footer is accepted only in one of two cases:

- **(a) Exact match.** Its `generation` and `tocHash` equal the signed header's `file_generation`
  and `toc_checksum`. This is the ordinary path, and no scan is needed to reach it.
- **(b) Signed successor.** It carries a valid **commit signature** (§3.5) by the same store writer
  key, over a `generation` strictly greater than the signed header's. This is the crash window, and
  §3.6 is entirely about it.

Anything else is refused (`store_footer_unauthenticated`). In particular the backward scan may
still *find* candidates — it just cannot *promote* one. And `header.tocChecksum` is never
overwritten from a footer before the footer has been accepted; on the case-(b) path the header is
updated only after the successor's signature verifies.

The replay-snapshot footer candidate (`Wax.swift:661-666`) is subject to the same rule. It stops
being an independent injection vector for a second reason too: after Remedy 1 the snapshot's own
`footerOffset` is a signed field, so an attacker cannot point it anywhere.

Two properties fall out that are worth naming because they are what make the ordering safe rather
than merely different:

- Repair only removes bytes **past** the last valid footer (`Wax.swift:786-804`); it never touches
  the header region. So verify-then-repair leaves the signature valid. There is no ordering conflict
  to resolve.
- Steps 2–5 parse a **fixed-offset, fixed-size** structure. Unlike reading an identity *frame*, they
  never consult attacker-controlled offsets to decide where to read next. That is the qualitative
  difference between this and any reordering of the current code, and it is why the identity must
  leave the frame layer.

**The refusal path is `close(fd)` and nothing else.** No flush. No live-set promotion. No
`try?`-swallowed close of a half-built orchestrator, because no orchestrator exists yet. This is a
rule, not an implementation note, and §6 makes it a test.

### 3.5 Writing — signing at every durability boundary

> **Revised after review.** The first draft signed only the header. Remedy 2 needs the footer to be
> independently authenticated, because the footer is what the reader trusts and what a crashed store
> is left holding.

Each commit produces signatures by the same store writer key. This section covers two of them; the
third — the WAL marker — is §3.8, added in round 3. **Three per commit in total** under the default
fsync policy.

**The commit signature**, over the root the reader actually uses:

```
Ed25519_sign( "wax-commit-v1\0" ‖ certificate_digest ‖ pod_id ‖ store_id
                                ‖ epoch ‖ generation ‖ toc_hash )
```

`store_id` and `pod_id` are in the payload deliberately: without them a genuinely-signed footer
from store X could be spliced onto store Y, which is the transplant attack wearing a different hat.

**Where it lives.** The footer is exactly 64 bytes and full — magic(8) + `tocLen`(8) + `tocHash`(32)
+ `generation`(8) + `walCommittedSeq`(8) (`WaxFooter.swift:4-10`, `Constants.footerSize = 64`). A
64-byte signature does not fit. Since v1.1 is already a breaking format change, the cleanest option
is a **fixed 96-byte signed commit record written immediately before the footer**, with `tocLen`
continuing to cover only the TOC. `FooterScanner` then requires a valid commit record adjacent to
any footer it returns, which has a useful side effect: a v1.0 footer no longer scans as valid under
a v1.1 binary, so the fail-closed version boundary extends to the scan path for free.
*(The alternative — widening the footer to 128 bytes — is listed as §8 Q5; it is simpler but
changes a constant that the scanner's stride arithmetic depends on.)*

**The header signature** (§3.2) is then a *fast-path anchor*: it lets steps 1–5 admit or refuse the
store from one 8 KiB read without scanning, and it pins every other header field. It is not the only
root, and after this revision it is not load-bearing for content binding on its own.

**Write order, which is now security-relevant and not merely durability-relevant:**

1. Write payloads and the TOC.
2. Compute `tocHash`; **sign the commit record**; write record + footer; `fsync`.
3. **Sign the header page**; write it (alternating A/B); `fsync`.

**Cost.** Three Ed25519 signs per commit once §3.8's WAL marker is included. Signing is on the order of tens of microseconds against a
commit that already performs two `fsync`s, so I expect this to be unmeasurable — **but that is an
inference and §7 test 7 requires it measured or withdrawn.** Note the frequency is higher than
"per commit" alone: `persistReplaySnapshotOnSelectedHeaderPage` (`Wax.swift:3103-3111`) writes a
header outside any commit and must also sign.

Writers must hold the store writer key. A reader-only broker does not, and must not, be given it.

### 3.6 The crash window — where the two rules collide

This is the part that needed design rather than a rule, and it is where a careless answer reopens
the whole hole.

**The conflict is real and it is tested.** `Tests/WaxCoreTests/CrashRecoveryTests.swift:104` is
titled *"Simulate crash window where latest footer is durable but header pages still point to old
footer"*: it restores the old header pages over a store whose newer footer is durable, reopens, and
asserts the newer frame is recovered. That is deliberate, load-bearing behaviour — it is what makes
a power cut lose nothing. Under a naive Remedy 2, that store becomes **unopenable** and its last
committed transaction is lost.

**Why no purely local rule can separate the two cases.** State it plainly, because every tempting
shortcut dies here:

> A legitimate crash leaves a footer at generation *N+1* with a signed header at *N*.
> The append attack leaves a footer at generation *N+k* with a signed header at *N*.
> **From the file alone these are indistinguishable** — the attacker simply chooses *k = 1*.

Not by generation distance, not by content, not by file size, not by "is the extra region
plausible". Any rule that admits the crash case on file-local evidence admits the attack. **This is
why the answer had to change the write protocol rather than the read rule.**

#### The resolution

Remedy 2 case (b) is exactly this window, and the commit signature is what makes it safe:

- **Legitimate crash.** The footer at *N+1* was signed **before the crash**, at commit time, by a
  writer that legitimately held the key. It verifies. The store opens, recovers the transaction, and
  the tested behaviour is preserved. On the next write the header catches up naturally.
- **Append attack.** The attacker's footer carries **no valid commit signature**, because producing
  one requires the store writer key. It is refused. The store's real state — the one its signed
  header names — is what opens.

Note what this does *not* require: **no re-signing step at recovery time, and no key needed to
open.** The signature that rescues a crashed store was produced before the crash. A reader with only
the issuer public key can verify it. That was the property worth designing for, and it is why this
resolution is better than the alternatives below rather than merely different.

#### What this costs, honestly

- **The write path changes.** This is not a read-side fix; every commit now signs twice, and the
  format grows a record. That is the real price, and it is why this is P2 work and not a patch.
- **`walCommittedSeq` and `footerOffset` in case (b) come from the accepted footer**, not the stale
  header — so both must be inside the commit-signature payload. The first draft argued they were
  "covered by adjacency to the signed record plus `tocHash`". **Adjacency is not coverage**, and
  that sentence was the same species as the two this document has already had to remove. There is
  no argument for leaving them out and a clear one for putting them in: **add `walCommittedSeq` and
  `footerOffset` to the commit signing payload.** Promoted from a flagged question to part of the
  design.
- **A store crashed *mid-footer-write*** has a partial/invalid footer, which today is skipped by the
  scanner and the previous footer wins. That is unchanged and still correct.

#### The cases this does *not* rescue, and what happens to them

Stated explicitly so nobody builds a "recovery mode" to cover them:

| Case | Disposition |
|---|---|
| Crashed store, footer signed | **Opens** — Remedy 2 case (b). No operator action. |
| Store adopted from v1.0 whose footer predates signing | Refused. Requires `wax-cli store adopt` (§5.2), which holds the writer key and re-signs. One-time. |
| Genuine corruption of the commit record | Refused. Requires `wax-cli store recover`, which **must hold the writer key** and re-signs after verifying the full checksum chain. |
| Append attack | Refused. Always. |

**The escape hatch is priced, not hidden.** `store recover` is a real re-signing operation by a
key-holder, it is interactive and audited, and it emits a receipt like `adopt` does. It is *not* a
relaxation of Remedy 2 and must never be reachable automatically, from a broker, or from a
configuration flag. **If a future change makes recovery automatic, the hole is back under a nicer
name** — that sentence belongs in the code comment above the function.

### 3.7 The region map — discharging P6

The instruction that produced this section was *"check whether this is the last unsigned region or
merely the next one."* Answering it needs an enumeration, not another signature. Every region of a
`.wax` file, in file order, with a verdict — **including the regions already covered**, because a
map with the settled parts missing is not a map.

Layout is fixed by `Constants` and `Wax.create` (`Wax.swift:503-513`): header region at `0`, WAL
ring at `walOffset = 8192`, data from `walOffset + walSize`, then TOC, then footer.

| # | Region | Extent | Reader depends on it? | Bounded by | Verdict |
|---|---|---|---|---|---|
| R1 | Header pages A/B | `[0, 8192)` | Yes — admission, and every pointer below | Fixed size, fixed offsets. Whole page signed (§3.2) | **Authenticated** |
| R2 | **WAL ring** | `[8192, 8192+walSize)` | Yes — pending mutations alter what is served | Start = signed cursor. **Stop = attacker bytes** | **UNAUTHENTICATED — §1.7. Fixed by §3.8** |
| R3 | Frame payloads | data region | Yes | Per-frame `checksum`/`storedChecksum` in the TOC; verified (`Wax.swift:2510-3038`) | **Authenticated** via R5 |
| R4 | Lexical + vector index blobs, time index, segments | data region | Yes — the FTS blob *is* what search reads | Manifest checksums in the TOC; verified (`:2709`, `:2783`, `:3038`) | **Authenticated** via R5 |
| R5 | TOC | `[footerOffset-tocLen, footerOffset)` | Yes — names every offset in R3/R4 | `footer.tocHash`, verified by `hashMatches` (`WaxFooter.swift:69-83`) | **Authenticated** via R6 |
| R6 | Commit record + footer | `[footerOffset, footerOffset+64)` | Yes — the root the reader trusts | Signed at commit; selection constrained to signed values (§3.4 Remedy 2, §3.5) | **Authenticated** |
| R7 | Trailing bytes past the footer | `(footerOffset+64, EOF)` | **Only via R2** — a pending `putFrame` may name a `payloadOffset` there (`Wax.swift:2560-2582`) | Nothing today | **Reachable only through R2; closed when R2 closes.** Repair truncates it, but only *after* admission |
| R8 | Sparse holes inside the WAL ring | within R2 | No | — | Not read; a hole reads as zeros and fails record decode |
| R9 | Bytes between the last frame and the TOC | data region | No — nothing points at them | — | **Not reachable.** Unreferenced by R5, so they cannot enter output |

**Non-file inputs the reader also trusts**, listed because a region map that stops at the file
boundary is the same error one level up:

| # | Input | Verdict |
|---|---|---|
| N1 | Issuer public key file | Trust anchor by definition. Its integrity is the deployment's problem, not the format's (§4.1) |
| N2 | Store certificate | Embedded in R1 and signed with it |
| N3 | Generation pin file | **Advisory detector, not a boundary** — an attacker who can delete it resets it (§3.9) |
| N4 | Broker socket | §4.5 — and its honest limit is that one UID reaches all of it |

#### The map's own bound was unauthenticated — two rows added in round 4

The preamble above warns that *"a region map that stops at the file boundary is the same error one
level up"*, and then the map stopped at the file boundary. That is P6 applied to the enumeration
instead of to an offset: **the bound on the map was "the file", and nothing authenticated said that
was where the reader stops.** Two rows follow. Both were verified in round 4; neither changes the
mechanism.

| # | Region | Reader depends on it? | Bounded by | Verdict |
|---|---|---|---|---|
| R10 | **The other two store populations the broker opens** | Yes — content from both reaches the model | Nothing | **UNAUTHENTICATED — see below** |
| R11 | **The temp copy of the lexical index** | Yes — it *is* the read path for the session's whole life | Nothing | **UNAUTHENTICATED — see below** |

**R10 — the broker opens three store populations and authenticates one.** Verified:

- **Long-term store** — receives the identity binding. The only authenticated population, and the
  only one this design described until now.
- **Corpus store** (`AgentBrokerService.swift:63`, `:2008-2027`). Built by enumerating
  `sessionRootURL` and ingesting **every file with a `.wax` extension**
  (`BrokerCorpusStore.swift:330-367`, recursive under `--recursive`), then opened through
  `openAdhocMemory` (`:2711-2733`) with **no admission argument at all**. Dropping a file into that
  directory is the documented ingestion path, not an exotic write; its content is merged and
  returned by `corpus_search`.
- **Per-session stores** (`VirtualSessionStore.swift:172-179`). `openExistingSessionMemory` fails
  closed **only when the file is missing** — `guard FileManager.default.fileExists(...)` — and opens
  any file that *is* there with no admission.

So P1–P4 as previously written were not satisfied: they said "the store", and the broker opens
three. §2 now defines the term. **§8 Q8 records the conflict this exposes**, which is a real design
question and not a wording fix.

**R11 — authenticated bytes are read back through an unauthenticated path.** The lexical index is
copied out of the `.wax` file into `$TMPDIR/wax-fts5-<uuid>/fts.sqlite`, and the `DatabaseQueue`
opened on **that path** (`FTS5SearchEngine.swift:63-73`) is the engine's only handle — every
subsequent read goes through it (`:171`, `:211`, `:226`). The authenticated region is read exactly
once, at open, to produce the copy; **every search for the rest of the session reads the copy.**

This is the *same* temp copy §1.1 measured leaking: written before the identity check, readable by
any same-user process, 5 of 5. Round 1 established it is a disclosure window. Round 4 establishes it
is also the read path. **Signing a region does nothing if every read goes to an unsigned copy of
it** — an attacker with same-user access edits the copy, not the store, and defeats every signature
in this document without touching the file.

The fix is a scope extension, not a mechanism change, and it follows from R4's existing verdict:
the index blob is authenticated **in the file** by its TOC manifest checksum, so the copy must be
verified against that same manifest digest at deserialization, and re-verified on use — or the
materialisation must be removed. §3.4's ordering already forbids producing the copy before
admission; R11 adds that producing it *after* admission is not sufficient on its own.

#### The verdict

Inside the file: **R2 was the only unauthenticated region the reader's output depends on, and R7 is
reachable only through R2.** After §3.8 the file has no unauthenticated region that can influence
what a reader sees.

Outside it: **R10 and R11 are the two remaining gaps**, both scope rather than mechanism, and both
now carrying verdicts above.

Two things keep that from being a claim on my word:

1. **It is falsifiable and cheap to falsify.** The map is derived from the layout constants and from
   who points at whom. A region I have missed would show up as a read whose offset comes from
   somewhere not in this table.
2. **P6 makes it checkable mechanically.** Every read on the open path must take its offset, length
   and terminator from an authenticated input. That is a property a reviewer — or a lint — can
   evaluate per call site, instead of asking "can you think of another region?" Test obligation 13
   makes it a standing check rather than a one-off.

I am stating this as **complete to the limits of the enumeration above**, not as proven. The
enumeration is the argument; if it is wrong it will be wrong by omitting a row, and that is a much
easier thing for a reviewer to attack than a prose assurance.

### 3.8 Authenticating the write-ahead log

The same shape that was accepted for the footer, for the same reason: **sign at write time, so that
recovery needs no key and an attacker's addition carries no signature.**

**The mechanism.** Records are covered by a **signed WAL marker** written at each durability
boundary. The marker covers `{cert_digest, pod_id, store_id, epoch, file_generation,
first_sequence, last_sequence, chain_digest}`, where `chain_digest` is a rolling digest over the
records it covers, itself chained to the previous marker so markers cannot be reordered or
transplanted. `pod_id`/`store_id`/`file_generation` are in the payload for the same reason they are
in the commit signature: without them a genuine marker from another store, or another generation of
this one, could be lifted across.

**The replay rule.** Replay proceeds through records covered by a valid marker chain rooted at the
signed header's cursor, and **stops at the last valid marker**. Records after it are discarded.
That single rule is what discharges P6 for R2: the *stop* is now determined by a signed value
rather than by the bytes being read.

#### What happens to a store that crashed mid-write

Required by the same standard §3.6 was held to, because this is where the tempting relaxation lives.

| Case | Disposition |
|---|---|
| Crash after a signed marker | Everything up to that marker replays. Ordinary recovery, no operator action, no key. |
| Crash *between* a marker and the next | Records after the last marker are discarded — **which is exactly what the existing durability contract already permits.** The default `walFsyncPolicy` is `.onCommit` (`WaxOptions.swift:28`), so records not yet made durable are not guaranteed to survive a crash today either. This loses nothing that was previously promised. |
| Crash mid-record | Unchanged from today: the record fails to decode and the scan stops there. |
| Attacker appends records | No marker covers them → discarded. Their `payloadOffset` never gets dereferenced, which is what also closes R7. |
| Attacker appends records **and** a marker | Requires the store writer key. |
| Attacker *removes* trailing WAL records | **Not defended, and not defensible from inside the file.** It is indistinguishable from a crash that happened earlier. The cost to the attacker is that they can subtract but not add — they can roll a store back toward an older committed state, never inject content. The generation pin (§3.9) detects rollback at footer granularity; it does **not** detect it at sub-footer granularity. Stated because the previous rounds were lost to sentences that sounded like coverage. |

**Why the marker boundary is the durability boundary and not something new.** Choosing any other
boundary would either force a signature per record — real cost, no extra property — or invent a
notion of "durable" that differs from the one the fsync policy already provides. Aligning the
authentication boundary with the durability boundary means the set of records that can be lost to a
crash is unchanged by this design. That is the property worth having.

**Cost, honestly.** One signature per durability boundary, not per record, and not per mutation.
Under `.onCommit` that is the same frequency as the commit signature — so the realistic total is
**three signatures per commit** (header, commit record, WAL marker), against two `fsync`s. Still
expected to be unmeasurable, still an inference, and test obligation 11 covers it.

**One thing I could not establish.** Whether pending mutations replayed past the last footer are
load-bearing for durability in production, or an artifact exercised mainly by tests. `.onCommit`
suggests they may not be, but `CrashRecoveryTests.swift:218` asserts the behaviour and I did not
trace every production path that could depend on it. **The design deliberately does not assume
either way** — the marker rule preserves the behaviour whichever it is, which is why it is written
as a rule about durability boundaries rather than as "pending records do not matter."

### 3.9 Rollback

The signature makes forgery hard and says nothing about freshness. An attacker holding an **older,
genuinely signed** copy of the same store can present it, and every check in §3.4 passes.

Defence: `file_generation` is monotonic and signed. The broker keeps a small 0600 pin file per
`store_id`, outside the store, recording the highest generation it has admitted, and refuses a
lower one (`store_identity_rollback`). The pin must be checked against the **finally accepted**
generation, which on a case-(b) open is the footer's, not the header's. Honest limits, stated
rather than buried:

- A **first** open has nothing to compare against. Trust-on-first-use, unless the provisioning
  receipt records the generation at issue time — which it should, and which the `issue` command
  should therefore emit.
- An attacker who can delete the pin file resets the protection. The pin is a detector, not a
  boundary.

This is deliberately the weakest part of the design and is called out as such.

### 3.10 Confidentiality — explicitly out

This design authenticates. It does not encrypt. Anything that can read the file can read its bytes
without going through a broker, exactly as `Docs/Fork/STORE_IDENTITY.md` "Boundary" already admits.

Per-store AEAD was the other option offered. Assessment, so the choice is on the record rather than
implied:

- **Cost:** every payload and index blob becomes a sealed box; `--direct-store` tooling, compaction,
  sparse-WAL handling, and any future mmap path all change; the checksum chain is partly duplicated
  by AEAD tags.
- **Benefit, here:** small. The decryption key must be reachable by the broker, which runs as the
  same UID as every other agent on this machine. AEAD would defend an **offline copy** — a store
  exfiltrated to another host, or a stolen backup — and little else in this deployment.
- **Recommendation:** not now. Revisit as an independent decision if stores ever leave the host, or
  if the key can be held somewhere the UID cannot reach (Keychain with an access-control list, or
  the Secure Enclave). Signing gives P3 on its own; encryption is a different property with a
  different justification and should not ride in on this one.

---

## 4. Closing the remaining paths

### 4.1 Mandatory admission

- `Wax.open` — required `admission` argument, no default (§3.4).
- `AgentBrokerService.init` — `storeIdentityRequirement` becomes non-optional. This is the line that
  carried the defect (`AgentBrokerService.swift:40`).
- `DaemonCommand` — omitting all three identity options becomes an error, not `nil`.
- `wax-mcp --access-role` — **no default value**. Omitting it is an error. `unrestricted` survives
  as an explicit, single-user, non-pod mode, and additionally requires
  `WAX_MCP_UNSAFE_NO_POD_BINDING=1` so that it cannot be reached by a partially-written launch
  script. Rationale for keeping it at all: upstream's single-user CLI users are real, and the fork
  should diverge on the *default*, not on the capability.

### 4.2 `--direct-store`

`--direct-store` opens the same file with no identity requirement
(`BrokerForwardingCommands.swift:350`). Rule: **a store that carries a Store Identity Block can only
be opened by a caller that satisfies it.** `--direct-store` therefore requires
`--issuer-public-key-file` and `--expected-pod-id`, or it refuses. As a side effect this also closes
the retention-filter bypass that PR #3 documents.

### 4.3 Provenance becomes a gate

The MCP layer must **require** the `provenance` object on every broker response it forwards and fail
the tool call if it is missing (`WaxMCPTools.swift` currently never mentions it). An advertised
attestation that no consumer checks is a label, and this codebase has enough of those.

### 4.4 Socket identity keying

`AgentBrokerProtocol.swift:456-458` keys the socket name on the identity **file paths**. Change to
the SHA-256 of the certificate bytes and of the issuer public key. A rotated claim then lands on a
different socket and cannot be answered by a daemon holding the superseded identity.

### 4.5 Socket authentication, and its honest limit

Two mechanisms:

1. **Peer credential check.** `getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, …)` on macOS,
   `SO_PEERCRED` on Linux, after `accept`. Refuse any peer whose effective uid differs from ours.
   Today `accept(listener, nil, nil)` discards the peer entirely
   (`WaxCLI/DaemonCommand.swift:244`).
2. **Connection token.** The daemon mints 32 random bytes at start, writes them 0600 beside the
   socket, and requires them as the first field of every request.

**And the limit, which must appear in the claim.** Measured: the broker socket's parent directory is
`drwx------` (`~/.local/share/waxmcp/broker`, observed on this machine 2026-09-01; set by
`ensurePrivateDirectory`, `AgentBrokerProtocol.swift:507-530`). That excludes other **users**. Every
agent in this fleet runs as the **same** user. So neither mechanism above creates a boundary
*between agents on this host*: a peer-credential check passes for all of them, and any of them can
read the token file.

Three options, for the operator, not for me:

| Option | What it buys | Cost |
|---|---|---|
| **A — one UID per pod** | A real boundary. The only mechanism on macOS that actually separates same-machine agents without entitlements. | Significant: per-pod accounts, file ownership, launch changes across claude-mux. |
| **B — accept it, and say so** | Nothing technical. The claim stops overstating. | The identity boundary is between **stores**, not between agents on one host. |
| **C — gateway-only client** | Raises the bar to reading another process's environment or descriptors. A real increase; not a boundary. | Moderate: the claude-mux `wax-pod-gateway` becomes the sole client and holds the token in-process only. |

Recommendation: **C now, B in the claim, A only if pod memory ever holds data whose exposure to a
sibling agent matters** — which, per the epic, is precisely the Mercury question. This is one of the
decisions §8 asks for.

---

## 5. On-disk format change and migration

### 5.1 The population

**Measured, 2026-09-01:** every `.wax` file on this machine — 23 of them — is inside a disposable
spike lab (`spikes/wax/lab/`, `spikes/wax-capture/lab/`, `spikes/.corpus/wax-phase2-seeds/`). No
claude-mux profile references `waxmcp`, `wax-mcp`, or `WAX_BROKER_DIR`. Consistent with the epic,
which states no pod traffic is authorised.

**So the fork's production migration population is zero.** This is the single most important
migration fact and it should shape the plan: v1.1 can be made mandatory-on-create with no in-place
migration path for our own deployment. Lab stores are re-created, not migrated. Any plan that
budgets for a fleet migration is budgeting for a population that does not exist.

Two smaller populations remain, and they are what the tooling below is for:

- **Upstream v1.0 stores** (`christopherkarani/Wax` users, and anyone on published `waxmcp`). The
  version bump makes their binaries refuse our stores and ours refuse theirs. Both directions fail
  closed, which is correct, and it must be recorded in `FORK_DELTA.md` as a deliberate, permanent
  divergence with no retirement condition.
- **A lab store someone decides is worth keeping** — for example the seed corpus that
  `dwinter3/claude-mux#3752` designates as its replay baseline. That one is worth an adopt path.

### 5.2 `wax-cli store adopt`

The one-way migration, and also the tool that `Docs/Fork/STORE_IDENTITY.md` already promises but
which does not exist — **verified**: `StoreIdentityCommand` declares only
`subcommands: [Keygen.self, Issue.self, Inspect.self]`
(`WaxCLI/StoreIdentityCommand.swift:15`), so the documented *"explicit offline migration is
required"* for an unlabelled populated store names a procedure nothing implements.

```
wax-cli store adopt --store-path X.wax \
                    --certificate cert.json \
                    --writer-key writer.private \
                    --issuer-public-key issuer.public \
                    [--accept-unauthenticated-source]
```

Behaviour:

1. Opens under `.unauthenticated(reason: .adoptingLegacyStore)` — the one path that accepts
   `specVersion == 0x0100`.
2. **Verifies the whole existing chain first**: every frame checksum, both index manifests, the
   TOC checksum. Refuses on any mismatch. Adopting a store you cannot fully verify would sign
   whatever is there, which is the transplant attack performed by our own tool.
3. Requires `--accept-unauthenticated-source`, typed, with the store path echoed. Adoption asserts
   provenance the tool cannot check; the operator is the one asserting it and should have to say so.
4. Writes the identity block and signature into **both** header pages, bumps `specMinor` to 1, and
   drops the legacy `wax_store_identity` system frame if present.
5. Prints a receipt: store id, pod id, certificate digest, epoch, `file_generation` at adoption,
   and the file's SHA-256 before and after. The generation goes in the receipt so §3.9's pin has a
   trustworthy origin.

Reverse direction: none. There is no un-adopt. Rollback is restoring the pre-adoption copy, which
is why the receipt records the before-hash.

### 5.3 What the empty-store branch becomes

Today an empty store is silently branded on first restricted open
(`StoreIdentityBinding.swift:29-38`). That disappears. A store is created with its identity by
`wax-cli store create --certificate … --writer-key …`, or it is adopted. **A broker never brands a
store.** Branding is a provisioning act, and the current design lets a serving process perform it on
any file that happens to have no live frames.

---

## 6. The three open pull requests

The reviewer's position is that reordering cannot rescue them and the property must be redesigned
first. I was asked to test that rather than adopt it.

### 6.1 Testing the claim

**Partly overstated, and the distinction matters.**

Reordering *can* do real good, and the §1.1 measurement raises how much. A reordered
`bindStoreIdentity` could read the header and TOC, read the single identity frame, and check it
**before** opening a read-write session, before `FTS5SearchEngine.load`, and before the vector load.
Because the measurement localised the plaintext window to the **eager index load in the session
initializer** — an open that writes nothing still produced the copy — moving the check ahead of that
initializer closes the 50–100 ms window outright, not merely narrows it. It also removes the vector
residency and the writer lease. That is a larger, cheaper win than the first draft of this document
credited.

Reordering *cannot* produce the property, for reasons that are independent of order:

- **Finding 2 is order-invariant.** A signature over `{version, pod, store, issued, issuer}` proves
  nothing about the bytes whenever you check it. The transplant works against a reordered check
  exactly as well as against the current one.
- **Finding 3 is order-invariant.** A check that defaults to absent is absent no matter when it
  would have run.
- **The empty-store branding is semantic**, not sequential.
- **A frame-based identity forces you to parse attacker-controlled structure to find it.** You must
  decode a TOC you have not authenticated in order to learn where the claim lives. That is a
  smaller surface than an FTS spill, but it is not "before any content is read", and it cannot be
  made so while the identity lives in a frame.
- **The append attack defeats a reordered check completely** (§1.6). A reordered `bindStoreIdentity`
  reads the identity frame *from the TOC the footer selected* — which on an appended store is the
  attacker's TOC. The reordered check would find the attacker's copy of the legitimate claim, in
  the attacker's table, and pass. **Reordering makes this attack no harder at all.** This is the
  strongest single argument for closing PR #2 rather than reworking it: its central mechanism is
  not merely mistimed, it is anchored to the wrong structure.

So: reordering is a **mitigation worth landing**, not a rescue. The reviewer's conclusion —
redesign before storage-format code — stands. The reasoning needs the correction above, because
"reordering achieves nothing" would wrongly discard a cheap improvement.

### 6.2 Recommendations

**PR #1 — `cmux/phase1-security` → `main`. Land it, after one change.**

Its substance is independent of the identity design: 0700/0600 modes, HTTP token enforcement even
on loopback, role-scoped tool ACLs, `corpus_search` project/repo filters, path fixes, and eight
fail-first tests. None of it depends on the storage format, and all of it is strictly better than
`main`.

The one change: **`--access-role` must not default to `unrestricted`.** That default is the carrier
of Finding 3, and it enters the codebase in this PR. Make the option required (§4.1). Everything
else stands as written.

This is also the answer to "is anything cheaply and safely fixable in isolation": yes, this, plus
§6.3. I have not made either change — the brief says do not implement, and I have not.

**PR #2 — `cmux/phase2-store-identity`. Close it. Do not merge, do not rework.**

Every load-bearing element is what this design replaces: identity as a frame, verification after
open, a signature over a name tag, an optional requirement, and broker-side branding of empty
stores. Reworking it in place would leave two identity systems in the tree and a `STORE_IDENTITY.md`
that documents the weaker one.

Carry forward explicitly, so closing it does not lose the work:

- `StoreIdentityAuthority` — Ed25519 primitives, pod-id normalisation, key-id derivation,
  canonical encoding. Reused nearly unchanged for the certificate in §3.3.
- The CLI `keygen | issue | inspect` shape and its 0600-output, refuse-to-overwrite behaviour.
- The error vocabulary: `foreign_store_scope`, `store_identity_untrusted`,
  `store_identity_claim_mismatch`. Extended, not replaced.
- `Phase2StoreIdentityAcceptanceTests` — the four tests become v1.1 tests. They will be **red** until
  §3 lands, which is the correct state for them to be in.

Split out and land separately, because they are unrelated to identity and are being held hostage by
the stack: `purgeSessionsOnEnd` (scratch reclamation on session end) and the `corpus_search`
`project` / `repo` filters, if the latter is not already fully in PR #1.

**PR #3 — `cmux/phase3-capture-admission`. Rebase onto PR #1 and judge it on its own merits.**

Capture admission is orthogonal to the trust boundary — it decides what deserves to be remembered,
not who may read it. Its evidence is the strongest of the three (fail-first 0/6 → 6/6; the four
quarantined frames matched the four found independently by corpus inspection; a positive control
that a suppress-everything gate would fail). It is currently stacked on PR #2 and would be closed
along with it, which would be an accident rather than a decision.

Rebase it onto `cmux/phase1-security`. One real interaction to flag for its reviewer: it changes the
durable write path, and §3.5 adds a signing step to every commit. That is a merge cost, not a
conflict of substance, and it argues for landing PR #3 **before** the v1.1 work rather than after.

### 6.3 The second and third isolated fixes

Independent of everything above, and safe on their own:

**(a) The rejection path in `AgentBrokerService.init` must not call `close()`.** Replacing
`try? await openedLongTermMemory.close()` with a non-flushing release removes the write half of
Finding 1 without touching the format. It is a few lines. It does not fix the disclosure half and
must not be described as if it did.

**(b) Move the identity check ahead of the session initializer.** The measurement in §1.1 localised
the plaintext window precisely enough to make this a targeted fix rather than a hopeful one: the
copy is produced by the eager index load in the session initializer, so checking before that
initializer runs closes the window. This is the largest single risk reduction available without a
format change, and it is now supported by evidence rather than by reading alone. It still does not
give the property — Findings 2 and 3 are order-invariant (§6.1) — and it must not be described as
if it did.

Note what (b) is *not*: it is not a fix to the cleanup path. Cleanup already works, measured 0 of 5
survivors. Anyone reaching for "make sure the temp file is deleted" is fixing the thing that is not
broken.

---

## 7. Phasing

Each phase leaves the tree in a state that is defensible on its own terms — meaning its documented
claims are true at the end of it, even if the property is not yet complete.

**P0 — Say the true thing. No code.**
Retract the disclosure claim in `Docs/Fork/STORE_IDENTITY.md`, in `FORK_DELTA.md`, and in PR #2's
description. Replace with §1's findings. Defensible because the fork stops asserting a property it
does not have. Nothing ships; nothing regresses. This should happen before anything else, including
before this design is accepted.

**P1 — Land the independent wins.**
PR #1 with `--access-role` required; PR #3 rebased; **both** of §6.3's isolated fixes — the
rejection-path close (a) and the check-before-session-initializer reorder (b). The reorder is
promoted from "optional" to expected here, because the §1.1 measurement shows it closes the
50–100 ms plaintext window rather than merely narrowing it. Both must be labelled as blast-radius
reduction, never as the property. Defensible: strictly better than `main`, and it claims nothing
new.

**P2 — Format v1.1, the open path, and every signed region together.**
The header block, the certificate, the whole-page signature, the signed commit record, **the signed
WAL markers**, the admission sequence, the constrained footer selection, the no-write-before-
admission rule, `store create`, `store adopt`. Behind this phase, `.unauthenticated` is the only way
to open a v1.0 store and it is confined to `wax-cli` and tests.

**All of it is one phase, and the region map is why.** Signing the header without the footer left a
hole (§1.6); signing both without the log left another (§1.7). A partially-signed file is not a
weaker version of the property — it is the absence of it, in a shape that reads like presence. There
is no defensible stopping point between "v1.0" and "every row of §3.7 authenticated".

**P3 — Make it mandatory.**
Non-optional admission at every entry point (§4.1), `--direct-store` gated (§4.2), provenance
enforced by the MCP layer (§4.3), the rollback pin (§3.9). Defensible: v1.1 exists, so requiring it
is now possible without breaking every path at once.

**P4 — Transport.**
Peer-credential check, connection token, socket keyed on digests (§4.4), and the recorded decision
from §4.5's A/B/C.

**P5 — Confidentiality.** A separate decision with its own justification (§3.10). Not part of this
property and not part of the claim.

### Proof obligations

`dwinter3/claude-mux#3752` sets the rule this design is bound by: every claimed defect gets a
fail-first test demonstrated red before any fix. Applied here, the tests that must exist and must be
red first:

1. **Byte-identity across a refusal.** Record the store file's SHA-256 and mtime, present it to a
   broker configured for a different pod, assert refusal, assert both unchanged. This is the test
   that would have caught the repair truncate and the flushing close.
2. **No index spill — sampled DURING the open, not after it.** The §1.1 measurement makes the naive
   form of this test worthless: enumerating `$TMPDIR/wax-fts5-*` *after* a refused open passes today,
   because cleanup already ran. The test must sample while the open is in flight and assert the
   directory never appears. Three controls, all mandatory, because this is the exact test that was
   got wrong once already:
   - **Positive control** — the same sampler against an **accepted** open must catch the directory,
     or a broken observer reports a clean zero.
   - **Prove the sampler first** — point it at a deliberately-created ~150 ms transient and require
     it to catch that before any run of it is trusted. Redirecting the temp location to isolate the
     test does **not** work: the platform's file APIs ignore the redirection, which is how the first
     probe produced zeros it could not have produced a positive from.
   - **Negative control** — a no-op window must produce zero, so a positive is not the sampler
     inventing directories.
   The assertion is about the **window**, not about residue on disk. Do not restate it as
   "no plaintext is left behind"; that is already true and tests nothing.
3. **Transplant.** Build a store containing attacker-chosen frames plus a byte-exact copy of pod A's
   valid claim/certificate, present it to A's broker, assert refusal. Must be red today — this is
   Finding 2's missing test, and its absence is why the property was believed.
4. **APPEND ATTACK — the test that would have caught §1.6, and the one this design most needs.**
   Take a store that is *genuinely signed and legitimately admitted*. Append attacker frames, an
   attacker TOC, and a footer with a **higher generation** and a matching `tocHash`. **Do not touch
   the header page.** Assert refusal, and assert specifically that the served TOC is the *original*
   one, not the appended one. Two properties this test must have, both learned the hard way:
   - It must **fail against the first version of this design** (which it does — that design admits
     the store). A test that passes against the broken design is testing something else.
   - It must assert on the **content actually served**, not on the absence of an error. A design
     that admitted the store while logging a warning would pass a weaker assertion.
5. **Crash-window recovery must stay green.** `CrashRecoveryTests.swift:104` and its siblings are a
   REGRESSION gate for this change, not optional coverage: restore old header pages over a durable
   newer footer and assert the newer frame is still recovered. If Remedy 2 is implemented without
   the commit signature, this test goes red — **and that red is the correct alarm**, not a test to
   relax. Anyone tempted to loosen it should read §3.6 first.
6. **No default-off.** Launch each pod-facing entry point with every identity option omitted; assert
   each refuses to start. One case per entry point, enumerated, because the defect was that one
   entry point differed from the others.
7. **Rollback.** Admit generation N, then present a genuinely-signed generation N−1; assert refusal.
   Include the case-(b) variant: a signed footer at N−1 against a signed header at N must also be
   refused (strictly-greater, not merely different).
8. **Cross-store footer splice.** Take a genuinely-signed footer + TOC from store X and append it to
   store Y. Assert refusal. This is what puts `store_id` and `pod_id` in the commit-signature
   payload; without them the case-(b) path would accept it.
9. **Adopt refuses a corrupt source.** Corrupt one frame payload byte, run `store adopt`, assert it
   refuses rather than signing.
10. **Every header write is signed.** Assert for all three write sites — create, commit, and
    `persistReplaySnapshotOnSelectedHeaderPage` (`Wax.swift:3103-3111`), which writes outside a
    commit. Enumerate the sites in the test rather than exercising one and assuming; the
    replay-snapshot site is the one an implementation will miss.
11. **Commit cost.** Measure the signing overhead per commit against the existing `fsync`s. §3.5/§3.8
    assert three Ed25519 signs are unmeasurable at that scale; that is an inference and must be
    measured or withdrawn.
12. **Citation audit as a standing obligation.** Every "already implemented / already enforced"
    claim in this document was re-checked line by line after §1.6. Any future revision that adds
    such a claim re-runs that audit. The failure mode is not bad reasoning — it is sound reasoning
    on a citation that decayed or never said what it was said to say.
13. **WAL APPEND — the test that would have caught §1.7.** Take a cleanly closed, genuinely signed
    store. Append **one** WAL record (a `deleteFrame` is the cheapest) at the persisted cursor, with
    a correct self-checksum and a sequence above `walCommittedSeq`. Touch no header or footer byte.
    Assert refusal-or-ignore, and assert specifically that **the frame is still live**. Three
    properties, learned across three rounds:
    - It must **fail against the round-2 design** — which admits it, because both signatures verify.
    - It must assert on **the state served**, not on an error being raised; ignoring the record
      silently is a pass, admitting it with a warning is not.
    - Assert **the file size is unchanged** by the append, so the test proves the size check is not
      what saved it. `CrashRecoveryTests.swift:218` is the same sequence asserting the opposite
      outcome; it becomes a *signed*-marker test rather than being deleted.
14. **WAL crash-boundary recovery must stay green.** Records covered by a valid marker replay after
    a simulated crash; records after the last marker are discarded. Assert **both halves** — a rule
    that discarded everything would pass the first half alone.
15. **Cross-store and cross-generation marker lift.** Take a genuine signed WAL marker from store X,
    or from an earlier generation of store Y, and replay it against Y. Assert refusal. This is what
    puts `store_id`, `pod_id` and `file_generation` in the marker payload.
16. **P6 as a per-call-site check, not a one-off.** For every read on the open path, assert that its
    offset, length and **terminator** derive from an authenticated input. This is the obligation
    that generalises §1.6 and §1.7 instead of testing them individually, and it is the one that
    would catch a fourth instance before a reviewer does. A lint over the open path is the cheap
    form; §3.7's region map is the manual form.
17. **Region-map completeness.** When any read is added to the open path, it must map to a row in
    §3.7 or add one. A read whose offset comes from outside that table is the defect this design
    exists to prevent.
18. **Every store population, not just the long-term one.** Run tests 4, 13 and 16 against **all
    three** populations — long-term, corpus, per-session. The round-4 defect was that "the store"
    was singular while the broker opened three, so a suite that exercises one population and
    generalises is the same error in test form. Add specifically: drop a foreign `.wax` file into
    the session directory, run `corpus_search`, and assert its content is **not** returned
    (`BrokerCorpusStore.swift:330-367` ingests by extension); and point `openExistingSessionMemory`
    at a foreign file and assert refusal rather than the current missing-file-only guard.
19. **The temp index copy is verified, not merely produced late.** Assert that the materialised
    `fts.sqlite` is checked against the TOC manifest digest at deserialization, and that tampering
    with the copy *after* a successful admission is detected on the next search. A test that only
    checks the copy is produced after admission passes while the R11 hole is wide open — the copy is
    the read path for the session's whole life, not a one-time artifact.

---

## 8. Decisions needed before implementation

1. **Socket boundary (§4.5).** A (per-pod UID), B (accept and state it), or C (gateway-only client)?
   My recommendation is C now and B in the claim, with A reserved for Mercury. This changes what
   the claim may say, so it must be settled before §9 is published.
2. **Store writer key custody (§3.3).** File at 0600 beside the store, or macOS Keychain with an
   access-control list? The file is simpler and matches current practice; the Keychain is the only
   option that puts the key somewhere a sibling agent under the same UID cannot trivially read.
3. ~~**`headerPageGeneration` in the signing payload.**~~ **RESOLVED by the review.** It was
   excluded to spare an A/B flip from invalidating an unchanged signature. Remedy 1 signs the whole
   page, which answers the question by dissolving it: everything is signed, every header write
   re-signs. A signature with a carve-out is a signature with a target on the carve-out.
4. **Upstream.** The version bump is a permanent, non-retirable fork divergence. Offer v1.1 upstream
   as a spec proposal, or hold it as fork-only? The epic's fork-governance section says offer
   generally useful changes but never depend on acceptance; this qualifies as generally useful.
5. **Where the commit signature lives (§3.5).** A 96-byte signed record before the footer
   (recommended — leaves `Constants.footerSize` and the scanner's stride arithmetic untouched), or
   widen the footer 64 → 128 bytes (simpler shape, touches a constant the backward scanner depends
   on). Both are breaking; only the blast radius differs.
6. **Commit-signature payload coverage (§3.6).** I recommend including `walCommittedSeq` and
   `footerOffset` on top of `{cert, pod, store, epoch, generation, tocHash}`. They are read from the
   accepted footer on the case-(b) recovery path, so leaving them out repeats §1.6's second
   instance — a field that looks covered and is not. Over-covering costs nothing; the only reason
   not to is if a recovery path legitimately needs to rewrite one, which I have not established.
   **Flagged rather than silently assumed.**

7. **WAL marker granularity (§3.8).** The design aligns markers with the durability boundary, which
   under `.onCommit` means one marker per commit. If a future fsync policy makes individual records
   durable, the marker frequency has to follow it or the authentication boundary drifts away from
   the durability boundary — which is the assumption the whole §3.8 argument rests on. Worth a
   decision now rather than a surprise later.
8. **How the three store populations get identity — and the branding conflict this exposes (§3.7
   R10). This is the one genuinely unresolved question in the document.**

   The corpus and per-session stores are opened with no admission today. Requiring one surfaces a
   direct collision with a rule this design already states:

   > §5.3: **"A broker never brands a store."** Branding is a provisioning act, and the current
   > design lets a serving process perform it on any file that happens to have no live frames.

   But **a per-session store has no certificate and is minted by the broker itself**, at
   `session_start`, on demand. It cannot be provisioned offline by an authority that does not know
   it will exist. So either the broker brands stores — which is the rule this document forbade,
   with reason — or session stores need an identity that is not a certificate.

   **I am not resolving this by picking one.** It is a real fork and it changes the shape of §3.3.
   The options as I see them:

   - **(a) Derive session-store identity from the long-term store's admitted identity.** The broker
     already holds a writer key it was given; a session store minted under an admitted long-term
     store is signed with that same key, binding it to the pod without a new certificate. Keeps
     "never brand" intact for anything the authority provisioned, and makes the session store a
     *derivative* rather than a peer. My weak preference, but it needs the derivation written out.
   - **(b) A distinct short-lived certificate class** issued to the broker at launch, valid only for
     minting session stores in one pod. Cleaner conceptually; adds a second certificate lifecycle
     and a second thing that can expire mid-session.
   - **(c) Session stores are never independently opened** — always reached through the admitted
     long-term store's process, never by path. Narrowest change, but it has to be checked against
     the reclaim, harvest and corpus-build paths, which do open them by path today.

   **Corpus stores are a separate question with the same root**: the corpus is *derived* from files
   found by scanning a directory, so its trustworthiness is bounded by the least trustworthy input
   it ingested. Signing the corpus store says only that the broker built it — **it does not say the
   inputs deserved to be there.** The honest options are to restrict ingestion to stores that
   individually admitted, or to treat the corpus as untrusted-by-construction and stop returning it
   as pod memory. **The second is a product decision, not a format one**, which is why it belongs
   here and not in §3.

   The required-argument mechanism (§3.4) will surface every one of these at compile time rather
   than at runtime. **That is the mechanism working, not the mechanism answering.**

---

## 9. What the claim will say when this lands

Replacing the current text in `Docs/Fork/STORE_IDENTITY.md`. Every sentence is written to be
defensible against the tests in §7, and the final paragraph is load-bearing — it is what keeps the
rest true.

> **Scope note, and it is part of the claim:** "store" below means every store a pod-facing broker
> opens. Where a population cannot yet satisfy this — see §8 Q8 — the claim must name it rather than
> speak in the singular and let a reader generalise.
>
> A Wax store carries a signed identity in its file header. Before any table-of-contents byte, any
> frame payload, or any search-index byte is read, and before the file is modified in any way, a
> pod-facing broker reads only the 8 KiB header region and verifies a certificate issued by the
> pod's provisioning authority together with a signature — covering **the whole header page** —
> made by that store's own writer key.
>
> The content the store then serves is separately authenticated. Wax records its committed state in
> a footer that commits to every frame and every search index; that footer carries its own signature
> by the same writer key. A broker accepts only the footer its signed header names, or a strictly
> newer one that is itself validly signed — which is what lets a store that crashed mid-commit
> recover its last transaction without weakening anything. Uncommitted work in the write-ahead log
> is authenticated the same way, at each durability boundary, so replaying a crashed store's pending
> work cannot replay anyone else's.
>
> **Every region of the file that can affect what a reader sees is covered by one of those
> signatures, and the reader stops where a signature says it stops rather than where the data
> does.** So a valid identity cannot be moved onto different content, different content cannot be
> appended to a valid identity, and no unsigned bytes anywhere in the file can change what is
> served — without possession of that store's writer key. Copying a certificate is not sufficient.
> Neither is appending to a genuine store.
>
> The one thing an attacker with write access to the file can still do is **remove** recent
> uncommitted work, which is indistinguishable from an earlier crash. They cannot add or alter
> content.
>
> Derived copies count. Where the broker materialises an authenticated region — the search index is
> copied out of the file and every subsequent search reads the copy — the copy is verified against
> the same digest that authenticated the original, on every use. A signature over bytes nobody reads
> would protect nothing.
>
> A store that fails verification is closed without being read further and without being modified —
> not truncated, not repaired, not flushed, not branded.
>
> Verification is mandatory. There is no flag, environment variable, or default by which a
> pod-facing broker serves an unverified store.
>
> **This is authentication, not confidentiality, and not isolation between agents.** The store is
> not encrypted: any process that can read the file can read its bytes without a broker. All fleet
> agents run as one operating-system user, so the broker socket is reachable by any agent on this
> machine. The boundary this establishes is between **stores** — a broker cannot be made to serve a
> store that is not its own, and cannot be made to trust content its store's writer key did not
> sign. It is not a boundary between agents on one host. Reciprocal process and filesystem
> isolation remains the mechanism for that, and a per-pod operating-system user remains the only
> mechanism that would make it real.

---

## Appendix — verification log

Read at `cmux/phase2-store-identity` (`7faf8e6`), tree
`~/claude-projects/spikes/wax/upstream`, on 2026-09-01.

| # | Claim | Basis |
|---|---|---|
| 1 | Store fully opened before identity check | **verified** — `AgentBrokerService.swift:116-148` |
| 2 | Default open is `repair: true` and truncates | **verified** — `Wax.swift:610-611`, `:800-804` |
| 3 | Read-write session opened pre-check | **verified** — `MemoryOrchestrator.swift:454` |
| 4 | FTS index copied to a temp file | **verified** — `FTS5SearchEngine.swift:52-64`, `:81-86` — and **measured**, 5 of 5 rejected opens |
| 4b | It is the OPEN that writes the copy, not the write path | **measured** — a matched-identity open that writes nothing still produced the copy |
| 5 | FTS table is contentful | **verified** — `FTS5Schema.swift:8` |
| 6 | Temp index file gets no explicit mode | **verified** (absence of attributes at `FTS5SearchEngine.swift:59`) |
| 7 | Same-UID readability of that temp file | **measured** — a separate same-user process read the canaries, and the corpus store's real text, in the clear on every attempt |
| 7b | The copy does NOT survive a clean process exit | **measured** — 0 of 5; the destructor runs on the rejection path. Persistence needs abnormal termination (kill during the window leaves it; kill after ~100 ms does not) |
| 7c | Exposure is a ~50–100 ms window, on the stores tested | **measured** — a race, not a residue |
| 7d | Whether the window scales with store size | **UNMEASURED** — a 4.8 MB store produced a 143 KB index vs 135 KB for a small one; do not extrapolate |
| 7e | Probe validity | **controlled** — the first probe redirected `$TMPDIR` (which the platform's file APIs ignore) and returned zeros it could not have produced a positive from; the replacement was proved against a deliberate 150 ms transient, and a no-op control returned 0 |
| 8 | Rejection path flushes | **verified** — `AgentBrokerService.swift:142`, `MemoryOrchestrator.swift:2010-2044` |
| 9 | Signature covers no content | **verified** — `StoreIdentity.swift:180-186` |
| 10 | Admission is claim equality | **verified** — `StoreIdentityBinding.swift:44-55` |
| 11 | Empty store is branded | **verified** — `StoreIdentityBinding.swift:29-38` |
| 12 | Pod ids are signed and checked | **verified** — `StoreIdentity.swift:143-148` |
| 13 | `merkleRoot` never computed | **verified by absence** — grep of `Sources/` + `Tests/` finds only `WaxTOC.swift` and one docs line |
| 14 | MCP default role is `unrestricted` | **verified** — `main.swift` `var accessRole = …unrestricted.rawValue` |
| 15 | All three identity options omitted ⇒ `nil` | **verified** — `main.swift`, `DaemonCommand.swift:101-104` |
| 16 | `unrestricted` allows every tool | **verified** — `WaxMCPAccessPolicy.swift:63-70` |
| 17 | `--direct-store` opens with no identity | **verified** — `BrokerForwardingCommands.swift:346-357`, `StoreOptions.swift:10-11` |
| 18 | MCP never inspects `provenance` | **verified by absence** — grep of `WaxMCPTools.swift` |
| 19 | Integrity chain is enforced on read **from the FOOTER down** | **verified, re-audited site by site** — all ten `checksumMismatch` sites are genuine `guard … else { throw }` refusals: `Wax.swift:2510, 2528, 2555, 2579` (frames), `2709` (lex), `2783` (vec), `2990, 2994, 3016` (maintenance), `3038` (segments). Plus `WaxFooter.swift:69-83` / `FooterScanner.swift:48` (footer→TOC). |
| 19b | ~~header→TOC binding "already implemented" at `Wax.swift:673`~~ | **REFUTED — this was the design's load-bearing error.** `:673` is a `-> Bool` scan predicate (`true` = look harder), `:714` overwrites `header.tocChecksum` from the footer, `:710` names the state `selectedHeaderWasStale`. A grep for `tocChecksum` returns exactly two open-path mentions — a predicate and an assignment. **No refusing comparison exists.** See §1.6. |
| 19c | Append attack admits a foreign TOC under the first design | **verified by tracing the code path** (`:659` fastFooter → `:674-675` scan trigger on size mismatch → `FooterScanner.swift:29-48` finds attacker footer → `:650-657` newerFooter picks it → `:707` decodes attacker TOC). Not executed as a live exploit; the reasoning is step-by-step against the source and each step is cited. **Test obligation 4 makes it executable.** |
| 19d | The crash window is deliberately tested | **verified** — `Tests/WaxCoreTests/CrashRecoveryTests.swift:104`, *"Simulate crash window where latest footer is durable but header pages still point to old footer"*; it restores old header pages and asserts the newer frame recovers. |
| 19e | Header writes happen at three sites, one outside any commit | **verified** — `Wax.swift:534/538` (create), `:3115` `writeHeaderPage` (commit, alternating A/B), `:3103-3111` `persistReplaySnapshotOnSelectedHeaderPage` (**outside a commit, in place on the selected page**). |
| 19f | Footer is 64 bytes and full | **verified** — `Constants.footerSize = 64`; `WaxFooter.swift:4-10` fields sum to it. A 64-byte signature does not fit; hence §3.5 Q5. |
| 19g | Writer lease writes nothing to disk | **verified** — `Wax.swift:371-386` is in-process state only. |
| 20 | Header page is 4096 B, ~208 B used | **verified** — `Constants.swift:24`, `WaxHeaderPage.swift:5-19` |
| 20b | `headerChecksum` covers the whole 4096 B page, so bytes 208+ are already protected | **verified** — `WaxHeaderPage.swift:317-330` |
| 21 | `specVersion` equality is enforced both ways | **verified** — `WaxHeaderPage.swift:107-109`, `:216-219` |
| 22 | Socket name already includes identity config | **verified** — `AgentBrokerProtocol.swift:456-461`. *Refutes my own hypothesis that a bound server could attach to an unbound daemon.* |
| 23 | Socket name uses file **paths**, not digests | **verified** — same lines |
| 24 | `accept()` discards peer credentials | **verified** — `DaemonCommand.swift:244` |
| 25 | Broker socket dir is `drwx------` | **measured** — `ls -ld ~/.local/share/waxmcp/broker`, 2026-09-01 |
| 26 | No `store adopt` / migration command exists | **verified** — `StoreIdentityCommand.swift:15` |
| 27 | Zero production stores; 23 `.wax` files, all in disposable labs | **measured** — `find ~/claude-projects/spikes -name '*.wax'`; no `~/.claude-mux/profiles` match for `waxmcp`/`wax-mcp`/`WAX_BROKER_DIR` |
| 28 | Writer lease is in-process only | **verified** — `Wax.swift:371-386` |
| 30 | WAL ring is preallocated between header and data; an append changes no file size | **verified** — `Wax.swift:503-513` writes the TOC at `walOffset + walSize`, so the ring is inside the file from creation (sparse; the epic measured 256 MiB logical vs ~16 MB allocated) |
| 31 | WAL replay is not bounded by the signed write position | **verified** — `WALRingReader.swift:78-95`: the scan takes `checkpointPos` + `committedSeq`; `writePos` is an **output** in `WALScanState`, never an input |
| 32 | WAL record integrity is self-referential | **verified** — `WALRingReader.swift:152-156`: `SHA256Checksum.digest(payload)` compared to `header.checksum`, carried **inside the same record** |
| 33 | The project asserts the append sequence works | **verified** — `CrashRecoveryTests.swift:218-252`, *"Simulate crash window by appending WAL after the persisted cursor without updating header/footer"*, appends `deleteFrame(frameId: 0)` and asserts `meta.status == .deleted` on reopen |
| 34 | A pending WAL record can name a payload anywhere in the file | **verified** — `Wax.swift:2560-2582`: `payloadOffset`, `payloadLength` and `storedChecksum` all come from the WAL record; this is how R2 reaches R7 |
| 35 | Default fsync policy is `.onCommit` | **verified** — `WaxOptions.swift:28`; the basis for aligning the marker boundary with the durability boundary (§3.8) |
| 36 | Whether replayed pending mutations are load-bearing in production | **COULD NOT ESTABLISH** — `.onCommit` suggests they may not be, but `CrashRecoveryTests.swift:218` asserts the behaviour and I did not trace every production path. §3.8 is written to be correct either way |
| 37 | The broker opens three store populations and authenticates one | **verified** — long-term (identity-bound); corpus (`AgentBrokerService.swift:63`, `:2008-2027` → `openAdhocMemory` `:2711-2733`, no admission); per-session (`VirtualSessionStore.swift:172-179`) |
| 38 | The corpus store ingests any `.wax` file found by scanning the session directory | **verified** — `BrokerCorpusStore.swift:330-367` enumerates the root (recursive under `--recursive`) and filters on `pathExtension == "wax"` (`isWaxStore`, `:365-367`) |
| 39 | Per-session stores fail closed only on a MISSING file | **verified** — `VirtualSessionStore.swift:173-177`: `guard FileManager.default.fileExists(...) else { throw }`, then opens whatever is there |
| 40 | The temp index copy is the live read path, not a one-time artifact | **verified** — the `DatabaseQueue` is constructed on the temp path (`FTS5SearchEngine.swift:63-73`) and is the engine's only handle; every read goes through it (`:171`, `:211`, `:226`) |
| 41 | A per-session store is minted by the broker on demand | **verified** — `VirtualSessionStore.start(...)` (`:181+`); this is what collides with §5.3's "a broker never brands a store" (§8 Q8) |
| 29 | Repair never touches the header region | **verified** — `Wax.swift:786-804` truncates only past the footer/pending-payload end, and `footerOffset ≥ walOffset + walSize ≥ headerRegionSize`, so `requiredEnd` can never fall inside the 8 KiB header region |

### Citation re-audit (after §1.6)

The review found the defect by checking a citation, not the reasoning. So every remaining
existing-behaviour claim was re-checked individually rather than in bulk:

| Claim | Outcome |
|---|---|
| Ten `checksumMismatch` sites are refusals | **Held** — each opened and confirmed `guard … else { throw }`, not a predicate (row 19) |
| `hashMatches` really verifies the TOC | **Held** — `WaxFooter.swift:69-83`; `FooterScanner.swift:48` rejects failing candidates |
| Header→TOC binding at `Wax.swift:673` | **REFUTED** (row 19b) — the one that mattered |
| Repair never touches the header region | **Held**, and strengthened with the offset arithmetic (row 29) |
| `specVersion` equality enforced both ways | **Held** — `WaxHeaderPage.swift:107-109`, `:216-219` |
| `headerChecksum` covers the whole page | **Held** — `WaxHeaderPage.swift:317-330` — but the *inference drawn from it* was wrong: it is unkeyed, so it is damage detection, never forgery protection (§3.2) |
| Socket name includes the identity config | **Held** — `AgentBrokerProtocol.swift:456-461` (row 22) |
| `merkleRoot` never computed | **Held** — grep of `Sources/` + `Tests/` (row 13) |
| MCP never inspects `provenance` | **Held** — grep of `WaxMCPTools.swift` (row 18) |
| No `store adopt`/migration command exists | **Held** — `StoreIdentityCommand.swift:15` (row 26) |

One refuted out of ten. The refuted one was the only one the property depended on, which is the
argument for auditing citations by importance rather than by count.

### Second audit pass: sentences that imply coverage of a neighbour

Round 3 surfaced a *different* failure shape from a bad citation — a statement true of one component
that a reader converts into a guarantee about the component next to it. Three instances have now
been found in this document's own text, which suggests the shape is easy to write and hard to
notice:

| Sentence | Why it misleads | Disposition |
|---|---|---|
| "already covered by the existing header checksum" (round 2) | True; the checksum is **unkeyed**, so it covers damage and never forgery | Removed, with the reason stated in §3.2 |
| "nothing in the page stays malleable", listing `walOffset`/`walSize`/the cursors (round 3) | True of the page; invites the inference that **the WAL is pinned**. Signing a pointer never authenticates its target | Scoped explicitly, with the wrong inference named in §3.2 |
| "the footer's own 64 bytes are covered by adjacency to the signed record" (round 3, found by my own pass) | **Adjacency is not coverage.** It was doing the work of an argument without being one | Removed; the fields are now simply added to the signed payload (§3.5) |

**The test for this shape:** does the sentence describe a component, while the reader's next
question is about its neighbour? If so, either extend the coverage or name the neighbour as
uncovered. Never leave the reader to infer which one you meant.

**Round 4 added a fourth instance, and it was mine at the level of the whole document:** the §3.7
preamble warned that *"a region map that stops at the file boundary is the same error one level up"*
— and the map then stopped at the file boundary. Writing the warning is not the same as heeding it.
The instance is left in place, with the two rows that discharge it, rather than the warning being
quietly reworded.
