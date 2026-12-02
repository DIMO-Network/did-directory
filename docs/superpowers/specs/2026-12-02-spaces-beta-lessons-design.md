# Pushed revocation, sync, acceptance, notices and host moves

**Date:** 2026-12-02
**Status:** Draft for review. Nothing here is built. Open items 1–3 settled on 2026-12-02 (decisions 43–45).
**Builds on:** `2026-09-16-dimo-orgs-fleets-delegation-design.md` (§2, §6, §11, decisions 1, 3 and 27, §20) and `../plans/2026-09-22-org-host-plan.md` (§3.5, §5, §7).
**Prompted by:** the atproto Spaces public beta of 2026-12-01. Sources are listed at the end.

---

## 1. Summary

The Spaces beta confirms §2 of the design spec. Spaces is not our permission model, and our org repository should not become a Space (§2 below). The beta does ship answers to five problems that we have marked open or not built. This spec adopts them, in our terms:

| # | Problem today | What Spaces or Atmosphere Groups does | What we build | Where |
|---|---|---|---|---|
| 1 | A revoked grant's tokens stay valid until they expire: 15 minutes for live abilities, 2 hours for history. Nothing tells dq. After a sale, a token minted before the sale with an open-ended window reads the new owner's data until it expires. | Short credentials, plus the authority pushes revoked credential ids (`notifyCredentialsRevoked`). Hosts keep each id for the credential's maximum lifetime. | dauth registers each token's `jti` when it calls `/authorize`. The host re-evaluates the registrations that a commit or a control change touches, and publishes the `jti`s whose coverage shrank. dq refuses them. | org host, dauth, dq |
| 2 | Mirrors poll `/export` every second, so load grows with every node. `ORG_COVERAGE` is planned as a NATS stream, which does not leave a node. | A notice only says "this changed". The receiver pulls the data from its source and verifies it. | Long-poll (`?after=&wait=`) on `/export`, on the commit log and on every new feed in this spec. Connections are outbound only, so a node behind NAT works. | did-directory, org host |
| 3 | Grantee countersignature (decision 3) is not built. | Membership has two sides: the group writes `membership` and the member writes `confirmation`. | An acceptance record signed by the grantee's own key and kept in the grantor's repository. A grant with `terms` waits for it. | org host, `pkg/proof`, dimocli |
| 4 | Lender notification (decision 1) and the dissolve notice (§2) are not built. | Each user hosts an `inbox` space that anyone may write to and only the owner reads. | An inbox per DID on an org host, written with notices signed by the sender's `#dimo_org` key. | org host, DID document |
| 5 | Nothing says what moves when an org changes host. A proof whose commits predate a `#dimo_org` rotation does not verify (`pkg/proof/anchors.go:28`). | The signed group state migrates. Join requests, the moderation queue and OAuth sessions stay behind. | The new host imports the signed log, and each commit is verified against the key in force when it was made. Everything else stays behind. | org host, `pkg/repo`, `pkg/proof` |

A sixth item corrects the design spec where it is out of date (§2 and §6.2). That correction lands with this spec.

## 2. What the beta says, against what our §2 said

| Topic | Our §2 (2026-09-16, from proposal 0016) | Public beta |
|---|---|---|
| Credential lifetime | 2 hours | 10 minutes by default, 60 at most |
| Credential binding | DPoP | HTTP Message Signatures (RFC 9421) with a P-256 `did:key` that the app supplies (`cnf.kid`). Not DPoP. |
| Revocation | Delete the space | Expiry, plus `com.atproto.space.notifyCredentialsRevoked` naming `jti`s. Repo hosts refuse those and keep them at least 60 minutes. |
| Who decides access | The authority decides membership | Still the authority. The new `managedspace` policy asks an app (`managingApp`, `checkAccess`), but the answer is read and/or write per account for the whole space. |
| Repository integrity | Not covered | An LtHash set-hash digest with HMAC authenticity. Public repos use signed MST commits instead. A third party cannot verify a space repo. |
| Sync | Not covered | There is no firehose. `authorizeSpaceSync` registers a notify endpoint, a notice only says a repo changed, and the syncer pulls from the writer's host. |
| Identity | Not covered | The authority resolves as an atproto account (`#atproto_pds`, `#atproto` key), so it must be did:plc or did:web. A did:dimo cannot be an authority. |

The `managedspace`, notice-format and HMAC rows come from parts of proposal 0016 that we read only in summary. The atproto site says its spec page is not complete, and the beta may still change. Nothing in the design below depends on those details being exact.

## 3. Decisions proposed

Numbered after the design spec's decision 31. Once confirmed they move into its decision tables.

| # | Decision | Why |
|---|---|---|
| 32 | **Revocation is pushed by token id.** dauth registers each token's `jti` at `/authorize`. The host publishes the `jti`s to revoke, and dq keeps a set of them. | dq never evaluates anything (principle 5). Spaces revokes by `jti` in the same way. |
| 33 | **A registration holds everything its evaluation read.** | Coverage depends on more than the chain. A member's role is not in `Coverage.Chain` (`useRole` adds nothing to it), and memberships, custody, exclusive holds and control all change coverage. The recorder already captures what an evaluation reads, for proofs. |
| 34 | **Revoke only when coverage shrinks.** The host re-runs the registered evaluation. Coverage that stays the same or widens revokes nothing. | The booking SDK recommits every live grant on every sync. Revoking whenever a record is touched would end every renter's token at each sync. |
| 35 | **Control changes count.** The host follows the registry and treats an op on a vehicle DID as touching that vehicle. | This closes the leak after a sale. |
| 36 | **Long-poll, never callbacks.** Every feed takes `?after=&wait=`. | Nodes may run behind NAT. Catch-up and live updates use one code path. Spaces uses callbacks to a public HTTPS endpoint, and we deliberately do not. |
| 37 | **Expiry stays the guarantee.** Push is the fast path. Lifetimes are unchanged (decision 43). dq fails closed for live abilities when its list is stale, and stays open for history. | A missed notice costs no more than today. Live abilities act on the car. |
| 38 | **An acceptance is signed by the grantee and kept by the grantor.** | Unlike Atmosphere Groups members, persons have no repository to hold a confirmation. The grantee's own signature makes the record non-repudiable even though the grantor's host commits it. |
| 39 | **One acceptance per (grantor, grantee, terms).** | A renter accepts the rental contract once, and every grant compiled from it then commits unattended. |
| 40 | **Notices are signed hints.** Each is signed by the sender's `#dimo_org` key and verified against its DID document. A notice carries a URI, never authority. | Spaces checks notices against the authority's DID keys in the same way. |
| 41 | **A host move carries only the signed log.** Pending writes, registrations, replay records, the inbox and keys stay behind. | This matches Atmosphere Groups, whose host-private state does not migrate. |
| 42 | **A commit verifies against the key in force when it was made.** | Moves need it. It also fixes proofs across an ordinary rotation. |
| 43 | **History tokens keep their 2-hour lifetime; live abilities keep 15 minutes.** Settled 2026-12-02. | With pushed revocation, a long lifetime costs something only when a notice is missed. Revisit with feed-lag data once step 5 ships. Spaces' 60-minute cap is the fallback. |
| 44 | **dq refuses live abilities when its revocation list is more than 60 seconds stale, and keeps serving history** (`REVOCATION_MAX_LAG`). Settled 2026-12-02. | On a stale list, a command can act on a car that someone else now holds. A history read stays bounded by the token's windows and expiry. |
| 45 | **Party attributes are DIMO-signed records in one public repository that every host reads** (§8). Settled 2026-12-02. | A per-host table diverges once there is more than one host. Proofs today carry party attributes on the host's word alone. |

---

## 4. Pushed revocation

### 4.1 Registration

`POST /authorize` gains an optional `register: {jti, exp}`. When the answer is 200, the host stores a registration with these fields:

- `issuer`: the authenticated caller, which is already restricted to `ISSUER_DIDS`
- `jti` and `exp`
- the request: `uri` (or none, for the controller path), `caller`, `clientId`, `vehicle`, `abilities`
- the coverage the host answered
- the read set (§4.2)

The host refuses an `exp` later than now plus 2 hours 5 minutes (the longest token lifetime plus skew) with 400. A repeated `(issuer, jti)` gets 409. A registration is dropped at its `exp`.

### 4.2 What an evaluation reads, and what touches it

The recorder (`internal/orghost/proof.go`) wraps the resolver and records each call. Registration keeps one key per call:

| Resolver read | Key | Touched by |
|---|---|---|
| `Record(uri)` | `record <uri>` | any commit of that record key: an update or a tombstone |
| `Roles(org, member)` | `roles <org> <member>` | a commit of a `network.dimo.org.role` in `org` with `to` = `member` |
| `Memberships(tag, vehicle)` | `member <tag> <vehicle>` | a commit of a `network.dimo.org.tagMembership` for that tag and vehicle |
| `TagSize(tag)` | `tagsize <tag>` | a commit of any membership for that tag |
| `Custody(org, vehicle, holder)` | `custody <org> <vehicle>` | a commit of a `network.dimo.org.custody` in `org` for that vehicle |
| `Exclusives(vehicle)` | `exclusives <vehicle>` | a commit of any record that claims exclusivity (custody, or a delegation the store indexes under `dimo:exclusive`) over that vehicle. For one that covers a tag, that means every vehicle in the tag at commit time. |
| `Opening(vehicle, era, controller)` | `opening <vehicle>` | a commit of a `network.dimo.org.vehicleControl` for that vehicle |
| `ControlState(vehicle)` | `control <vehicle>` | a registry operation on the vehicle's DID (§4.3) |
| `Party(did)` | `party <did>` | a commit of `network.dimo.party/<did>` in the party repository, as the host's copy receives it (§8) |

A test walks the `delegation.Resolver` interface and fails when a method has no row here. It follows the same pattern as the test that fails when a record field has no place in the ODRL policy.

### 4.3 Re-evaluation

After each commit, and off the write path, the host finds the live registrations with a touched key and re-runs the evaluation each one registered (`Authorize` or `AuthorizeController`) at the host clock. Control state is read uncached for this. The host revokes a registration when:

- the evaluation now refuses, or
- a live ability in the registered coverage is no longer live (including one now suspended by a hold), or
- a historical ability's registered windows are no longer contained in its windows now.

Coverage that widens revokes nothing. A resolver error is retried for up to 60 seconds. After that the host revokes with code `unavailable`, so it fails closed: the client simply exchanges again.

**Control changes.** The host follows the registry by long-poll on `DIRECTORY_URL/export` (on a node, that is the node's mirror), with a persisted cursor. An op on DID V touches `control V` and evicts V from the control cache (`CONTROL_CACHE_TTL`). That eviction also stops a fresh `/authorize` from minting against control that is up to 30 seconds stale after a transfer.

### 4.4 The notice feed

`GET /notices?after=<seq>&wait=<s>` serves `ISSUER_DIDS`, needs the `read` scope, and shows each issuer only its own lines. It answers JSON lines, with the head in `X-Notice-Seq`:

```json
{"seq": 41, "kind": "revoked", "jti": "9c1f…", "exp": "2026-12-02T17:00:00Z", "at": "2026-12-02T15:12:03Z", "code": "not_covered", "cause": "at://did:dimo:avis…/network.dimo.org.custody/b-123:2026-12-02T09:00:00Z"}
```

`code` reuses the `/authorize` codes and adds `unavailable` (§4.3) and `moved` (§8). `cause` names the commit or registry op that set off the re-evaluation. The host keeps each line until its `exp` plus 5 minutes. An `after` below the oldest line still held answers 410, and the issuer must then treat every live registration on this host as revoked.

### 4.5 dauth (in its repository)

- Access tokens carry a random 128-bit `jti` and an `iat`, if they do not already.
- `/exchange` sends `register: {jti, exp}` with every `/authorize` call. If the host refuses the registration, the exchange fails, so no unregistered token is minted (no compatibility, decision 17).
- dauth follows `/notices` on every host where it holds a live registration: one long-poll loop per host, a persisted cursor, and the 410 rule.
- dauth serves the node's revocation list on its cluster-internal port as `GET /revoked?after=&wait=`. Each line is either `{seq, jti, exp}` or an operator entry `{seq, jkt, until}`. The operator entry is §11.2's emergency kill, the denylisting of affected `jkt` values. Each entry is kept until its `exp` or `until`. How dauth replicas share the list is dauth's choice.

### 4.6 dq (in its repository)

- dq follows dauth's `/revoked` by long-poll. It refuses a token whose `jti` or `cnf.jkt` is listed with 401 `token_revoked`, on HTTP and on the gRPC fetch port.
- When dq has not heard from the list within `REVOCATION_MAX_LAG` (60 seconds, decision 44), it refuses requests that need a live ability with 503 and lets historical reads go on. This is the same split as the lifetimes.

### 4.7 What this bounds

When the feeds are healthy, revocation lag is the commit, plus re-evaluation, plus two long-poll hops: seconds. For a missed notice it is the token's expiry, as today. These cases become tests (§11, step 4):

| Event | Token revoked | Code |
|---|---|---|
| Return: the booking SDK tombstones the renter's grants | the renter's live unlock token | `revoked` |
| Pickup: custody claims exclusivity over the car | the telematics partner's command token | `exclusive_hold` |
| Sale: `dimocli transfer` | the insurer's history token whose window was open-ended | `not_covered` (the window now ends at the transfer) |
| A member leaves: their role is tombstoned | every token the member minted through that role | `unauthorized` |
| Booking re-sync with nothing changed | none | |

## 5. Long-poll sync

These routes take `wait` (seconds, at most 25): `GET /export` (did-directory), `GET /orgs/:org/commits`, `GET /notices`, `GET /inbox` and `GET /orgs/:org/inbox` (org host), and `GET /revoked` (dauth). When nothing lies past `after`, the request is held until something does or `wait` runs out. The answer is then whatever exists, possibly nothing, with the head header. Appends signal waiting requests in-process. With Postgres and several replicas, a `LISTEN/NOTIFY` per feed does the signalling, and the handler re-checks every second as a floor.

**Mirror.** `MIRROR_WAIT` (default 4 seconds) must be shorter than `MIRROR_MAX_LAG`. Every answer confirms freshness, so a quiet mirror makes one request per `wait` instead of one per second, and a new op arrives at once. `MIRROR_POLL_INTERVAL` becomes the retry pace. An upstream that ignores `wait` answers at once, and the mirror then waits `MIRROR_POLL_INTERVAL` as it does today. Chained mirrors serve `wait` too, signalled from `Store.Replicate`.

**Org commits.** When the coverage index (§11.2, deferred) is built, it follows `GET /orgs/:org/commits?wait=` rather than a NATS stream. A backup or read replica of an org's repository follows the same route under `org:admin`.

## 6. Acceptance (decision 3)

The record lives in the grantor's repository:

```json
{
  "$type": "network.dimo.acceptance",
  "grantor": "did:dimo:avis…",
  "grantee": "did:dimo:renter…",
  "terms": "sha256:9f2c…",
  "signedAt": "2026-12-02T15:00:00Z",
  "key": "#signing",
  "acceptedBy": "did:dimo:renter…",
  "sig": "<base64url r||s>"
}
```

`sig` covers this text, in the form `dimocli custody-proof` already uses:

```
DIMO terms acceptance v1
Grantor: <grantor DID>
Grantee: <grantee DID>
Terms: <terms>
At: <signedAt, RFC 3339 UTC>
```

- **Who signs.** A person or service grantee signs with its `#signing` key, the same key and signature form as a `/signin` challenge, so any client that can sign in can accept. An org grantee's acceptance is signed by its host with the org's `#dimo_org` key, for a member holding `org:admin` (`POST /orgs/:grantee/accept {grantor, terms}`). `acceptedBy` records that member.
- **Who writes.** The grantee writes the acceptance with `POST /orgs/:grantor/network.dimo.acceptance` and the `write` scope, with `grantee` equal to the caller and `grantor` equal to the repository. It is the only collection a non-member may write. The host verifies `sig` against the named key as it stood at `signedAt` (from the registry), and requires `signedAt` to be within the directory's ±5 minute skew of the commit. It then commits the record under the grantor's key, like every other record.
- **Uniqueness.** There is one live acceptance per (grantor, grantee, terms). The grantee cannot tombstone it, because an accepted contract is not undone by deleting a record. Ending the agreement means the grantor tombstones the grants, and the grantor may tombstone the acceptance.
- **Parking.** A delegation commit with non-empty `terms` and no live acceptance for (repository, `to`, `terms`) parks with reason `awaiting_acceptance`, and an `acceptance-requested` notice (§7) goes to `to`. When the acceptance commits, every pending write whose only remaining reason was the acceptance commits, as an approval would make it. The grantee may read pending writes that name it with this reason. Any other pending write keeps the 404 rule.
- **Proofs.** A coverage proof whose chain holds a delegation with `terms` includes the acceptance and its commit, and `pkg/proof.Verify` checks the signature. The evaluator does not check acceptance; it is a commit-time check, like approvals (decision 27).
- **Bookings.** The renter accepts the rental contract's hash once, at booking. Every grant the booking compiles with that hash then commits unattended. `dimocli accept --grantor --terms` drives this in the demo.

## 7. Inbox (decision 1, §2's dissolve notice)

- **Where.** A DID document may name its inbox with a `dimo_inbox` service (type `DimoInbox`). If it does not, the inbox is the `dimo_org_host`. If there is none, it is `DEFAULT_INBOX_URL`, the DIMO-run host. `dimocli update --inbox` sets the service.
- **Write.** `POST /inbox/:did` takes a notice JWT signed by the sender org's `#dimo_org` key. Its header has `typ: dimo-notice+jwt`. Its claims are `iss` (the sender DID), `aud` (the recipient DID), `jti`, `iat`, `kind`, `subject` and an optional `via`. The signature is the authentication. The host verifies it against `iss`'s DID document, drops a repeated `jti`, and rate-limits per `iss`. In v1 every write is local to the one host.
- **Read.** `GET /inbox?after=&wait=` serves the caller (`read` scope). `GET /orgs/:org/inbox` serves members holding `org:admin`. Lines carry the JWT as received, so the recipient can verify it again. Notices are kept 30 days.
- **Kinds, v1:**

| Kind | Sent when | To | Subject |
|---|---|---|---|
| `acceptance-requested` | a write parks with `awaiting_acceptance` | that write's `to` | `{org, pending id, terms}` |
| `revoked` | a delegation is tombstoned by anyone but its `to` | its `to`, and the `to` of every live descendant (the `/descendants` walk), with `via` set to the tombstoned record | the record's at-uri |

`revoked` is decision 1's lender notification and §2's dissolve notice. It tells a holder of synced data that the basis for it is gone. What the holder must then delete is the grant's retention `duty`, which code does not enforce. A notice is a hint: the recipient reads the record or pending write itself, and nothing in a notice grants or proves anything. Reaching the end of a validity window sends nothing in v1 (§12, open item 5).

## 8. Host moves

| Moves (in the signed log) | Stays (host-private) |
|---|---|
| records, tombstones, committed approvals (`approvedBy`), acceptances, openings | pending writes, DPoP replay records, registrations and the notice feed, the inbox, register budgets, the commit key (sealed or KMS) |

Party attributes no longer belong to any host, so they do not move (decision 45, below).

1. The org names the new host as `#dimo_org_host` (`dimocli update --org-host`). From then on the old host refuses the org's writes with 409 `moved`, naming the new host. It keeps serving reads, the commit log, pending writes and proofs for 30 days. It also revokes every registration over the org with code `moved`, and dauth clients exchange again.
2. `dimocli move --did <org>` pulls the log from the old host (`GET /orgs/:org/commits`, `org:admin`) and posts it to the new host as `POST /orgs/:org {import: true, log}`, paged. The new host verifies the whole log against the key schedule (decision 42), mints a new key, stores the log as is, and returns the key. It answers 409 for an org it already holds.
3. The org publishes the new `#dimo_org` (`dimocli update --org-key`). The new host accepts writes once the DID names its key. Its first commit chains on the imported head.
4. Pending writes are not carried over. Their authors resubmit them from the old host's listing.

**Key schedule.** `repo.VerifyLog(did, log, keys)` takes `[]KeyPeriod{Key, From}`, built from the registry's `/log/audit` for the org DID. Each commit verifies against the key in force at its `committedAt`. `proof.DirectoryAnchors` builds the same schedule, which removes the limitation noted at `pkg/proof/anchors.go:28-30` for ordinary rotations too. `committedAt` is witnessed by the host, so a host that still holds a retired key could backdate a commit into that key's period. That is the same trust we place in hosts today. Checkpointing the log head in the registry (§20, "Deferred") would close it.

**What does not change.** At-URIs name the DID, not the host, so nothing that references a moved org's records changes. Finding a record's host through `#dimo_org_host` is the cross-host resolution in plan §7, which is still not designed.

### Party attributes (decision 45)

Today each host keeps a `parties` table, written by `ADMIN_DIDS` through `PUT /parties/:did` (plan decision E). A second host would hold a different table. Proofs carry the attributes as the host asserted them (`Proof.Parties`, `pkg/proof/proof.go:74`), with nothing behind them but the host's word.

- **Where.** One DIMO-controlled org DID per network, `PARTY_DID`, whose repository holds only `network.dimo.party` records keyed by the subject DID:

  ```json
  {"$type": "network.dimo.party", "did": "did:dimo:avis…", "kind": "org", "operator": true}
  ```

  A DID with no record gets today's defaults.
- **Who writes.** DIMO staff, as members of that org holding a role with a new ability, `party:write`. A write that sets `operator: true` needs a second approval, because operator status is what allows an irrevocable lien (decision 1). `PUT /parties/:did`, the `parties` table and `ADMIN_DIDS` are removed (no compatibility, decision 17). `GET /parties/:did` stays, answered from the host's copy.
- **Who reads.** Any signed-in caller may read the party repository's records and commit log; it is the one public repository. Every host follows its commit log by long-poll (`GET /orgs/<PARTY_DID>/commits?wait=`), verifies each commit, and keeps a copy that `Resolver.Party` reads. A party commit touches `party <did>` (§4.2), so a withdrawn operator status revokes the tokens that depended on it.
- **Proofs.** A proof carries each party record with its commit, and `pkg/proof.Verify` checks the commit against `PARTY_DID`'s `#dimo_org` key. Operator status in a proof becomes DIMO's signed word instead of the host's.
- **Privacy.** A public log lists every classified DID with its kind. The registry already lists every DID, and an org's document already shows `#dimo_org`, so the new public fact is mostly the operator flag, which is meant to be checkable.

## 9. dimo-node

§20 has each node run a registry mirror and an org host. dimo-node deploys neither yet; its `applications/` has din, dq, dauth, the storage node and the CAs. When it does, these settings apply:

| Service | Setting | Value |
|---|---|---|
| did-directory (mirror) | `MIRROR_WAIT` | `4s` |
| org host | `DIRECTORY_URL` | the node's mirror, now also followed for control ops (§4.3) |
| org host | `PARTY_DID` | the network's party org (§8); replaces `ADMIN_DIDS` |
| dauth | `REVOCATION_LISTEN` | cluster-internal address for `/revoked` |
| dq | `REVOCATION_FEED_URL`, `REVOCATION_MAX_LAG` | dauth's internal URL, `60s` |

A NetworkPolicy lets dq reach dauth's internal port. Ingress read timeouts on the long-poll routes must exceed 30 seconds; nginx's default of 60 seconds is enough.

## 10. Not taken

- **Spaces as storage**, for the org repository or for co-authored records. Its commits cannot be verified by a third party, and a did:dimo cannot be an authority. Revisit co-authored records if parties come to hold atproto identities.
- **`managedspace` as a hook for our evaluator.** It answers per account for a whole space.
- **Callback notify endpoints.** We use long-poll instead (decision 36).
- **LtHash set digests.** An order-independent digest of a record set is cheap to keep. Nothing needs one until the coverage index exists; worth noting for then.
- **RFC 9421 message signatures in place of DPoP.** There is no reason to switch.

## 11. Sequence

Each step ends with something runnable.

1. **Design spec corrections** (§2, §6.2). Done with this spec.
2. **Long-poll on `/export`, and `MIRROR_WAIT`.** Tests: a mirror applies a new op within 100 ms of its commit; freshness holds at one request per `wait`; an upstream that ignores `wait` behaves as today.
3. **Key schedule** in `pkg/repo` and `pkg/proof`. Test: a proof across a `#dimo_org` rotation verifies with the host down.
4. **Registrations, read-set keys, re-evaluation, `/notices` and the registry follow** on the org host. Tests: the table in §4.7, plus the resolver-coverage test (§4.2).
5. **dauth and dq**, in their repositories. Test: a renter queries dq, the return is synced, and the next query is refused with `token_revoked` before the token expires.
6. **Acceptance.** Tests: a grant with `terms` parks, the renter accepts, and the grant commits; the proof carries the acceptance and it verifies; a forged or stale signature is refused.
7. **Inbox, and the two notice kinds.** Tests: an owner revokes a consumer lien and the notice reaches the lender's inbox; `acceptance-requested` arrives.
8. **Party repository.** Tests: a second host reads the same operator flag as the first; withdrawing operator status revokes a lienholder's token; a proof's party records verify against `PARTY_DID`'s key; setting `operator: true` parks for a second approval.
9. **Host moves.** Test: the demo runs two hosts and the org moves; old proofs still verify; the old host refuses writes and revokes registrations.
10. **`scripts/demo.sh`** gains the revocation, acceptance, party and move steps. dimo-node gains the §9 settings when it deploys §20's services.

## 12. Open

1. ~~**Historical token lifetime.**~~ **Settled 2026-12-02 (decision 43):** keep 2 hours, and revisit with real feed-lag data once step 5 ships.
2. ~~**dq's staleness rule.**~~ **Settled 2026-12-02 (decision 44):** `REVOCATION_MAX_LAG` of 60 seconds, fail closed for live abilities and fail open for history.
3. ~~**Party attributes across hosts.**~~ **Settled 2026-12-02 (decision 45):** DIMO-signed records in one public party repository that every host follows (§8).
4. **Cross-host chains.** The host that answers `/authorize` would register with every host whose records the chain read. This depends on plan §7.
5. **Notices on validity end.** Should the host send `expired`? v1 sends nothing.
6. **Org acceptance ability.** Is `org:admin` right, or does it need a new `terms:accept`?
7. **Withdrawing an acceptance.** v1 does not allow it.

## Sources

- https://atproto.com/blog/the-spaces-public-beta-is-now-live
- https://atproto.com/specs/space
- https://atproto.com/guides/spaces, https://atproto.com/guides/spaces-data, https://atproto.com/guides/space-sync, https://atproto.com/guides/permission-requests
- https://atproto.com/blog/space-sync
- https://github.com/bluesky-social/proposals/tree/main/0016-permissioned-data
- https://www.atmospheregroups.org/spec/
