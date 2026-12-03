# Node targets and multi-tailnet rules

Status: proposal. Part of it (allow-list only, as `-refuse-unmatched`) is built on this branch.

## Goals

1. Point a name at a tailnet node or a tag, resolved from the netmap, instead of writing fixed `100.x` addresses into `static`.
2. Serve several tailnets from one rule set, with per-tailnet changes.
3. On a tailnet you do not trust, answer only listed names and never forward anything else.

## What exists today

At `2f6638a` (the base of this branch):

- `static` answers fixed A and AAAA records. This is the only way to pin a name to a node today, and the address is copied by hand.
- `ipnames`, `zone`, `translateid`, and `rewrite` all work on upstream answers or encoded names. None of them read peers from the netmap.
- whois identifies the caller to pick its grants. No code turns a node name or tag into addresses for an answer.
- A name that matches no rule is always forwarded to the default upstreams (`processQuery` in `internal/dns/server.go`). There was no way to turn that off.
- There is no multi-tailnet support. One process runs one tsnet node.

On draft PR #103 (head `dd9dcaa`, not merged):

- A `service` field on a domain rule, for example `{"service": "svc:app"}`, answers A and AAAA with the service VIPs. `addrs` is a fallback list and `ttl` defaults to 30.
- `internal/vip` holds a `Table` (a `Source` with `Lookup` and `Generation`). `vip.Watch` opens an IPN bus watch with `NotifyInitialStatus`, seeds from `InitialStatus.Self`, and updates on every `SelfChange`. Peers are not tracked.
- The answer cache key carries the table generation when the rules hold a service rule, and a service answer is kept no longer than its `ttl`.
- `internal/grants/service.go` validates the rule: exact key only, no wildcard or CIDR key, and no mixing with `rewrite`, `static`, `ipnames`, `zone`, `dns`, `translateid`, `allowips`, or `denyips`.
- The README there says the expected setup is one instance per tailnet, and that a multi-tailnet mode would mean a shared blast radius and one process holding credentials for every tailnet.

Added on this branch:

- `-refuse-unmatched` (`TSDNSPROXY_REFUSE_UNMATCHED`). See "Allow-list only" below.

## Part A: node and tag targets

### Rule shape

Recommended: one `target` field that takes the forms Tailscale already uses. This would replace `service` from PR #103 before it merges. That field is not released, so nobody depends on it yet.

```json
{
  "nas.example.com":  { "target": "nas" },
  "nas2.example.com": { "target": "nas2.example.ts.net" },
  "web.example.com":  { "target": "tag:web", "ttl": 10 },
  "app.example.com":  { "target": "svc:app", "addrs": ["100.64.0.10"] }
}
```

- `svc:<name>`: a Tailscale Service. Same as `service` in PR #103.
- `tag:<name>`: every peer in the netmap with that tag.
- anything else: one node, by MagicDNS short name (`nas`) or full name (`nas.example.ts.net`). Hostinfo hostnames are not used because they are not unique.

If PR #103 merges first with `service`, add `node` and `tag` as sibling fields with the same rules instead. The behavior below is the same either way.

Optional fields, shared with `service`:

- `addrs`: literal addresses used when the target has none. Optional.
- `ttl`: answer TTL in seconds. Default 30 for a node or service, 10 for a tag, because tag membership follows peers going online and offline.
- `online`: tag only. `true` (default) answers only peers the netmap reports online. A peer with unknown online state counts as online. `false` answers every peer with the tag.

### Answers

- A gets the IPv4 tailnet addresses, AAAA the IPv6 ones. A family with no address is NODATA, as with `service`.
- A tag answer is sorted by address and capped at 16 records so a UDP answer stays small.
- The proxy's own node can be a target. It is read from `Self`, not the peer list.
- No address and no `addrs`: forward to the default upstreams, as `service` does today. Under `-refuse-unmatched` this still forwards a listed name. See open questions.

### Visibility

Answers use the proxy's netmap, not the caller's. The proxy sees a peer only when the policy connects them. A grant author can point a name at any node the proxy sees, so a caller can learn the tailnet address of a node it cannot reach. The grant author is a tailnet admin, so this is accepted, but the README should say it. A rules file applies to every client, so the same applies to everyone there.

### Plumbing

Extend `internal/vip` (or rename it `internal/netmapview`) to also keep a peer index:

- Watch with `NotifyInitialStatus | NotifyPeerPatches`. In the pinned tailscale version, `Notify.NetMap` no longer exists. Peers come from `InitialStatus.Peer` (filled only when a peer bit is set), then `PeersChanged` (upsert by node ID), `PeersRemoved`, and `PeerChangedPatch`.
- `NotifyPeerPatches` keeps endpoint, DERP, and last-seen churn as small patches, which the index ignores. Only the `Online` patch matters.
- The index holds short name, full name, tags, addresses, and online state per node, plus `name -> addrs` and `tag -> addrs` maps derived from it.
- `Generation` is bumped only when a derived map changes, not on every patch. Otherwise an online flap anywhere would flush every cached answer.
- `Source` grows `Node(name)` and `Tag(tag, onlineOnly)` next to `Lookup`.

`handleService` becomes `handleTarget`, picking the lookup by prefix. `resolveService`, `serviceCacheLimit`, and the UI `ServiceVIP` view become their target versions with the same `netmap`, `addrs`, `upstream` sources.

### Grants, rules file, cache

- Works in ACL grants and in `-rules-file`, like `service`.
- Validation copies `validateService`: exact key, no wildcard or CIDR key, same conflict list. `tag:` values pass `tailcfg.CheckTag`. A node value must be a DNS label or a name under the tailnet domain.
- Cache: the key carries the index generation when the effective rules hold any target rule, and the stored lifetime is capped at the rule `ttl` even above `-cache-min-ttl`. Both mechanisms already exist on PR #103.

## Part B: multi-tailnet

### Default stays one instance per tailnet

The stance from PR #103 holds. Each tailnet gets its own process, state, and credentials. A crash, a bad reload, or a leaked state store affects one tailnet. `svc:app`, `nas`, and `tag:web` resolve from each instance's own netmap, so one rule gives the right local answer everywhere.

What is missing is a way to share one rule set and still differ per tailnet. That can be done without putting several tailnets in one process.

### One rule set with per-tailnet sections

Add an optional `@tailnet` key to the rules file, and a `-tailnet <label>` flag (`TSDNSPROXY_TAILNET`) that picks a section. Keys starting with `@` are rejected as invalid zones today, so this is additive. A wrapper such as `{"rules": {...}}` would be ambiguous, because `rules` is a valid one-label zone key.

```json
{
  "app.example.com": { "target": "svc:app" },
  "nas.example.com": { "target": "nas" },
  "example.internal": { "dns": ["tailnet://10.0.0.53"], "translateid": 1, "allowips": ["10.0.0.0/8"] },

  "@tailnet": {
    "lab": {
      "rules": {
        "nas.example.com": { "target": "lab-nas" },
        "example.internal": null
      }
    },
    "guest": {
      "unmatched": "refuse",
      "inherit": ["app.example.com"],
      "rules": {
        "printer.example.com": { "static": { "a": ["192.0.2.30"], "ttl": 300 } }
      }
    }
  }
}
```

- Shared keys apply to every instance. A section's `rules` override them key by key. `null` removes a shared key.
- `inherit`, when set, keeps only the listed shared keys. A section with `"unmatched": "refuse"` inherits nothing unless `inherit` is set. A shared rule added later is never exposed to an untrusted tailnet by accident.
- `unmatched` is `forward` (default) or `refuse`. `refuse` is the same as `-refuse-unmatched`. Either one turns it on.
- No `-tailnet` flag: the `@tailnet` key is ignored and the shared keys apply. Existing files keep working.
- A `-tailnet` label with no section is a startup error, so a typo does not silently give a guest instance the full rule set.
- `@tailnet` is valid only in a rules file. An ACL grant with it is rejected.

The effective rules are computed once per load. Grants, `-rules-only`, the answer cache, and the UI all see a plain rule map as they do today, so nothing below the loader changes. The cache key already hashes the effective rules.

### One process for several tailnets (not recommended now)

This would run one tsnet node per tailnet, and the query's tailnet would be the node whose listener it arrived on. The same `@tailnet` sections would be bound per node. Costs:

- Shared blast radius. One panic, OOM, or bad reload takes down DNS on every tailnet.
- One process and one host hold credentials and node keys for every tailnet. A compromise of that process reaches all of them.
- Tailnet addresses overlap. `100.64.0.5` can be a different node on each tailnet. Every map keyed by address must be keyed by tailnet and address: whois cache, grant cache, peer book, rate limiter, query history, answer cache entries that include the source.
- Grants and `-cap-name` are per tailnet policy, so the parser, server grants, and refresh loop become per node.
- Health, readiness, metrics, and the UI need a tailnet label everywhere.

This touches most of `internal/dns/server.go`. Build it only if running one instance per tailnet becomes a real burden. The sections above work unchanged if it is built later.

### Allow-list only

Built on this branch as `-refuse-unmatched`:

- A name that matches no rule gets REFUSED. Nothing is sent upstream. The answer is not authoritative and has no records. All paths (UDP, TCP, the PeerAPI `/dns-query` path, and Lookup with resolve) go through the same check.
- Matched rules work as before, including rules that use the default upstreams (`dns` empty with `translateid`, an empty `zone.fallback`, a target with no address).
- With ACL grants, a caller with no grant matches nothing and is refused.
- ACL grants are rules. On a tailnet whose policy you do not control, its admins can grant any name and any upstream. Pair the flag with `-rules-only` there.
- Query logs show action `refuse`. The Rules tab says unmatched names are refused. `/api/config` has `refuse_unmatched`.

REFUSED, not NXDOMAIN:

- REFUSED means "not served here for policy reasons" (RFC 1035). That is what this is.
- NXDOMAIN claims the name does not exist. The name may exist on another resolver, and a client that caches the negative answer breaks until it expires.
- REFUSED lets a client resolver try its next server. Logs and metrics keep "refused by policy" apart from an upstream NXDOMAIN.
- Cost: some stub resolvers retry or fail over on REFUSED, so a refused name can cost a few extra queries. NXDOMAIN would end the lookup sooner.

A follow-up could add Extended DNS Error 18 (Prohibited, RFC 8914) when the query has EDNS.

## Phased plan

1. This branch. `-refuse-unmatched` with tests, README, CHANGELOG. No breaking change.
2. Land PR #103. Decide `target` vs `service` before it merges. Renaming to `target` breaks nothing released.
3. Node and tag targets. Peer index in `internal/vip`, `handleTarget`, validation, cache generation, UI. Tests with a fake IPN bus feeding `InitialStatus`, `PeersChanged`, `PeersRemoved`, and `Online` patches, like `internal/vip/vip_test.go` on PR #103.
4. `@tailnet` sections and `-tailnet`, with `unmatched` and `inherit`. Still one instance per tailnet. Add a fuzz case for the new document shape to `FuzzParseRules`.
5. Only on demand: one process with several tsnet nodes.

## Breaking changes

- Step 1: none. The flag defaults to off.
- Step 2: `service` becomes `target`. Only the unmerged PR changes.
- Step 4: keys starting with `@` become reserved. They are rejected today, so no valid file changes meaning.

## Open questions

- Under `refuse`, should a target with no address answer NODATA instead of forwarding the listed name upstream?
- Should the tag answer cap of 16 be configurable?
- Should `-refuse-unmatched` without `-rules-only` log a warning at startup?
