# tsdnsproxy

[![CI/CD](https://github.com/rajsinghtech/tsdnsproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/rajsinghtech/tsdnsproxy/actions/workflows/ci.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/rajsinghtech/tsdnsproxy)](https://github.com/rajsinghtech/tsdnsproxy/blob/main/go.mod)
[![License: MIT](https://img.shields.io/github/license/rajsinghtech/tsdnsproxy)](LICENSE)

tsdnsproxy is a DNS server that runs as its own node on your tailnet. Each client gets answers based on the ACL grants it holds (or a rules file), so you can send a private zone to a resolver behind a subnet router, rewrite names, or hand out 4via6 addresses for overlapping sites.

It is a community project, not an official Tailscale product.

## Quick start

You need a tagged auth key (this guide uses `tag:tsdnsproxy`) and a resolver the proxy can reach. Here the private zone is `home.example.com` and its resolver is `10.0.0.53`, behind a subnet router that advertises `10.0.0.53/32`.

1. Add a grant to your tailnet policy. Clients may send DNS to the proxy, and the `app` block tells the proxy where `home.example.com` goes:

```jsonc
"grants": [
  {
    "src": ["autogroup:member"],
    "dst": ["tag:tsdnsproxy"],
    "ip": ["udp:53", "tcp:53"],
    "app": {
      "rajsingh.info/cap/tsdnsproxy": [
        { "home.example.com": { "dns": ["tailnet://10.0.0.53"] } }
      ]
    }
  },
  {
    "src": ["tag:tsdnsproxy"],
    "dst": ["10.0.0.53/32"],
    "ip": ["udp:53", "tcp:53"]
  }
]
```

2. Run it:

```bash
docker run -d --name tsdnsproxy \
  -e TS_AUTHKEY=tskey-auth-REPLACE-ME \
  -e TSDNSPROXY_ADVERTISE_TAGS=tag:tsdnsproxy \
  -v tsdnsproxy-state:/tmp \
  ghcr.io/rajsinghtech/tsdnsproxy:latest
```

The image keeps node state in `/tmp/tsdnsproxy`, so the volume keeps the same node across restarts.

3. In the admin console DNS page, add a custom nameserver pointing at the proxy's tailnet IP, restricted to `home.example.com`.

4. Test from any client:

```bash
dig @100.64.0.53 nas.home.example.com
```

That's it. The proxy listens on its own tailnet addresses, so you don't need to publish port 53 on the host. For a longer walkthrough with 4via6 and subnet routes, see [docs/getting-started.md](docs/getting-started.md).

## Common setups

### 4via6: give overlapping sites their own addresses

If two sites both use `10.0.0.0/8`, Tailscale can reach each one through a 4via6 IPv6 route that has the site id baked in. tsdnsproxy asks the site's resolver for the A record and answers with the matching 4via6 AAAA address.

```json
{
  "site1.example.com": {
    "dns": ["tailnet://10.0.0.53"],
    "translateid": 1,
    "allowips": ["10.0.0.0/8"]
  }
}
```

`nas.site1.example.com` at `10.1.2.3` comes back as `fd7a:115c:a1e0:b1a:0:1:a01:203`. The A query comes back empty, so the client uses the IPv6 route. Advertise the route on the site's subnet router with `tailscale debug via 1 10.0.0.0/8`, and keep `allowips` matching what that router advertises.

The address math, route lengths, and what IPv4-only clients see are in [docs/4via6.md](docs/4via6.md).

### Rewrite a domain

Clients ask for `nas.lab.example.com`, but the upstream only knows `nas.lab.internal`:

```json
{
  "lab.example.com": {
    "dns": ["tailnet://10.0.0.53"],
    "rewrite": "lab.internal"
  }
}
```

The proxy asks the upstream for `nas.lab.internal` and puts the original name back in the answer, so the client never sees the rewrite.

## Grants

Rules live in your tailnet policy under one capability. The default name is `rajsingh.info/cap/tsdnsproxy`. Use `-cap-name` if you want your own, like `example.com/cap/dns`. The name has to match exactly.

The grant's `dst` must be the proxy node. The proxy looks up who is asking and reads the rules that client holds toward it. Different clients can get different rules:

```jsonc
"grants": [
  // Everyone gets the home zone.
  {
    "src": ["autogroup:member"],
    "dst": ["tag:tsdnsproxy"],
    "ip": ["udp:53", "tcp:53"],
    "app": {
      "rajsingh.info/cap/tsdnsproxy": [
        { "home.example.com": { "dns": ["tailnet://10.0.0.53"] } }
      ]
    }
  },
  // Only alice gets the lab, translated for site 1.
  {
    "src": ["alice@example.com"],
    "dst": ["tag:tsdnsproxy"],
    "ip": ["udp:53", "tcp:53"],
    "app": {
      "rajsingh.info/cap/tsdnsproxy": [
        {
          "lab.example.com": {
            "dns": ["tailnet://10.0.0.53"],
            "translateid": 1,
            "allowips": ["10.0.0.0/8"]
          }
        }
      ]
    }
  }
]
```

A client with no matching rule is forwarded to the default upstreams (the host's resolvers, or `-override-dns`). For private-only or allow-list setups, set `-unmatched=refuse` so it gets REFUSED.

If a grant update has a bad rule, the proxy logs it and keeps serving the last good version of that rule. The rest of the update still applies, including rules you removed. If the whole grant value is broken, the client keeps all of its last good rules. A typo in a policy change won't take DNS down. The last good copy is kept in memory, so after a restart a bad rule is just dropped.

[example-acl.json](example-acl.json) is a full policy file that uses the default capability name.

### Rules file instead of grants

`-rules-file /etc/tsdnsproxy/rules.json` loads the same rules from a JSON or HuJSON file. They apply to every client. A grant for the same key wins over the file, unless you set `-grants=false`, which ignores grants entirely.

The file reloads on change or `SIGHUP`. A bad edit keeps the previous rules.

## Flags

Every flag has an environment variable (`-cap-name` is `TSDNSPROXY_CAP_NAME`). The common ones:

| Flag | What it's for |
| --- | --- |
| `-auth-key` | Tailscale auth key (`TS_AUTHKEY`). Or use workload identity with `-client-id`. |
| `-hostname` | Node name on the tailnet. Default `tsdnsproxy`. |
| `-advertise-tags` | Tags for the node, like `tag:tsdnsproxy`. |
| `-listen-addrs` | Where to answer. Default `tailscale` (the node's tailnet IPs). Add `svc:dns` to host a Tailscale Service. |
| `-cap-name` | Grant capability to read. Default `rajsingh.info/cap/tsdnsproxy`. |
| `-rules-file` | Rules for every client, from a file. |
| `-grants` | `false` ignores grants and uses only the rules file. |
| `-unmatched` | `forward` (default) or `refuse` names that match no rule. Use `refuse` for private-only or allow-list setups. |
| `-override-dns` | Default upstreams. Empty uses the nameservers in `/etc/resolv.conf`, dialed as `direct://`, and startup fails if there are none. |
| `-ui-addr` | Status page on the tailnet. Default `:80`. |
| `-ui-viewers`, `-ui-auditors` | Who can open the status page, and who can see other people's queries. |
| `-log-level` | `debug` shows why each query got its answer. |

`tsdnsproxy -help` lists the common flags. `-help-all` lists everything. The full table with env vars and defaults is in [All flags](#all-flags).

## Troubleshooting

Start here:

1. Ask the proxy directly: `dig @100.64.0.53 nas.home.example.com`. If that works and the normal lookup doesn't, it's split DNS, not the proxy.
2. Check the startup log for `"cap_name"` and compare it to the key in your policy. A mismatch is the most common problem.
3. Open the status page at `http://tsdnsproxy/` and use "Test a name" to see which rule you hit.
4. Run with `-log-level debug`. Each query logs who asked, what capabilities they hold, and how many rules matched.

Symptoms and fixes:

- Name falls through to public DNS: the client has no matching grant, or the cap name is wrong.
- SERVFAIL: the proxy can't reach the upstream. Make sure a subnet router advertises a route to the resolver and the proxy has a grant to it.
- A query is empty but AAAA works: expected for a 4via6 name.
- `dig` works but the host is unreachable: DNS is fine, it's the route. Check the client accepts routes and has a grant to the 4via6 range.
- A policy change takes a minute: grants are cached for 1 minute per client.

More in [docs/troubleshooting.md](docs/troubleshooting.md).

## Reference

Everything below is detail. You don't need it to get started.

### How a query is handled

```mermaid
flowchart TD
    C["Tailnet client"] -->|"UDP or TCP port 53"| L["Listeners on the node's tailnet addresses"]
    C -->|"TCP only"| S["Tailscale Service listener (svc:)"]
    C -->|"MagicDNS DNS-over-HTTPS"| P["PeerAPI /dns-query"]
    L --> H["handleQuery: parse, one question, rate limit, worker pool"]
    S --> H
    P --> H
    H --> W["Whois: identify the client"]
    W --> R["Rules for that client: grants under the cap name, plus the rules file"]
    R --> K["Answer cache, shared by clients with the same rules"]
    K -->|hit or stale| A
    K -->|miss| M["Longest matching domain"]
    M -->|"no rule"| D["Default upstreams, or REFUSED with -unmatched=refuse"]
    M -->|"static or ipnames"| X["Answer from config"]
    M -->|"service"| V["Tailscale Service VIPs"]
    M -->|"forward, rewrite, zone, or 4via6"| U["Upstreams: bare address via tsnet, tailnet://, or direct://"]
    D --> A["Response: on UDP, set TC if it does not fit"]
    X --> A
    V --> A
    U --> A
    A --> C
    H -.-> MET["Metrics, query log, status page"]
```

1. Find out who's asking. On the tailnet, whois gives the node, user, and capabilities. MagicDNS sometimes sends DNS-over-HTTPS to the node's PeerAPI instead of port 53. Both are handled the same.
2. Load that client's rules: grants under `-cap-name`, plus the rules file.
3. Pick the longest matching domain.
4. Forward, rewrite, translate, or answer from config.
5. Cache the answer. Clients with the same rules share cache entries. Clients with identical grants also share one parsed copy of them, up to about 32 MiB in total.
6. On UDP, if the answer doesn't fit, set `TC` so the client retries over TCP.

### PeerAPI access check

Tailscale lets PeerAPI traffic past the packet filter, so a peer that can see the proxy node could ask `/dns-query` without a grant to port 53. `-peerapi-acl` checks whether the node's packet filter lets that peer reach UDP or TCP port 53 on the node's own address. Access to a custom tailnet port in `-listen-addrs`, or to a hosted Tailscale Service's address and port, counts too. The access may come from any ACL or grant. A peer that holds a grant under `-cap-name` also passes, even when that grant lists no ports, unless `-grants=false`.

- `enforce` (default): answer REFUSED and send nothing upstream. Denials are logged as `peerapi acl denied` at most once a minute per peer, with `suppressed` counting the lines held back.
- `log`: answer anyway and log the denial.
- `off`: skip the check.

If legitimate clients are refused, give them a grant to port 53, or set `log` while you look at `tsdnsproxy_peerapi_acl_checks_total{result="denied"}`.

### Rule fields

- `dns`: upstreams, tried in order. `10.0.0.53`, `10.0.0.53:53`, `tailnet://10.0.0.53`, or `direct://10.0.0.53`. Port defaults to 53.
- `rewrite`: replace the matched suffix before asking upstream.
- `translateid`:
  - left out, or negative: forward and return the upstream answer
  - `0`: answer A and AAAA from the upstream without translating
  - `1` to `65535`: translate IPv4 answers to 4via6 for that site id
- `allowips`, `denyips`: which IPv4 answers get translated. `denyips` wins. With `allowips` empty, everything is translated except loopback, link-local, multicast, `0.0.0.0/8`, `255.255.255.255`, and `100.64.0.0/10`, which means public addresses too. Set `allowips`.
- `timeout`: per-attempt upstream timeout for this rule, `50ms` to `10s`.
- `retries`: extra passes over `dns` after all upstreams failed, `0` to `5`.
- `reason`: why an `nxdomain` rule blocks, sent as the extended DNS error text. See [Blocking names](#blocking-names).
- `priority`: decides between rules that match a name equally well, such as two grants with the same key. Higher wins, default `0`.
- `exact`: `true` limits the rule to its own name. Subdomains fall through to a less specific rule or to `-unmatched`. Against another rule on the same key it ranks like a rule without `exact`, so `priority` decides. Not for `static`, `service`, `ipnames`, or CIDR keys.
- `strictfilter`: `true` drops addresses that `allowips` and `denyips` reject, instead of passing them through. Needs `allowips` or `denyips`. A 4via6 rule then answers only translated addresses inside its own `allowips`, even when a CIDR key covers others. Other rules lose rejected A and AAAA records in every section, and all HTTPS and SVCB records. An emptied answer is NOERROR with no records. Not for `zone`, `static`, `service`, `ipnames`, `nxdomain`, or CIDR keys.
- `forwardtypes`: extra query types a `translateid` rule asks its upstream for, any of `SRV`, `TXT`, `MX`. Only records of that type come back, under the asked name, and address records are stripped. HTTPS, SVCB and every other type stay empty. Not for `zone` rules.
- `static`, `zone`, `ipnames`, `nxdomain`, `service`: see below.

A domain key matches itself and everything under it. The longest match wins. `static` and `service` keys are the exceptions, see below.

Two grants can give the same key, for example a block for every client and an allow for one group. The control plane does not promise the order it delivers grants in, so without `priority` the winner of such a tie can change. Give the rule that should win a higher `priority`. It only settles ties: a longer key still beats it. On the same key, a `static` or `service` rule beats any other kind, and a static wildcard beats a plain rule for its parent, whatever their priorities. A rules file has one rule per key, so `priority` changes nothing there, and an ACL grant still replaces a rules-file rule with the same key. Duplicate `ipnames` zones are merged or dropped as before, whatever their priority.

A CIDR key like `"10.1.0.0/16": { "translateid": 2 }` picks a different site for answers inside that range. It only applies when the domain rule already translates. See [CIDR keys](docs/4via6.md#cidr-keys).

In a grant, a bad rule is logged and the other keys still apply. The client keeps the last good version of the bad rule if it had one. An unknown field is logged and ignored. In a rules file, any bad rule or unknown field rejects the whole file, and the previous file stays in use.

By default only the rules that failed are kept, so rules removed in the same update go away. When a whole grant value can't be read, every missing rule is kept. `-last-good-per-rule=false` keeps every missing rule after any failure.

### Validating rules

`tsdnsproxy validate` checks rules without starting the proxy or needing credentials:

```bash
tsdnsproxy validate -cap-name example.com/cap/dns policy.hujson
cat rules.json | tsdnsproxy validate -json -
```

It reads a whole tailnet policy, an array of grants, an array of grant values, or one rules map, in JSON or HuJSON. It reports every rule the proxy would drop, and also unknown, miscased, duplicate and null fields. Exit status is 0 when valid, 1 for invalid rules, and 2 for bad usage or an unreadable file. `-json` prints `valid`, `rules`, and `errors` with `file`, `path`, `rule` and `error`. When a policy has no rules under the chosen capability but seems to have some under another, that is reported, so a missing `-cap-name` doesn't pass silently. Run the same version you deploy.

### Static records

Answer a name from config, no upstream:

```json
{
  "app.home.example.com": {
    "static": { "a": ["192.0.2.10"], "aaaa": ["2001:db8::10"], "ttl": 60 }
  },
  "*.apps.home.example.com": {
    "static": { "a": ["192.0.2.20"], "ttl": 30 }
  }
}
```

- A plain key matches only that name. A wildcard matches exactly one extra label, and not the apex unless you add `"apex": true`.
- `ttl` defaults to 300, `1` to `86400`.
- Other query types get an empty answer.
- `allowsrc` on the static object limits which client IPs get an answer. Others get REFUSED.
- `static` can't be combined with `dns`, `rewrite`, `translateid`, or `ipnames`.

### Zone forwarding

For a zone with both public and private names, like `example.com` where only some hosts live on the LAN:

```json
{
  "example.com": {
    "dns": ["tailnet://10.0.0.53"],
    "translateid": 2,
    "allowips": ["10.0.0.0/8"],
    "zone": { "fallback": ["direct://192.0.2.53"], "timeout": "1s" }
  }
}
```

- Private answers (inside `allowips`, default RFC 1918) get translated.
- Public answers pass through unchanged.
- An empty, failed, or slow answer goes to `fallback` (default upstreams when empty).
- `translateid` is required, `1` to `65535`. `zone.timeout` is `50ms` to `5s`, default `1s`.

Put the rule in a grant to control who sees the private answers. Everyone else gets the public answer.

### Service targets

Point a name at a Tailscale Service. A and AAAA are answered with the service's VIP addresses from this node's netmap, so the record follows the VIP when it changes:

```json
{
  "app.example.com": {
    "service": "svc:app",
    "addrs": ["192.0.2.10", "2001:db8::10"],
    "ttl": 30
  }
}
```

- `service` looks like `svc:<name>`. The VIPs come from services this node can see and services it hosts.
- `addrs` are optional fallback addresses for when the service isn't in the netmap. With neither, the query goes to the default upstreams.
- `ttl` defaults to 30, `1` to `86400`. A cached answer is kept no longer than `ttl`, and is dropped when a netmap update changes any service VIP.
- A family the service doesn't have, and any other query type, gets an empty answer.
- The key matches only that name. No wildcard or CIDR key.
- `service` can't be combined with `dns`, `rewrite`, `translateid`, `allowips`, `denyips`, `static`, `zone`, or `ipnames`.

VIPs differ per tailnet. Run one tsdnsproxy per tailnet and each resolves `svc:app` from its own netmap.

### Encoded names

Answer names like `10-1-2-3.site.example.com` straight from the name, no upstream:

```json
{
  "site.example.com": {
    "ipnames": { "siteid": 1, "a": "never", "allowips": ["10.0.0.0/8"] }
  }
}
```

- `siteid`: `0` to `65535`. AAAA is always the 4via6 address.
- `a`: `never` (default), `always`, or `direct`. `direct` returns an A record only to clients in `directsrc`.
- `ttl` defaults to 300, `negttl` to 60.
- An address outside `allowips`, or a malformed name, is NXDOMAIN.
- Can't be combined with `rewrite` or `translateid`.

Publish one split DNS route per zone. Don't use these zones as search domains.

### Blocking names

Answer NXDOMAIN for a name and everything under it, no upstream:

```json
{
  "tracker.example.com": { "nxdomain": true },
  "ads.example.com": { "nxdomain": true, "reason": "Ads are blocked, see https://wiki.example.com/dns" },
  "status.tracker.example.com": { "dns": ["192.0.2.53"] }
}
```

- The key itself and every name under it get NXDOMAIN for every query type, with an SOA owned by the key so resolvers cache the miss for 60 seconds.
- A longer key still wins, so `status.tracker.example.com` above is forwarded as usual. A caching resolver between clients and the proxy may follow RFC 8020 and treat every name under a blocked key as missing.
- `nxdomain` can't be combined with any other field but `priority`, `reason`, and `exact`, or used on a CIDR or wildcard key.
- `reason` is optional text, such as a policy summary or a help URL: up to 200 bytes of printable UTF-8, no leading or trailing space. Only `nxdomain` rules may set it.
- A query with an EDNS OPT record (`dig +edns`, and most resolvers) gets an OPT back with an RFC 8914 Extended DNS Error: code 15 (Blocked), with `reason` or `Blocked by DNS policy` as the text. A query without OPT gets no OPT. The answer is never an address, so nothing is redirected or intercepted.
- The status page lists the blocked keys from the rules file and the proxy node's own grants, with their reasons, under Blocked domains.
- An ACL grant with the same key replaces a rules-file `nxdomain` rule for the clients it covers, like any other rule. Run with `-grants=false` if the block must hold for everyone.

### Unmatched names

By default a name with no rule goes to the default upstreams. `-unmatched=refuse` answers REFUSED instead and sends nothing upstream. A client with no grant, and no rules file entry for the name, gets REFUSED.

Use `-unmatched=refuse` for private-only or allow-list setups, where clients should resolve only the names you list. Keep `forward` when grants cover only some users of a public domain, or when you override single names inside one with `static` or `service`, because every other name there would be refused. If others can edit the tailnet policy and you want only your own rules to apply, also set `-grants=false` and use a rules file.

`-log-unmatched 1h` logs the top 100 unmatched names every hour as `unmatched name` lines, with counts since startup and no callers. Use it to see what relies on forwarding without granting auditor access.

Even with `-unmatched=refuse`, some matched rules fall back to the default upstreams. `-refuse-default-upstream` (off by default) stops that. It has no effect with `-unmatched=forward`.

- A `zone` rule without `fallback` returns its upstream's own NXDOMAIN or empty answer, or SERVFAIL when the upstream fails, so a stale answer can be served.
- A `rewrite` or `translateid` rule without `dns` gets REFUSED.
- A `service` rule with no VIP and no `addrs` gets SERVFAIL.

### Upstreams and dialing

- Bare address or `tailnet://`: dialed through the tsnet node. Tailnet nodes and addresses inside an advertised subnet route (including 4via6) go over the tailnet. Anything else goes out over the host network. `tailnet://` only makes the intent explicit.
- `direct://`: always the host network. Use this when the proxy runs inside the site, or for a host resolver that an advertised route could cover.

The proxy always accepts subnet routes. It turns them on before it joins the tailnet, so the first query to a resolver behind a subnet router works whether the upstream comes from `-override-dns`, the rules file, or an ACL grant. The nameservers read from `/etc/resolv.conf` are dialed as `direct://`, so a subnet route never captures the host's own resolvers.

UDP first, then TCP if UDP fails or the answer is truncated. Each attempt is bounded by `-upstream-timeout` (default `2s`), and when every upstream fails the list is tried again `-upstream-retries` times (default `1`). A rule's own `timeout` and `retries` override them for that rule. The query deadline is the timeout times the number of passes times the number of upstreams, kept between 1 and 30 seconds and then capped by `-upstream-budget` (default `8s`). With the defaults and one upstream that's 4 seconds. A failed upstream backs off from 1 second up to 5 minutes, but it's still tried last, so a single upstream keeps getting asked.

### Answer cache

On by default, `-cache-size` entries (`0` turns it off). TTLs are clamped between `-cache-min-ttl` (`5s`) and `-cache-max-ttl` (`1h`). NXDOMAIN uses the SOA minimum. SERVFAIL is kept 5 seconds.

When an answer expires and upstream is down, the old answer is served for up to `-serve-stale` (`1h`) with a 30 second TTL. If a refresh doesn't come back in 1.8s, the client gets the stale answer and the refresh keeps going in the background. Answers that are close to expiring are refreshed in the background.

### Query handling

These protections are on by default. Set a boolean one to `false`, or `-upstream-budget=0`, to turn it off. The startup log line `query handling` shows their values.

- `-failover-on-rcode`: when an upstream answers SERVFAIL or REFUSED, try the next one. The reply counts in `tsdnsproxy_upstream_errors_total` for that upstream. It doesn't put the upstream in backoff or clear an existing backoff, because one broken name is enough to cause it. If no upstream does better, the client gets the first error reply. An upstream that sent an error reply isn't asked again in the same query.
- `-upstream-budget`: cap the total time one query spends on upstreams, across every upstream and retry. Default `8s`, which stays under the 10 seconds Tailscale's resolver waits. `50ms` to `30s`, `0` is off. It also caps rules with their own `timeout` and `retries`, but a rule whose `timeout` is longer than the cap still gets one full attempt. An attempt cut short by the cap doesn't put its upstream in backoff.
- `-translate-soa`: when a `translateid` rule gets A records from upstream and translation leaves the answer empty, add a synthetic SOA for the rule's domain with the shortest TTL among the upstream A and CNAME records. The empty answer can then be cached and served stale.
- `-validate-replies`: send a random ID with each upstream attempt and accept a reply only when its question matches the one asked. A UDP reply that doesn't match is ignored until a matching one arrives or the attempt times out. An error or truncated reply may leave out the question if it has no answers. `translateid` rules, and A and AAAA queries under `zone` rules, use only the records reached through the CNAME chain from the name asked. A CNAME loop, or a chain longer than 16, fails that upstream answer.
- `-require-whois`: when the whois lookup for a client at a tailnet address fails, answer SERVFAIL. With it off, that client gets the proxy node's own grants, or only the rules file when one is loaded. Clients outside the tailnet address ranges, and clients of a listener on the host network such as `0.0.0.0`, are handled as before, and so is every client with `-grants=false`.
- `-normalize-queries`: build the query sent upstream from the question alone, with RD set and an EDNS record of the proxy's own. The DO and CD bits are kept because they are part of the cache key. Other header flags, EDNS options, and extra records from the client are dropped. The reply carries the client's RD bit, and has no EDNS record when the client sent none. A query with an opcode other than the standard one gets NOTIMP.

Whois lookups and answer cache loads shared by several queries always run on their own context, so one client that gives up can't fail the others or get a SERVFAIL cached.

### Status page

`-ui-addr` (default `:80`) serves a one-page status site on the tailnet. `-ui-addr=` turns it off. From top to bottom:

- Status: version, uptime, listeners, the cap name, whether grants are on, what happens to unmatched names, and cache hits. Under it, who you're viewing as.
- Test a name: which rule a name hits for you. Tick "Resolve upstream" to send the query for real.
- Blocked domains: the `nxdomain` keys among those rules, each with its `reason`, or `Blocked by DNS policy`. `reason` URLs are links.
- Rules: the rules file and any grants the proxy node itself holds.
- Peers: devices that asked recently. Each shows its node, IP, and user or tags, and the rules it gets with where each came from, like "grant 1 to alice.example.ts.net" or the rules file path.
- Recent queries: who asked (node, IP, and user or tags), the name and type, the action and rcode, the latency, and whether it came from the cache. `-ui-history` sets how many are kept, and `0` turns the log off.

What you see depends on who you are:

- Auditors see every peer, the raw grant JSON each one holds (auth keys are redacted), recent queries, and can test names as another device.
- Everyone else who can open the page sees only their own device in Peers, with rule names, kinds, and sources but no raw JSON, and can only test names as themselves. A user behind a proxy who isn't an auditor sees no peers, since the proxy hides their device.

Access:

- `-ui-viewers`: who can open it. An entry with a `/` is a capability, anything else is a group. Any match lets you in. Empty means anyone the proxy can identify.
- `-ui-auditors`: same format. Empty means nobody. An auditor can always open the page.
- `-ui-trusted-proxies`: tags or CIDRs of reverse proxies, like `tag:proxy` or `10.0.0.0/8`. Requests from them are read from the identity headers below. Headers from anyone else are ignored. A proxy in a CIDR reaches the page on `-http-addr`.
- `-ui-proxy-headers`: which header names a trusted proxy sends. `tailscale` (the default) reads `Tailscale-User-Login`, `Tailscale-User-Name`, and `X-Tailscale-Groups`. `caddy` reads `X-Tailscale-Login`, `X-Tailscale-Name`, and `X-Tailscale-Groups`. Any other value stops startup.
- `-ui-proxy-login-header`, `-ui-proxy-name-header`, `-ui-proxy-groups-header`: set one name and keep the rest of the preset. For example `-ui-proxy-headers caddy -ui-proxy-login-header X-Forwarded-User`.

The login header is required. A trusted proxy request without it, or with it empty, is denied. Only the configured names are read, so the proxy must overwrite or strip any copy of those headers a client sends. Otherwise a client can pick its own login and groups.

A device that connects directly gets in with a capability its node holds. It has no groups, so give direct viewers a capability.

A user behind a trusted proxy gets in only with a group the proxy forwards. The proxy node's own capability doesn't count for the users behind it, so a tag proxy needs a group in `-ui-viewers` or `-ui-auditors`. Users behind a CIDR proxy get in when `-ui-viewers` lists no groups.

`GET /api/blocked`, for anyone who can open the page, lists the same blocked keys: `domains`, each with `domain`, `reason` (empty when not set), `source`, `from`, and `priority`, and `default_reason`, the text used when a rule has no reason. Blocks from grants that only other devices hold show under Peers.

`GET /api/unmatched`, for auditors only, lists the names that matched no rule since startup: the top 100 names and top 50 suffixes by query count. Each has `name` or `suffix`, `total`, `nxdomain`, `servfail`, `last_seen`, counts per `qtypes`, and up to 5 recent `callers` (IP and identity). With `-ui-history=0` no callers are kept. Up to 256 names are tracked. Past that, the name with the fewest queries is dropped, and `evicted` counts the drops.

`/healthz` returns 200 without a login, for proxy health checks.

### Tailscale Service

`-listen-addrs tailscale,svc:dns` also hosts the Service `svc:dns` on TCP 53. `svc:dns@5353` changes the port. UDP stays on the node's own address, so clients of the Service VIP must use TCP. The node must be tagged, through `-advertise-tags`, the auth key, or workload identity.

In the policy, define the Service with endpoint `tcp:53`, let the proxy's tag host it in `autoApprovers.services`, and grant clients `svc:dns` port 53.

### Kubernetes

```bash
kubectl apply -k k8s/
```

`k8s/deployment.yaml` is one pod. `k8s/service-ha.yaml` is two pods behind a Tailscale Service. Use one, not both. Put your auth key in the `tsdnsproxy-auth` Secret first. `k8s/deployment.yaml` hosts `svc:dns`, so define that Service or drop it from `TSDNSPROXY_LISTEN_ADDRS`. Node state goes in a Secret through `-state kube:<name>`.

### Workload identity

Instead of an auth key, set `-client-id` and one token source: `-id-token-file`, `-id-token`, or `-spiffe-agent` (with `-spiffe-agent-ca` and `-spiffe-agent-token`). The token is only used for the first login. After that the node's state is enough. The identity must carry the tags in `-advertise-tags`.

### HTTP endpoints

On `-http-addr`, no auth. The default is `127.0.0.1:8080`, and the container image sets `:8080` so probes can reach it. Use `-http-addr :8080` to expose it from a binary install, for example for remote scraping or a trusted UI proxy on another host.

- `/health`: 200 while running, including startup. 503 while stopping or after the DNS server fails. The JSON has `status`, `ready`, `listeners` (a count), `timestamp`, and `tailscale` (`connected`, `hostname`). `cap` has `name`, `checked` (false until the first check), and `granted` (whether a grant for the cap reaches the node). `rules` has `grant` and `file` counts, plus `file_error`, or `grant_error` and `grant_error_peers`, while last good rules are in use.
- `/ready`: 200 once a listener is up and the node is `Running`.
- `/metrics`: Prometheus. See below.

Metrics:

| Metric | What it counts |
| --- | --- |
| `tsdnsproxy_queries_total` | queries, by `proto`, `qtype` (`TypeA`, `TypeAAAA` and other named types, `none`, or `other`), `rcode` |
| `tsdnsproxy_query_duration_seconds` | time to answer, by `proto` |
| `tsdnsproxy_upstream_errors_total` | failed upstream asks, by `upstream`, `dial_mode` (`tailnet` or `direct`), and `reason`: `timeout`, `network_unreachable`, `connection_refused`, `dial_error`, `eof`, `bad_response`, `servfail` or `refused` (with `-failover-on-rcode`), or `other` |
| `tsdnsproxy_upstream_requests_total` | attempts against each `upstream`, by `dial_mode` and `result`: the reply rcode (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `FORMERR`, `OTHER`) or `error` |
| `tsdnsproxy_upstream_duration_seconds` | time for one attempt, by `upstream` and `dial_mode` |
| `tsdnsproxy_upstreams_unhealthy` | upstreams in failure backoff now |
| `tsdnsproxy_upstream_in_backoff` | 1 while an `upstream` is in failure backoff. Lists the default upstreams and any that failed recently |
| `tsdnsproxy_translations_total` | answers turned into 4via6 addresses, including encoded names |
| `tsdnsproxy_inflight` | queries being handled now |
| `tsdnsproxy_max_inflight` | the worker pool size: queries handled at once before new ones are dropped |
| `tsdnsproxy_refused_total` | queries over the rate limit |
| `tsdnsproxy_dropped_total` | queries dropped without an answer, by `proto` (`udp`, `tcp`, `peerapi`) and `reason`: `worker_pool_full`, `udp_fit_error`, `write_error`, or `panic` |
| `tsdnsproxy_cache_hits_total`, `_misses_total`, `_evictions_total`, `_stale_total` | answer cache |
| `tsdnsproxy_cache_hits_by_kind_total` | cache hits by `kind`: `positive`, `negative` (NXDOMAIN or no records), or `servfail` |
| `tsdnsproxy_cache_entries`, `tsdnsproxy_cache_capacity` | answers in the cache, and `-cache-size` |
| `tsdnsproxy_build_info` | `version` and `go_version` labels. Always 1 |
| `tsdnsproxy_config_info` | `refuse_unmatched` and `grants_enabled` labels (`true` or `false`). Always 1 |
| `tsdnsproxy_cap_info` | the cap name, in the `cap_name` label. Always 1 |
| `tsdnsproxy_cap_granted` | 1 when a grant for the cap reaches the node |
| `tsdnsproxy_rules` | loaded rules, by `source` (`grant` or `file`) |
| `tsdnsproxy_rules_last_good` | last good rules in use after a bad update, by `source` |
| `tsdnsproxy_rules_parse_errors_total` | rule updates that failed to parse, by `source` |
| `tsdnsproxy_rule_hits_total` | queries per rule |
| `tsdnsproxy_rule_nxdomain_total` | NXDOMAIN answers per rule |
| `tsdnsproxy_rule_responses_total` | answers per rule, by `rcode`: `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, `FORMERR`, or `OTHER` |
| `tsdnsproxy_unmatched_suffix_queries_total` | queries that matched no rule, by `suffix`, `qtype`, and `rcode`. See below |
| `tsdnsproxy_whois_lookups_total` | caller identity lookups, by `result`: `hit` (cached), `miss_ok`, `miss_err`, or `timeout` |
| `tsdnsproxy_whois_duration_seconds` | time for identity lookups that missed the cache |
| `tsdnsproxy_grant_fallback_total` | queries answered without the caller's grants, by `reason`: `whois_err_rules` (rules file only), `whois_err_server_grants` (the proxy node's own grants), or `no_local_client` |
| `tsdnsproxy_tailnet_route_all` | 1 when the node accepts subnet routes |
| `tsdnsproxy_tailnet_info` | `backend_state` and `home_derp` labels. Always 1 |
| `tsdnsproxy_tailnet_peers` | peers in the netmap, by `state`: `online` or `offline` |
| `tsdnsproxy_tailnet_accepted_routes` | distinct subnet routes accepted from peers |
| `tsdnsproxy_rule_upstream_errors_total` | upstream asks per rule where every upstream failed |
| `tsdnsproxy_rule_upstream_duration_seconds` | upstream time per rule |
| `tsdnsproxy_callers` | client IPs seen in the last 5 minutes, up to 10000 |
| `tsdnsproxy_rules_invalid` | distinct bad rules in the grants reaching this node, by `reason`: `invalid` (dropped) or `unknown_field` (field ignored). Refreshed every minute and correct right after a restart |
| `tsdnsproxy_peerapi_acl_checks_total` | PeerAPI queries checked against port 53 access, by `mode` (`log` or `enforce`) and `result` (`allowed` or `denied`) |

The per-rule metrics have a `rule` label (the matching key, `default` when nothing matched, or `other` past `-metrics-rule-limit`) and a `kind` label: `forward`, `rewrite`, `4via6`, `authoritative`, `zone`, `static`, `ipnames`, `nxdomain`, `service`, `default`, or `refuse`.

The `suffix` of an unmatched name is `single_label` for a name with one label, `in-addr.arpa`, `ip6.arpa`, or `cluster.local` for names under those, and the last two labels otherwise. Past 64 distinct suffixes the rest are counted as `other`. `qtype` is a common type name (`A`, `AAAA`, `PTR`, ...) or `OTHER`.

The tailnet metrics are read from the node at most every 10 seconds. They're missing until the first read succeeds, and keep the last good values if a read fails. A caller whose address isn't a Tailscale IP has its failed identity lookup cached for 30 seconds.

### Query logs

Logs are JSON on stderr. A query line is `debug` normally, `info` with `-log-queries`, and `warn` for SERVFAIL. A SERVFAIL line always includes `zone` (the matched rule), `action`, `backend`, `cache`, `upstream`, and when known `failed_upstreams` and `err`. With `-log-queries` or `-log-level debug` the line includes the client's node, user, tags, matched rule, action, upstream, and cache result. That includes user logins, so it's off by default.

REFUSED queries are logged at `info` once per name per `-refusal-log-interval` (default `1m`), with `suppressed` counting that name's refusals since its previous line. Past 4096 names, new names share one slot and the count can include other names. At `-log-level warn` these lines are hidden. `-refusal-log-interval=0` logs every refusal at `warn`. With `-log-queries` or `-log-level debug` every refusal is logged.

Tailscale's backend logs go to `debug`, except a few lines a minute marked `[unexpected]`.

### All flags

Durations use Go syntax (`10s`, `5m`). A flag beats its environment variable. A bad environment value stops startup, unless the flag is set too. Booleans accept `true`/`false`, `1`/`0`, `yes`/`no`, `on`/`off`.

Shown in `-help`:

| Flag | Environment | Default |
| --- | --- | --- |
| `-auth-key` | `TS_AUTHKEY` | required unless `-client-id` is set |
| `-client-id` | `TS_CLIENT_ID` | empty |
| `-id-token-file` | `TSDNSPROXY_ID_TOKEN_FILE` | empty |
| `-hostname` | `TSDNSPROXY_HOSTNAME` | `tsdnsproxy` |
| `-state` | `TSDNSPROXY_STATE` | empty |
| `-state-dir` | `TSDNSPROXY_STATE_DIR` | `/var/lib/tsdnsproxy` |
| `-advertise-tags` | `TSDNSPROXY_ADVERTISE_TAGS` | empty |
| `-listen-addrs` | `TSDNSPROXY_LISTEN_ADDRS` | `tailscale` |
| `-override-dns` | `TSDNSPROXY_OVERRIDE_DNS` | host resolvers |
| `-cap-name` | `TSDNSPROXY_CAP_NAME` | `rajsingh.info/cap/tsdnsproxy` |
| `-rules-file` | `TSDNSPROXY_RULES_FILE` | empty |
| `-grants` | `TSDNSPROXY_GRANTS` | `true` |
| `-unmatched` | `TSDNSPROXY_UNMATCHED` | `forward` |
| `-upstream-timeout` | `TSDNSPROXY_UPSTREAM_TIMEOUT` | `2s` |
| `-upstream-retries` | `TSDNSPROXY_UPSTREAM_RETRIES` | `1` |
| `-cache-size` | `TSDNSPROXY_CACHE_SIZE` | `4096` |
| `-http-addr` | `TSDNSPROXY_HTTP_ADDR` | `127.0.0.1:8080` (`:8080` in the container image) |
| `-ui-addr` | `TSDNSPROXY_UI_ADDR` | `:80` |
| `-ui-viewers` | `TSDNSPROXY_UI_VIEWERS` | empty |
| `-ui-auditors` | `TSDNSPROXY_UI_AUDITORS` | empty |
| `-ui-trusted-proxies` | `TSDNSPROXY_UI_TRUSTED_PROXIES` | empty |
| `-ui-proxy-headers` | `TSDNSPROXY_UI_PROXY_HEADERS` | `tailscale` |
| `-log-level` | `TSDNSPROXY_LOG_LEVEL` | `info` |
| `-log-queries` | `TSDNSPROXY_LOG_QUERIES` | `false` |

`-state kube:<secret>` keeps node state in a Kubernetes Secret, and `arn:` uses AWS SSM. `$(VAR)` in `-hostname` and `-state` expands from the environment.

`-listen-addrs` takes `tailscale`, `0.0.0.0`, `127.0.0.1`, `[::]`, `host:port`, and `svc:<name>` entries. No port means 53. `0.0.0.0` and `[::]` listen on the host network, where clients have no tailnet identity, so use them only on a network you trust.

Setting a flag or environment variable that was removed in 1.2.1 stops startup. The error names the replacement. The full list is in [CHANGELOG.md](CHANGELOG.md).

An unknown `TSDNSPROXY_` variable stops startup. `-unknown-env=warn` logs a warning instead. Variables Kubernetes injects for Services named `tsdnsproxy*` are ignored. `tsdnsproxy check-config [flags]` runs the same checks as startup, rejects unknown variables, reads `-rules-file`, and exits without starting. It needs the same credentials setting as startup; any placeholder value for `TS_AUTHKEY` works.

Images are `ghcr.io/rajsinghtech/tsdnsproxy:<version>` with no leading `v`. Each release also moves `latest`.

### Advanced flags

Shown only in `-help-all`:

| Flag | Environment | Default |
| --- | --- | --- |
| `-id-token` | `TS_ID_TOKEN` | empty |
| `-id-token-audience` | `TSDNSPROXY_ID_TOKEN_AUDIENCE` | empty, which requests `api.tailscale.com/<client id>` |
| `-spiffe-agent` | `TSDNSPROXY_SPIFFE_AGENT` | empty |
| `-spiffe-agent-ca` | `TSDNSPROXY_SPIFFE_AGENT_CA` | `/etc/agent-ca/ca.crt` |
| `-spiffe-agent-token` | `TSDNSPROXY_SPIFFE_AGENT_TOKEN` | `/var/run/secrets/tokens/agent-token` |
| `-control-url` | `TS_CONTROLURL` | empty |
| `-peer-cache-ttl` | `TSDNSPROXY_PEER_CACHE_TTL` | `1m` |
| `-max-inflight` | `TSDNSPROXY_MAX_INFLIGHT` | `100` |
| `-max-udp-bytes` | `TSDNSPROXY_MAX_UDP_BYTES` | `1232` |
| `-rate-limit` | `TSDNSPROXY_RATE_LIMIT` | `500` (queries per second per client, `0` is off) |
| `-rate-burst` | `TSDNSPROXY_RATE_BURST` | twice `-rate-limit`, at least `50` |
| `-serve-stale` | `TSDNSPROXY_SERVE_STALE` | `1h` |
| `-cache-min-ttl` | `TSDNSPROXY_CACHE_MIN_TTL` | `5s` |
| `-cache-max-ttl` | `TSDNSPROXY_CACHE_MAX_TTL` | `1h` |
| `-ui-history` | `TSDNSPROXY_UI_HISTORY` | `1000` |
| `-ui-proxy-login-header` | `TSDNSPROXY_UI_PROXY_LOGIN_HEADER` | empty, which uses `-ui-proxy-headers` |
| `-ui-proxy-name-header` | `TSDNSPROXY_UI_PROXY_NAME_HEADER` | empty, which uses `-ui-proxy-headers` |
| `-ui-proxy-groups-header` | `TSDNSPROXY_UI_PROXY_GROUPS_HEADER` | empty, which uses `-ui-proxy-headers` |
| `-metrics-rule-limit` | `TSDNSPROXY_METRICS_RULE_LIMIT` | `100` |
| `-upstream-budget` | `TSDNSPROXY_UPSTREAM_BUDGET` | `8s` (`0` is off) |
| `-failover-on-rcode` | `TSDNSPROXY_FAILOVER_ON_RCODE` | `true` |
| `-translate-soa` | `TSDNSPROXY_TRANSLATE_SOA` | `true` |
| `-validate-replies` | `TSDNSPROXY_VALIDATE_REPLIES` | `true` |
| `-require-whois` | `TSDNSPROXY_REQUIRE_WHOIS` | `true` |
| `-normalize-queries` | `TSDNSPROXY_NORMALIZE_QUERIES` | `true` |
| `-refusal-log-interval` | `TSDNSPROXY_REFUSAL_LOG_INTERVAL` | `1m` |
| `-log-unmatched` | `TSDNSPROXY_LOG_UNMATCHED` | `0` (off) |
| `-unknown-env` | `TSDNSPROXY_UNKNOWN_ENV` | `reject` |
| `-refuse-default-upstream` | `TSDNSPROXY_REFUSE_DEFAULT_UPSTREAM` | `false` |
| `-last-good-per-rule` | `TSDNSPROXY_LAST_GOOD_PER_RULE` | `true` |
| `-peerapi-acl` | `TSDNSPROXY_PEERAPI_ACL` | `enforce` |

## Development

```bash
go test -race ./...
go test -run XXX -bench CachedQuery ./internal/dns
golangci-lint run
docker build -t tsdnsproxy:dev .
```

Pull requests fail CI when a commit's author or committer email isn't a GitHub noreply address (`*@users.noreply.github.com`, or `noreply@github.com` for merges made on GitHub). Set `git config user.email` to your noreply address before committing.

## License

[MIT](LICENSE)
