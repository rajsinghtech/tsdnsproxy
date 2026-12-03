# tsdnsproxy

tsdnsproxy is a DNS server for a Tailscale network. It answers queries on a tailnet address, and optionally on a Tailscale Service, using ACL grants or a rules file.

It can:

- pick upstream DNS servers from the caller's grant
- rewrite a name before forwarding
- turn matching IPv4 answers into Tailscale 4via6 addresses
- answer dashed IPv4 names such as `10-0-0-1.site.example` without an upstream
- dial an upstream through the tailnet or the host network

This project is built by the Tailscale community. It is not an official Tailscale product.

## Guides

- [Getting started](docs/getting-started.md): policy grants, split DNS, and a first `dig` from zero.
- [Troubleshooting](docs/troubleshooting.md): common failures and the log lines that point at them.
- [4via6 guide](docs/4via6.md): address math, prefix lengths, and what A-only and AAAA-only clients see.

## Query path

1. Read the client address. On a tailnet listener, whois identifies the node. A rules file does not need whois to authorize the query. Split DNS aimed at this node's tailnet address does not use port 53: MagicDNS sends DNS-over-HTTPS to the node's PeerAPI path `/dns-query`. That request is answered here, and the peer's tailnet address is the client address.
2. Load the rules file, when one is set, and the grants under `-cap-name`.
3. Use the longest matching domain. A CIDR key matches the resolved IPv4 address instead of the query name. An ACL grant replaces a file rule for the same key unless `-rules-only` is set.
4. Forward, rewrite, translate, or synthesize the answer.
5. Cache that answer. The key is the question name, type, class, the DO and CD bits, and a hash of the effective rules. Peers with the same rules share an entry. A rule that reads the client address, such as `allowsrc` or `a` set to `direct`, also includes that address.
6. On UDP, shrink the answer to the client buffer and set `TC` when it does not fit. The client should retry over TCP.

## Run

### Docker

```bash
docker run -d \
  --name tsdnsproxy \
  -e TS_AUTHKEY=tskey-auth-REPLACE-ME \
  -e TSDNSPROXY_HOSTNAME=tsdnsproxy \
  -e TSDNSPROXY_LISTEN_ADDRS=tailscale \
  -p 53:53/udp \
  -p 53:53/tcp \
  -p 8080:8080/tcp \
  ghcr.io/rajsinghtech/tsdnsproxy:latest
```

The image is distroless and runs as uid 65532. `TSDNSPROXY_STATE_DIR` defaults to `/tmp/tsdnsproxy` in the image. Mount a volume there if you are not using `TSDNSPROXY_STATE`.

Release tags have no leading `v` (`1.1.5`). That release also moves `latest`. Builds of the default branch are tagged `main` and `sha-<short commit>` and do not move `latest`.

### Kubernetes

`k8s/deployment.yaml` is one pod. `k8s/service-ha.yaml` is a StatefulSet of two pods behind one Tailscale Service. Apply one of them, not both. They share the Role name.

```bash
kubectl apply -k k8s/
```

The single-pod manifest creates the state Secret `tsdnsproxy-state` and grants get, update, and patch on that name, plus create on Events. The pod runs as uid 65532 with a read-only root filesystem, dropped capabilities except `NET_BIND_SERVICE`, and the runtime default seccomp profile. `/tmp` is an emptyDir.

Set `TS_AUTHKEY` in the `tsdnsproxy-auth` Secret before applying. The kustomization placeholder is `tskey-auth-REPLACE-ME`.

### Binary

```bash
go install github.com/rajsinghtech/tsdnsproxy/cmd/tsdnsproxy@latest
tsdnsproxy -auth-key tskey-auth-REPLACE-ME
```

## Configuration

Flags and environment variables. Durations use Go syntax (`10s`, `5m`). A flag on the command line wins over its environment variable. An environment value that does not parse, such as `TSDNSPROXY_CACHE_TTL=30` without a unit, stops the process at startup unless the flag is also set. Booleans accept `1`, `true`, `yes`, `on`, `0`, `false`, `no`, and `off`.

With `-override-dns` empty, the default upstreams are the `nameserver` lines in `/etc/resolv.conf`. A missing file, or one with no `nameserver` line, stops the process at startup.

| Flag | Environment | Default |
| --- | --- | --- |
| `-auth-key` | `TS_AUTHKEY` | required unless `-client-id` is set |
| `-client-id` | `TS_CLIENT_ID` | empty |
| `-id-token` | `TS_ID_TOKEN` | empty |
| `-id-token-file` | `TSDNSPROXY_ID_TOKEN_FILE` | empty |
| `-spiffe-agent` | `TSDNSPROXY_SPIFFE_AGENT` | empty |
| `-spiffe-agent-ca` | `TSDNSPROXY_SPIFFE_AGENT_CA` | `/etc/agent-ca/ca.crt` |
| `-spiffe-agent-token` | `TSDNSPROXY_SPIFFE_AGENT_TOKEN` | `/var/run/secrets/tokens/agent-token` |
| `-id-token-audience` | `TSDNSPROXY_ID_TOKEN_AUDIENCE` | empty, which requests `api.tailscale.com/<client id>` |
| `-hostname` | `TSDNSPROXY_HOSTNAME` | `tsdnsproxy` |
| `-state-dir` | `TSDNSPROXY_STATE_DIR` | `/var/lib/tsdnsproxy` |
| `-state` | `TSDNSPROXY_STATE` | empty |
| `-control-url` | `TS_CONTROLURL` | empty |
| `-advertise-tags` | `TSDNSPROXY_ADVERTISE_TAGS` | empty |
| `-listen-addrs` | `TSDNSPROXY_LISTEN_ADDRS` | `tailscale` |
| `-service` | `TSDNSPROXY_SERVICE` | empty |
| `-override-dns` | `TSDNSPROXY_OVERRIDE_DNS` | host resolvers |
| `-dial` | `TSDNSPROXY_DIAL` | `tailnet` |
| `-accept-routes` | `TSDNSPROXY_ACCEPT_ROUTES` | `false` |
| `-cap-name` | `TSDNSPROXY_CAP_NAME` | `rajsingh.info/cap/tsdnsproxy` |
| `-rules-file` | `TSDNSPROXY_RULES_FILE` | empty |
| `-rules-only` | `TSDNSPROXY_RULES_ONLY` | `false` |
| `-refuse-unmatched` | `TSDNSPROXY_REFUSE_UNMATCHED` | `false` |
| `-cache-ttl` | `TSDNSPROXY_CACHE_TTL` | `5m` |
| `-dns-cache` | `TSDNSPROXY_DNS_CACHE` | `true` |
| `-cache-size` | `TSDNSPROXY_CACHE_SIZE` | `4096` |
| `-cache-min-ttl` | `TSDNSPROXY_CACHE_MIN_TTL` | `5s` |
| `-cache-max-ttl` | `TSDNSPROXY_CACHE_MAX_TTL` | `1h` |
| `-serve-stale` | `TSDNSPROXY_SERVE_STALE` | `1h` |
| `-serve-stale-client-timeout` | `TSDNSPROXY_SERVE_STALE_CLIENT_TIMEOUT` | `1.8s` |
| `-cache-prefetch` | `TSDNSPROXY_CACHE_PREFETCH` | `false` |
| `-ui-addr` | `TSDNSPROXY_UI_ADDR` | `:80` |
| `-ui-history` | `TSDNSPROXY_UI_HISTORY` | `1000` |
| `-ui-cap` | `TSDNSPROXY_UI_CAP` | empty |
| `-ui-audit-cap` | `TSDNSPROXY_UI_AUDIT_CAP` | empty |
| `-ui-local-addr` | `TSDNSPROXY_UI_LOCAL_ADDR` | empty |
| `-ui-trusted-proxy-cidrs` | `TSDNSPROXY_UI_TRUSTED_PROXY_CIDRS` | empty |
| `-ui-trusted-proxy-tags` | `TSDNSPROXY_UI_TRUSTED_PROXY_TAGS` | empty |
| `-ui-user-header` | `TSDNSPROXY_UI_USER_HEADER` | `Tailscale-User-Login` |
| `-ui-name-header` | `TSDNSPROXY_UI_NAME_HEADER` | `Tailscale-User-Name` |
| `-ui-groups-header` | `TSDNSPROXY_UI_GROUPS_HEADER` | `X-Tailscale-Groups` |
| `-ui-groups` | `TSDNSPROXY_UI_GROUPS` | empty |
| `-ui-audit-groups` | `TSDNSPROXY_UI_AUDIT_GROUPS` | empty |
| `-http-addr` | `TSDNSPROXY_HTTP_ADDR` | `:8080` |
| `-log-level` | `TSDNSPROXY_LOG_LEVEL` | `info` |
| `-log-queries` | `TSDNSPROXY_LOG_QUERIES` | `false` |
| `-query-timeout` | `TSDNSPROXY_QUERY_TIMEOUT` | `10s` |
| `-upstream-timeout` | `TSDNSPROXY_UPSTREAM_TIMEOUT` | `2s` |
| `-upstream-retries` | `TSDNSPROXY_UPSTREAM_RETRIES` | `1` |
| `-max-inflight` | `TSDNSPROXY_MAX_INFLIGHT` | `100` |
| `-max-message-bytes` | `TSDNSPROXY_MAX_MESSAGE_BYTES` | `65535` |
| `-max-udp-bytes` | `TSDNSPROXY_MAX_UDP_BYTES` | `1232` |
| `-rate-limit` | `TSDNSPROXY_RATE_LIMIT` | `0` (off) |
| `-rate-burst` | `TSDNSPROXY_RATE_BURST` | `50` |
| `-metrics-rule-limit` | `TSDNSPROXY_METRICS_RULE_LIMIT` | `100` |
| `-metrics-caller-window` | `TSDNSPROXY_METRICS_CALLER_WINDOW` | `5m` |

`-state kube:secret-name` stores node state in that Kubernetes Secret. `arn:` selects AWS SSM.

`-listen-addrs` accepts `tailscale` (every tailnet address of the node, IPv4 and IPv6), `0.0.0.0`, `127.0.0.1`, `[::]`, or `host:port`. An address without a port uses 53, and an IPv6 address may be written bare or in brackets. `svc:dns` and `service:dns` in that list also host a Tailscale Service. Prefer `-service` for that.

Listen addresses other than wildcard and loopback are bound with tsnet.

`$(VAR)` and `${VAR}` in `-hostname` and `-state` expand from the environment. Kubernetes expands `$(POD_NAME)` before the process starts. The process expands the same text if it is still present.

See `CHANGELOG.md` for renamed flags.

`-cache-ttl` is the whois and grant cache. The answer cache uses the flags below.

## Workload identity federation

Instead of an auth key, the node can be created with a Tailscale federated identity. Set `-client-id` to the identity's client ID and give one ID token source:

- `-id-token`: the token itself.
- `-id-token-file`: a file holding the token, read at startup.
- `-spiffe-agent`: a SPIFFE Workload API address served over TLS, such as a SPIFFE agent at `spiffe-agent.example.svc:8443`. tsdnsproxy fetches a JWT-SVID with audience `api.tailscale.com/<client id>` (override with `-id-token-audience`), authenticating with the bearer token in `-spiffe-agent-token` and trusting `-spiffe-agent-ca`.

Key attributes may follow the client ID as a query string, for example `-client-id 'T123-k456?preauthorized=true'`. The federated identity must carry the tags in `-advertise-tags` and the `auth_keys` scope.

The token is only used for the first login. When the state store already holds a node, tsdnsproxy skips the token source, so restarts do not depend on it. `-client-id` and `-auth-key` are mutually exclusive.

## Answer cache

DNS answers are cached by default, after rewrite and 4via6 translation. The lifetime is the smallest TTL in the answer and authority sections, clamped by `-cache-min-ttl` and `-cache-max-ttl`. NXDOMAIN and NODATA use the SOA minimum, as in RFC 2308. SERVFAIL is kept for 5 seconds and is not raised to the minimum TTL. Truncated responses are not stored. Each client receives its own message ID, and record TTLs count down from the time the answer was stored.

The cache key is the question name, type, class, the DO and CD bits, and a hash of the effective rules. Peers with the same rules share an entry. A rule that reads the client address, such as `allowsrc` or `a` set to `direct`, also includes that address.

`-cache-size` is the number of stored responses. `0` turns the cache off. `-dns-cache=false` or `TSDNSPROXY_DNS_CACHE=false` also turns it off. Identical questions that miss together share one upstream lookup.

### Serve stale

An expired answer is kept for `-serve-stale` (default `1h`, at most `168h`, `0` turns it off), following RFC 8767. A query for it starts a refresh:

- When the refresh answers within `-serve-stale-client-timeout` (default `1.8s`), the new answer is returned and cached.
- When the refresh fails, returns SERVFAIL, or is still running at that point, the old answer is returned with every TTL set to 30 seconds. A slow refresh keeps running until `-query-timeout` and replaces the entry when it lands.
- After a failed refresh, the stale answer is returned for 30 seconds without asking upstream again.
- `-serve-stale-client-timeout=0` waits for the refresh to finish or fail.

This covers every cached answer: forwarded, rewritten, translated, and zone answers. A stored SERVFAIL is never served stale. A failed refresh never replaces a good answer. The key still includes the rules hash, so a changed grant does not see another rule's stale answer. `tsdnsproxy_cache_stale_total` counts stale answers. The query log shows `stale` in the cache column.

`-cache-prefetch` refreshes an answer in the background when a hit finds less than a tenth of its lifetime left, so names that are asked often do not expire. It is off by default.

## Status UI

`-ui-addr` serves a read-only site with `tsnet.Listen` on the tailnet. The default is `:80`. It is not the pod HTTP port (`-http-addr`). `-ui-addr=` or `TSDNSPROXY_UI_ADDR=-` turns the site off.

The pages are Overview, Rules, Peers, Queries, Access, Backends, and Lookup. Assets are embedded. There is no CDN. The JSON endpoints are `/api/config`, `/api/peers`, `/api/queries`, `/api/access`, and `/api/lookup`.

Any identified tailnet peer can open the site. Set `-ui-cap` to a capability name, for example `example.com/cap/dns/ui`, to require that capability on the viewer's node. Peers, Queries, and Access show user identities and raw grants, so they need an audit rule. A direct tailnet viewer needs the capability in `-ui-audit-cap`, for example `example.com/cap/dns/audit`. When `-ui-audit-cap` is empty, no direct viewer can open those pages.

`-ui-trusted-proxy-tags` is a comma-separated list of node tags, for example `tag:proxy`. When the TCP peer has one of those tags, the site reads the viewer from forwarded headers instead of treating the proxy node as the user. The default headers are `Tailscale-User-Login`, `Tailscale-User-Name`, and `X-Tailscale-Groups`. The groups header is a comma-separated list. `-ui-user-header`, `-ui-name-header`, and `-ui-groups-header` rename them. A peer that does not have a trusted tag is a direct viewer: the headers are ignored, so a client cannot spoof a login or a group. A trusted proxy with no user header is rejected. The proxy node is not a viewer on its own.

`-ui-groups`, for example `dns-admins,dns-readers`, requires a proxied user to be in one of those groups. `-ui-audit-groups` is the audit rule for proxied users on Peers, Queries, and Access. When it is empty, no proxied user can open those pages. Names match exactly.

WhoIs does not include groups, so a direct viewer has none. A direct viewer passes a group check only when that page's capability is configured and the viewer holds it. If a group list is set and the capability for that page is empty, direct viewers are denied. A proxied user who is outside the group is denied even when the proxy node holds the capability. When a capability is also set, the connecting peer must hold it, and a proxied user must still match the group.

`-ui-local-addr` serves the same site with `net.Listen` on the host, for example `0.0.0.0:8081`. It is off when empty. It is separate from `-ui-addr` and from `-http-addr`. A reverse proxy on the pod network can reach this listener. The process refuses to start when `-ui-local-addr` is set and `-ui-trusted-proxy-cidrs` is empty, because every UI request on that listener would be denied.

`-ui-trusted-proxy-cidrs` is a comma-separated list of prefixes, for example `10.0.0.0/8` or `192.0.2.0/24`. `authorize` checks this list before WhoIs. A connection from one of those prefixes is a proxy: the viewer comes from the configured headers, and WhoIs is not called. A missing user header is rejected. Headers from any other address are ignored.

A request on the local listener from outside those prefixes is denied. It is not passed to WhoIs, so a pod address is never treated as a tailnet peer. On the tailnet listener, an address outside the list still uses WhoIs and the tag rules.

A trusted-CIDR viewer is not a tailnet node, so `-ui-cap` and `-ui-audit-cap` do not apply to that connection. Group lists do. An empty `-ui-groups` allows the forwarded user on the other pages. An empty `-ui-audit-groups` denies Peers, Queries, and Access. Tailnet viewers keep the capability checks.

`GET /healthz` and `HEAD /healthz` return 200 with an empty body on both UI listeners. They do not require a viewer. Use that path for a proxy health check.

Peers, Queries, and Access show the viewer. A proxied viewer is marked `via proxy`, and the process logs that login.

`-ui-history` is how many recent queries are kept in memory. `0` disables the log. The log records the peer, the question, the matched rule, the action, the upstream that answered, the rcode, and whether the answer cache hit. It does not record auth keys. Text matching `tskey-` is replaced with `tskey-redacted`.

Lookup explains how a name resolves for a peer address: the peer's node, user, and tags, where its rules came from (`grant`, `rules`, or `default`), the matched rule, the action (`forward`, `rewrite`, `4via6`, `static`, `ipnames`, `zone`, or `default`), the rewritten name, and whether the answer cache holds an entry for that peer. It does not query an upstream server unless **Resolve upstream** is checked (`forward=1` on `/api/lookup`). Then it also shows the rcode, the answers, and which upstream answered. A dry run does not fill the cache or count a hit.

Lookup only explains the viewer's own address unless the viewer passes an audit rule the operator set on purpose:

- a direct tailnet viewer holding `-ui-audit-cap`,
- a user behind a `-ui-trusted-proxy-tags` proxy who is in `-ui-audit-groups`,
- a user behind a `-ui-trusted-proxy-cidrs` proxy who is in `-ui-audit-groups`.

Everyone else gets `"scope": "self"`. A direct viewer's `peer` defaults to its connecting address, and any other address is refused with 403. A proxied viewer has no DNS address of its own, so `peer` must be empty. With `-ui-audit-cap` and `-ui-audit-groups` empty, nobody passes, so an arbitrary tailnet peer cannot read another caller's rules or send upstream queries as that caller.

`-log-queries` writes one JSON line per query at `info`. Without it the line is `debug`. Failures are `warn` either way. With `-log-queries`, or at `-log-level debug`, the line carries `node`, `user`, `tags`, `origin`, `zone`, `source`, `action`, `rewrite`, `translate_id`, `backend` (the configured servers), `cache` (`hit`, `miss`, or `off`), and `upstream` (the server that answered). These lines include user logins, so they are off by default.

`TSDNSPROXY_IMAGE` is optional text shown as the image name. It is not a credential.

## Grants and rules

Grants are read from one capability. The default name is `rajsingh.info/cap/tsdnsproxy`. Set `-cap-name` to a domain and path such as `example.com/cap/dns` to read a different key. An `http://` or `https://` prefix is accepted. Other capability names are ignored.

The capability name is logged at startup as `grant capability`. After the tailnet is up, the node reads its own packet filter once a minute. When no grant for the capability reaches the node, it logs a `warn` on the first check and repeats it at most every 15 minutes while that stays true. A grant only reaches the node when its `dst` covers it, so a typo in the capability name or a `dst` that misses the node looks the same. `-rules-only` turns the warning off. `/health` and `/metrics` show the result.

A rules file is one JSON or HuJSON object with the same shape as a single grant value. HuJSON allows comments and trailing commas. It applies to every client.

A rules file with an invalid rule, or with a field the schema does not define, is rejected as a whole. In a grant, an invalid rule is dropped and logged, and the other keys in the same grant object still apply. An unknown field in a grant is logged and ignored. `dns` and `rewrite` on a CIDR key do nothing and are logged.

```bash
tsdnsproxy -auth-key tskey-auth-REPLACE-ME -rules-file /etc/tsdnsproxy/rules.json
```

```json
{
  "example.internal": {
    "dns": ["10.0.0.53:53"],
    "translateid": 1,
    "allowips": ["10.0.0.0/8"]
  }
}
```

With that rule, `10.0.0.1` is translated with site id 1. An A query returns no A record. The AAAA answer is `fd7a:115c:a1e0:b1a:0:1:a00:1`.

Whois still runs, and the caller is logged at `debug`. If whois fails, the file rules are used anyway. An ACL grant wins for any domain or CIDR it defines. `-rules-only` ignores ACL grants and requires a rules file.

The file is checked at startup. A bad file exits the process. `SIGHUP`, or replacing the file, reloads it. A bad reload keeps the previous rules. Rename the file into place so a reader never sees a partial document.

`example-acl.json` is a full ACL sample using `example.com/cap/dns`, `alice@example.com`, and `example.internal`.

### Allow-list only

By default a name that matches no rule is forwarded to the default upstreams. `-refuse-unmatched` answers REFUSED instead, and nothing is sent upstream. The answer is not authoritative and has no records.

Use it when clients on this tailnet should get only the names you list, for example a tailnet you share with people you do not fully trust. Matched rules work as usual, including rules whose `dns` is empty or whose `zone.fallback` uses the default upstreams. With ACL grants, a caller with no grant matches no rule, so every query from it is refused.

ACL grants count as rules. On a tailnet whose policy you do not control, its admins can grant any name and any upstream, so also set `-rules-only` there.

REFUSED is used rather than NXDOMAIN because the name may exist. A client resolver can try its next server, and nothing caches a false negative. Query logs show the action `refuse`.

### Fields

- `dns`: upstream servers, tried in order. Each entry may be `10.0.0.53:53`, `tailnet://10.0.0.53:53`, or `direct://10.0.0.53:53`.
- `rewrite`: suffix to substitute before forwarding. `api.example.ts.net` with zone `example.ts.net` and rewrite `example.internal` becomes `api.example.internal`.
- `translateid`:
  - omitted or negative: forward the query and return the upstream answer
  - `0`: authoritative, addresses unchanged
  - `1` through `65535`: authoritative, translate IPv4 to 4via6 with that site id
  - above `65535`: the grant is rejected
- `allowips` and `denyips`: limit which IPv4 answers are translated. `denyips` wins. A non-empty `allowips` list translates only addresses inside it.
- `ipnames`: synthesize dashed IPv4 names. It cannot be combined with `rewrite` or `translateid`.
- `static`: answer the name from configured A and AAAA records. See below.
- `zone`: forward a whole zone and handle each answer. See below.
- `timeout`: bounds one attempt against one upstream for this rule, for example `"500ms"`. From `50ms` through `10s`. Empty uses `-upstream-timeout`.
- `retries`: extra passes over `dns` after every upstream failed, from 0 through 5. Omitted uses `-upstream-retries`.

`timeout` and `retries` work on forwarded, rewritten, `translateid`, and `zone` rules. They are rejected on `static`, `ipnames`, and CIDR keys.

Domain rules match themselves and any name under them. The longest match wins. A `static` key matches only the name it writes, or one label under a wildcard. An exact static name beats a wildcard, and a longer name beats a shorter one. A key that is a CIDR matches the resolved address. The longest matching prefix overrides the domain rule for that address. A prefix rule with `translateid` omitted or `0` leaves the address unchanged. CIDR keys are only checked when the domain rule translates (`translateid` 1 through 65535, or `zone`). See [docs/4via6.md](docs/4via6.md#cidr-keys).

Addresses in `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, and `100.64.0.0/10` are not translated unless `allowips` covers them. An excluded A answer is returned unchanged, and the AAAA answer is empty. The same filter drops A records from a `static` rule.

### Static records

A `static` rule answers from the config. The query is not forwarded.

```json
{
  "app.example.internal": {
    "static": {
      "a": ["192.0.2.10"],
      "aaaa": ["2001:db8::10"],
      "ttl": 60
    }
  },
  "*.apps.example.internal": {
    "static": { "a": ["192.0.2.20"], "ttl": 30 }
  }
}
```

- A literal key matches that name only. `app.example.internal` does not answer `foo.app.example.internal`.
- `*.apps.example.internal` matches one extra label, such as `foo.apps.example.internal`. It does not match `a.b.apps.example.internal`.
- The wildcard does not match the apex `apps.example.internal` unless `"apex": true` is set, or the apex has its own rule. An exact rule for the apex wins over `apex`.
- Names match without regard to case or a trailing dot.
- `a` and `aaaa` list addresses. At least one address is required. `ttl` defaults to 300 and must be from 1 through 86400.
- A and AAAA queries return the addresses of that family. MX, TXT, and any other type are NOERROR with no answers (NODATA) and a synthetic SOA. An A or AAAA query is also NODATA when that family is not configured. An A query is NODATA when `allowips` or `denyips` remove every A record.
- `allowsrc` on the static object, when set, refuses clients outside those prefixes before an answer is built. An empty list allows every client.
- `allowips` and `denyips` stay on the grant and filter A answers. `denyips` wins. AAAA answers ignore `allowips`. An AAAA address covered by `denyips` is omitted.
- `static` cannot be combined with `dns`, `rewrite`, `translateid`, or `ipnames`, and the key cannot be a CIDR. A wildcard key is valid only with `static`.
- A name that matches no rule is forwarded as usual.

`allowsrc`, `allowips`, and `denyips` on the winning rule still apply. A single-label wildcard beats a zone rule of the same parent for that one label. Extra labels under the wildcard still use the zone rule.

The synthetic SOA is owned by the exact name, or by the wildcard parent. Its minimum is the static TTL, so NODATA can be cached. Positive static answers use the answer cache. `allowsrc` puts the client address in the cache key. The Rules tab and Lookup show the static addresses. Lookup does not query upstream unless resolve is requested.

### Zone forwarding

A `zone` rule owns a zone whose parent is public, without listing each private name. Every query under the key goes to `dns`. Private answers are translated and public names keep working.

```json
{
  "example.com": {
    "dns": ["tailnet://10.0.0.53"],
    "translateid": 7,
    "allowips": ["10.0.0.0/8"],
    "zone": {
      "fallback": ["direct://192.0.2.53"],
      "timeout": "1s"
    }
  }
}
```

- `nas.example.com` resolves upstream to `10.0.0.20`. The AAAA answer is the 4via6 address for site 7. The A answer is empty, the same as an authoritative `translateid`.
- `www.example.com` resolves upstream to a public address. A, AAAA, and every other type pass through unchanged.
- When the upstream answer is NXDOMAIN, NOERROR with no answers, SERVFAIL, REFUSED, or takes longer than `timeout`, the query is sent to `fallback` and that answer is returned unchanged.
- `dns` is required. `tailnet://`, `direct://`, and bare addresses work as elsewhere.
- `translateid` is required, from 1 through 65535.
- `allowips` lists the private prefixes. It defaults to `10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`. `denyips` and CIDR rules apply as usual. An A answer outside these is public.
- `fallback` uses the same address forms as `dns`. When empty, the default upstreams are used (`-override-dns`, or the host resolvers).
- `timeout` bounds the upstream asks, and separately the fallback asks. It defaults to `1s` and must be from `50ms` through `5s`. A query that misses upstream finishes in about twice this value. The rule's own `timeout` and `retries` (or the flags) apply to each attempt inside that budget.
- `zone` cannot be combined with `rewrite`, `static`, or `ipnames`, and the key cannot be a CIDR.

Put the rule in an ACL grant to limit who sees the private answers. A caller without that grant matches no rule and is forwarded to the default upstreams, so it gets the public answer and the private upstream is never asked. A rules file applies to every client.

### Encoded names

`10-0-0-1.site.example` is answered from the zone config. The label is four decimal octets separated by dashes, with no leading zeros. Nothing is sent upstream.

```json
{
  "site.example": {
    "ipnames": { "siteid": 1, "a": "never", "ttl": 300 }
  },
  "ip": {
    "ipnames": { "siteid": 1, "a": "never", "allowips": ["10.0.0.0/8"] }
  }
}
```

A one-label zone such as `ip` is valid. Do not put `translateid` on the same object.

- `siteid` is required, from 0 through 65535.
- `a` is `never` (default), `always`, or `direct`. `direct` returns an A record only when the client is inside `directsrc`. AAAA is still returned.
- `ttl` defaults to 300. `negttl` defaults to 60 and is the SOA minimum on negative answers.
- `allowips` limits which addresses a label may encode. The built-in ranges above are rejected unless `allowips` covers them. A rejected or malformed name is NXDOMAIN.
- `allowsrc`, when set, refuses clients outside those prefixes.
- Other query types, and A when A is off, are NODATA. The zone apex answers SOA.

Publish one split-DNS suffix per zone, aimed at this proxy. Do not add these zones as search domains. `a` set to `always` can stall address selection, which is why `direct` exists. A shared resolver caches one client's answer for others, so keep `ttl` low when using `direct`.

Synthesized answers are not cached.

## Upstream timeouts and retries

Each attempt against one upstream is bounded by `-upstream-timeout` (default `2s`). Within an attempt, UDP gets a third of the time, and at least 250ms, before TCP is tried. Upstreams are asked in order. When every upstream fails, the list is asked again up to `-upstream-retries` times (default `1`). The whole query is still bounded by `-query-timeout`.

A failed upstream backs off for 1 second, doubling up to 5 minutes. An upstream in backoff is asked after the healthy ones instead of being skipped, so a lone upstream is still tried during an outage.

A rule can set its own `timeout` and `retries`:

```json
{
  "example.ts.net": {
    "dns": ["tailnet://10.0.0.53", "tailnet://10.0.0.54"],
    "rewrite": "example.internal",
    "timeout": "500ms",
    "retries": 2
  }
}
```

## Dialing

A bare address uses `-dial`. The default is `tailnet`, which dials with `tsnet.Server.Dial`. `direct` dials on the host network. A `tailnet://` or `direct://` prefix on one address wins. UDP is tried first. TCP is used when UDP fails or the UDP answer has `TC` set.

`tailnet://10.0.0.53` is port 53. An unknown scheme is rejected.

Subnet routes stay off for a bare address under the default. `RouteAll` is set only when `-accept-routes` is set, when `-dial tailnet` or `TSDNSPROXY_DIAL=tailnet` is set explicitly, or when a backend uses `tailnet://`. A grant or rules reload that adds `tailnet://` does that on the first dial.

## Tailscale Service

`-service svc:dns` hosts TCP port 53 on the service VIP. UDP 53 stays on the node's own tailnet address (`-listen-addrs tailscale`). Clients of `dns.example.ts.net` must send TCP. The service does not answer UDP. MagicDNS does not always retry a silent VIP over TCP: the OS split path does not, and the `100.100.100.100` forwarder only starts TCP after the UDP attempt fails or waits 2 seconds.

`svc:dns@5353` changes the TCP port. `service:dns` is accepted as `svc:dns`. The node must have an ACL tag, from `-advertise-tags`, a tagged auth key, or workload identity. After the node is up, startup fails when a Service is configured (`-service` or `svc:` in `-listen-addrs`) and the node has no tags. PROXY protocol v2 is on, so whois still sees the client address.

Before the process can serve the name, define the Service with endpoint `tcp:53`, let `tag:tsdnsproxy` host it through `autoApprovers.services` (or approve the host in the admin console), and grant clients `dst` `svc:dns` port 53.

`k8s/service-ha.yaml` runs two replicas. Each pod has its own hostname and state Secret (`kube:tsdnsproxy-state-$(POD_NAME)`). The Role names `tsdnsproxy-state-tsdnsproxy-0` and `tsdnsproxy-state-tsdnsproxy-1`, which is why the manifest is a StatefulSet.

## HTTP

`-http-addr` serves:

- `/health`: 200 while the process should keep running, including during startup. 503 while stopping or after the DNS server fails. JSON includes `status`, `ready`, `listeners`, and tailnet state. `cap` has the capability `name`, `checked` (false until the first packet filter read), and `granted`. `rules` has `grant`, the distinct rules in grants that reach the node, and `file`, the rules in the rules file.
- `/ready`: 200 only when a DNS listener is bound and the tailnet backend is `Running`. Otherwise 503 and the body `not ready`.
- `/metrics`: Prometheus text. Counters cover queries, latency, upstream errors, translations, in-flight work, refusals, drops, and answer-cache hits, misses, and evictions. Gauges: `tsdnsproxy_cap_info{cap_name}` is always 1, `tsdnsproxy_cap_granted` is 1 when a grant for the capability reaches the node (0 until the first check), and `tsdnsproxy_rules{source="grant"|"file"}` counts loaded rules. Per-rule metrics and the caller gauge are below.

### Per-rule metrics

Each client query that reaches rule matching is counted under the rule that answered it. Queries rejected earlier (parse errors, rate limit, grant lookup failure) are not.

| Metric | Type | Meaning |
| --- | --- | --- |
| `tsdnsproxy_rule_hits_total` | counter | Queries answered under the rule, any rcode, including cache hits. |
| `tsdnsproxy_rule_nxdomain_total` | counter | NXDOMAIN answers under the rule. |
| `tsdnsproxy_rule_upstream_errors_total` | counter | Upstream asks where every upstream failed on every retry pass. |
| `tsdnsproxy_rule_upstream_duration_seconds` | histogram | Time for one upstream ask, including failures. |
| `tsdnsproxy_callers` | gauge | Distinct client addresses that sent a query within `-metrics-caller-window`. |

The per-rule metrics have two labels:

- `rule`: the configured key that matched, for example `example.internal` or `*.apps.example.internal`. `default` means no rule matched. `other` collects every rule key after the first `-metrics-rule-limit` distinct keys.
- `kind`: `forward`, `rewrite`, `authoritative`, `zone`, `static`, `ipnames`, `default`, or `refuse`. `refuse` is an unmatched name answered REFUSED under `-refuse-unmatched`.

Label values are never released. A key seen once keeps its slot until restart, so after a reload that renames rules the new names can land in `other`. Raise `-metrics-rule-limit` if `other` is busy. A rule key normally has one kind, so each metric has about `limit + 8` series, more only when a reload changes a rule's kind.

One upstream ask is one call to the rule's upstream list, which tries each server in turn and repeats the list for each retry pass, so the duration includes retries and an error is counted only when every pass failed. A zone query can make up to three asks (A, then the original type, then the fallback). Static answers make none. A cache hit makes none, except the background refresh started by serve-stale or `-cache-prefetch`, which is counted under the same rule. Status UI lookups are not counted.

`tsdnsproxy_callers` holds at most 10000 addresses. When it is full and none have expired, new addresses are not counted, so the value is a lower bound. Use `tsdnsproxy_queries_total` for volume. Callers are client IPs, not identities.

Query logs use the fields `proto`, `remote`, `name`, `type`, `rcode`, `duration`, and `err` when there is an error. Success is `debug`. `SERVFAIL` and `REFUSED` are `warn`.

## Development

```bash
go test -race ./...
go test -fuzz=FuzzHandleQuery -fuzztime=10s ./internal/dns/
golangci-lint run
govulncheck ./...
```

Go 1.27. CI runs the race detector, a short fuzz pass, golangci-lint, and `govulncheck`.

```bash
docker build -t tsdnsproxy:dev .
```

## License

[MIT License](LICENSE)
