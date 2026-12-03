# Changelog

## Unreleased

### Breaking

- Security: Peers, Queries, Access, and Lookup for another peer now fail closed. With `-ui-audit-cap` empty, no direct tailnet viewer can open them, and with `-ui-audit-groups` empty, no proxied user can (trusted tag or trusted CIDR). Before, an empty setting fell back to the view rule, so any viewer could read raw grants, other callers' queries, and the access report. Set `-ui-audit-cap` or `-ui-audit-groups` to keep those pages.
- `/api/lookup` only explains the viewer's own address unless the viewer passes an explicit audit rule: `-ui-audit-cap` held by a direct tailnet viewer, `-ui-audit-groups` for a trusted-tag proxy user, or the audit groups for a trusted-CIDR proxy user. A direct viewer's `peer` defaults to its connecting address, and another address returns 403. A proxied viewer without the audit rule must leave `peer` empty. Before, any viewer could name any peer and resolve upstream as that peer.
- One attempt against one upstream now times out after `-upstream-timeout` (`TSDNSPROXY_UPSTREAM_TIMEOUT`, default `2s`). It was a fixed `10s`, so a silent first upstream used the whole query before the next one was asked. UDP now gets a third of the remaining attempt time, at least 250ms, so TCP fallback still has time under a short deadline.
- When every upstream fails, the list is asked once more by default. `-upstream-retries` (`TSDNSPROXY_UPSTREAM_RETRIES`, default `1`, at most `5`) sets the number of extra passes. `0` restores one pass.
- An upstream in backoff is asked after the healthy ones instead of being skipped. A lone upstream that failed once no longer fails every query until its backoff ends.
- An expired cached answer is served for up to `1h` when the refresh fails or takes longer than `1.8s`. Set `-serve-stale=0` for the old behavior.
- Authoritative `translateid` lookups no longer stop at a fixed 5 seconds. The upstream policy and `-query-timeout` bound them.
- An environment value that does not parse now stops the process at startup with the variable, the value, and the flag it feeds, for example `TSDNSPROXY_CACHE_TTL="30" is not valid for -cache-ttl`. It used to fall back to the default silently. A flag set on the command line still wins over a bad environment value. Integers no longer accept trailing text such as `10abc`.
- With `-override-dns` empty, a missing `/etc/resolv.conf` or one with no `nameserver` line stops the process at startup. It used to fall back to the root name servers and then to `8.8.8.8`. An `-override-dns` with no servers in it is rejected too.

### Added

- The grant capability is logged at startup as `grant capability`. After the tailnet is up, the node reads its packet filter once a minute and logs a `warn` when no grant for the capability reaches it: once on the first check, then at most every 15 minutes while that stays true. A later grant is logged at `info`. `-rules-only` turns the warning off. `/health` adds `cap` (`name`, `checked`, `granted`) and `rules` (`grant`, `file`). New gauges: `tsdnsproxy_cap_info{cap_name}`, `tsdnsproxy_cap_granted`, and `tsdnsproxy_rules{source}` with `grant` and `file`.
- Per-rule Prometheus metrics: `tsdnsproxy_rule_hits_total`, `tsdnsproxy_rule_nxdomain_total`, `tsdnsproxy_rule_upstream_errors_total`, and the histogram `tsdnsproxy_rule_upstream_duration_seconds`, labeled `rule` (the configured key, `default`, or `other`) and `kind`. `-metrics-rule-limit` (`TSDNSPROXY_METRICS_RULE_LIMIT`, default 100) is the number of rule keys with their own label value. Later keys are labeled `other`. `tsdnsproxy_callers` is the number of distinct client addresses seen within `-metrics-caller-window` (`TSDNSPROXY_METRICS_CALLER_WINDOW`, default `5m`), capped at 10000 addresses.
- `-refuse-unmatched` (`TSDNSPROXY_REFUSE_UNMATCHED`, default `false`) answers REFUSED for a name that matches no rule, instead of forwarding it to the default upstreams. Matched rules work as before. Use it on a tailnet whose clients should only get the names you list. Per-rule metrics count those queries under `rule="default"` with `kind="refuse"`.
- Lookup explains a resolution: the peer's node, user, and tags, where its rules came from, the action, the rewritten name, whether the answer cache holds an entry (without filling it or counting a hit), and, with `forward=1`, which upstream answered. The response has `scope`: `self` or `any`.
- `-log-queries` (`TSDNSPROXY_LOG_QUERIES`, default `false`) writes each query line at `info` with the caller, matched rule, action, cache state, and the upstream that answered. At `-log-level debug` the query line carries the same fields.
- The query log and the Queries page show the upstream that answered.
- Rules accept `timeout` (Go duration, `50ms` through `10s`) and `retries` (0 through 5) to override the upstream flags for that rule. They apply to forwarded, rewritten, `translateid`, and `zone` rules, and are rejected on `static`, `ipnames`, and CIDR keys. On a zone rule, `zone.timeout` stays the budget before fallback and the rule's `timeout` bounds each attempt inside it. The Rules tab shows both.
- Serve-stale, following RFC 8767. `-serve-stale` (`TSDNSPROXY_SERVE_STALE`, default `1h`, at most `168h`, `0` off) keeps an expired answer. `-serve-stale-client-timeout` (`TSDNSPROXY_SERVE_STALE_CLIENT_TIMEOUT`, default `1.8s`) is how long a query waits on the refresh before it gets the stale answer, with TTLs set to 30 seconds. A failed refresh holds back the next one for 30 seconds and never replaces a good answer. A stored SERVFAIL is never served stale. `tsdnsproxy_cache_stale_total` counts stale answers, and the query log shows `stale`.
- `-cache-prefetch` (`TSDNSPROXY_CACHE_PREFETCH`, default `false`) refreshes a cached answer in the background when a hit finds less than a tenth of its lifetime left.
- A `zone` object on a domain rule forwards the whole zone to `dns`. A private A answer (`allowips`, default the RFC 1918 ranges) becomes a 4via6 AAAA with `translateid`. Public answers pass through. NXDOMAIN, NODATA, SERVFAIL, REFUSED, or an upstream slower than `zone.timeout` (default `1s`) is retried on `zone.fallback`, or on the default upstreams when that is empty.
- The overview Capability line is shown only when a capability granted that viewer access. Trusted-proxy viewers, and viewers with no matching capability, do not see it. The configured capability name is unchanged.
- The status UI can also listen on the host network. `-ui-local-addr` (`TSDNSPROXY_UI_LOCAL_ADDR`, default empty) is an address such as `0.0.0.0:8081`, served with `net.Listen`. `-ui-trusted-proxy-cidrs` (`TSDNSPROXY_UI_TRUSTED_PROXY_CIDRS`) lists prefixes such as `10.0.0.0/8`. A connection from one of those prefixes uses the forwarded identity headers and does not call WhoIs. A missing user header is rejected. Any other address on the local listener is rejected and is not treated as a tailnet peer. The local address requires the CIDR list. `GET /healthz` returns 200 with an empty body and does not require a viewer.

### Fixed

- Authoritative `translateid` rules (0 through 65535) pass an upstream NXDOMAIN through as NXDOMAIN and a name with no A (or, with `translateid: 0`, no AAAA) as NODATA, each with the upstream SOA. Both were SERVFAIL. Every upstream A record is answered instead of only the first, and answers keep the upstream TTL instead of a fixed 300 seconds. Upstream SERVFAIL, REFUSED, and timeouts are still SERVFAIL.
- One invalid rule in a grant object no longer drops the whole object. Only that key is dropped, and the log names it in `dropping invalid grant rule`.
- An unknown field in a grant, for example `translate_id`, is logged as `ignoring unknown field in grant rule` instead of being ignored silently. In `-rules-file` it is an error, so a misspelled field stops startup or keeps the previous rules on reload: `rule example.internal: unknown field "dnss"`.
- `dns` or `rewrite` on a CIDR key, which do nothing there, are logged as a warning.
- `-listen-addrs tailscale` binds every tailnet address of the node, IPv4 and IPv6. It bound only the first one, so a query to the IPv6 tailnet address got no answer. A bare IPv6 address in `-listen-addrs`, such as `fd7a:115c:a1e0::5`, now gets port 53 instead of being used without a port.
- Hosting a Tailscale Service checks the tags the node actually has after it comes up, instead of requiring `-advertise-tags`. A node tagged by its auth key or by workload identity can now host `-service` without `-advertise-tags`, and a `svc:` entry in `-listen-addrs` on an untagged node fails at startup with a clear message instead of failing in the listener.
- Status UI: the first click on a peer now opens its detail. Opening Queries after picking a peer no longer fills the Peer filter with an internal id that matched nothing. The Queries table fits a 1440px window, with long names wrapping and the time column showing the time of day (the full date is on hover). The Rules subtitle says the table holds ACL grants and the rules file.
- Two data races on the query path: the learned peer list was created lazily by whichever query got there first, and translating an answer could set the server's grant parser while other queries read it. Both showed up under `go test -race` with concurrent queries.

## 1.2.0 - 2026-10-20

### Breaking

- `-authkey` is now `-auth-key`. `TS_AUTHKEY` is unchanged.
- `-statedir` is now `-state-dir`. `TSDNSPROXY_STATE_DIR` is unchanged.
- `-controlurl` is now `-control-url`. `TS_CONTROLURL` is unchanged.
- `-cache-expiry` is now `-cache-ttl`. The environment variable is `TSDNSPROXY_CACHE_TTL` (a Go duration, default `5m`). The TTL must be greater than zero.
- `-verbose` and `TSDNSPROXY_VERBOSE` are gone. Use `-log-level` or `TSDNSPROXY_LOG_LEVEL`: `debug`, `info`, `warn`, or `error`. The default is `info`. `debug` is the old verbose mode.
- `-health-addr` and `TSDNSPROXY_HEALTH_ADDR` are gone. Use `-http-addr` or `TSDNSPROXY_HTTP_ADDR` (default `:8080`). That listener also serves `/metrics`.
- Upstream DNS tries UDP first. TCP is used when UDP fails or the UDP answer is truncated. Older builds always tried TCP first.
- A UDP answer that does not fit the client buffer is replaced with a truncated reply (`TC`). The buffer is 512 bytes when the query has no EDNS OPT, otherwise the advertised size, and never more than `-max-udp-bytes` (default 1232).
- `/health` returns 503 while the process is stopping or after the DNS server fails. It returns 200 during startup, before listeners bind. The JSON body includes `ready`, `listeners`, and tailnet state.
- `/ready` returns 200 only when at least one DNS listener is bound and the tailnet backend state is `Running`.
- A query must contain exactly one question. Names are limited to letters, digits, hyphen, and underscore.
- `-rate-limit` (`TSDNSPROXY_RATE_LIMIT`, queries per second per client, default `0` meaning off) refuses excess queries. `-rate-burst` defaults to 50.
- `-max-message-bytes` (`TSDNSPROXY_MAX_MESSAGE_BYTES`, default 65535) drops larger queries. `-max-inflight` defaults to 100. A TCP connection handles at most 128 queries and then closes.
- Logs are JSON. Text matching `tskey-` is replaced with `tskey-redacted`. Per-query lines are `debug`. Failures are `warn`.
- The container is distroless and runs as nonroot (uid 65532). `TSDNSPROXY_STATE_DIR` in the image is `/tmp/tsdnsproxy`.
- The Kubernetes examples run as uid 65532 with a read-only root filesystem and the runtime default seccomp profile. They no longer grant `create` on every Secret. The state Secret is declared in the manifest. The single-pod example sets `TSDNSPROXY_CAP_NAME=example.com/cap/dns` and hosts `svc:dns`.

### Added

- The status UI can sit behind a trusted identity-aware proxy. `-ui-trusted-proxy-tags` (`TSDNSPROXY_UI_TRUSTED_PROXY_TAGS`) lists node tags, for example `tag:proxy`. Only a peer with one of those tags may supply `Tailscale-User-Login`, `Tailscale-User-Name`, and `X-Tailscale-Groups`. The header names are `-ui-user-header`, `-ui-name-header`, and `-ui-groups-header`. Other peers are direct viewers and those headers are ignored. A trusted proxy with no user header is rejected. `-ui-groups` and `-ui-audit-groups` require the proxied user to be in one of those groups for the site and for Peers, Queries, and Access. A direct viewer has no groups in WhoIs, so a group check passes only when that page's capability is set and the viewer holds it. When the new flags are empty, `-ui-cap` and `-ui-audit-cap` are unchanged. Proxied viewers are shown as `via proxy`.
- Static records answer a name from the rule and do not query upstream. A key is an exact name, or a single-label wildcard such as `*.apps.example.internal`. The wildcard matches `foo.apps.example.internal` and does not match `a.b.apps.example.internal`. It does not match the apex unless `apex` is true or the apex has its own rule. Other query types, and A or AAAA when that family is not configured, are NOERROR with no answers and a synthetic SOA. `allowsrc` refuses other clients. `allowips` and `denyips` filter A answers, including the built-in blocked ranges. An exact name beats a wildcard, and a longer name beats a shorter one. Static answers use the answer cache. The Rules tab and Lookup show them.
- A read-only status site on the tailnet at `-ui-addr` (`TSDNSPROXY_UI_ADDR`, default `:80`). `-ui-addr=` or `TSDNSPROXY_UI_ADDR=-` disables it. The site shows rules, learned peers, recent queries, access counts, backends, caches, listeners, and a dry-run lookup. `-ui-history` (`TSDNSPROXY_UI_HISTORY`, default 1000) is the query log size. `0` disables the log. `-ui-cap` optionally requires a capability for every page. `-ui-audit-cap` optionally requires a capability for Peers, Queries, and Access. Any identified tailnet peer can open the site when those capabilities are empty. Auth keys are not shown, and `tskey-` text is redacted.
- DNS answers are cached by default after rewrite and 4via6 translation. `-dns-cache` (`TSDNSPROXY_DNS_CACHE`, default `true`) turns the cache on. `-cache-size` (`TSDNSPROXY_CACHE_SIZE`, default 4096) is the number of entries. `0` disables the cache. `-cache-min-ttl` defaults to `5s` and `-cache-max-ttl` defaults to `1h`. The key is the question plus a hash of the effective rules, so one peer's grant is not served to a peer with different rules. SERVFAIL is kept for 5 seconds. Truncated responses are not stored. The message ID is rewritten per query and TTLs count down. Metrics `tsdnsproxy_cache_hits_total`, `tsdnsproxy_cache_misses_total`, and `tsdnsproxy_cache_evictions_total` count cache use.
- Prometheus metrics on `/metrics`: queries, latency, upstream errors, translations, in-flight queries, refusals, and drops.
- `-query-timeout` (`TSDNSPROXY_QUERY_TIMEOUT`, default `10s`) bounds one client query, including the upstream dial.
- `SIGHUP` reload, listener shutdown, and cache cleanup wait on context instead of sleeping through a stop.
- Fuzz targets for query handling and rules parsing. CI runs golangci-lint, `govulncheck`, the race detector, and a short fuzz pass.

### Fixed

- Split DNS pointed at this node's tailnet address is answered by tsdnsproxy. MagicDNS sends those queries to PeerAPI `/dns-query`, which tsnet previously resolved itself. They now use the same handler, rules, and source-address identity as port 53.
- Upstream dials use the query context. A dial that ignores cancellation is abandoned when the deadline passes, and a late connection is closed.
- Authoritative lookups use the query context instead of `context.Background`.
- IPv6 nameservers in `/etc/resolv.conf` are joined with a port correctly.
- A down upstream can no longer overflow the health backoff shift.
- Cache loads for one key share one call. A panicking load does not leave later lookups waiting. Closing a cache twice is safe.
- `Current` on a rules file returns a copy.
- Tailscale Service accept loops close the listener when the process is canceled, so shutdown does not wait for another connection.
- Server grants used for non-tailnet clients are refreshed on the cache TTL.
