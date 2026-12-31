# Changelog

## Unreleased

### Added

- Regression tests for 4via6 outages, a cached-query benchmark, and an integration test on an in-process tailnet covering grants, subnet routes and PeerAPI.
- `-log-unmatched` (`TSDNSPROXY_LOG_UNMATCHED`, default off) periodically logs the top unmatched names with their counts and without callers.
- A `translateid` rule can set `forwardtypes` to any of `SRV`, `TXT` and `MX` to answer those types from its upstream. Address records are stripped, and HTTPS and SVCB stay suppressed. Lookup on the status page accepts `SRV`.
- A rule can set `exact` to match only its own name, and `strictfilter` to drop addresses outside `allowips` or inside `denyips` instead of passing them through. Both default to off. Older releases ignore them in an ACL grant, so deploy this release before using them.
- Unknown `TSDNSPROXY_` environment variables log a warning at startup. `-unknown-env=reject` (`TSDNSPROXY_UNKNOWN_ENV`, default `warn`) stops startup instead, and `tsdnsproxy check-config` validates flags, environment and the rules file without starting.
- `-refuse-default-upstream` (`TSDNSPROXY_REFUSE_DEFAULT_UPSTREAM`, default off) keeps matched rules off the default upstreams under `-unmatched=refuse`. A `zone` rule without `fallback` keeps its upstream answer or SERVFAILs, a `rewrite` rule without `dns` is refused, and a `service` rule without an address SERVFAILs.
- `tsdnsproxy validate [-cap-name name] [-json] file...` strictly checks rules in a tailnet policy, a list of grants, or a rules file, and exits nonzero naming each invalid rule or unknown field. `-last-good-per-rule` (`TSDNSPROXY_LAST_GOOD_PER_RULE`, default off) carries over only the rules that failed in a bad grant update. `tsdnsproxy_rules_invalid` reports invalid grant rules and rules with unknown fields, including right after a restart.
- `-peerapi-acl` (`TSDNSPROXY_PEERAPI_ACL`) checks that a PeerAPI `/dns-query` caller may reach port 53 on this node, or a DNS Service it hosts, under the packet filter. `log`, the default, answers anyway and logs `peerapi acl denied` once a minute per peer. `enforce` answers REFUSED. `off` skips the check. `tsdnsproxy_peerapi_acl_checks_total` counts the results.
- A rule can set `priority`, an integer that defaults to 0. When two rules match a name equally well, for example two grants with the same domain or CIDR key, the higher priority wins. Before this the first rule delivered won, and grant delivery order is not guaranteed. Priority never beats a more specific match, and the status page shows it next to the rule kind. Older releases log `priority` in an ACL grant as an unknown field and ignore it, and reject a rules file that uses it.
- A rule can answer NXDOMAIN: `{"blocked.example.com": {"nxdomain": true}}` returns an authoritative NXDOMAIN, with an SOA for negative caching (60 seconds), for the key and every name under it, for every query type, without asking an upstream. A longer key under it still applies. It can't be combined with any other field but `priority`, `reason`, and `exact`, or used on a CIDR or wildcard key. The status page, query log, and per-rule metrics report it as kind `nxdomain`. Before this, the closest option was an `ipnames` zone whose `allowips` held no IPv4 prefix, which answered NOERROR with no records for the key itself. Older releases reject a rules file that uses `nxdomain`, and drop an ACL grant rule that uses it.
- An `nxdomain` rule can set `reason`, up to 200 bytes of printable text such as a policy summary or a help URL. A blocked answer to a query that carries an EDNS OPT record now includes an OPT with an RFC 8914 Extended DNS Error, code 15 (Blocked), whose text is the reason or `Blocked by DNS policy`. Queries without OPT get the same answer as before, with no OPT. The answer cache keeps answers for EDNS and non-EDNS queries apart. The status page has a Blocked domains section, and `GET /api/blocked` lists the blocked keys with their reasons for anyone who can open the page. Older releases reject a rules file that uses `reason`, and log it in an ACL grant as an unknown field and ignore it.
- Opt-in flags for query handling, all off by default and listed by `-help-all`:
  - `-failover-on-rcode` (`TSDNSPROXY_FAILOVER_ON_RCODE`) tries the next upstream after a SERVFAIL or REFUSED reply and counts the reply as an upstream error, without putting the upstream in backoff. When no upstream does better, the first error reply is returned.
  - `-upstream-budget` (`TSDNSPROXY_UPSTREAM_BUDGET`) caps the total time one query spends on upstreams.
  - `-translate-soa` (`TSDNSPROXY_TRANSLATE_SOA`) adds a synthetic SOA with the upstream TTL to an answer that translation left empty, so it can be cached and served stale.
  - `-validate-replies` (`TSDNSPROXY_VALIDATE_REPLIES`) sends a random ID per upstream attempt, requires the reply's question to match, ignores mismatched UDP replies, and follows only the CNAME chain from the name asked.
  - `-require-whois` (`TSDNSPROXY_REQUIRE_WHOIS`) answers SERVFAIL when the whois lookup for a tailnet client fails and grants apply.
  - `-detach-whois` (`TSDNSPROXY_DETACH_WHOIS`) runs a shared whois lookup on its own context.
  - `-normalize-queries` (`TSDNSPROXY_NORMALIZE_QUERIES`) sends upstream a query with RD set, the standard opcode, and an EDNS record of its own, and answers NOTIMP to other opcodes.
  - `-detach-cache-load` (`TSDNSPROXY_DETACH_CACHE_LOAD`) runs a shared answer cache load on its own context, so a client that disconnects can't get a SERVFAIL cached.
- The identity header names read from a trusted UI proxy are configurable. `-ui-proxy-headers` (`TSDNSPROXY_UI_PROXY_HEADERS`) picks a preset: `tailscale`, the default, reads `Tailscale-User-Login`, `Tailscale-User-Name`, and `X-Tailscale-Groups`, and `caddy` reads `X-Tailscale-Login`, `X-Tailscale-Name`, and `X-Tailscale-Groups`. An unknown preset stops startup. `-ui-proxy-login-header`, `-ui-proxy-name-header`, and `-ui-proxy-groups-header` (`TSDNSPROXY_UI_PROXY_LOGIN_HEADER`, `TSDNSPROXY_UI_PROXY_NAME_HEADER`, `TSDNSPROXY_UI_PROXY_GROUPS_HEADER`) override one name each. The headers are still read only from `-ui-trusted-proxies` peers, and a request without the login header is still denied. Only the configured names are read, so the proxy must overwrite or strip client copies of them.
- The errors for the removed `-ui-user-header`, `-ui-name-header`, and `-ui-groups-header` now point at the new flags.
- Metrics for debugging, all with a bounded set of label values: `tsdnsproxy_unmatched_suffix_queries_total` (names that matched no rule, by suffix, query type, and rcode, up to 64 suffixes), `tsdnsproxy_rule_responses_total` (answers per rule by rcode), `tsdnsproxy_upstreams_unhealthy` and `tsdnsproxy_upstream_in_backoff`, `tsdnsproxy_whois_lookups_total`, `tsdnsproxy_whois_duration_seconds`, `tsdnsproxy_grant_fallback_total`, the tailnet view (`tsdnsproxy_tailnet_route_all`, `tsdnsproxy_tailnet_info`, `tsdnsproxy_tailnet_peers`, `tsdnsproxy_tailnet_accepted_routes`), `tsdnsproxy_cache_entries`, `tsdnsproxy_cache_capacity`, `tsdnsproxy_cache_hits_by_kind_total`, `tsdnsproxy_build_info`, `tsdnsproxy_config_info`, and `tsdnsproxy_max_inflight`. Counters with fixed labels start at 0, so alerts see them before the first event.
- `GET /api/unmatched` on the status page, for auditors, lists the top names and suffixes that matched no rule, with rcode and query type counts and recent callers.
- A `service` field on a domain rule, such as `"app.example.com": {"service": "svc:app"}`, answers A and AAAA with that Tailscale Service's VIP addresses from the netmap, and follows the VIP when the netmap changes. `addrs` are fallback addresses for when the service isn't in the netmap. With neither, the query goes to the default upstreams. `ttl` defaults to `30`. The key matches only its own name and can't be combined with other answer fields. Service rules are labeled `kind="service"` in metrics, the query log, and Lookup.

### Changed

- `tsdnsproxy_queries_total` folds query types without a name, such as `40000`, into `qtype="other"`, so clients cannot create unlimited series. Named types keep their values, such as `TypeA`, and common numbered types such as CAA and DNSKEY get names like `TypeCAA`.
- Each query does less work. Callers with identical grants in the same order share one parsed rule set, whose hash and index are computed once. These shared sets are capped at about 32 MiB, and callers past the cap take the uncached path. Also, peers are looked up by address, and `/health` and `/ready` read node status without the peer list. Answers are unchanged.
- REFUSED queries are logged at info once per name per minute, with a `suppressed` count, instead of every one at warn. `-refusal-log-interval=0` (`TSDNSPROXY_REFUSAL_LOG_INTERVAL`) restores the old behavior. SERVFAIL lines include the matched rule, backend and failed upstreams. Tailscale backend logs, including `[v1]` lines, move to debug, and errors from printf-style logging are logged at warn or error.
- The proxy always accepts subnet routes, and turns them on before it joins the tailnet. Before this, routes came on at startup only when `-override-dns` or the rules file had a `tailnet://` upstream. An upstream that only an ACL grant named turned routes on lazily at its first dial, and could fail with `connect: network is unreachable` and SERVFAIL, so proxies behaved differently depending on whether `-override-dns` was set. A bare upstream and a `tailnet://` upstream now dial the same way.
- The nameservers read from `/etc/resolv.conf` are dialed as `direct://`, so an advertised subnet route that covers a host resolver, such as the cluster DNS service, can't capture the default upstreams. Set `-override-dns` with a bare or `tailnet://` address to reach a default upstream over the tailnet.
- The error for the removed `-accept-routes` / `TSDNSPROXY_ACCEPT_ROUTES` now says that subnet routes are always accepted.
- `tsdnsproxy_upstream_errors_total` gains `dial_mode` and `reason` labels. When both UDP and TCP fail, the reason comes from both errors, so a refused or unreachable dial is no longer hidden behind the TCP error.
- `tsdnsproxy_dropped_total` gains `proto` and `reason` labels, and also counts answers too large to fit in UDP, failed writes, and recovered panics, not only a full worker pool.
- A failed identity lookup for a caller outside the tailnet's address range is cached for 30 seconds, so non-Tailscale callers don't trigger a lookup on every query.

## 1.2.1 - 2026-12-03

### Breaking

- The flags and environment variables are cut from 56 to 39. `-help` lists the 23 flags most deployments set, and `-help-all` lists all of them. Old names, and whether they were in 1.2.0:

  | Old flag / environment | In 1.2.0 | Now |
  | --- | --- | --- |
  | `-service` / `TSDNSPROXY_SERVICE` | yes | `svc:dns` in `-listen-addrs`, for example `-listen-addrs tailscale,svc:dns`. `svc:dns@5353` sets the port |
  | `-accept-routes` / `TSDNSPROXY_ACCEPT_ROUTES` | yes | `tailnet://` on the upstream. Routes turn on when any upstream uses it |
  | `-dial` / `TSDNSPROXY_DIAL` | yes | removed. A bare upstream dials with tsnet, which reaches non-tailnet addresses over the host network. `direct://` forces the host network |
  | `-dns-cache` / `TSDNSPROXY_DNS_CACHE` | yes | `-cache-size=0` |
  | `-query-timeout` / `TSDNSPROXY_QUERY_TIMEOUT` | yes | removed. The deadline is derived from the matched rule (see below) |
  | `-max-message-bytes` / `TSDNSPROXY_MAX_MESSAGE_BYTES` | yes | removed. Fixed at 65535 |
  | `-rules-only` / `TSDNSPROXY_RULES_ONLY` | yes | `-grants=false` / `TSDNSPROXY_GRANTS=false` |
  | `-cache-ttl` / `TSDNSPROXY_CACHE_TTL` | yes | `-peer-cache-ttl` / `TSDNSPROXY_PEER_CACHE_TTL` |
  | `-ui-cap` / `TSDNSPROXY_UI_CAP` | yes | an entry in `-ui-viewers` / `TSDNSPROXY_UI_VIEWERS` |
  | `-ui-groups` / `TSDNSPROXY_UI_GROUPS` | yes | entries in `-ui-viewers` |
  | `-ui-audit-cap` / `TSDNSPROXY_UI_AUDIT_CAP` | yes | an entry in `-ui-auditors` / `TSDNSPROXY_UI_AUDITORS` |
  | `-ui-audit-groups` / `TSDNSPROXY_UI_AUDIT_GROUPS` | yes | entries in `-ui-auditors` |
  | `-ui-trusted-proxy-tags` / `TSDNSPROXY_UI_TRUSTED_PROXY_TAGS` | yes | entries in `-ui-trusted-proxies` / `TSDNSPROXY_UI_TRUSTED_PROXIES` |
  | `-ui-user-header` / `TSDNSPROXY_UI_USER_HEADER` | yes | removed. Always `Tailscale-User-Login` |
  | `-ui-name-header` / `TSDNSPROXY_UI_NAME_HEADER` | yes | removed. Always `Tailscale-User-Name` |
  | `-ui-groups-header` / `TSDNSPROXY_UI_GROUPS_HEADER` | yes | removed. Always `X-Tailscale-Groups` |
  | `TSDNSPROXY_IMAGE` | yes | removed |
  | `-refuse-unmatched` / `TSDNSPROXY_REFUSE_UNMATCHED` | no | `-unmatched=refuse` / `TSDNSPROXY_UNMATCHED=refuse` |
  | `-serve-stale-client-timeout` / `TSDNSPROXY_SERVE_STALE_CLIENT_TIMEOUT` | no | removed. Fixed at 1.8 seconds |
  | `-cache-prefetch` / `TSDNSPROXY_CACHE_PREFETCH` | no | removed. Always on |
  | `-metrics-caller-window` / `TSDNSPROXY_METRICS_CALLER_WINDOW` | no | removed. Fixed at 5 minutes |
  | `-ui-trusted-proxy-cidrs` / `TSDNSPROXY_UI_TRUSTED_PROXY_CIDRS` | no | entries in `-ui-trusted-proxies` |
  | `-ui-local-addr` / `TSDNSPROXY_UI_LOCAL_ADDR` | no | removed. See below |

- Setting any removed flag or `TSDNSPROXY_*` environment variable from the table above stops startup with an error that names its replacement, for example `TSDNSPROXY_SERVICE was removed in v1.2.1; use svc:<name> in TSDNSPROXY_LISTEN_ADDRS`. Every removed variable that is set is reported at once. There is no compatibility mode: a removed variable that was ignored could stop hosting the Service, open the UI to every peer, or turn off `-unmatched=refuse` or `-grants=false` without notice. Both 1.2.0 k8s manifests set `TSDNSPROXY_SERVICE`, so update them before upgrading.
- UI access is two OR lists. `-ui-viewers` and `-ui-auditors` take capabilities (any entry with a `/`, such as `example.com/cap/dns-ui`) and group names (such as `dns-admins`). A direct viewer passes with a listed capability on its node. A proxied user is matched only on the groups the proxy forwards for them: the trusted proxy node's own capability never grants access to the users behind it. Anyone who needed both a capability and a group now needs either one: `-ui-cap example.com/cap/dns-ui -ui-groups dns-admins` becomes `-ui-viewers example.com/cap/dns-ui,dns-admins`, which lets in holders of the capability and members of the group. The same applies to `-ui-auditors`.
- `-ui-local-addr` is removed. When `-ui-trusted-proxies` lists a CIDR, the status UI is served on `-http-addr` next to `/health`, `/ready`, and `/metrics`, and only to connections from those CIDRs. Point a reverse proxy at `-http-addr` instead of the old port.
- Security: recent queries and Lookup for another peer fail closed. With `-ui-auditors` empty, nobody can see them. Before, an empty audit setting fell back to the view rule, so any viewer could read raw grants, other callers' queries, and the access report.
- `/api/lookup` only explains the viewer's own address unless the viewer is in `-ui-auditors`. A direct viewer's `peer` defaults to its connecting address, and another address returns 403. A proxied viewer who is not an auditor must leave `peer` empty. Before, any viewer could name any peer and resolve upstream as that peer.
- An unknown field in `-rules-file` is an error, so a misspelled field stops startup or keeps the previous rules on reload, for example `rule example.internal: unknown field "dnss"`. In a grant it is logged as `ignoring unknown field in grant rule` and the rest of the rule applies.
- Startup errors that used to be silent now stop the process, with every bad setting reported at once:
  - an environment value that does not parse, for example `TSDNSPROXY_PEER_CACHE_TTL="30" is not valid for -peer-cache-ttl`. It used to fall back to the default. A flag on the command line still wins over a bad environment value, and integers no longer accept trailing text such as `10abc`.
  - with `-override-dns` empty, a missing `/etc/resolv.conf` or one with no `nameserver` line. It used to fall back to the root name servers and then to `8.8.8.8`. An `-override-dns` with no servers in it is rejected too.
  - a `svc:` entry in `-listen-addrs` with a bad port or name. It used to log a warning and use port 53.
- One attempt against one upstream times out after `-upstream-timeout` (default `2s`). It was a fixed `10s`, so a silent first upstream used the whole query before the next one was asked. UDP gets a third of the attempt, at least 250ms, before TCP is tried.
- When every upstream fails, the list is asked once more by default. `-upstream-retries` (default `1`, at most `5`) sets the number of extra passes. `0` restores one pass.
- An upstream in backoff is asked after the healthy ones instead of being skipped, so a lone upstream that failed once no longer fails every query until its backoff ends.
- An expired cached answer is served for up to `1h` when the refresh fails or takes longer than 1.8 seconds. Set `-serve-stale=0` for the old behavior.
- The query deadline is derived from the matched rule instead of a fixed `10s`: the attempt timeout (rule `timeout`, or `-upstream-timeout`) times one pass plus retries (rule `retries`, or `-upstream-retries`) times the number of upstreams (rule `dns`, or the default upstreams). A `zone` rule gets twice its `zone.timeout`, and `static` and `ipnames` rules get one second. It is clamped to 1 through 30 seconds, so with the defaults and one upstream a query now gives up after 4 seconds. Authoritative `translateid` lookups follow the same deadline instead of a fixed 5 seconds.
- A cache hit with less than a tenth of its lifetime left always refreshes the answer in the background, so names that are asked often stay fresh at the cost of some extra upstream queries.
- The status UI is one page: a status line, a form to test a name with Lookup, the rules (each naming the rules file or the grant it came from), recently seen peers, and the last 100 queries with who sent each one. The Overview, Peers, Queries, Access, and Backends tabs are gone, along with `/api/access` and the query filters on `/api/queries`. `/api/peers` now lists recently seen peers: auditors get every peer with its rules and raw grant values, and other viewers get only their own peer with rule keys and kinds. `/api/config`, `/api/queries`, `/api/lookup`, and `/healthz` stay.
- The `kind` label on per-rule metrics now matches the query log and Lookup: a `translateid` from 1 through 65535 is `4via6` (it was `authoritative`), and `translateid: 0` is `authoritative` in all three (the query log said `forward` or `rewrite`).

### Added

- A rule update that fails to parse no longer drops rules that were working. Each peer keeps its last good grant rules until a grant update parses cleanly, and a clean update still removes a rule taken out on purpose. A bad rules file keeps the previous rules, as before. `/health` shows `rules.file_error`, `rules.grant_error`, and `rules.grant_error_peers` while last good rules are in use. `tsdnsproxy_rules_last_good{source}` and `tsdnsproxy_rules_parse_errors_total{source}` report the same.
- `-unmatched=refuse` answers REFUSED for a name that matches no rule instead of forwarding it to the default upstreams. Use it on a tailnet whose clients should only get the names you list. Per-rule metrics count those queries under `rule="default"` with `kind="refuse"`.
- The grant capability is logged at startup as `grant capability`. After the tailnet is up, the node reads its packet filter once a minute and logs a `warn` when no grant for the capability reaches it: once on the first check, then at most every 15 minutes while that stays true. `-grants=false` turns the warning off. `/health` adds `cap` (`name`, `checked`, `granted`) and `rules` (`grant`, `file`). New gauges: `tsdnsproxy_cap_info{cap_name}`, `tsdnsproxy_cap_granted`, and `tsdnsproxy_rules{source}`.
- Per-rule Prometheus metrics: `tsdnsproxy_rule_hits_total`, `tsdnsproxy_rule_nxdomain_total`, `tsdnsproxy_rule_upstream_errors_total`, and `tsdnsproxy_rule_upstream_duration_seconds`, labeled `rule` and `kind`. `-metrics-rule-limit` (default 100) is the number of rule keys with their own label value. `tsdnsproxy_callers` counts distinct client addresses seen in the last 5 minutes, capped at 10000.
- Lookup explains a resolution: the peer's node, user, and tags, where its rules came from, the action, the rewritten name, whether the answer cache holds an entry, and, with `forward=1`, which upstream answered.
- `-log-queries` writes each query line at `info` with the caller, matched rule, action, cache state, and the upstream that answered.
- Rules accept `timeout` (`50ms` through `10s`) and `retries` (0 through 5) to override the upstream flags for that rule, on forwarded, rewritten, `translateid`, and `zone` rules.
- Serve-stale, following RFC 8767. `-serve-stale` (default `1h`, at most `168h`, `0` off) keeps an expired answer. A query waits 1.8 seconds on the refresh before it gets the stale answer, with TTLs set to 30 seconds. `tsdnsproxy_cache_stale_total` counts stale answers.
- A `zone` object on a domain rule forwards the whole zone to `dns`. A private A answer (`allowips`, default the RFC 1918 ranges) becomes a 4via6 AAAA with `translateid`, and public answers pass through. An empty, failed, or slow answer is retried on `zone.fallback`, or on the default upstreams.
- `-help-all` lists the advanced flags that `-help` leaves out.

### Fixed

- Authoritative `translateid` rules pass an upstream NXDOMAIN through as NXDOMAIN and a name with no A (or, with `translateid: 0`, no AAAA) as NODATA, each with the upstream SOA. Both were SERVFAIL. Every upstream A record is answered instead of only the first, and answers keep the upstream TTL instead of a fixed 300 seconds.
- One invalid rule in a grant object no longer drops the whole object. Only that key is dropped, and the log names it in `dropping invalid grant rule`.
- `dns` or `rewrite` on a CIDR key, which do nothing there, are logged as a warning.
- `-listen-addrs tailscale` binds every tailnet address of the node, IPv4 and IPv6. It bound only the first one. A bare IPv6 address in `-listen-addrs` now gets port 53.
- Hosting a Tailscale Service checks the tags the node actually has after it comes up, instead of requiring `-advertise-tags`. A node tagged by its auth key or by workload identity can host `svc:dns`, and an untagged node fails at startup with a clear message.
- Two data races on the query path, in the learned peer list and the grant parser, found with `go test -race`.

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
