# Troubleshooting

Start with three checks. Most problems show up in one of them.

1. Ask the proxy directly from the failing client: `dig @100.64.0.53 nas.example.internal AAAA`. This skips MagicDNS and split DNS.
2. Turn on debug logs with `-log-level debug` (or `TSDNSPROXY_LOG_LEVEL=debug`). Each query then logs the client identity, the capabilities it holds, and how many grants were parsed. Logs are JSON lines.
3. Open the status UI (`http://tsdnsproxy/`, `-ui-addr`). The Peers page shows the rules each client got. Lookup, or `/api/lookup?name=nas.example.internal&type=AAAA&peer=100.64.0.7`, shows the rule a client would hit. Add `forward=1` to also run the query.

The examples use the setup from [getting-started.md](getting-started.md): proxy at `100.64.0.53`, client at `100.64.0.7`, zone `example.internal`, site 1 at `10.0.0.0/8`.

## Contents

- [Resolves on one tailnet but not another](#resolves-on-one-tailnet-but-not-another)
- [Resolves for one client but not another](#resolves-for-one-client-but-not-another)
- [Capability name mismatch](#capability-name-mismatch)
- [A grant is ignored](#a-grant-is-ignored)
- [Route approved but name still fails](#route-approved-but-name-still-fails)
- [SERVFAIL](#servfail)
- [A query returns no answer](#a-query-returns-no-answer)
- [dig to the proxy works, MagicDNS does not](#dig-to-the-proxy-works-magicdns-does-not)
- [Nothing answers on port 53](#nothing-answers-on-port-53)
- [REFUSED](#refused)
- [A change takes minutes to show up](#a-change-takes-minutes-to-show-up)
- [Rules file problems](#rules-file-problems)

## Resolves on one tailnet but not another

A proxy node belongs to one tailnet, and everything it needs lives in that tailnet. When you run tsdnsproxy on two tailnets, check each item on the tailnet where the name fails:

- **Policy grant.** The capability grant has to be in this tailnet's policy file. A grant in the other tailnet's policy does nothing here.
- **Capability name.** Each proxy reads only `-cap-name`. If one tailnet's policy uses `example.com/cap/dns` and the other uses a different key, set `-cap-name` per proxy. See [Capability name mismatch](#capability-name-mismatch).
- **Split DNS nameserver.** The nameserver address in this tailnet's DNS settings must be this tailnet's proxy. `100.64.0.53` in one tailnet can be a different node, or nothing, in another.
- **Port 53 grant.** Clients in this tailnet need a grant to the proxy on `udp:53` and `tcp:53`.
- **Routes.** The 4via6 route and any route to the upstream resolver must be advertised and approved in this tailnet. Site ids are per tailnet, so the same name may need a different `translateid` here.
- **Shared nodes.** If the proxy is shared into another tailnet, the client's own tailnet decides its DNS settings, and the proxy's tailnet policy decides its capabilities. Selectors such as `autogroup:member` may not match a user from another tailnet. Check what the proxy actually sees: in debug logs, `[v] client capabilities:` lists the capability keys for that client, and `[v] parsed 0 grant configs` means none matched.

When no grant matches, the query is not refused. It goes to the default upstreams (`-override-dns`, or the proxy host's resolvers), so the failing tailnet often gets NXDOMAIN or an untranslated private A record instead of an error.

## Resolves for one client but not another

Rules come from the capabilities each client holds, so two clients can get different answers from the same proxy.

- A client with no matching grant is forwarded to the default upstreams. It may get NXDOMAIN, or a plain `10.x` A record it cannot reach. The zone rule test `TestZoneCallerWithoutCapGetsPublicAnswer` shows this on purpose.
- Grants are cached per node name for `-cache-ttl` (default `5m`). A client added to a grant a minute ago may still use old rules.
- If two grants that apply to one client both define the same key, one of them wins. Which one is not configurable. Define each key once per client.
- A rules file applies to every client. An ACL grant for the same key replaces the file rule for clients that hold it, unless `-rules-only` is set.
- Clients that are not tailnet peers, such as a LAN host querying a `0.0.0.0` listener, cannot be identified. They get the rules file when one is set, or else the grants the proxy node receives for its own address. Debug logs show `[v] whois failed for <addr> (...), using server grants`.

## Capability name mismatch

tsdnsproxy reads exactly one capability, named by `-cap-name`. Every other capability is ignored without a warning.

Symptoms: names fall through to the default upstreams, the Peers page shows no rules for the client, and debug logs show:

```text
[v] client capabilities: map[example.com/cap/dnsproxy:[...]]
[v] parsed 0 grant configs for client laptop.example.ts.net from example.com/cap/dns
```

Check:

- The startup line `"msg":"configuration"` shows `"cap_name"`. Compare it with the key under `"app"` in the policy.
- The match is exact and case sensitive. `https://example.com/cap/dns` and `example.com/cap/dns` are different keys. `-cap-name` accepts an `http://` or `https://` prefix, but it is not stripped, so use the same form in both places.
- The program default is not `example.com/cap/dns`. `example-acl.json` and `k8s/deployment.yaml` both set `-cap-name` explicitly for that reason.
- A name that is not shaped like `domain/path` stops the process at startup with `invalid cap-name: ...`.

## A grant is ignored

The capability arrives, but its rules are missing.

- **A grant value that is not a JSON object.** The log shows `"msg":"failed to unmarshal grant"` with an `index`, and that grant object is dropped.
- **A bad rule.** A wrong type, for example `"translateid": "1"`, or an invalid rule, for example `static cannot be combined with translateid for app.example.internal` or `translateid 70000 for example.internal is outside 0-65535`. The log shows `"msg":"dropping invalid grant rule"` with the `rule` key and the reason. Only that key is dropped. The other keys in the same grant object still apply.
- **A misspelled field name.** Field matching is case insensitive (`translateID` works), but `translate_id` or `allow_ips` is not a field. The log shows `"msg":"ignoring unknown field in grant rule"` with the `rule` key, and the rule is used without that field. A rule with `dns` and a misspelled `translateid` becomes a plain forwarding rule with no translation.
- **`dns` or `rewrite` on a CIDR key.** They do nothing there. The log shows `"msg":"dns and rewrite do nothing on a CIDR key"`. Put them on the domain rule.
- **Conflicting `ipnames` zones.** Two grants that define the same `ipnames` zone with different settings log `"msg":"dropping ipnames zone with conflicting settings"`, and that zone is dropped for the client.
- **A CIDR key with no translating domain rule.** CIDR keys only change the site for a domain rule with `translateid` 1 through 65535 or a `zone` rule. See [CIDR keys](4via6.md#cidr-keys).

## Route approved but name still fails

DNS and routing are separate. First check which half fails:

```console
$ dig @100.64.0.53 nas.example.internal AAAA +short
fd7a:115c:a1e0:b1a:0:1:a01:203
```

If that prints the expected address, DNS works and the problem is the route from the client:

- **The client does not accept routes.** Linux clients need `tailscale set --accept-routes`.
- **No access grant to the via route.** The client needs a grant whose `dst` covers the IPv6 route, for example `fd7a:115c:a1e0:b1a:0:1:a00:0/104`.
- **The route does not cover the answer.** The router advertises a narrower range than `allowips`, or a different site. Convert the answer back with `tailscale debug via fd7a:115c:a1e0:b1a:0:1:a01:203/128` and compare it with the advertised route. See [Prefix lengths](4via6.md#prefix-lengths-104-is-not-the-site).
- **The app asks for A only.** A translated name has no A record. See [A query returns no answer](#a-query-returns-no-answer).

If the dig returns SERVFAIL, the proxy cannot reach its upstream resolver, even though the route is approved:

- **Bare upstream address.** `"dns": ["10.0.0.53:53"]` with the default `-dial tailnet` dials through the tailnet without accepting subnet routes. Use `tailnet://10.0.0.53:53`, or set `-accept-routes`. When routes are turned on you see `setting RouteAll=true via EditPrefs...` in the log.
- **No route to the resolver itself.** A 4via6 route covers IPv6 addresses only. The proxy dials `10.0.0.53` over IPv4, so it needs a plain IPv4 route such as `10.0.0.53/32`, or it must run inside the site and use `direct://`.
- **No access grant for the proxy.** The proxy node needs a grant to the resolver on port 53, for example `src: tag:tsdnsproxy`, `dst: 10.0.0.53/32`.
- **Backoff after earlier failures.** See [SERVFAIL](#servfail).

## SERVFAIL

The `"msg":"query"` log line for a SERVFAIL is logged at `WARN`. The line before it usually says why.

- **Upstream failure on a translating rule.** With `translateid` 0 through 65535, an upstream SERVFAIL, REFUSED, or timeout is SERVFAIL. The log shows `authoritative <name> A: ...` with the reason. An upstream NXDOMAIN, or a name with no A record, is passed through as NXDOMAIN or NODATA.
- **Upstream unreachable.** `failed to process query from ...: backend query: all backends failed, last error: ...` or `backend query failed for ...`.
- **`no backends available`.** Every upstream for the rule is in backoff after failures. Backoff doubles per failure up to 5 minutes. A fixed route can still fail until that expires, or until the process restarts.
- **Timeout.** `query timeout from ...` after `-query-timeout` (default `10s`). Each upstream lookup in authoritative mode also has its own 5 second limit.
- **Rewrite too long.** A rewrite that makes a name longer than DNS allows is SERVFAIL.

A SERVFAIL answer is cached for 5 seconds.

## A query returns no answer

This is expected for a translated name. With `translateid` 1 through 65535, or a `zone` rule, an A query for a name whose address is translated returns NOERROR with no records. The AAAA query carries the address.

Clients that only ask for A, such as IPv4-only apps or plain `dig`, cannot use these names. See [A-only and AAAA-only clients](4via6.md#a-only-and-aaaa-only-clients).

## dig to the proxy works, MagicDNS does not

- **No split DNS route.** `tailscale dns status` on the client should list `example.internal` with the proxy's address. The setting is per tailnet.
- **The client ignores tailnet DNS.** A client started with `--accept-dns=false` does not use MagicDNS.
- **PeerAPI path.** When the split DNS nameserver is a tailnet address, MagicDNS may send DNS-over-HTTPS to the proxy's PeerAPI instead of port 53. The query log shows `"proto":"peerapi"`. If no query shows up at all, the client is not sending to this proxy.
- **Service VIP over UDP.** A Tailscale Service hosted with `-service svc:dns` answers TCP only. A nameserver pointed at the Service address may stall on UDP. See [Tailscale Service](../README.md#tailscale-service).
- Compare with `tailscale dns query nas.example.internal AAAA`, which asks the client's own MagicDNS resolver.

## Nothing answers on port 53

- `-listen-addrs tailscale` binds port 53 on the node's first tailnet address, normally the IPv4 `100.x` one. A query to the node's IPv6 tailnet address gets no answer. Add the address to `-listen-addrs` if you need it.
- The `tailscale` listener runs inside the tsnet node, not on the host network. Publishing port 53 with Docker `-p` does not reach it. Use `0.0.0.0` in `-listen-addrs` for host network clients.
- The startup log lists the bound addresses: `listening on 100.64.0.53:53 (UDP)` and `(TCP)`.
- Clients need a grant to the proxy on `udp:53` and `tcp:53`. Large answers set `TC` on UDP and the client retries on TCP, so allow both.
- `/ready` returns 503 until a listener is bound and the node is `Running`.

## REFUSED

- `refusing <addr>: rate limit`: the client went over `-rate-limit` and `-rate-burst`.
- An `ipnames` or `static` rule with `allowsrc` refuses clients outside those prefixes.
- An `ipnames` query with a class other than `IN` is refused.

When the server is busy it drops the query instead. The log shows `dropping UDP query from ...: worker pool full` and `-max-inflight` is the limit.

## A change takes minutes to show up

Several caches sit between a policy change and an answer:

| Cache | Lifetime | Flag |
| --- | --- | --- |
| whois and grants, per client | `5m` | `-cache-ttl` |
| answers | answer TTL, clamped to `5s` through `1h` | `-cache-min-ttl`, `-cache-max-ttl`, `-cache-size` |
| SERVFAIL | 5 seconds | none |
| failed upstream backoff | up to 5 minutes | none |

Restarting the proxy clears all of them. Clients and MagicDNS also cache answers on their side.

## Rules file problems

- A bad file at startup stops the process with `rules file: ...`.
- A field the schema does not define is an error in the rules file, not a warning: `rule example.internal: unknown field "dnss"`.
- A bad edit later keeps the previous rules and logs `"msg":"rules reload failed"` once per distinct error.
- A successful reload logs `"msg":"reloaded rules"`. The file is checked every 2 seconds, and `SIGHUP` reloads it at once.
- `-rules-only` without `-rules-file` stops the process at startup.
