# Troubleshooting

Three checks find most problems:

1. Ask the proxy directly from the device that fails: `dig @100.64.0.53 nas.home.example.com AAAA`. This skips MagicDNS and split DNS.
2. Run with `-log-level debug`. Each query logs who asked, the capabilities they hold, and how many rules matched.
3. Open the status page (`http://tsdnsproxy/`) and use "Test a name". Auditors can test as another device's IP. Tick "Resolve upstream" to actually send the query. The Peers section shows the rules each device gets and which grant they came from.

Examples use the setup from [getting-started.md](getting-started.md): proxy at `100.64.0.53`, device at `100.64.0.7`, zone `home.example.com`, site 1 at `10.0.0.0/8`.

## The name goes to public DNS instead

The device has no matching rule, so it was forwarded to the default upstreams. You usually see NXDOMAIN, or a `10.x` address you can't reach.

- Cap name mismatch. The proxy reads one capability, `-cap-name`, and ignores the rest. Compare `"cap_name"` in the startup log with the key under `"app"` in your policy. It's exact and case sensitive, and `https://example.com/cap/dns` is not `example.com/cap/dns`. The debug log shows it too:

  ```text
  [v] client capabilities: map[example.com/cap/dnsproxy:[...]]
  [v] parsed 0 grant configs for client laptop.example.ts.net from example.com/cap/dns
  ```

- The grant's `dst` isn't the proxy. The proxy only sees capabilities granted toward itself.
- The grant's `src` doesn't cover this device or user.
- The policy changed in the last minute. Grants are cached per device for `-peer-cache-ttl` (`1m`).
- The device isn't on the tailnet, for example a LAN host hitting a `0.0.0.0` listener. It can't be identified, so it gets the rules file, or the proxy's own grants.

The proxy also checks once a minute whether any grant for its cap name reaches it, and logs a `warn` if not. `/health` and `/metrics` show the same thing.

## Some rules are missing

The capability arrives but a rule doesn't apply. `tsdnsproxy validate -cap-name <name> policy.hujson` finds these ahead of time. At runtime the log says why:

- `"msg":"dropping invalid grant rule"`: a bad value, like `"translateid": "1"` or `70000`. Only that key is affected. If the device had a good version of it before, it keeps that and you'll also see `"msg":"grant update failed to parse; keeping last good rules"`. A brand new bad key is just dropped.
- `"msg":"ignoring unknown field in grant rule"`: a misspelled field like `allow_ips`. The rule is used without it, so a typo in `translateid` gives you a plain forward with no translation.
- `"msg":"failed to unmarshal grant"`: the grant value isn't a JSON object. The device keeps the rules it had before.
- `"msg":"dns and rewrite do nothing on a CIDR key"`: put them on the domain rule.
- `"msg":"dropping ipnames zone with conflicting settings"`: two grants define the same `ipnames` zone differently.
- A CIDR key with no translating domain rule does nothing. See [CIDR keys](4via6.md#cidr-keys).

If two grants give one device the same key, the one with the higher `priority` wins. With equal priorities either may win, so set `priority` or define each key once per device.

## It works on one tailnet but not another

A proxy belongs to one tailnet. Check each of these on the tailnet that fails:

- The DNS rules grant is in this tailnet's policy.
- `-cap-name` matches this tailnet's policy.
- The split DNS nameserver is this tailnet's proxy IP.
- Devices have a grant to the proxy on `udp:53` and `tcp:53`.
- The routes are advertised and approved here. Site ids are per tailnet.
- For a proxy shared into another tailnet, the device's tailnet decides its DNS settings, and the proxy's tailnet decides its capabilities. `autogroup:member` may not match users from the other tailnet.

## DNS works but the host is unreachable

If `dig @100.64.0.53 nas.home.example.com AAAA` gives the right address, DNS is fine. Check the route:

- Linux devices need `tailscale set --accept-routes`.
- The device needs a grant to the 4via6 route, like `fd7a:115c:a1e0:b1a:0:1:a00:0/104`.
- The router's route covers the answer. Convert it back with `tailscale debug via fd7a:115c:a1e0:b1a:0:1:a01:203/128` and compare. See [route lengths](4via6.md#prefix-lengths-104-is-not-the-site).
- The app only asks for A. A translated name has no A record. See [A-only clients](4via6.md#a-only-and-aaaa-only-clients).

## SERVFAIL

The query log line is `warn`. Its `err`, `zone`, `upstream` and `failed_upstreams` fields say why.

- `failed to process query from ...: backend query: all backends failed`: the proxy can't reach the upstream.
  - A resolver behind a subnet router needs a route that the router advertises and that is approved. The proxy accepts subnet routes at startup; you'll see `setting RouteAll=true` (or `RouteAll already enabled`) in the log before the tailnet comes up. A `connect: network is unreachable` dial error means no accepted route covers the resolver.
  - A 4via6 route only covers IPv6. The proxy dials the resolver over IPv4, so it needs a plain route like `10.0.0.53/32`, or it has to run inside the site and use `direct://`.
  - The proxy needs a grant to the resolver on port 53.
- An upstream that failed is tried last for up to 5 minutes. `tsdnsproxy_upstream_in_backoff` shows which.
- `upstream answered ServerFailure`: on a `translateid` rule, an upstream SERVFAIL, REFUSED, or timeout becomes SERVFAIL. NXDOMAIN and empty answers pass through.
- `query timeout from ...`: the whole query ran out of time. Raise `-upstream-budget` (default `8s`) if slow upstreams need longer.
- Every attempt times out although the resolver is up: it may not echo the question in its replies. Try `-validate-replies=false`.
- `whois <addr>: ...`: the proxy couldn't identify the device. `-require-whois=false` falls back to the proxy's own grants.
- A rewrite that makes the name too long for DNS.

SERVFAIL is cached for 5 seconds.

## The A query is empty

Expected for a translated name. The address is in the AAAA answer. IPv4-only apps and plain `dig` can't use these names. See [A-only clients](4via6.md#a-only-and-aaaa-only-clients).

## dig works, MagicDNS doesn't

- `tailscale dns status` on the device should list your zone with the proxy's IP.
- The device was started with `--accept-dns=false`.
- MagicDNS may send DNS-over-HTTPS to the proxy's PeerAPI instead of port 53. The query log shows `"proto":"peerapi"`. If no query shows up at all, the device isn't sending to this proxy.
- A Tailscale Service (`svc:dns`) only answers TCP. A nameserver pointed at the Service IP can stall on UDP.

## Nothing answers on port 53

- `-listen-addrs tailscale` listens inside the tailnet node, not on the host. Docker `-p 53:53` doesn't reach it. Add `0.0.0.0` to `-listen-addrs` only if non-tailnet clients on a trusted network need it.
- The startup log lists what's bound: `listening on 100.64.0.53:53 (UDP)` and `(TCP)`.
- Devices need a grant to the proxy on both `udp:53` and `tcp:53`. Big answers retry over TCP.
- `/ready` stays 503 until a listener is up and the node is `Running`.

## REFUSED

- `-unmatched=refuse` is set and nothing matched. The debug log shows `refusing <name>: no rule matches`.
- `peerapi acl denied`: the device has neither a grant to port 53 on the proxy nor a grant under `-cap-name`.
- `-refuse-default-upstream` is set and the rule has no `dns`.
- `tsdnsproxy_refused_total` rises: a device went over `-rate-limit` (default 500 per second). Raise it, or set `0`, for a client that forwards for many users.
- A `static` or `ipnames` rule with `allowsrc` refuses devices outside it.

When the proxy is overloaded it drops queries instead, and logs `worker pool full`. `-max-inflight` is the limit.

## A change takes a while to show up

| Cache | How long | Flag |
| --- | --- | --- |
| grants per device | `1m` | `-peer-cache-ttl` |
| answers | the answer's TTL, `5s` to `1h` | `-cache-min-ttl`, `-cache-max-ttl` |
| SERVFAIL | 5 seconds | none |
| failed upstream | up to 5 minutes | none |

Restarting the proxy clears all of them. Devices and MagicDNS cache too.

## The status page says forbidden behind a reverse proxy

- The proxy must be in `-ui-trusted-proxies`, by tag or CIDR. Otherwise its identity headers are ignored and it is treated as a device of its own.
- The proxy must send the login header tsdnsproxy reads. A missing or empty login header is denied. The log line `status ui viewer ... via proxy denied` shows what was read.
- Header names differ between proxies. `-ui-proxy-headers caddy` reads `X-Tailscale-Login`, `X-Tailscale-Name`, and `X-Tailscale-Groups`. `-ui-proxy-login-header` and its siblings set any single name.
- A proxied user also needs a group from `-ui-viewers` or `-ui-auditors` in the groups header, unless the proxy is a CIDR and `-ui-viewers` lists no groups.

## Rules file

- A bad file at startup stops the process with `rules file: ...`. `tsdnsproxy check-config` runs the startup checks without starting.
- Unknown fields are errors in the file, not warnings: `rule home.example.com: unknown field "dnss"`.
- A bad edit later keeps the old rules and logs `"msg":"rules reload failed"`.
- A good reload logs `"msg":"reloaded rules"`. The file is checked every 2 seconds, and `SIGHUP` reloads now.
- `-grants=false` without `-rules-file` stops at startup.
