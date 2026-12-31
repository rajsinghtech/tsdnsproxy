# 4via6 guide

4via6 lets several sites use the same IPv4 range. The subnet router at each site advertises an IPv6 route with the site id built in, and devices reach `10.1.2.3` at site 1 through an IPv6 address. tsdnsproxy puts those IPv6 addresses in DNS answers.

The examples here are checked by the tests, so they match the code.

## Address layout

A 4via6 address is 128 bits:

| Bits | Value |
| --- | --- |
| 0 to 63 | `fd7a:115c:a1e0:b1a` (the via range, `fd7a:115c:a1e0:b1a::/64`) |
| 64 to 95 | site id, 32 bits. tsdnsproxy and `tailscale debug via` allow 0 through 65535, so the first 16 bits are always `0`. |
| 96 to 127 | the IPv4 address |

So the address reads `fd7a:115c:a1e0:b1a:0:<site>:<ip high 16 bits>:<ip low 16 bits>`, all in hex.

| Site | IPv4 | 4via6 address |
| --- | --- | --- |
| 1 | `10.0.0.1` | `fd7a:115c:a1e0:b1a:0:1:a00:1` |
| 1 | `10.1.2.3` | `fd7a:115c:a1e0:b1a:0:1:a01:203` |
| 7 | `10.1.2.3` | `fd7a:115c:a1e0:b1a:0:7:a01:203` |
| 10 | `10.0.0.0` | `fd7a:115c:a1e0:b1a:0:a:a00:0` |
| 300 | `192.168.1.0` | `fd7a:115c:a1e0:b1a:0:12c:c0a8:100` |
| 65535 | `10.0.0.1` | `fd7a:115c:a1e0:b1a:0:ffff:a00:1` |
| 0 | `10.0.0.1` | `fd7a:115c:a1e0:b1a::a00:1` |

The site id is decimal in a grant (`"translateid": 10`) and hex in the address (`:a:`). Site 10 is not `:10:`.

`tailscale debug via` converts both ways:

```console
$ tailscale debug via 1 10.0.0.0/8
fd7a:115c:a1e0:b1a:0:1:a00:0/104
$ tailscale debug via fd7a:115c:a1e0:b1a:0:1:a00:0/104
site 1 (0x1), 10.0.0.0/8
```

It reads the site id as decimal, or hex with `0x`. A leading zero is read as octal, so `010` is site 8. Write site ids without leading zeros.

## Prefix lengths: /104 is not the site

The route length is the IPv4 prefix length plus 96.

| Site 1 IPv4 range | 4via6 route |
| --- | --- |
| `0.0.0.0/0` (the whole site) | `fd7a:115c:a1e0:b1a:0:1::/96` |
| `10.0.0.0/8` | `fd7a:115c:a1e0:b1a:0:1:a00:0/104` |
| `172.16.0.0/12` | `fd7a:115c:a1e0:b1a:0:1:ac10:0/108` |
| `10.1.0.0/16` | `fd7a:115c:a1e0:b1a:0:1:a01:0/112` |
| `10.1.2.0/24` | `fd7a:115c:a1e0:b1a:0:1:a01:200/120` |
| `10.0.0.1/32` | `fd7a:115c:a1e0:b1a:0:1:a00:1/128` |

Common mix-ups:

- `/104` covers `10.0.0.0/8` at one site, not every address at that site. `172.16.5.5` at site 1 is outside it. The whole site is `/96`.
- A router that advertises `10.1.0.0/16` at site 1 advertises `/112`. Answers for `10.2.0.5` still map to site 1 (`fd7a:115c:a1e0:b1a:0:1:a02:5`), but no route covers them.
- Use the network address when you compute a route. The math does not mask host bits: `tailscale debug via 1 10.1.2.3/8` prints `fd7a:115c:a1e0:b1a:0:1:a01:203/104`, which is not the route for `10.0.0.0/8`.
- Access grants for clients name the IPv6 route (`fd7a:115c:a1e0:b1a:0:1:a00:0/104`), because that is the destination clients send to.

## Match allowips to the advertised route

tsdnsproxy does not read the routes a subnet router advertises. It translates any IPv4 answer that the rule permits. Keep `allowips` equal to, or inside, the IPv4 range behind the advertised route.

Which answers get translated:

- `denyips` always wins.
- A non-empty `allowips` translates only addresses inside it.
- With `allowips` empty, every IPv4 address is translated except the built-in blocks: `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`, and `100.64.0.0/10`. That includes public addresses.

Worked example, rule `example.internal` with `translateid: 1`:

| Upstream A | `allowips: ["10.0.0.0/8"]` AAAA | `allowips` empty AAAA |
| --- | --- | --- |
| `10.1.2.3` | `fd7a:115c:a1e0:b1a:0:1:a01:203` | `fd7a:115c:a1e0:b1a:0:1:a01:203` |
| `172.16.5.5` | none | `fd7a:115c:a1e0:b1a:0:1:ac10:505` |
| `192.0.2.10` | none | `fd7a:115c:a1e0:b1a:0:1:c000:20a` |
| `100.64.0.9` | none | none |

With `allowips` empty, `192.0.2.10` gets a site 1 address that nothing routes. Set `allowips`.

## Names whose answers fall outside the range

For an authoritative rule (`translateid` 1 through 65535), an address that is not translated is passed through:

| Query | Answer inside the range | Answer outside the range |
| --- | --- | --- |
| A | NOERROR, no records, with a synthetic SOA | the upstream A, unchanged |
| AAAA | one 4via6 AAAA | NOERROR, no records |

So `web.example.internal` at `192.0.2.10` still works for IPv4 clients, and returns nothing for AAAA.

Set `"strictfilter": true` on the rule to drop addresses outside the range, and `"exact": true` to match only the key itself.

How a translating rule differs from plain forwarding:

- The proxy asks the upstream for A, even for an AAAA query. The upstream's own AAAA records are ignored.
- Every A record is used. `10.1.2.3` and `10.1.2.4` for one name give two AAAA records.
- Answers keep the upstream TTL.
- An upstream NXDOMAIN is NXDOMAIN. A name with no A record (for example AAAA only) is NOERROR with no records. Both carry the upstream SOA, so they can be cached.
- An upstream SERVFAIL, REFUSED, or timeout is SERVFAIL.
- Other types, such as MX or TXT, are NOERROR with no records and are not sent upstream. List `SRV`, `TXT` or `MX` in `forwardtypes` to answer them.

A `zone` rule differs in that an empty or failed answer goes to the fallback resolvers, and other types are forwarded. See [Zone forwarding](../README.md#zone-forwarding).

`translateid: 0` is authoritative without translation. A returns the upstream A records and AAAA the upstream AAAA records, with the same NXDOMAIN and NODATA handling.

## CIDR keys

A CIDR key picks a different site for addresses inside it. The longest matching prefix wins over the domain rule's `translateid`.

```json
{
  "example.internal": { "dns": ["tailnet://10.0.0.53"], "translateid": 1, "allowips": ["10.0.0.0/8"] },
  "10.1.0.0/16": { "translateid": 2 },
  "172.16.0.0/12": { "translateid": 3 }
}
```

| Upstream A | AAAA answer |
| --- | --- |
| `10.1.2.3` | `fd7a:115c:a1e0:b1a:0:2:a01:203` (site 2, from the CIDR key) |
| `172.16.5.5` | `fd7a:115c:a1e0:b1a:0:3:ac10:505` (site 3, even though the domain `allowips` does not cover it) |
| `10.9.0.1` | `fd7a:115c:a1e0:b1a:0:1:a09:1` (site 1, from the domain rule) |

Two CIDR keys with the same prefix, from different grants, are settled by `priority` like domain rules.

With `"strictfilter": true` on the domain rule, its own `allowips` and `denyips` apply first, so an address outside them is dropped even when a CIDR key covers it.

A CIDR key is only consulted when the matching domain rule translates: `translateid` 1 through 65535, or a `zone` rule. With `translateid` omitted, negative, or `0`, CIDR keys have no effect. A CIDR key alone, with no domain rule for the name, does nothing.

## A-only and AAAA-only clients

A translated name has only an AAAA answer. What a client sees depends on what it asks:

| Client | Translated name | Name outside the range |
| --- | --- | --- |
| Asks A and AAAA (most resolvers and browsers) | connects over the 4via6 address | connects over IPv4 |
| Asks A only (IPv4-only apps, `curl -4`, plain `dig`) | no address | IPv4 address |
| Asks AAAA only (`ping -6`, `dig AAAA`) | 4via6 address | no address |

A client that asks A only cannot use a translated name. For those, either:

- serve the name with `translateid: 0` or plain forwarding and give the client a normal IPv4 subnet route, or
- use [Encoded names](../README.md#encoded-names) with `"a": "always"`, or `"a": "direct"` with `directsrc` for specific clients.

The client also has to accept the 4via6 route. Linux clients need `tailscale set --accept-routes`.

## Encoded names

An `ipnames` zone builds the same address from the name, without an upstream. With `"siteid": 1` and `"allowips": ["10.0.0.0/8"]` on `site.example`:

| Name | A | AAAA |
| --- | --- | --- |
| `10-1-2-3.site.example` | NOERROR, no records (default `"a": "never"`) | `fd7a:115c:a1e0:b1a:0:1:a01:203` |
| `192-0-2-1.site.example` | NXDOMAIN (outside `allowips`) | NXDOMAIN |
| `10-01-2-3.site.example` | NXDOMAIN (leading zero) | NXDOMAIN |

Unlike a translated domain rule, an address outside the range is NXDOMAIN, not passed through.
