# Getting started

This takes a tailnet from nothing to a working private zone with 4via6. At the end, `nas.home.example.com` resolves on your devices to a 4via6 address for site 1.

The setup:

| Thing | Value |
| --- | --- |
| Tailnet | `example.ts.net` |
| Private zone | `home.example.com` |
| Site LAN | `10.0.0.0/8`, site id `1` |
| LAN resolver | `10.0.0.53` |
| A host on the LAN | `nas.home.example.com` at `10.1.2.3` |
| Subnet router | tagged `tag:router` |
| Proxy | hostname `tsdnsproxy`, tagged `tag:tsdnsproxy`, tailnet IP `100.64.0.53` |

If you don't need 4via6 (your sites don't overlap), skip `translateid`, `allowips`, and the via route. Everything else is the same.

## 1. Policy

Add this to your tailnet policy:

```jsonc
{
  "tagOwners": {
    "tag:tsdnsproxy": ["autogroup:admin"],
    "tag:router": ["autogroup:admin"]
  },
  "autoApprovers": {
    "routes": {
      "10.0.0.53/32": ["tag:router"],
      "fd7a:115c:a1e0:b1a:0:1:a00:0/104": ["tag:router"]
    }
  },
  "grants": [
    // Devices can send DNS to the proxy.
    {
      "src": ["autogroup:member"],
      "dst": ["tag:tsdnsproxy"],
      "ip": ["udp:53", "tcp:53"]
    },
    // The proxy can reach the LAN resolver.
    {
      "src": ["tag:tsdnsproxy"],
      "dst": ["10.0.0.53/32"],
      "ip": ["udp:53", "tcp:53"]
    },
    // Devices can reach site 1 through its 4via6 route.
    {
      "src": ["autogroup:member"],
      "dst": ["fd7a:115c:a1e0:b1a:0:1:a00:0/104"],
      "ip": ["*"]
    },
    // The DNS rules. The proxy reads these for each device that asks.
    {
      "src": ["autogroup:member"],
      "dst": ["tag:tsdnsproxy"],
      "app": {
        "rajsingh.info/cap/tsdnsproxy": [
          {
            "home.example.com": {
              "dns": ["tailnet://10.0.0.53"],
              "translateid": 1,
              "allowips": ["10.0.0.0/8"]
            }
          }
        ]
      }
    }
  ]
}
```

A few things that trip people up:

- The DNS rules grant must have the proxy as `dst`. That's how the proxy sees them.
- `rajsingh.info/cap/tsdnsproxy` is the default capability name. If you use your own, start the proxy with the same `-cap-name`.
- `tailnet://` says the proxy reaches `10.0.0.53` over the tailnet. The proxy always accepts subnet routes, so a bare address works the same way; `direct://` would use the host network instead.
- `allowips` should match what the subnet router advertises for the site.

## 2. Subnet router

On the site's subnet router, advertise the resolver and the site's 4via6 route:

```bash
tailscale debug via 1 10.0.0.0/8
# fd7a:115c:a1e0:b1a:0:1:a00:0/104

tailscale set --advertise-routes=10.0.0.53/32,fd7a:115c:a1e0:b1a:0:1:a00:0/104
```

The `autoApprovers` block approves both. Without it, approve them in the admin console.

If several sites all use `10.0.0.53` for their resolver, one IPv4 route can't reach them all. Run a proxy inside each site and use `direct://10.0.0.53` there.

## 3. Run the proxy

Make a tagged auth key for `tag:tsdnsproxy`, then:

```bash
tsdnsproxy \
  -auth-key tskey-auth-REPLACE-ME \
  -advertise-tags tag:tsdnsproxy
```

Docker and Kubernetes take the same settings as env vars (`TS_AUTHKEY`, `TSDNSPROXY_ADVERTISE_TAGS`). See the [README](../README.md#quick-start).

Check the startup log (JSON on stderr) for:

- `"msg":"configuration"` with `"cap_name":"rajsingh.info/cap/tsdnsproxy"`
- `"msg":"starting DNS server"`

`http://127.0.0.1:8080/ready` returns 200 once it's up. Find the proxy's tailnet IP with `tailscale status`. This guide uses `100.64.0.53`.

## 4. Split DNS

In the admin console DNS page, add a custom nameserver:

- Nameserver: `100.64.0.53`
- Restrict to domain: `home.example.com`

`tailscale dns status` on a device should now list it.

## 5. Test

Ask the proxy directly:

```console
$ dig @100.64.0.53 nas.home.example.com AAAA +short
fd7a:115c:a1e0:b1a:0:1:a01:203

$ dig @100.64.0.53 nas.home.example.com A
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, ...
;; ANSWER: 0
```

The empty A answer is expected. A translated name only has an AAAA record.

Names outside `home.example.com` are forwarded to the host's resolvers. If the proxy should answer only your private zones, add `-unmatched=refuse`.

Then through MagicDNS:

```bash
tailscale dns query nas.home.example.com AAAA
ping -6 nas.home.example.com
```

If `dig @100.64.0.53` works but ping doesn't, DNS is done and it's a routing problem. See [troubleshooting](troubleshooting.md#dns-works-but-the-host-is-unreachable).

The status page at `http://tsdnsproxy/` shows the loaded rules, your own device under Peers, and "Test a name" shows which rule your device hits. To see every device, its raw grants, and recent queries, start the proxy with `-ui-auditors example.com/cap/dns-audit` and grant that capability to your admin device.

## Next

- More sites: one key per zone, one `translateid` per site, or CIDR keys. See [4via6.md](4via6.md).
- A zone with both public and private names: [Zone forwarding](../README.md#zone-forwarding).
- Names like `10-1-2-3.site.example.com` with no upstream: [Encoded names](../README.md#encoded-names).
