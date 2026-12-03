# Getting started

This walkthrough takes a new tailnet to a working split DNS zone served by tsdnsproxy. At the end, `nas.example.internal` resolves on tailnet clients to a 4via6 address for site 1.

The example setup:

| Thing | Value |
| --- | --- |
| Tailnet | `example.ts.net` |
| Private zone | `example.internal` |
| Site LAN | `10.0.0.0/8`, site id `1` |
| Resolver on the LAN | `10.0.0.53` |
| A host on the LAN | `nas.example.internal` at `10.1.2.3` |
| Subnet router on the LAN | tagged `tag:router` |
| Proxy node | hostname `tsdnsproxy`, tagged `tag:tsdnsproxy`, tailnet address `100.64.0.53` |
| Client | any member device, for example `100.64.0.7` |

See [4via6.md](4via6.md) for how the address math works, and [troubleshooting.md](troubleshooting.md) when a step does not give the expected result.

## 1. Tailnet policy

Add this to the tailnet policy file. Each grant is explained below.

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
    // 1. Clients may send DNS to the proxy on port 53.
    {
      "src": ["autogroup:member"],
      "dst": ["tag:tsdnsproxy"],
      "ip": ["udp:53", "tcp:53"]
    },
    // 2. The proxy may reach the LAN resolver.
    {
      "src": ["tag:tsdnsproxy"],
      "dst": ["10.0.0.53/32"],
      "ip": ["udp:53", "tcp:53"]
    },
    // 3. Clients may reach site 1 through its 4via6 route.
    {
      "src": ["autogroup:member"],
      "dst": ["fd7a:115c:a1e0:b1a:0:1:a00:0/104"],
      "ip": ["*"]
    },
    // 4. The DNS capability. tsdnsproxy reads it from each client.
    {
      "src": ["autogroup:member"],
      "dst": ["tag:tsdnsproxy"],
      "app": {
        "example.com/cap/dns": [
          {
            "example.internal": {
              "dns": ["tailnet://10.0.0.53:53"],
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

Notes:

- Grant 4 must have the proxy node as `dst`. tsdnsproxy looks up the client with whois and reads the capabilities the client holds toward the proxy node.
- The key `example.com/cap/dns` must equal `-cap-name` exactly. The program default is a different name (see the `-cap-name` row in the [README](../README.md#configuration)), so set the flag in step 3.
- `tailnet://` makes the proxy accept subnet routes before it dials `10.0.0.53`. A bare `10.0.0.53:53` does not, unless `-accept-routes` is set. See [Dialing](../README.md#dialing).
- `translateid: 1` makes the proxy answer itself: AAAA queries get the site 1 address, and A queries for translated names get no answer.
- `allowips` should match the range the subnet router advertises for this site. See [4via6.md](4via6.md#match-allowips-to-the-advertised-route).

## 2. Subnet router

On the subnet router at the site, advertise the resolver as a plain route and the site as a 4via6 route:

```bash
tailscale debug via 1 10.0.0.0/8
# fd7a:115c:a1e0:b1a:0:1:a00:0/104

tailscale set --advertise-routes=10.0.0.53/32,fd7a:115c:a1e0:b1a:0:1:a00:0/104
```

The router needs IP forwarding like any subnet router. The `autoApprovers` block above approves both routes for `tag:router`. Without it, approve them in the admin console.

If several sites reuse `10.0.0.53`, a plain IPv4 route cannot reach all of them. Run one proxy inside each site and use `direct://10.0.0.53:53` there instead.

## 3. Run the proxy

Create a tagged auth key for `tag:tsdnsproxy`, then start the proxy with the matching capability name:

```bash
tsdnsproxy \
  -auth-key tskey-auth-REPLACE-ME \
  -hostname tsdnsproxy \
  -advertise-tags tag:tsdnsproxy \
  -cap-name example.com/cap/dns
```

The same settings work as environment variables (`TS_AUTHKEY`, `TSDNSPROXY_HOSTNAME`, `TSDNSPROXY_ADVERTISE_TAGS`, `TSDNSPROXY_CAP_NAME`) in the Docker and Kubernetes setups from the README.

Logs are JSON lines on stderr. Check the startup log:

- `"msg":"configuration"` with `"cap_name":"example.com/cap/dns"`
- `"msg":"starting DNS server"` with `"listen":"tailscale"`

`/ready` on `-http-addr` (default `:8080`) returns 200 once the node is `Running` and a listener is bound.

`-listen-addrs tailscale` binds port 53 on each of the node's tailnet addresses, the IPv4 `100.x` one and the IPv6 one. Find it with `tailscale status` on any node, or in the admin console. This guide uses `100.64.0.53`.

## 4. Split DNS

In the admin console DNS settings, add a custom nameserver:

- Nameserver: `100.64.0.53`
- Restrict to domain: `example.internal`

Clients now send `*.example.internal` to the proxy. `tailscale dns status` on a client lists the route.

When the nameserver is a tailnet address, MagicDNS may send the query to the proxy as DNS-over-HTTPS over PeerAPI instead of port 53. tsdnsproxy answers both the same way. The query log shows `proto=peerapi` for those.

## 5. Verify

Ask the proxy directly from a client. This uses port 53 and grant 1.

```console
$ dig @100.64.0.53 nas.example.internal AAAA +short
fd7a:115c:a1e0:b1a:0:1:a01:203

$ dig @100.64.0.53 nas.example.internal A
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, ...
;; ANSWER: 0
```

An empty A answer is expected for a translated name. See [4via6.md](4via6.md#a-only-and-aaaa-only-clients).

Then go through MagicDNS, which uses the split DNS route:

```bash
tailscale dns query nas.example.internal AAAA
dig nas.example.internal AAAA +short
ping -6 nas.example.internal
```

If `dig @100.64.0.53` works but the name does not reach the host, DNS is done and the problem is routing. See [Route approved but name still fails](troubleshooting.md#route-approved-but-name-still-fails).

The status UI on `http://tsdnsproxy/` (`-ui-addr`, default `:80`) shows the loaded rules. Its Lookup page, or `/api/lookup?name=nas.example.internal&type=AAAA`, shows the rule your own address would hit without sending anything upstream. Peers, Queries, Access, and Lookup for another client's address need an audit rule: start the proxy with `-ui-audit-cap example.com/cap/dns/audit` and grant that capability to the admin's node.

## Next steps

- Add more zones or sites: one key per zone, one `translateid` per site, or CIDR keys. See [Grants and rules](../README.md#grants-and-rules).
- Serve a zone whose parent is public: [Zone forwarding](../README.md#zone-forwarding).
- Answer dashed names such as `10-1-2-3.site.example` without an upstream: [Encoded names](../README.md#encoded-names).
