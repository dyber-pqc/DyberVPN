# Network Protection: Kill Switch, DNS Leak Protection, Always-On and Lockdown

DyberVPN can stop traffic from leaving the machine outside its tunnels. This
page describes what each protection enforces on each operating system, how to
turn it on, and how it behaves when something goes wrong.

All enforcement happens in the privileged `dybervpn` process, which writes
the firewall rules and changes the resolvers. The desktop app enforces nothing
itself: it passes your settings to `dybervpn` and shows only what `dybervpn`
reports back.

## Summary

| Protection | What it does | Where it is set |
|---|---|---|
| Kill switch | While a tunnel is up or has dropped, blocks all traffic except the tunnel, the UDP flow to its VPN server(s), loopback, DHCP, IPv6 neighbour discovery and, with Allow LAN, local networks | `up --kill-switch`, `[protection] kill_switch`, desktop *Kill Switch* |
| Allow LAN | Lets local-network traffic through the kill switch or lockdown | `up --allow-lan`, `lockdown enable --allow-lan`, `[protection] allow_lan`, desktop *Allow LAN* |
| DNS leak protection | Makes the tunnel's DNS servers the system resolvers and blocks DNS (port 53, UDP and TCP) to every other server; restores the previous resolvers on disconnect | `up --dns-leak-protection`, `[protection] dns_leak_protection`, desktop *DNS Leak Protection* |
| Always-on (desktop) | Reconnects a dropped tunnel with backoff, connects the last-used tunnel at launch and, on Windows, starts the app at sign-in | desktop *Always-On VPN* |
| Lockdown | Blocks all traffic outside DyberVPN tunnels **even when no tunnel is connected and the app is closed**, across reboots, until turned off | `dybervpn lockdown enable / disable`, desktop *Lockdown Mode* |

## Command line

```bash
# Kill switch and DNS leak protection for one tunnel
sudo dybervpn up -c /etc/dybervpn/client.toml --kill-switch --dns-leak-protection

# Kill switch that still allows printers, file shares, etc.
sudo dybervpn up -c /etc/dybervpn/client.toml --kill-switch --allow-lan

# Disconnect: stops the tunnel and removes its rules and DNS changes,
# also if the tunnel process already crashed or was killed
sudo dybervpn down dvpn0

# Lockdown mode
sudo dybervpn lockdown enable [--allow-lan]
sudo dybervpn lockdown status [--json]
sudo dybervpn lockdown disable
```

The same can be set in the config, so it applies whenever the tunnel starts.
Flags and the config are combined: a protection is on if either asks for it.

```toml
[interface]
name = "dvpn0"
address = "10.200.200.2/24"
dns = ["10.200.200.1"]          # needed for DNS leak protection

[protection]
kill_switch = true
dns_leak_protection = true
allow_lan = false
```

`dybervpn up` refuses to start, before creating anything, if:

- the kill switch is requested but no `[[peer]]` has an `endpoint` (only
  client tunnels can use it);
- DNS leak protection is requested but `[interface] dns` is empty, holds
  something other than IP addresses, or names a server outside the tunnel
  (outside the interface address and every peer's `allowed_ips`), which could
  never answer once all other DNS is blocked;
- either is requested for a connector config.

If a requested protection cannot be installed (for example `nft` is missing,
or the tool lacks privileges), the tunnel is stopped and `up` fails. It never
runs unprotected when protection was asked for.

### Ready line

Once the tunnel interface exists and its protections are in force, `dybervpn
up` prints one line on stdout (logs go to stderr):

```
DYBERVPN_READY {"interface":"dvpn0","os_interface":"dvpn0","kill_switch":true,"dns_leak_protection":true,"allow_lan":false,"lockdown":false,"blocking":true,"dns_servers":["10.200.200.1"]}
```

The desktop app waits up to 30 seconds for this line. It shows a tunnel as
connected only after the line arrives and confirms every protection that was
requested. If the line never arrives, the app stops the process and reports
the error.

## How it is enforced

The protections of all tunnels and lockdown are merged into one firewall
policy:

- blocking is on if lockdown or any tunnel's kill switch is on;
- LAN traffic is allowed only if every source of blocking allows it;
- the DNS block is on if any tunnel has DNS leak protection.

Every connected tunnel's interface and server endpoints are allowed. The
policy is installed atomically as a whole, so connecting or disconnecting
one tunnel never opens a gap for the others.

| | Linux | Windows | macOS |
|---|---|---|---|
| Firewall | nftables table `inet dybervpn`, replaced atomically with `nft -f` | Windows Filtering Platform: own provider and sublayer, filters at the ALE connect and receive-accept layers (IPv4 and IPv6) | pf anchor `com.apple/dybervpn`, pf enabled with a reference token (`pfctl -E` / `pfctl -X`) |
| Resolvers | `resolvectl` (systemd-resolved) when `/etc/resolv.conf` points at the resolved stub, else `/etc/resolv.conf` is replaced | Static DNS on the tunnel adapter (`netsh`, interface metric 1), cache flushed | `networksetup -setdnsservers` on every network service |
| Lockdown after reboot | systemd unit `dybervpn-lockdown.service` runs `dybervpn lockdown restore` before the network comes up (without systemd: rules last until reboot) | Lockdown filters are persistent WFP filters, restored by Windows at boot | LaunchDaemon `org.dyber.vpn.lockdown` runs `dybervpn lockdown restore` at boot |

**Why WFP on Windows.** Windows Firewall rules (`netsh advfirewall`) cannot
express "block everything except these": a block rule always beats an allow
rule, and changing the default outbound policy changes a setting the user or
their administrator owns. WFP filters in a DyberVPN sublayer with explicit
weights can express it, and they never touch Windows Firewall settings. They
are found again by their provider key and removed as a whole.

**Ownership.** DyberVPN only adds and removes its own nftables table, its own
WFP provider and sublayer, and its own pf anchor. It does not edit
`/etc/pf.conf`, Windows Firewall rules, or other nftables tables. A drop in
another firewall (another VPN's kill switch, for example) still wins: the
DyberVPN rules can only block more, never unblock what another firewall
blocks.

State is kept in `/var/lib/dybervpn/protection` on Linux,
`/Library/Application Support/DyberVPN/protection` on macOS and
`%ProgramData%\DyberVPN\protection` on Windows. These directories are
writable only by root or Administrators, and they hold the saved DNS
settings that are restored on disconnect.

## Routes and full tunnel

`dybervpn up` adds a route into the tunnel for each peer's `allowed_ips`
(except the interface subnet, which the interface address already covers),
on Linux, Windows and macOS:

| | Linux | Windows | macOS |
|---|---|---|---|
| Tunnel routes | `ip route add <cidr> dev <tun> proto 86` | `CreateIpForwardEntry2` on the tunnel adapter (IP Helper API) | `route -n add -net <cidr> -interface utunN` |
| Endpoint bypass | `ip route add <endpoint>/32 via <gateway> dev <uplink> proto 86`, next hop from `ip route get` | host route with metric 17494 on the uplink, next hop from `GetBestRoute2` | `route -n add -host <endpoint> <gateway> -proto2`, next hop from `route -n get` |

- **Full tunnel.** `0.0.0.0/0` is installed as `0.0.0.0/1` + `128.0.0.0/1`,
  and `::/0` as `::/1` + `8000::/1`. The two halves win over the existing
  default route because their prefix is longer. The default route itself is
  never changed or removed.
- **Endpoint bypass.** When a tunnel route covers a peer's endpoint (always
  the case in a full tunnel), the endpoint first gets a host route through
  the next hop it had before. The encrypted UDP then keeps leaving through
  the physical uplink instead of looping into the tunnel. Routes that would
  capture an endpoint wait until its bypass route is in place, for example
  while the uplink is down.
- **Roaming and network changes.** Once a second the daemon compares the
  peers' current endpoints with the bypass routes: a new endpoint gets a
  bypass route, and an old one loses it. Every 5 seconds it also checks that
  each bypass route still steers its endpoint outside the tunnel. If not (the
  uplink went down and came back, or the network changed), it sets the route
  up again with the current next hop.
- **Ownership.** DyberVPN removes only routes it added. A route that already
  existed is left alone and is not removed later. Deletes name the exact
  route plus the DyberVPN tag: `proto 86` on Linux, metric 17494 on Windows,
  `RTF_PROTO2` on macOS. All DyberVPN routes are removed when the tunnel
  stops cleanly, and a peer's routes when the peer is removed or revoked.
- **After a crash.** Routes into the tunnel disappear with the tunnel
  interface. Bypass routes do not, so each daemon records its own in
  `/run/dybervpn/routes` (Linux), `/var/run/dybervpn/routes` (macOS) or
  `%ProgramData%\DyberVPN\routes` (Windows). The next `dybervpn up` and
  `dybervpn down` remove the bypass routes of daemons that no longer run in
  the same boot, if the routes still carry the tag.
- **With the kill switch.** The kill switch allows UDP to each configured
  endpoint (address and port) on any interface, so the bypassed tunnel
  traffic gets out; everything else outside the tunnel stays blocked. The
  bypass routes and the kill switch exceptions both come from the peers'
  `endpoint` settings. If a server answers from a different address
  (roaming), the daemon moves the bypass route, but the kill switch still
  allows only the configured endpoint, so traffic to the new address is
  blocked (fail closed).
- **Server side.** For full-tunnel clients the server has to route and NAT
  their traffic: `forwarding = true` in its `[interface]`, plus a masquerade
  rule, which DyberVPN does not add. See
  [Routing and IP forwarding](configuration.md#routing-and-ip-forwarding)
  and [Full-tunnel clients (NAT)](deployment.md#full-tunnel-clients-nat).
- **IPv6.** The tunnel carries the IPv4 interface address, and the tunnel
  socket is IPv4, so endpoints are IPv4 addresses. `::/0` in a client's
  `allowed_ips` routes IPv6 into the tunnel, where the server drops it
  (the client's tunnel address is IPv4). That keeps IPv6 from going around
  the tunnel. If the system refuses the IPv6 routes (IPv6 disabled on the
  tunnel interface), the daemon logs it and tries again after the next peer
  change; without the kill switch, IPv6 then stays outside the tunnel.

## When things go wrong

- **The tunnel process crashes or is killed.** The kill switch and DNS
  changes **stay in force**, so the protection fails closed. They are removed
  by `dybervpn down <interface>`, or taken over by the next `dybervpn up` of
  the same interface, which keeps the original DNS backup. `dybervpn lockdown
  status` lists such tunnels with `"running": false`. In the desktop app the
  tunnel shows as *Tunnel down, traffic blocked*: always-on reconnects it, or
  *Disconnect* removes the protections.
- **The machine reboots after a crash.** A kill switch belongs to one boot.
  On Linux and macOS its rules are gone after a reboot. On Windows the kill
  switch filters are not persistent and are gone too. The next `up` or `down`
  restores the saved global DNS settings (resolv.conf, networksetup) and
  clears the stale state. Lockdown is restored at boot as described above.
- **You are locked out.** Run `sudo dybervpn lockdown disable` and `sudo
  dybervpn down <interface>`. As a last resort:
  - Linux: `sudo nft delete table inet dybervpn`
  - macOS: `sudo pfctl -a com.apple/dybervpn -F all`
  - Windows: in an administrator prompt, `dybervpn down <interface>` for each
    tunnel and `dybervpn lockdown disable`. Once nothing holds, the DyberVPN
    WFP provider and all its filters are removed. `netsh wfp show filters`
    lists the filters that are installed.

## Desktop app

- **Kill switch, Allow LAN, DNS leak protection** are passed to `dybervpn up`
  when a tunnel connects, so a change applies on the next connect. The tunnel
  view shows the protections `dybervpn` confirmed (badges such as *KILL
  SWITCH* and *DNS LOCKED*), which may be more than the settings asked for if
  the config has a `[protection]` section.
- **Always-on** reconnects a tunnel that stops unexpectedly. It waits 1, 2,
  4, 8, 16 and 32 seconds, then retries every 60 seconds, for as long as
  always-on stays on and you do not disconnect. Each attempt uses the current
  protection settings. Always-on also connects the last-used tunnel when the
  app starts. On Windows it registers a Task Scheduler task, *DyberVPN
  Desktop*, that starts the app elevated (in the tray) when you sign in.
  Linux and macOS have no start at sign-in, because the app runs as root
  there; to have a tunnel up at boot, use the `dybervpn@.service` systemd unit
  or a launchd job.
- **Lockdown mode** runs `dybervpn lockdown enable/disable`. The toggle
  follows `dybervpn lockdown status`: it is re-read at launch, and it moves
  only when the command succeeded.
- If enabling a protection fails, the app shows the error and does not mark
  the tunnel connected.
- Quitting the app from the tray disconnects every tunnel cleanly, which
  removes their kill switches. Lockdown stays on.

## Limitations

- **DNS over HTTPS / TLS** (browsers, some apps) is not port 53 and is not
  blocked by DNS leak protection. With the kill switch on, it can still only
  leave through the tunnel.
- **Routes.** The bypass next hop is the one the main routing lookup
  reports: policy routing (rule-selected tables, VRFs) is not taken into
  account. On Windows, when the tunnel already captures an endpoint (after
  roaming), its next hop is picked from the route table by prefix length and
  route metric, without the interface metric. While there is no route
  outside the tunnel at all (uplink down), the full-tunnel routes stay in
  place: packets to the server loop into the tunnel and are dropped once
  they outgrow the MTU, until the uplink is back. The route code builds for
  macOS but has not been run on a Mac yet; the Windows code has not been run
  against a live tunnel.
- **Endpoint exception.** The exception for the VPN server is by IP address
  and port, not by process: any program can send UDP to the server's
  address and port.
- **Containers and VMs.** On Linux the kill switch also blocks forwarded
  traffic, so local containers and VMs lose network access outside the
  tunnel.
- **systemd service.** `dybervpn@.service` runs with `ProtectSystem=strict`,
  so DNS leak protection there works through systemd-resolved but not through
  the `/etc/resolv.conf` fallback.
- **macOS.** The pf and `networksetup` code builds for macOS but has not been
  run on a Mac yet. Between boot and the LaunchDaemon running, lockdown is
  not in force.
- **Windows boot time.** A kill switch's state is matched to its boot by
  boot time, which tolerates two minutes of clock change.

## Testing

- **Rule generation (all platforms):** unit tests render the nftables ruleset,
  the pf anchor and the WFP filter list as data and check them. Run with
  `cargo test -p dybervpn-tunnel firewall` and `cargo test -p dybervpn-cli
  protect`.
- **Real nftables:** `crates/dybervpn-tunnel/tests/firewall_linux.rs`. It runs
  only inside a container:

  ```bash
  docker run --rm --cap-add NET_ADMIN -v "$PWD:/src" -w /src rust:latest sh -c \
    'apt-get update -qq && apt-get install -y -qq nftables iproute2 &&
     DYBERVPN_FIREWALL_TEST=container cargo test -p dybervpn-tunnel --test firewall_linux -- --ignored --test-threads=1'
  ```

- **End to end:** `tests/e2e/protection.sh` runs a real server and client in
  two containers (each with only `NET_ADMIN` and `/dev/net/tun`). It checks
  the kill switch, Allow LAN, DNS leak protection, a crash with `kill -9`,
  recovery with `down`, a clean stop, and lockdown.
- **Routes:** `cargo test -p dybervpn-tunnel routes` covers route planning
  (split default routes, which endpoints need a bypass, ordering, ownership,
  roaming, stale records) against a simulated routing table, and the `ip` /
  `route` command lines and output parsing. On Windows it also builds the IP
  Helper route rows. `tests/e2e/full-tunnel.sh` runs a full-tunnel client, a
  router, a server with `forwarding = true` and NAT, and a host behind the
  server in four containers. The client reaches the server only through the
  router, and the host behind the server only through the tunnel. It checks
  the split routes and the bypass route, traffic to the host behind the
  server with the kill switch off and on, a bypass route deleted by hand
  coming back, a clean stop, a crash with `kill -9`, the next `up` taking
  over, and `down` removing what the crash left.
