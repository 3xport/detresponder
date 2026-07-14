# detresponder

`detresponder` is a detection client for LAN name-resolution poisoning
tools such as [Responder](https://github.com/lgandx/Responder). It sends the
same broadcast/multicast name-resolution probes that a victim host would emit,
then reports any answers it receives. A rogue responder on the network that
poisons these protocols will answer the probes and reveal itself.

It can run in two modes:

- **active** — send probes and collect responses (bounded rounds or continuous).
- **passive** — listen only, summarizing name-resolution traffic seen on the wire.

## Supported protocols

| Protocol | Active | Passive |
| -------- | :----: | :-----: |
| NBNS (NetBIOS Name Service) | ✅ | ✅ |
| LLMNR    | ✅ | ✅ |
| mDNS     | ✅ | ✅ |
| DHCP (DHCPINFORM, IPv4) | ✅ | — |
| DHCPv6 (Information-request) | ✅ | — |

Use `-protocol all` to run every supported protocol for the selected mode.

## Build

Requires Go 1.23+.

```sh
go build -o detresponder .
```

Run the tests:

```sh
go test ./...
```

## Usage

Most probes bind privileged UDP ports or send multicast/broadcast traffic, so
they typically require `root`.

```
detresponder [flags]
```

### Flags

| Flag | Default | Description |
| ---- | ------- | ----------- |
| `-mode` | `active` | Run mode: `active` or `passive`. |
| `-protocol` | `nbns` | Protocol to probe: `nbns`, `llmnr`, `mdns`, `dhcp`, `dhcpv6`, or `all`. |
| `-iface` | _(auto)_ | Interface to probe from, e.g. `lo` or `eth0`. |
| `-target` | _(broadcast)_ | Specific IPv4 target to probe instead of broadcast discovery. |
| `-name` | _(random)_ | Name to query; random if omitted. |
| `-dedup` | `false` | Suppress duplicate responses with the same sender IP and payload. |
| `-timeout` | `3s` | Wait time for responses (bounded mode) or per-read poll interval (continuous mode). |
| `-retries` | `1` | Number of probe rounds to send. Omit to run continuously until interrupted. |
| `-interval` | `0` | Global delay between probe rounds; protocol-specific flags override this. |
| `-nbns-interval` | `250ms` | Delay between NBNS probe rounds. |
| `-llmnr-interval` | `410ms` | Delay between LLMNR probe rounds. |
| `-mdns-interval` | `1s` | Delay between mDNS probe rounds. |
| `-dhcp-interval` | `1h` | Delay between DHCPINFORM probe rounds. |
| `-dhcpv6-interval` | `1h` | Delay between DHCPv6 Information-request probe rounds. |

When `-retries` is not specified, active mode runs continuously until it
receives `SIGINT` (Ctrl-C) or `SIGTERM`.

### Examples

Probe all active protocols on a specific interface:

```sh
sudo ./detresponder -protocol all -iface eth0
```

Run the passive listener for all supported protocols:

```sh
sudo ./detresponder -mode passive -protocol all -iface eth0
```

Send a single NBNS query for a specific name to a specific host:

```sh
sudo ./detresponder -protocol nbns -name WPAD -target 192.168.1.50
```

## Testing against a local Responder

Helper scripts under `scripts/` create isolated interfaces/namespaces for
local interoperability testing.

Create/remove a dummy test interface (NBNS, LLMNR, mDNS, DHCPv6):

```sh
sudo ./scripts/setup-test-interfaces.sh up
sudo ./scripts/setup-test-interfaces.sh down
```

Create/remove an isolated DHCPv4 test namespace and veth pair (DHCPv4 is more
reliable across a separate namespace/host):

```sh
sudo ./scripts/setup-dhcpv4-test.sh up
sudo ./scripts/setup-dhcpv4-test.sh down
```

Then start Responder and run the probes:

```sh
cd Responder && sudo python3 Responder.py -I honeypot0 -v
sudo ./detresponder -protocol all -iface honeypot0
```

## Project layout

- `main.go` — CLI parsing, mode/protocol orchestration, shared probe loops.
- `nbns.go`, `llmnr.go`, `mdns.go`, `dhcp.go` — per-protocol packet generation, parsing, and response summaries.
- `passive.go` — passive listener mode for the name-resolution protocols.
- `recviface.go` — socket packet-info helpers used to log the local receive interface in active mode.
- `nbns_test.go` — unit tests for packet parsing and protocol helpers.
