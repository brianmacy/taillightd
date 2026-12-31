# `taillightd status --json`

`sudo taillightd status --json` prints one JSON object. The fields below are kept: a new version may
add fields, but doesn't rename or remove one, or change what it means. A reader should ignore fields
it doesn't know. A field that the running daemon is too old to send has its empty value (`""`, `0`,
`false`, `null` or `[]`), as an older daemon answers a newer `taillightd status`.

| Field | Type | Meaning |
|---|---|---|
| `version` | string | The daemon's version. |
| `state` | string | `starting`, `needs_sign_in`, `needs_approval` or `running` (in the tailnet). |
| `sign_in_url` | string or null | Where to sign in, while `state` is `needs_sign_in`. |
| `problem` | string or null | What keeps the node from working, if anything does. |
| `name` | string | The node's name in the tailnet. |
| `addresses` | array of strings | Its tailnet addresses, IPv4 first. Empty until it is in the tailnet. |
| `tags` | array of strings | Its ACL tags. |
| `up_secs` | number | Seconds since the daemon started. |
| `key_expires` | string or null | When the node has to sign in again (RFC 3339), if it does. |
| `exit_node` | bool | Whether it is meant to be an exit node (`exit_node.offer` in the settings). |
| `using` | object or null | The exit node this machine uses (`exit_node.use`), or `null` if it uses none: `node` (string, as the settings name it: several are joined by `, `), `chosen` (string or null: the name of the exit node in use), `label` (string or null: why it was chosen, such as `egress-2 (first choice)`), `candidates` (array: each exit node that offers itself, in the order they are tried, with `id`, `name`, `score_ms` (number or null until it has answered enough pings; lower is better), `round_trip_ms` (number or null), `loss_percent`, `direct` (bool: not through a relay), `failed_recently` (bool) and `automatic` (bool: tried because of `auto`, not named)), `there` (bool: an exit node is in use, so this machine's traffic goes through it), `direct_when_gone` (bool: while it isn't there, this machine goes out directly instead of nowhere), `strict_rp_filter` (strings: the interfaces whose strict reverse-path check keeps their neighbours out), `stalling` (strings: those of them where the tunnel itself may stall), `not_blocked` (string or null: why the machine goes out directly though `when_gone` is `block`, as when the rules couldn't be put in place at the start) and `put_back` (object: `times`, how often something else took away rules or routes of the exit node's table and the daemon put them back, and `last`, strings: what was missing the last time, as `ip` writes it; `status` shows it as `Routing` once `times` isn't 0) and `marks_missing` (string or null: why the connection marks can't be installed, while they can't, so that connections from this machine's networks get no answers; tried again after pauses that grow, up to a minute; `status` shows it as `Marks`). |
| `offered` | array of strings | The routes it offers now, as CIDR. Less than the settings while its uplink is down or it is held down. |
| `approved` | array of strings | Those of `offered` that an admin has approved. |
| `uplink` | bool or null | Whether it reaches the internet; `null` while it doesn't forward. |
| `dns` | string or null | What keeps exit node clients from DNS through the peer API: no resolver answers, or `resolv.conf` can't be read. `null` while nothing does. |
| `to_tailnet_packets` | number | Packets forwarded into the tailnet since it started. |
| `from_tailnet_packets` | number | Packets forwarded from the tailnet since it started. |
| `dropped` | object or null | What the tailscale-rs device dropped since it started, by where; `null` until there is a device. `to_underlay` (encrypted for peers, waited too long to be sent), `to_overlay` (from peers, decrypted, not taken in time), `from_underlay` (from peers, arrived faster than they could be decrypted), `without_session` (for peers without a WireGuard session yet), `disco` and `stun` (path finding, asked again), `in_socket` (dropped by the kernel in a direct UDP socket's full receive buffer before the device read them; Linux only; the kernel counts a GRO bundle of datagrams there as one, not each datagram). All numbers. |
| `tun_queue` | object or null | The TUN device's queue to taillightd as its bound (`tun.queue_ms`) last saw it, in the kernel's packets (with offload, joined ones); `null` until it has bounded it. `limit` (its length now), `floor` (what drops set it no shorter than), `longest_run` (the most packets one queue handed over between two reads that found it empty, in the last 250 ms: more than it ever held at once, as packets came in meanwhile; the kernel doesn't say how full it is), `standing` (whether a queue stood: its reader rarely emptied it). |
| `ssh` | bool | Whether SSH is on (`ssh` in the settings). |
| `held_down` | bool | Whether `taillightd down` holds back its routes. |
| `hold_kept` | bool | Whether that hold is kept in `/run/taillightd/held-down`, so that it outlasts a crash of the daemon; it never outlasts an orderly stop or restart, nor a reboot. |
| `hold_problem` | string or null | Why the hold couldn't be written there, taken away, or read at the start (a file that can't be read holds the routes back); `status` shows it as `Hold`. |
| `tailnet_lock` | object or null | `null` while Tailnet Lock is off. Else `locked_out` (bool: this node isn't signed, so no client can use it), `problem` (string or null), `left_out` (array of peer names without a good signature). |
| `control_messages` | array of objects | What control says is wrong with this node, such as why it sent it without addresses; empty while nothing is. Each with `title`, `text`, `severity` (`high`, `medium` or `low`), `impacts_connectivity` (bool), and `link` and `link_label` (where to go about it; null unless control gave an https link). Control characters are spaces, and the title is cut at 200 characters, the text at 1000, the severity at 20 and the label at 60, with "…" at the cut; a link is whole or left out. The log has each when it comes, as `control says`, and `control no longer says` when it goes. |
| `peers` | array of objects | Each with `name`, `address` (its IPv4 tailnet address, or null), `os`, `online` (bool or null when unknown), and `path` (how it is reached now: an `address:port`, `relay` and a DERP region, or `peer relay` and the relay server's `address:port`; null while idle), and `small_packets` (bool: the direct path takes small packets only, so what goes to the peer is kept small; absent from an older daemon, which means full size). The text shows such a path as `direct (small packets)` and its address. |

An example:

```json
{
  "version": "0.3.3",
  "state": "running",
  "sign_in_url": null,
  "problem": null,
  "name": "egress-1",
  "addresses": ["100.64.0.9", "fd7a:115c:a1e0::9"],
  "tags": ["tag:exit"],
  "up_secs": 3600,
  "key_expires": null,
  "exit_node": true,
  "using": null,
  "offered": ["0.0.0.0/0", "::/0"],
  "approved": ["0.0.0.0/0", "::/0"],
  "uplink": true,
  "dns": null,
  "to_tailnet_packets": 120034,
  "from_tailnet_packets": 98213,
  "dropped": { "to_underlay": 0, "to_overlay": 0, "from_underlay": 0, "without_session": 3, "disco": 0, "stun": 0, "in_socket": 12 },
  "tun_queue": { "limit": 200, "floor": 200, "longest_run": 340, "standing": true },
  "ssh": false,
  "held_down": false,
  "hold_kept": false,
  "hold_problem": null,
  "tailnet_lock": null,
  "control_messages": [],
  "peers": [
    { "name": "laptop", "address": "100.64.0.2", "os": "macOS", "online": true, "path": "relay nyc", "small_packets": false }
  ]
}
```
