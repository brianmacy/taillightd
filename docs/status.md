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
| `using` | object or null | The exit node this machine uses (`exit_node.use`), or `null` if it uses none: `node` (string, as the settings name it), `there` (bool: it is in the tailnet and offers itself, so this machine's traffic goes through it), `direct_when_gone` (bool: while it isn't there, this machine goes out directly instead of nowhere), `strict_rp_filter` (strings: the interfaces whose strict reverse-path check keeps their neighbours out), `stalling` (strings: those of them where the tunnel itself may stall) and `not_blocked` (string or null: why the machine goes out directly though `when_gone` is `block`, as when the rules couldn't be put in place at the start). |
| `offered` | array of strings | The routes it offers now, as CIDR. Less than the settings while its uplink is down or it is held down. |
| `approved` | array of strings | Those of `offered` that an admin has approved. |
| `uplink` | bool or null | Whether it reaches the internet; `null` while it doesn't forward. |
| `dns` | string or null | What keeps exit node clients from DNS through the peer API: no resolver answers, or `resolv.conf` can't be read. `null` while nothing does. |
| `to_tailnet_packets` | number | Packets forwarded into the tailnet since it started. |
| `from_tailnet_packets` | number | Packets forwarded from the tailnet since it started. |
| `ssh` | bool | Whether SSH is on (`ssh` in the settings). |
| `held_down` | bool | Whether `taillightd down` holds back its routes. |
| `tailnet_lock` | object or null | `null` while Tailnet Lock is off. Else `locked_out` (bool: this node isn't signed, so no client can use it), `problem` (string or null), `left_out` (array of peer names without a good signature). |
| `control_messages` | array of objects | What control says is wrong with this node, such as why it sent it without addresses; empty while nothing is. Each with `title`, `text`, `severity` (`high`, `medium` or `low`), `impacts_connectivity` (bool), and `link` and `link_label` (where to go about it; null unless control gave an https link). Control characters are spaces, and the title is cut at 200 characters, the text at 1000, the severity at 20 and the label at 60, with "…" at the cut; a link is whole or left out. The log has each when it comes, as `control says`, and `control no longer says` when it goes. |
| `peers` | array of objects | Each with `name`, `address` (its IPv4 tailnet address, or null), `os`, `online` (bool or null when unknown), and `path` (how it is reached now: an `address:port`, `relay` and a DERP region, or `peer relay` and the relay server's `address:port`; null while idle). |

An example:

```json
{
  "version": "0.1.0",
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
  "ssh": false,
  "held_down": false,
  "tailnet_lock": null,
  "control_messages": [],
  "peers": [
    { "name": "laptop", "address": "100.64.0.2", "os": "macOS", "online": true, "path": "relay nyc" }
  ]
}
```
