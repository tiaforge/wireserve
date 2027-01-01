# Command reference

On a node, talking to the local daemon over a Unix socket. `install`, `join`,
`daemon` and `set-address` need root; the others need only access to the socket, which
members of the `wireserve` group have (see [Using it without sudo](nodes.md#using-it-without-sudo)):

| Command | What it does |
| --- | --- |
| `wireserve install [url] [--instance name]` | installs the binary + systemd unit, then joins — one command, needs root. On a node that already joined, with no URL or token: upgrades and restarts the agents instead |
| `wireserve join [url] [token]` | one-time bootstrap, generates the keypair — prompts for either if omitted |
| `wireserve <name> <[public:][address:]target[/tcp\|/udp]>... [--group <g>] [--always-sign-in]` | publish a service on its own address — on this node, or on an address it reaches; a new one in group `g`; `--always-sign-in` for a backend that reads the identity headers (see [access control](access-control.md#signing-in-for-shared-devices)) |
| `wireserve <name> off` | withdraw one |
| `wireserve transit on\|off` | opt in/out of relaying for two other nodes that can't reach each other directly (also needs `transit approve`) |
| `wireserve exit on\|off` | opt in/out of sending the internet traffic of devices exported with `--exit` through this node (also needs `transit on` and approval) |
| `wireserve status [--json]` | services (name, address, ports, owner, state, whether this node may reach it), peers (with each one's route — direct or via a carrier) and anything not published, from the last poll |
| `wireserve set-address <url>` | the same mesh's coordinator has a new address: checks that it knows this node, then uses it. The node keeps its name, addresses and services (see [A coordinator with a new address](nodes.md#a-coordinator-with-a-new-address)) |
| `wireserve leave` | tear down interface, firewall, hosts block |

On the coordinator host, as root:

| Command | What it does |
| --- | --- |
| `wireserve-coordinator install` | asks a few questions, then installs both binaries, the `wireserve-coordinator` user and the unit, and starts it. On a host where it is installed: upgrades and restarts instead |
| `wireserve-coordinator install --reconfigure` | asks again, with the current settings as defaults |
| `wireserve-coordinator setup domain [--off]` | names under your own domain instead of `.wg`, and the DNS provider that publishes them; lists the renames first, checks the token |
| `wireserve-coordinator setup login [--off]` | your login server, for devices that belong to people and the sign-in to web services; checks its discovery document |

Against the admin port (loopback-only by default; run from the coordinator
host, or point `--coordinator-url`/`WIRESERVE_COORDINATOR_URL` at it from
anywhere that can reach it; `unix:/path` for an admin API
[on a Unix socket](coordinator.md#the-admin-api-on-a-unix-socket)):

| Command | What it does |
| --- | --- |
| `wireserve-admin node create <name>` | create a node, print a join token |
| `wireserve-admin device create <name> [--exit [node]] [--dns <svc\|ip>] [--mesh-dns] [--out <file>] [--qr]` | create a device (an agent-less static peer, such as a phone) and write its `.conf`: every node end to end, through one carrier on its WireGuard port; `--exit` adds a full-tunnel profile, `--mesh-dns` names the resolver in the mesh profile too |
| `wireserve-admin device refresh <name> [same flags]` | re-issue a device's `.conf` under a new key, same name and address; the old key stops working at once |
| `wireserve-admin node list` | every node: address, endpoint, when it was last seen, transit, exit, tags, the version its agent runs, and a note on a device whose config is stale |
| `wireserve-admin node show <name>` | every field of one node, including whether an agent is dialable and which addresses a device holds |
| `wireserve-admin node revoke <name>` | cut a node off, keep its name reserved |
| `wireserve-admin node rejoin <name>` | fresh join token, same name and address; the old key stops working at once |
| `wireserve-admin node delete <name>` | remove the record, free the name |
| `wireserve-admin node clear-endpoint <name>` | drop a stale advertised endpoint |
| `wireserve-admin node responder <name>\|--clear` | let the node on the coordinator's host answer reflexive probes on its WireGuard port, for nodes on networks that allow only that port |
| `wireserve-admin service list [--pending]` | declared services and their approval state |
| `wireserve-admin service approve <svc> --node <node>` | let a declaration reach the mesh |
| `wireserve-admin group create\|delete\|list` | service groups; a service in none is in `default` |
| `wireserve-admin group add\|remove <group> <svc>` | put a service in a group, or take it out |
| `wireserve-admin grant add\|remove <source> <group>`, `grant list` | let `everyone`, `tag:<tag>` or `oidc:<group>` reach a group |
| `wireserve-admin tag add\|remove <node> <tag>` | tag a node, for grants to name |
| `wireserve-admin tag list [<tag>]` | every tag in use and the nodes carrying it (`node list` shows each node's tags too) |
| `wireserve-admin service access <svc>` / `node access <node>` | who reaches a service and why, or what a node reaches |
| `--json` on `node list`, `service list`, `group list`, `grant list` and `tag list` | the coordinator's answer as JSON, for scripts; the tables are for people and may change |
| `wireserve-admin owner link <node> [--qr]` | a single-use link for whoever the device belongs to |
| `wireserve-admin owner clear <node>` | the device belongs to nobody again |
| `wireserve-admin owner sign-out <e-mail or subject>` | signs a person out of every web service, in every browser; their devices stay theirs |
| `wireserve-admin owner status [--json]` | whether the login server works (checked now), the `oidc:` groups granted, whose devices are whose, who is signed in, and what's missing |
| `wireserve-admin service deny <svc> --node <node>` | refuse one, or withdraw an approval |
| `wireserve-admin transit approve <name>` | let a node that opted in relay for others, and be an exit |
| `wireserve-admin transit deny <name>` | withdraw that |
