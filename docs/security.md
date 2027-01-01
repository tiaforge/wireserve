# Security

Every node holds a bearer token, and `wireserve-admin` approves the rest. What
that lets a node do, and what it does not:

| A node, once joined | |
| --- | --- |
| Sees | The whole directory: every node's name, mesh addresses, public endpoint and LAN address, and every approved service's name and ports (a service's LAN target address is left out). Do not join a machine that should not learn where the others are. |
| Reports, unchecked | Its own endpoint, LAN and reflexive addresses. The coordinator checks their form, not their truth, so a node can make its peers send WireGuard handshake packets to addresses it names — one small fixed packet per attempt, including to addresses on the peer's own LAN. It gains no access by it. An approved carrier also reports where it sees each peer's packets come from, which the coordinator publishes as that peer's reflexive address; it can misdirect the same way, no further. |
| Declares services | Nothing is published without an admin's approval (the default), and only 16 may be waiting or denied at a time. An approval covers the service's target addresses and whether it answers on 443; adding either waits for approval again. A name is first come, first served; another node's name, the coordinator's own and `WIRESERVE_RESERVED_SERVICE_NAMES` cannot be taken. |
| Owns an approved service on 443 | A real certificate for the name, and every request made to it and the cookies in them — the sign-in's session for that service among them, which it can use there and nowhere else, and only for as long as the service is its own (see [Signing in](access-control.md#signing-in-for-shared-devices)). Who is calling only when they sign in to it: subject, e-mail address and groups, of the people who do — its backend is told them only when the node declared it `--always-sign-in`. Approve such a service the way you would hand someone a login page. |
| Cannot | Carry other nodes' traffic (transit and exit each need an admin's approval and the node's own opt-in), change groups, grants, tags or owners, publish a DNS record the zone already holds, or be told who owns a device. |

Two more things to know about a machine that runs an agent:

- **The `wireserve` group is not a convenience group.** Its members can
  publish a service pointed at any address the node reaches (which an admin's
  approval then publishes to the mesh), withdraw one, `leave`, and switch transit
  and exit on. Treat membership as administering the node's network; give it to
  the people who could `sudo` anyway.
- **Access is the device's.** Whoever can send packets from a node — another
  local user, a container — acts with its grants. A device names nobody to a
  backend, claimed or not: only a sign-in does. On a machine several people
  use, tag the machine for what all of them may use, and leave the rest to the
  sign-in or each service's own login.
- **So is every page that device's browser opens.** A website a mesh user
  visits can send requests through the tunnel with the device's grants. On
  443 and 80 the terminator refuses what another site started and any name
  that isn't the service's (see [Access control](access-control.md)); every
  other port is raw, so put web apps on `80:<port>` or `443:<port>`, and
  give anything on a raw port a login of its own.

And on the coordinator: there is one database connection behind one lock, so
what a node does inside its allowance (`WIRESERVE_POLL_RATE_*`, the pending
limit, the challenge limit) still queues behind everyone else's. Rate-limit by
address at the reverse proxy too, and put `WIRESERVE_TRUSTED_PROXY` on it so the
address the limiter and the log see is the client's. A terminator closes
connections that say nothing, and caps each address at 128 connections and 256
requests in progress and the node at 4096 and 8192, but a client dripping a
request body slowly holds one of each of its own for as long as the backend
allows.

The admin token is the whole mesh, and the admin port carries it in plain
HTTP: bind that port to a private address and everything on that network can
reach it. Where what administers the coordinator is on the same host, [a Unix
socket](coordinator.md#the-admin-api-on-a-unix-socket) takes it off the
network. Only root and the coordinator's own user can open the socket, and the
token is still asked for: a container running as the same user id, with the
directory mounted, could open it too. Keep the directory writable for the
coordinator's user alone. Whoever else can write there could put a socket of
their own in its place and be handed the token.

## When a machine is lost or compromised

```sh
podman exec wireserve-coordinator wireserve-admin node revoke homeserver
```

The node's token stops working immediately, and every other node drops it
as a peer on its own next poll, so removal across the mesh is bounded by
the poll interval rather than instant. `rejoin` issues a fresh join token
for the same name and address when the machine itself is still trusted
but its key may not be: the old key and token stop working at once, and
the node drops out of every other node's peer list until it registers
again under a new key. `node delete` frees the name entirely, and refuses
until the node is revoked.
