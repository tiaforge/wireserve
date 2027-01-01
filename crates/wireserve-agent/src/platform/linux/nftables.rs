//! Linux v1 `FirewallBackend` — nftables via the `nft` binary's JSON API
//! (spec §5; see `firewall/nft.rs` for why this is no longer netlink via
//! `rustables`).

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use std::net::{IpAddr, Ipv4Addr};

use nftables::expr::{
    BinaryOperation, CTDir, Expression, Fib, FibFlag, FibResult, Meta, MetaKey, NamedExpression, Payload, PayloadBase, PayloadField,
    PayloadRaw, Prefix, Range, SetItem, CT,
};
use nftables::schema::{Chain, FlushObject, NfCmd, NfListObject, NfObject, Nftables, Rule, Table};
use nftables::stmt::{Accept, Drop, JumpTarget, Limit, Mangle, Match, NATFamily, Operator, Reject, RejectType, Statement, TProxy, NAT};
use nftables::types::{NfChainPolicy, NfChainType, NfFamily, NfHook};
use wireserve_types::{FirewallBackend, Forwarding, PhoneRelayRules, PortMap, ReflexiveRules, Proto, RelayForward, ServiceRule, Sources};

use super::nft::{Nft, NftError};

/// Our table is `inet wireserve.<ifname>`: one per interface, so several
/// agents on one host each replace and remove only their own.
pub const TABLE_PREFIX: &str = "wireserve.";
pub(crate) const CHAIN_NAME: &str = "wireserve-in";
pub(crate) const FORWARD_CHAIN: &str = "wireserve-fwd";
const PRE_CHAIN: &str = "svc-pre";
const OUT_CHAIN: &str = "svc-out";
const MARK_PRE_CHAIN: &str = "svc-mark-pre";
const MARK_OUT_CHAIN: &str = "svc-mark-out";
const REV_POST_CHAIN: &str = "svc-rev-post";
const REV_IN_CHAIN: &str = "svc-rev-in";
const MASQ_CHAIN: &str = "svc-masq";
const EXIT_MARK_CHAIN: &str = "exit-mark";
const EXIT_MASQ_CHAIN: &str = "exit-masq";
const RELAY_PRE_CHAIN: &str = "relay-pre";
const RELAY_POST_CHAIN: &str = "relay-post";
const PHONE_PRE_CHAIN: &str = "phone-pre";
const PHONE_IDX_CHAIN: &str = "phone-idx";
const REFLEXIVE_PRE_CHAIN: &str = "reflexive-pre";

/// Before conntrack (-200): the rewrite must happen before a connection
/// is ever tracked, so that the tracked connection is the rewritten one.
const PRIO_RAW: i32 = -300;
/// After conntrack, so the flow exists to carry the mark.
const PRIO_MANGLE: i32 = -150;
/// After source NAT (100), where a container runtime restores its reply.
const PRIO_AFTER_NAT: i32 = 300;
/// Source NAT itself.
const PRIO_SRCNAT: i32 = 100;
/// Destination NAT.
const PRIO_DSTNAT: i32 = -100;

/// The packet and conntrack mark bit that says "this flow came in through
/// a service address". One bit, always set and tested under a mask, so
/// it coexists with other users of the mark — deliberately outside
/// Tailscale's `0xff0000`, Kubernetes' `0x4000`/`0x8000` and Cilium's
/// `0xf00`. Several agents on one host share it safely: every rule that
/// acts on it also matches its own interface or its own node address.
pub const SERVICE_MARK: u32 = 0x0100_0000;

/// The conntrack mark bit that says "this flow is an exit client's, headed
/// for the internet" (PLAN.md M27). Its own bit rather than
/// [`SERVICE_MARK`]: a service may map onto a public address (M26), and the
/// reply rewrite for it matches that address and port under the service
/// bit, so an exit flow to the same address and port sharing the bit would
/// have its replies rewritten to look like they came from the service.
pub const EXIT_MARK: u32 = 0x0200_0000;

#[derive(Debug, thiserror::Error)]
pub enum NftablesError {
    #[error("nftables error: {0}")]
    Nft(#[from] NftError),
    /// The kernel refused to let us rewrite packet headers, which service
    /// addresses depend on: it does that in any network namespace owned
    /// by a user namespace other than the host's own ("netfilter: disable
    /// payload mangling in userns") — an unprivileged LXC container, say,
    /// or rootless podman.
    #[error(
        "the kernel refused the service-address rewrite rules (EPERM): packet rewriting only \
         works in the host's own user namespace, not in an unprivileged container — {0}"
    )]
    RewriteRefused(NftError),
}

#[must_use]
pub fn table_name(ifname: &str) -> String {
    format!("{TABLE_PREFIX}{ifname}")
}

/// The last ruleset [`NftablesBackend`] applied in full, shared with the
/// host-firewall interop so it can put our table back when something else
/// removes it (security review: `flush ruleset` from an nftables.service
/// reload deleted it, the interop re-opened the host firewall for the
/// interface within a second, and nothing restored the deny until the
/// next successful poll — never, while the coordinator was unreachable).
///
/// The lock is held across every apply, restore and teardown, never just
/// the read: a restore that read the previous ruleset while a poll was
/// applying the next could otherwise put the older one back over it.
pub type SharedRuleset = Arc<Mutex<Option<Nftables<'static>>>>;

/// Re-applies the ruleset in `shared`, if there is one. `Ok(false)` when
/// nothing has been applied yet or the backend was torn down.
pub fn restore(nft: &Nft, shared: &SharedRuleset) -> Result<bool, NftError> {
    let last = shared.lock().unwrap_or_else(|e| e.into_inner());
    match last.as_ref() {
        Some(batch) => nft.apply(batch).map(|()| true),
        None => Ok(false),
    }
}

/// The receiver indexes of the phone sessions this node relays (PLAN.md
/// #340), which the firewall diverts to the agent's sorter. Shared by the
/// sorter's thread, which learns them, and the backend, which writes them
/// into every ruleset it applies.
///
/// A newly learned index is diverted at once, not at the next apply:
/// the phone's next packet is already on its way. It is added under the
/// ruleset's own lock, as an apply is made, so an apply never replaces the
/// table with one built before the index was known; and into the batch a
/// restore replays.
pub struct PhoneDivert {
    nft: Nft,
    last: SharedRuleset,
    state: Mutex<DivertState>,
}

/// How many indexes no longer live may keep their rules until the next
/// apply. Past it `phone-idx` is rewritten at once: a flood of new indexes
/// would otherwise make each later rule, and each packet that walks the
/// chain, dearer (PLAN.md M55).
const MAX_STALE: usize = 64;

#[derive(Default)]
struct DivertState {
    indexes: std::collections::BTreeSet<u32>,
    /// The table the last apply wrote phone rules into, and their divert
    /// port; `None` while this node relays no phones.
    active: Option<(String, u16)>,
    /// How many indexes were dropped since the last apply, or the last time
    /// `phone-idx` was rewritten: their rules are still there.
    stale: usize,
}

impl PhoneDivert {
    /// Diverts `index` from now on.
    pub fn add(&self, index: u32) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.indexes.insert(index) {
            return;
        }
        let Some((table, divert_port)) = state.active.clone() else { return };
        let objects = phone_index_rules(&table, divert_port, index);
        let batch = Nftables { objects: objects.to_vec().into() };
        match self.nft.apply(&batch) {
            Ok(()) => {
                if let Some(applied) = last.as_mut() {
                    // In place: the batch is this process's own, and a
                    // copy of it for each index would cost more the more
                    // there are.
                    applied.objects.to_mut().extend(objects);
                }
            }
            // The next apply writes it with the rest.
            Err(e) => tracing::warn!(error = %e, index, "could not divert a relayed phone session at once"),
        }
    }

    /// Keeps only `live`: an index no longer listed is left out of the
    /// next apply, or once [`MAX_STALE`] of them are, if that is sooner.
    /// Until then its packets still reach the sorter, which hands them back
    /// to the kernel.
    pub fn retain(&self, live: &[u32]) {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let live: std::collections::BTreeSet<u32> = live.iter().copied().collect();
        let before = state.indexes.len();
        state.indexes.retain(|i| live.contains(i));
        state.stale += before - state.indexes.len();
        if state.stale < MAX_STALE {
            return;
        }
        let Some((table, divert_port)) = state.active.clone() else { return };
        // In one transaction, so no live session is without its rules.
        let rules: Vec<_> = state.indexes.iter().flat_map(|index| phone_index_rules(&table, divert_port, *index)).collect();
        let mut objects = vec![flush_chain(&table, PHONE_IDX_CHAIN)];
        objects.extend(rules.iter().cloned());
        match self.nft.apply(&Nftables { objects: objects.into() }) {
            Ok(()) => {
                state.stale = 0;
                if let Some(applied) = last.as_mut() {
                    let all = applied.objects.to_mut();
                    all.retain(|o| !matches!(o, NfObject::CmdObject(NfCmd::Add(NfListObject::Rule(r))) if r.chain == PHONE_IDX_CHAIN));
                    all.extend(rules);
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not take the rules of ended phone sessions out at once"),
        }
    }

    /// The indexes diverted now.
    #[must_use]
    pub fn indexes(&self) -> Vec<u32> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).indexes.iter().copied().collect()
    }
}

pub struct NftablesBackend {
    /// The WireGuard interface every rule is scoped to — this backend must
    /// never install a rule that isn't `iifname`-restricted to it, or it
    /// would be firewalling the whole host rather than just the mesh.
    ifname: String,
    /// The carry interface (PLAN.md M39), which gets a table of its own
    /// with the same default-deny and the same service rules.
    carry: Option<String>,
    /// This node's own mesh addresses (PLAN.md #316), which only the mesh
    /// and the host itself may reach.
    own: Vec<IpAddr>,
    nft: Nft,
    last: SharedRuleset,
    divert: Arc<PhoneDivert>,
}

impl NftablesBackend {
    /// Fails if `nft` can't be found: the firewall is not optional, so a
    /// daemon without one must refuse to start rather than run open.
    pub fn new(ifname: impl Into<String>) -> Result<Self, NftablesError> {
        let nft = Nft::locate()?;
        let last = SharedRuleset::default();
        let divert = Arc::new(PhoneDivert { nft: nft.clone(), last: Arc::clone(&last), state: Mutex::default() });
        Ok(Self { ifname: ifname.into(), carry: None, own: Vec::new(), nft, last, divert })
    }

    /// Also firewalls the carry interface `carry` (PLAN.md M39). Set before
    /// the first apply, so the interface is default-denied before it exists.
    #[must_use]
    pub fn with_carry(mut self, carry: Option<String>) -> Self {
        self.carry = carry;
        self
    }

    /// Closes this node's own mesh addresses to everything but the mesh and
    /// the host itself (PLAN.md #316). Set before the first apply, like the
    /// carry interface: the addresses are the interface's from the moment
    /// it comes up.
    #[must_use]
    pub fn with_own(mut self, own: &[IpAddr]) -> Self {
        self.own = own.to_vec();
        self
    }

    /// The handle the host-firewall interop restores our table from.
    #[must_use]
    pub fn last_applied(&self) -> SharedRuleset {
        Arc::clone(&self.last)
    }

    /// The handle the phone relay's sorter diverts sessions through
    /// (PLAN.md #340).
    #[must_use]
    pub fn phone_divert(&self) -> Arc<PhoneDivert> {
        Arc::clone(&self.divert)
    }
}

fn table(name: &str) -> Table<'static> {
    Table {
        family: NfFamily::INet,
        name: Cow::Owned(name.to_string()),
        handle: None,
    }
}

/// "Delete the table `name` if it exists", as two commands inside one
/// transaction: adding a table that already exists is a no-op, so the
/// delete that follows always has something to remove. This is the
/// standard nft idiom for an unconditional atomic replace — no separate
/// existence check, and no window in which the old and new rulesets are
/// both partially applied.
fn delete_table_cmds(name: &str) -> [NfObject<'static>; 2] {
    [
        NfObject::CmdObject(NfCmd::Add(NfListObject::Table(table(name)))),
        NfObject::CmdObject(NfCmd::Delete(NfListObject::Table(table(name)))),
    ]
}

fn iifname_is(ifname: &str) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta {
            key: MetaKey::Iifname,
        })),
        right: Expression::String(Cow::Owned(ifname.to_string())),
        op: Operator::EQ,
    })
}

/// `ct state { established, related }`. RELATED alongside ESTABLISHED:
/// ICMP errors tied to a tracked flow — packet-too-big for path MTU
/// discovery in particular, which WireGuard's reduced MTU makes routine — are
/// RELATED and would otherwise be dropped.
fn established_or_related() -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::CT(CT {
            key: "state".into(),
            family: None,
            dir: None,
        })),
        right: Expression::List(vec![
            Expression::String("established".into()),
            Expression::String("related".into()),
        ]),
        op: Operator::IN,
    })
}

fn l4(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

fn payload(protocol: &'static str, field: &'static str) -> Expression<'static> {
    Expression::Named(NamedExpression::Payload(Payload::PayloadField(PayloadField {
        protocol: protocol.into(),
        field: field.into(),
    })))
}

fn meta(key: MetaKey) -> Expression<'static> {
    Expression::Named(NamedExpression::Meta(Meta { key }))
}

fn ct(key: &'static str, dir: Option<CTDir>) -> Expression<'static> {
    Expression::Named(NamedExpression::CT(CT {
        key: key.into(),
        family: None,
        dir,
    }))
}


fn addr(ip: Ipv4Addr) -> Expression<'static> {
    Expression::String(Cow::Owned(ip.to_string()))
}

/// `<left> in { values... }` — an anonymous nft *set* literal
/// (`NamedExpression::Set`), not `Expression::List`: nft's JSON grammar
/// only accepts a bare array for a bitmask/flags-typed field (`ct state`,
/// used by `established_or_related` above); for an address-typed field it
/// refuses a bare array with "Basetype of type IPv4 address is not
/// bitmask" — caught by `kernel_accepts_a_transit_pairs_ruleset` against
/// a real kernel, not assumed from documentation.
fn in_list(left: Expression<'static>, values: Vec<Expression<'static>>) -> Statement<'static> {
    Statement::Match(Match {
        left,
        right: Expression::Named(NamedExpression::Set(values.into_iter().map(SetItem::Element).collect())),
        op: Operator::IN,
    })
}

fn is(left: Expression<'static>, right: Expression<'static>) -> Statement<'static> {
    Statement::Match(Match {
        left,
        right,
        op: Operator::EQ,
    })
}

fn set(key: Expression<'static>, value: Expression<'static>) -> Statement<'static> {
    Statement::Mangle(Mangle { key, value })
}

/// `<key> & MARK == MARK`: the flow (or packet) is one of ours.
fn has_mark(key: Expression<'static>) -> Statement<'static> {
    is(
        Expression::BinaryOperation(Box::new(BinaryOperation::AND(key, Expression::Number(SERVICE_MARK)))),
        Expression::Number(SERVICE_MARK),
    )
}

/// `<key> set <key> | MARK`: ours, without disturbing anyone else's bits.
fn add_mark(key: Expression<'static>) -> Statement<'static> {
    set(
        key.clone(),
        Expression::BinaryOperation(Box::new(BinaryOperation::OR(vec![key, Expression::Number(SERVICE_MARK)]))),
    )
}

/// `<key> & MARK != MARK`: not one of ours.
fn lacks_mark(key: Expression<'static>) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::BinaryOperation(Box::new(BinaryOperation::AND(key, Expression::Number(SERVICE_MARK)))),
        right: Expression::Number(SERVICE_MARK),
        op: Operator::NEQ,
    })
}

/// `<key> & BIT == BIT`, for a bit other than the service mark.
fn has_bit(key: Expression<'static>, bit: u32) -> Statement<'static> {
    is(
        Expression::BinaryOperation(Box::new(BinaryOperation::AND(key, Expression::Number(bit)))),
        Expression::Number(bit),
    )
}

/// `<key> set <key> | BIT`, for a bit other than the service mark.
fn add_bit(key: Expression<'static>, bit: u32) -> Statement<'static> {
    set(
        key.clone(),
        Expression::BinaryOperation(Box::new(BinaryOperation::OR(vec![key, Expression::Number(bit)]))),
    )
}

/// `<key> & BITS == 0`: none of these bits. What the guard drops on.
fn lacks_bits(key: Expression<'static>, bits: u32) -> Statement<'static> {
    is(
        Expression::BinaryOperation(Box::new(BinaryOperation::AND(key, Expression::Number(bits)))),
        Expression::Number(0),
    )
}

/// `meta l4proto tcp reject with tcp reset`: a TCP connection to a port
/// nothing answers on is refused at once rather than left to time out. A
/// browser that tries HTTPS first on a service published only on 80 falls
/// back to HTTP as soon as it is refused, and only after a long wait when
/// the SYN is dropped. Only TCP: a mesh peer learns "closed" rather than
/// "filtered" and nothing more, one reset per packet it sent, sent back to
/// the address WireGuard already authenticated it by.
fn refuse_tcp() -> [Statement<'static>; 2] {
    [
        is(meta(MetaKey::L4proto), Expression::String("tcp".into())),
        Statement::Reject(Some(Reject::new(Some(RejectType::TCPReset), None))),
    ]
}

/// The refusal, ahead of the established-accept in `chain`, of a flow a
/// service address admitted that the rules in place now no longer admit.
///
/// Conntrack tracks a service's flow as it is after the rewrite, `client →
/// node:target` (or the LAN target), so a client whose grant was taken away
/// could address that same flow to `node:target` itself and have every
/// packet accepted as established, its replies still rewritten back. What
/// tells the two apart is the packet mark: `svc-pre` sets it, per packet,
/// only on what the current grants rewrite, while the flow's mark stays from
/// whichever ruleset first admitted it. So a packet the client sends on a
/// marked flow without the packet mark is refused, however it is addressed:
/// TCP with a reset, as the service address refuses what nobody granted, the
/// rest dropped. `new` as well as `established`, since a UDP flow stays new
/// until it has seen a reply; not `related`, the ICMP errors about a flow,
/// which the rewrite never marks. A flow still granted is marked again by the
/// new rules at its next packet, so a ruleset replace leaves it working.
///
/// Always written, services or not: the flows an earlier ruleset marked
/// outlive it, and a service withdrawn last leaves no rewrite chains at all.
fn ungranted_service_packets(t: &str, chain: &'static str, ifname: &str) -> [NfObject<'static>; 2] {
    let ungranted = || {
        vec![
            iifname_is(ifname),
            is(ct("direction", None), Expression::String("original".into())),
            Statement::Match(Match {
                left: ct("state", None),
                right: Expression::List(["new", "established"].map(|s| Expression::String(s.into())).to_vec()),
                op: Operator::IN,
            }),
            has_mark(ct("mark", None)),
            lacks_mark(meta(MetaKey::Mark)),
        ]
    };
    let mut refuse = ungranted();
    refuse.extend(refuse_tcp());
    let mut drop = ungranted();
    drop.push(Statement::Drop(None::<Drop>));
    [rule(t, chain, refuse), rule(t, chain, drop)]
}

/// The same for an exit's flows (PLAN.md M27), which carry [`EXIT_MARK`]
/// from their first packet: what a device sends on one once it is no longer
/// among `clients` is dropped, as anything else from it is. Its source
/// address decides, the same test `exit-mark` admits a new flow by, and a
/// flow's source never changes, so no packet mark is needed. `None`: no exit
/// rules, so every exit flow left from before is cut.
fn ungranted_exit_packets(t: &str, ifname: &str, clients: Option<&[Ipv4Addr]>) -> NfObject<'static> {
    let mut expr = vec![
        iifname_is(ifname),
        is(ct("direction", None), Expression::String("original".into())),
        has_bit(ct("mark", None), EXIT_MARK),
    ];
    if let Some(clients) = clients {
        expr.push(Statement::Match(Match {
            left: payload("ip", "saddr"),
            right: Expression::Named(NamedExpression::Set(clients.iter().map(|a| SetItem::Element(addr(*a))).collect())),
            op: Operator::NEQ,
        }));
    }
    expr.push(Statement::Drop(None::<Drop>));
    rule(t, FORWARD_CHAIN, expr)
}

/// An exit's flow that one of the host's own rules sends somewhere else
/// (PLAN.md M55): a port Docker publishes on the host's public address leads
/// to the container. `exit-mark` looks at the destination before that
/// rewrite, so the flow counted as one to the internet, and nobody had
/// approved the container as a service. Refused wherever it leads, since
/// where that is can't be told from the rules, and ahead of the accept for
/// established flows, so that one open from before is cut too.
fn redirected_exit_packets(t: &str, ifname: &str) -> NfObject<'static> {
    rule(t, FORWARD_CHAIN, vec![
        iifname_is(ifname),
        has_bit(ct("mark", None), EXIT_MARK),
        Statement::Match(Match {
            left: ct("status", None),
            right: Expression::String("dnat".into()),
            op: Operator::IN,
        }),
        Statement::Drop(None::<Drop>),
    ])
}

fn iifname_is_not(ifname: &str) -> Statement<'static> {
    Statement::Match(Match {
        left: meta(MetaKey::Iifname),
        right: Expression::String(Cow::Owned(ifname.to_string())),
        op: Operator::NEQ,
    })
}

fn oifname_is(ifname: &str) -> Statement<'static> {
    is(meta(MetaKey::Oifname), Expression::String(Cow::Owned(ifname.to_string())))
}

fn oifname_is_not(ifname: &str) -> Statement<'static> {
    Statement::Match(Match {
        left: meta(MetaKey::Oifname),
        right: Expression::String(Cow::Owned(ifname.to_string())),
        op: Operator::NEQ,
    })
}

fn prefix(ip: Ipv4Addr, len: u32) -> Expression<'static> {
    Expression::Named(NamedExpression::Prefix(Prefix { addr: Box::new(addr(ip)), len }))
}

/// The exit's own chains (PLAN.md M27), or nothing. A new flow from one of
/// the exit clients to anywhere outside `NOT_THE_INTERNET_V4` and the mesh is
/// marked with [`EXIT_MARK`] once conntrack exists, and masqueraded on its
/// way out of any interface but the mesh's.
///
/// Marked in prerouting rather than in our forward chain because the mark
/// is what the host's *other* firewalls are opened for (host interop's exit
/// openings), and their FORWARD chains run at the same priority as ours, in
/// no promised order. A flow a service address already rewrote carries the
/// service bit and is left to that path.
fn exit_chains(t: &str, ifname: &str, forwarding: &Forwarding) -> Vec<NfObject<'static>> {
    let Some((mesh, mesh_len)) = forwarding.mesh_v4 else {
        return Vec::new();
    };
    if forwarding.exit.is_empty() {
        return Vec::new();
    }
    let not_internet: Vec<SetItem<'static>> = wireserve_types::NOT_THE_INTERNET_V4
        .iter()
        .copied()
        .chain(std::iter::once((mesh, mesh_len)))
        .map(|(ip, len)| SetItem::Element(prefix(ip, u32::from(len))))
        .collect();
    vec![
        chain(t, EXIT_MARK_CHAIN, NfChainType::Filter, NfHook::Prerouting, PRIO_MANGLE),
        rule(t, EXIT_MARK_CHAIN, vec![
            iifname_is(ifname),
            in_list(payload("ip", "saddr"), forwarding.exit.iter().map(|a| addr(*a)).collect()),
            Statement::Match(Match {
                left: ct("state", None),
                right: Expression::List(vec![Expression::String("new".into())]),
                op: Operator::IN,
            }),
            lacks_mark(meta(MetaKey::Mark)),
            Statement::Match(Match {
                left: payload("ip", "daddr"),
                right: Expression::Named(NamedExpression::Set(not_internet)),
                op: Operator::NEQ,
            }),
            add_bit(ct("mark", None), EXIT_MARK),
        ]),
        chain(t, EXIT_MASQ_CHAIN, NfChainType::NAT, NfHook::Postrouting, PRIO_SRCNAT),
        rule(t, EXIT_MASQ_CHAIN, vec![
            has_bit(ct("mark", None), EXIT_MARK),
            oifname_is_not(ifname),
            Statement::Masquerade(None::<NAT>),
        ]),
    ]
}

fn dport_is(proto: Proto, port: u16) -> Statement<'static> {
    is(payload(l4(proto), "dport"), Expression::Number(u32::from(port)))
}

/// Marks a packet bound for a service's public port on its address and
/// rewrites it to the target port on `dest` — the node's own address, or
/// the mapping's target address — all before conntrack has seen it.
/// Shared by the packets arriving from the mesh and the node's own (see
/// `apply_batch`).
fn forward_rewrite(vip: Ipv4Addr, dest: Ipv4Addr, map: &PortMap) -> Vec<Statement<'static>> {
    vec![
        is(payload("ip", "daddr"), addr(vip)),
        dport_is(map.proto, map.public),
        set(payload("ip", "daddr"), addr(dest)),
        set(payload(l4(map.proto), "dport"), Expression::Number(u32::from(map.target))),
        add_mark(meta(MetaKey::Mark)),
    ]
}

/// The mapping a service this node's own terminator answers (PLAN.md M33)
/// amounts to: its public port on its address to `port`, where the
/// terminator listens on every address (PLAN.md M35) — the address itself
/// kept, since the terminator tells its services apart by it. With this the
/// rest of the machinery treats it as any other mapping: marked, which the
/// filter's accept and the host firewalls' openings (`host_interop`) key
/// on, and rewritten back on the way out.
fn terminated_map(map: &PortMap, port: u16) -> PortMap {
    PortMap { target: port, addr: None, ..*map }
}

/// The way back: a reply leaving the target port of a marked flow gets
/// the service's address and public port again, so the client sees the
/// answer come from where it sent the request.
fn reverse_rewrite(vip: Ipv4Addr, dest: Ipv4Addr, map: &PortMap) -> Vec<Statement<'static>> {
    vec![
        is(ct("direction", None), Expression::String("reply".into())),
        has_mark(ct("mark", None)),
        is(payload("ip", "saddr"), addr(dest)),
        is(payload(l4(map.proto), "sport"), Expression::Number(u32::from(map.target))),
        set(payload("ip", "saddr"), addr(vip)),
        set(payload(l4(map.proto), "sport"), Expression::Number(u32::from(map.public))),
    ]
}

/// End-to-end relaying (PLAN.md M39): this node forwards a pair's WireGuard
/// session, which it cannot read, between their carry interfaces. For each
/// direction, a packet from one side to this node's own mesh address at the
/// other side's relay port goes on to the other side's carry port, and
/// leaves from this node at the first side's relay port — the address the
/// other side dials this node at when it starts the session itself. So a
/// packet either side sends first finds the same tracked flow, whoever
/// started it, and each side always sees the other at one address and port.
///
/// Returns the nat chains' rules and the forward chain's accepts.
fn relay_rules(t: &str, ifname: &str, me: Ipv4Addr, pairs: &[RelayForward]) -> (Vec<NfObject<'static>>, Vec<NfObject<'static>>) {
    let mut nat = Vec::new();
    let mut fwd = Vec::new();
    let udp_dport = |port: u16| dport_is(Proto::Udp, port);
    let mut seen = std::collections::BTreeSet::new();
    for pair in pairs {
        for (from, to) in [(pair.a, pair.c), (pair.c, pair.a)] {
            if from.ip4 == to.ip4 || from.ip4 == me || to.ip4 == me || !seen.insert((from.ip4, to.ip4)) {
                continue;
            }
            nat.push(rule(t, RELAY_PRE_CHAIN, vec![
                iifname_is(ifname),
                is(payload("ip", "saddr"), addr(from.ip4)),
                is(payload("ip", "daddr"), addr(me)),
                udp_dport(to.relay_port),
                Statement::DNAT(Some(NAT {
                    addr: Some(addr(to.ip4)),
                    family: Some(NATFamily::IP),
                    port: Some(Expression::Number(u32::from(to.carry_port))),
                    flags: None,
                })),
            ]));
            nat.push(rule(t, RELAY_POST_CHAIN, vec![
                oifname_is(ifname),
                is(payload("ip", "saddr"), addr(from.ip4)),
                is(payload("ip", "daddr"), addr(to.ip4)),
                udp_dport(to.carry_port),
                Statement::SNAT(Some(NAT {
                    addr: Some(addr(me)),
                    family: Some(NATFamily::IP),
                    port: Some(Expression::Number(u32::from(from.relay_port))),
                    flags: None,
                })),
            ]));
            fwd.push(rule(t, FORWARD_CHAIN, vec![
                iifname_is(ifname),
                oifname_is(ifname),
                is(payload("ip", "saddr"), addr(from.ip4)),
                is(payload("ip", "daddr"), addr(to.ip4)),
                udp_dport(to.carry_port),
                Statement::Accept(None::<Accept>),
            ]));
        }
    }
    (nat, fwd)
}

/// The first four bytes of a WireGuard message, read in network order:
/// its type, and three zero bytes (`phone_relay::packet`).
fn wg_type_word() -> Expression<'static> {
    raw_th(64, 32)
}

/// `len` bits of the UDP datagram at `offset`, counted from the start of
/// the UDP header (eight bytes, 64 bits, before WireGuard's message).
fn raw_th(offset: u32, len: u32) -> Expression<'static> {
    Expression::Named(NamedExpression::Payload(Payload::PayloadRaw(PayloadRaw { base: PayloadBase::TH, offset, len })))
}

fn tproxy_to(port: u16) -> Statement<'static> {
    Statement::TProxy(TProxy { family: Some("ip".into()), port, addr: None })
}

/// The two rules that divert a relayed node's session (PLAN.md #338,
/// #340): its index is the receiver of the phone's data and cookie replies
/// (at byte 4), and of the phone's response when the node started the
/// handshake (at byte 8).
fn phone_index_rules(t: &str, divert_port: u16, index: u32) -> [NfObject<'static>; 2] {
    use crate::phone_relay::packet::{TYPE_WORD_COOKIE_REPLY, TYPE_WORD_DATA, TYPE_WORD_RESPONSE};
    // Already matched by the jump; tproxy wants to see it in its own rule.
    let udp = || is(meta(MetaKey::L4proto), Expression::String("udp".into()));
    // WireGuard writes its indexes little-endian; nft reads raw payload in
    // network order.
    let index = Expression::Number(index.swap_bytes());
    [
        rule(t, PHONE_IDX_CHAIN, vec![
            udp(),
            in_list(wg_type_word(), vec![Expression::Number(TYPE_WORD_COOKIE_REPLY), Expression::Number(TYPE_WORD_DATA)]),
            is(raw_th(96, 32), index.clone()),
            tproxy_to(divert_port),
            Statement::Accept(None::<Accept>),
        ]),
        rule(t, PHONE_IDX_CHAIN, vec![
            udp(),
            is(wg_type_word(), Expression::Number(TYPE_WORD_RESPONSE)),
            is(raw_th(128, 32), index),
            tproxy_to(divert_port),
            Statement::Accept(None::<Accept>),
        ]),
    ]
}

/// Phones relayed on this node's own WireGuard port (PLAN.md #338): what
/// arrives from anywhere but the mesh at this host's own address and that
/// port, and may be another node's, goes to the agent's divert socket —
/// every handshake initiation (rate-limited: past the limit the kernel's
/// WireGuard gets it, and drops what is not its own), and the packets of
/// the sessions a relayed node answered. tproxy changes nothing in the
/// packet, so the host's firewalls see what they already let in: a packet
/// for the WireGuard port. Everything else is the kernel's, untouched.
fn phone_relay_rules(t: &str, not_mesh: Vec<Statement<'static>>, rules: &PhoneRelayRules) -> Vec<NfObject<'static>> {
    use crate::phone_relay::packet::TYPE_WORD_INITIATION;
    let ours = || {
        let mut expr = not_mesh.clone();
        expr.extend([
            is(meta(MetaKey::Nfproto), Expression::String("ipv4".into())),
            dport_is(Proto::Udp, rules.listen_port),
            is(
                Expression::Named(NamedExpression::Fib(Fib {
                    result: FibResult::Type,
                    flags: std::iter::once(FibFlag::Daddr).collect(),
                })),
                Expression::String("local".into()),
            ),
        ]);
        expr
    };
    let mut objects = vec![
        chain(t, PHONE_PRE_CHAIN, NfChainType::Filter, NfHook::Prerouting, PRIO_MANGLE),
        regular_chain(t, PHONE_IDX_CHAIN),
    ];
    let mut initiation = ours();
    initiation.extend([
        is(wg_type_word(), Expression::Number(TYPE_WORD_INITIATION)),
        Statement::Limit(Limit { rate: 200, rate_unit: None, per: Some("second".into()), burst: Some(400), burst_unit: None, inv: None }),
        tproxy_to(rules.divert_port),
        Statement::Accept(None::<Accept>),
    ]);
    objects.push(rule(t, PHONE_PRE_CHAIN, initiation));
    // Even with no index yet: one learned between applies is added to
    // `phone-idx` on its own (`PhoneDivert::add`).
    let mut jump = ours();
    jump.push(Statement::Jump(JumpTarget { target: PHONE_IDX_CHAIN.into() }));
    objects.push(rule(t, PHONE_PRE_CHAIN, jump));
    for index in &rules.indexes {
        objects.extend(phone_index_rules(t, rules.divert_port, *index));
    }
    objects
}

/// Reflexive probes answered on this node's own WireGuard port (PLAN.md
/// #347, #348): a UDP datagram of exactly a probe's size (`udp length`, the
/// eight-byte header included) to this host's own address at that port,
/// from anywhere but the mesh, whose payload starts with the probe's magic,
/// goes to the agent's responder. A WireGuard message starts with its type
/// (1 to 4) and three zero bytes, so none is ever taken. tproxy decides per
/// packet and rewrites nothing; NAT (`redirect`) would have bound the whole
/// flow — the prober's WireGuard packets from the same port among it — to
/// the responder for as long as WireGuard kept retrying. Rate-limited
/// overall: past the limit the kernel's WireGuard gets the probe, and drops
/// it.
fn reflexive_rules(t: &str, not_mesh: Vec<Statement<'static>>, rules: &ReflexiveRules) -> Vec<NfObject<'static>> {
    let mut expr = not_mesh;
    expr.extend([
        is(meta(MetaKey::Nfproto), Expression::String("ipv4".into())),
        dport_is(Proto::Udp, rules.listen_port),
        is(
            Expression::Named(NamedExpression::Fib(Fib {
                result: FibResult::Type,
                flags: std::iter::once(FibFlag::Daddr).collect(),
            })),
            Expression::String("local".into()),
        ),
        is(
            payload("udp", "length"),
            Expression::Number(u32::try_from(8 + wireserve_types::reflexive::REQUEST_LEN).expect("a probe's size fits")),
        ),
        is(raw_th(64, 32), Expression::Number(u32::from_be_bytes(wireserve_types::reflexive::MAGIC))),
        Statement::Limit(Limit { rate: 200, rate_unit: None, per: Some("second".into()), burst: Some(400), burst_unit: None, inv: None }),
        tproxy_to(rules.divert_port),
        Statement::Accept(None::<Accept>),
    ]);
    vec![chain(t, REFLEXIVE_PRE_CHAIN, NfChainType::Filter, NfHook::Prerouting, PRIO_MANGLE), rule(t, REFLEXIVE_PRE_CHAIN, expr)]
}

/// A mapping onto another address (PLAN.md M26) leaves the node for that
/// address with the node's own address as its source: whatever answers
/// there — a router, a printer — has no route back into the mesh, and would
/// send its reply for a mesh client to its own default gateway instead.
/// Only the first packet of a flow passes a NAT chain, and that packet
/// still carries the mark the rewrite set. Never onto the mesh interface.
fn masquerade(ifname: &str, dest: Ipv4Addr, map: &PortMap) -> Vec<Statement<'static>> {
    vec![
        has_mark(meta(MetaKey::Mark)),
        is(payload("ip", "daddr"), addr(dest)),
        dport_is(map.proto, map.target),
        Statement::Match(Match {
            left: meta(MetaKey::Oifname),
            right: Expression::String(Cow::Owned(ifname.to_string())),
            op: Operator::NEQ,
        }),
        Statement::Masquerade(None::<NAT>),
    ]
}

fn chain(table: &str, name: &'static str, kind: NfChainType, hook: NfHook, prio: i32) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Add(NfListObject::Chain(Chain {
        family: NfFamily::INet,
        table: Cow::Owned(table.to_string()),
        name: name.into(),
        _type: Some(kind),
        hook: Some(hook),
        prio: Some(prio),
        policy: Some(NfChainPolicy::Accept),
        ..Chain::default()
    })))
}

/// A chain with no hook, reached only by a `jump`.
fn regular_chain(table: &str, name: &'static str) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Add(NfListObject::Chain(Chain {
        family: NfFamily::INet,
        table: Cow::Owned(table.to_string()),
        name: name.into(),
        ..Chain::default()
    })))
}

fn flush_chain(table: &str, name: &'static str) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Flush(FlushObject::Chain(Chain {
        family: NfFamily::INet,
        table: Cow::Owned(table.to_string()),
        name: name.into(),
        ..Chain::default()
    })))
}

fn rule(table: &str, chain: &'static str, expr: Vec<Statement<'static>>) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Add(NfListObject::Rule(Rule {
        family: NfFamily::INet,
        table: Cow::Owned(table.to_string()),
        chain: chain.into(),
        expr: expr.into(),
        handle: None,
        index: None,
        comment: None,
    })))
}

/// The whole transaction `apply` sends. Pure, so its exact shape is pinned
/// by tests without a kernel.
///
/// **Real bug found and fixed by an actual end-to-end deployment test**
/// (two agent containers + a coordinator, see PLAN.md decisions log):
/// this chain is a *base* chain hooked into netfilter's global INPUT path
/// — a base chain's own default policy applies to packets on *every*
/// interface, not just the ones its individual rules happen to
/// `iifname`-match. The original version set a `drop` policy, which
/// silently firewalled off **all** inbound traffic on every interface
/// (including the node's own outbound HTTP poll requests' return traffic
/// on its regular network interface) the moment the agent started — every
/// poll request hung in `SYN_SENT` forever, caught only by watching real
/// TCP state during a live test. Fixed by keeping the chain's own policy
/// at `accept` (safe for every non-WireGuard interface) and instead
/// scoping the actual deny behavior to an explicit final `iifname`
/// catch-all rule, so *only* traffic arriving on the WireGuard interface
/// is default-denied, per spec §5's actual intent. Every chain below
/// keeps that accept policy for the same reason.
///
/// Service addresses (`ServiceRule::Mapped`, PLAN.md M20) are rewritten,
/// not NATed. A connection gets one destination NAT per direction, and a
/// container runtime's published port is exactly such a NAT (netavark,
/// or Docker without its userland proxy): a DNAT of ours would be the
/// connection's only one and the runtime's would never run. So a request
/// has its address and port rewritten at raw priority, before conntrack
/// exists — conntrack, the runtime's NAT and the service all see an
/// ordinary `client → node:target` connection, the client's real address
/// included — and is marked; the mark is carried onto the flow, which is
/// what the filter accepts and what picks out the replies to rewrite
/// back once every NAT hook is done with them.
///
/// Rewriting headers needs the host's own user namespace: since the
/// "disable payload mangling in userns" hardening the kernel refuses it
/// with EPERM anywhere else (see `NftablesError::RewriteRefused`).
///
/// A mapping onto another address (PLAN.md M26) goes through the same
/// rewrite, with that address in place of the node's: the kernel then
/// routes the rewritten request out of the host, `svc-masq` gives it the
/// node's own source address, conntrack undoes that on the reply, and the
/// reply rewrite matches the target address as its source. Forwarding on
/// the interface the reply arrives on may have been turned on by the agent
/// for this alone (`Forwarding::guarded`); the forward chain then drops
/// everything arriving there that is not part of one of our flows.
#[cfg(test)]
pub(crate) fn apply_batch(ifname: &str, rules: &[ServiceRule], forwarding: &Forwarding) -> Nftables<'static> {
    apply_batch_with(ifname, None, &[], rules, forwarding)
}

/// [`apply_batch`], plus the carry interface's own table when there is one
/// (PLAN.md M39) — in the same transaction, so the two never disagree —
/// and this node's own mesh addresses closed to everything but the mesh and
/// the host (`own`, PLAN.md #316).
pub(crate) fn apply_batch_with(
    ifname: &str,
    carry: Option<&str>,
    own: &[IpAddr],
    rules: &[ServiceRule],
    forwarding: &Forwarding,
) -> Nftables<'static> {
    let name = table_name(ifname);
    let t = name.as_str();
    let mut objects: Vec<NfObject<'static>> = delete_table_cmds(t).into();
    objects.push(NfObject::CmdObject(NfCmd::Add(NfListObject::Table(table(t)))));

    // (service address, where it goes — the node or the mapping's own
    // target address, the mapping, who may reach it)
    let mapped: Vec<(Ipv4Addr, Ipv4Addr, PortMap, &Sources)> = rules
        .iter()
        .filter_map(|r| match r {
            ServiceRule::Mapped { vip, node, map, sources } => Some((*vip, map.addr.unwrap_or(*node), *map, sources)),
            ServiceRule::Terminated { .. } => None,
        })
        .collect();
    // Answered on the service address by this node's own terminator
    // (PLAN.md M33).
    let terminated: Vec<(Ipv4Addr, PortMap, &Sources)> = rules
        .iter()
        .filter_map(|r| match r {
            ServiceRule::Terminated { vip, map, port, sources } => Some((*vip, terminated_map(map, *port), sources)),
            ServiceRule::Mapped { .. } => None,
        })
        .collect();
    let has_service_addresses = !mapped.is_empty() || !terminated.is_empty();
    let accept = || Statement::Accept(None::<Accept>);

    // ---- input: what reaches this host's own sockets from the mesh ----
    objects.push(chain(t, CHAIN_NAME, NfChainType::Filter, NfHook::Input, 0));
    // A terminated service's address is a local address of this host (the
    // agent routes it to `lo`), so without this anything on the LAN could
    // reach the terminator on it — and, where reverse-path filtering is
    // loose, claim a mesh source address it has not got. Only the mesh and
    // the host itself may.
    // The carry interface is the mesh too (PLAN.md M39).
    let not_mesh = || {
        let mut out = vec![iifname_is_not(ifname), iifname_is_not("lo")];
        out.extend(carry.map(iifname_is_not));
        out
    };
    for (vip, ..) in &terminated {
        let mut expr = not_mesh();
        expr.extend([is(payload("ip", "daddr"), addr(*vip)), Statement::Drop(None::<Drop>)]);
        objects.push(rule(t, CHAIN_NAME, expr));
    }
    // This node's own mesh addresses (PLAN.md #316). Linux takes a packet
    // for any of its addresses on any interface, so a machine on the LAN
    // that routes the mesh address to this host reached whatever listens
    // there — a backend bound to the mesh address to keep it off the LAN
    // among them. Only what is not part of a flow already: a connection of
    // this node's own does not always leave through the mesh. The owner's
    // own request to a service on a LAN device (PLAN.md M26) goes out from
    // the mesh address, masqueraded onto the LAN, and its reply arrives on
    // the LAN interface addressed back to the mesh address once conntrack
    // undoes the masquerade. A neighbour's own packet is never established:
    // dropped while new, it leaves no flow behind.
    for own in own {
        let family = if own.is_ipv4() { "ip" } else { "ip6" };
        let mut expr = not_mesh();
        expr.extend([
            is(payload(family, "daddr"), Expression::String(Cow::Owned(own.to_string()))),
            // `in`, a bitmask test: nft's `!=` against `established,related`
            // compares the whole value, so it took an established packet too.
            Statement::Match(Match {
                left: ct("state", None),
                right: Expression::List(["new", "invalid", "untracked"].map(|s| Expression::String(s.into())).to_vec()),
                op: Operator::IN,
            }),
            Statement::Drop(None::<Drop>),
        ]);
        objects.push(rule(t, CHAIN_NAME, expr));
    }
    // The terminator's own port, on every address of the host (PLAN.md
    // M35): the same, whatever the address. It answers nothing there but
    // its service addresses anyway; this keeps the LAN from even trying.
    let ports: std::collections::BTreeSet<u16> = terminated.iter().map(|(_, m, _)| m.target).collect();
    for port in ports {
        let mut expr = not_mesh();
        expr.extend([dport_is(Proto::Tcp, port), Statement::Drop(None::<Drop>)]);
        objects.push(rule(t, CHAIN_NAME, expr));
    }
    // Allow return traffic for connections this node itself initiated over
    // the WireGuard interface (e.g. this node acting as a client of another
    // peer's declared service) — without this, a WG-interface-scoped
    // default-deny would break outbound connectivity through the tunnel
    // just as badly as the bug above broke it on every other interface.
    // Not a service's flow the grants no longer admit, though.
    objects.extend(ungranted_service_packets(t, CHAIN_NAME, ifname));
    objects.push(rule(t, CHAIN_NAME, vec![iifname_is(ifname), established_or_related(), accept()]));
    if has_service_addresses {
        objects.push(rule(t, CHAIN_NAME, vec![iifname_is(ifname), has_mark(ct("mark", None)), accept()]));
    }
    // Relayed sessions (PLAN.md M39) arrive through the mesh at the carry
    // interface's port, from whichever carrier relays them. WireGuard itself
    // drops anything on it that no peer of the carry interface signed.
    if !forwarding.relay_ends.is_empty() {
        objects.push(rule(t, CHAIN_NAME, vec![
            iifname_is(ifname),
            in_list(payload("udp", "dport"), forwarding.relay_ends.iter().map(|p| Expression::Number(u32::from(*p))).collect()),
            accept(),
        ]));
    }
    // The relayed nodes' answers to the phones this node relays (PLAN.md
    // M49), at the sorter's sockets on this node's mesh address: the main
    // one, and its pool of ports, one for each address a phone sends from.
    // The sorter takes a packet only from a relayed node's own address and
    // port.
    let phone_relay = forwarding.phone_relay.as_ref().filter(|_| forwarding.relay_self.is_some());
    if let Some(phones) = phone_relay {
        objects.push(rule(t, CHAIN_NAME, vec![iifname_is(ifname), dport_is(Proto::Udp, phones.mesh_port), accept()]));
        if let Some(pool) = &phones.pool {
            let range = Expression::Range(Box::new(Range {
                range: [Expression::Number(u32::from(*pool.start())), Expression::Number(u32::from(*pool.end()))],
            }));
            objects.push(rule(t, CHAIN_NAME, vec![iifname_is(ifname), is(payload("udp", "dport"), range), accept()]));
        }
    }
    // Default-deny, but ONLY for the WireGuard interface — everything else
    // stays governed by the chain's own accept policy above. TCP is refused
    // rather than dropped (see `refuse_tcp`).
    let mut refuse = vec![iifname_is(ifname)];
    refuse.extend(refuse_tcp());
    objects.push(rule(t, CHAIN_NAME, refuse));
    objects.push(rule(t, CHAIN_NAME, vec![iifname_is(ifname), Statement::Drop(None::<Drop>)]));

    // ---- forward: what the mesh reaches *through* this host ----
    // A published container port is a DNAT to the container, so a request
    // for it is forwarded, never delivered locally, and the input chain
    // above never sees it. Without this chain every container port on the
    // node was reachable from the whole mesh, declared or not.
    objects.push(chain(t, FORWARD_CHAIN, NfChainType::Filter, NfHook::Forward, 0));
    // The interfaces whose forwarding this agent turned on (PLAN.md M26):
    // replies from a service's target address are the only thing it was
    // turned on for. Scoped to IPv4, the only switch the agent flips; a
    // flow of ours carries the mark in both directions, and so do ICMP
    // errors about it, which conntrack ties to the same flow. Never the
    // mesh interface itself, which would stop transit.
    //
    // An exit's replies (PLAN.md M27) arrive the same way, under their own
    // bit, so the guard lets through flows carrying either.
    for lan in forwarding.guarded.iter().filter(|g| g.as_str() != ifname) {
        objects.push(rule(t, FORWARD_CHAIN, vec![
            iifname_is(lan),
            is(meta(MetaKey::Nfproto), Expression::String("ipv4".into())),
            lacks_bits(ct("mark", None), SERVICE_MARK | EXIT_MARK),
            Statement::Drop(None::<Drop>),
        ]));
    }
    // A service mapped onto a container's published port or a LAN address
    // is forwarded, so its flows are refused here too once ungranted, and so
    // are an exit's once the device is no longer its client.
    let exit = exit_chains(t, ifname, forwarding);
    objects.extend(ungranted_service_packets(t, FORWARD_CHAIN, ifname));
    if !exit.is_empty() {
        objects.push(redirected_exit_packets(t, ifname));
    }
    objects.push(ungranted_exit_packets(t, ifname, (!exit.is_empty()).then_some(forwarding.exit.as_slice())));
    objects.push(rule(t, FORWARD_CHAIN, vec![iifname_is(ifname), established_or_related(), accept()]));
    if !mapped.is_empty() {
        objects.push(rule(t, FORWARD_CHAIN, vec![iifname_is(ifname), has_mark(ct("mark", None)), accept()]));
    }
    // Opt-in transit (PLAN.md M23): this node is B, forwarding an
    // ordinary connection between two other peers, decrypted and
    // re-encrypted at the kernel WireGuard layer — never rewritten,
    // unlike a service address above. Only a *new* connection needs its
    // own rule here in each direction; its own reply traffic is already
    // covered by the `established_or_related()` accept above, the same
    // way a service's reply traffic is. One rule per direction per
    // family that actually has addresses on both ends (up to four for a
    // fully dual-stack pair), narrowly scoped to exactly this pair's own
    // addresses — never a blanket forward-everything rule.
    let (mut relay_nat, relay_fwd) = match forwarding.relay_self {
        Some(me) => relay_rules(t, ifname, me, &forwarding.relay),
        None => (Vec::new(), Vec::new()),
    };
    objects.extend(relay_fwd);
    if !relay_nat.is_empty() {
        relay_nat.splice(0..0, [
            chain(t, RELAY_PRE_CHAIN, NfChainType::NAT, NfHook::Prerouting, PRIO_DSTNAT),
            chain(t, RELAY_POST_CHAIN, NfChainType::NAT, NfHook::Postrouting, PRIO_SRCNAT),
        ]);
    }
    // An exit client's new flow to the internet (PLAN.md M27), marked in
    // `exit-mark`. Anything else from it — its gateway's LAN, IPv6 on a host
    // that forwards it — meets the drop below.
    if !exit.is_empty() {
        objects.push(rule(t, FORWARD_CHAIN, vec![
            iifname_is(ifname),
            oifname_is_not(ifname),
            has_bit(ct("mark", None), EXIT_MARK),
            accept(),
        ]));
    }
    objects.push(rule(t, FORWARD_CHAIN, vec![iifname_is(ifname), Statement::Drop(None::<Drop>)]));
    objects.extend(exit);
    objects.extend(relay_nat);
    if let Some(phones) = phone_relay {
        objects.extend(phone_relay_rules(t, not_mesh(), phones));
    }
    if let Some(reflexive) = &forwarding.reflexive {
        objects.extend(reflexive_rules(t, not_mesh(), reflexive));
    }
    if let Some(carry) = carry {
        objects.extend(carry_table(carry, &mapped, &terminated));
    }

    // The chains below are the service-address rewrite machinery
    // (PLAN.md M20) — transit needs none of it (a transited connection is
    // forwarded exactly as received, never rewritten), so this early
    // return is unaffected by `transit` and stays keyed on `mapped`
    // alone, same as before this feature existed — plus the terminated
    // services (PLAN.md M33), rewritten to the terminator's port (M35).
    if !has_service_addresses {
        return Nftables { objects: objects.into() };
    }

    // ---- service addresses ----
    // Who may (PLAN.md M36): a source the grants leave out is never
    // rewritten or marked, and meets the refusal below like a port the
    // address does not publish. Matched per packet, before conntrack, so
    // taking a source away cuts its open connections too: at the service
    // address here, and addressed to where it was rewritten to in the input
    // and forward chains, which refuse a marked flow's packet that these
    // rules did not mark (`ungranted_service_packets`).
    objects.push(chain(t, PRE_CHAIN, NfChainType::Filter, NfHook::Prerouting, PRIO_RAW));
    let mesh_rewrites = mapped
        .iter()
        .map(|(vip, dest, map, sources)| (*vip, *dest, map, *sources))
        .chain(terminated.iter().map(|(vip, map, sources)| (*vip, *vip, map, *sources)));
    for (vip, dest, map, sources) in mesh_rewrites {
        let mut expr = vec![iifname_is(ifname)];
        match sources {
            None => {}
            // Nobody: no rule at all — nft has no empty set literal — and
            // the address still refuses them below.
            Some(list) if list.is_empty() => continue,
            Some(list) => expr.push(in_list(payload("ip", "saddr"), list.iter().map(|a| addr(*a)).collect())),
        }
        expr.extend(forward_rewrite(vip, dest, map));
        objects.push(rule(t, PRE_CHAIN, expr));
    }
    // A port a service address does not publish. A mapped service's address
    // is not local to this host, so such a request never reaches the input
    // chain's refusal: it would be forwarded into the forward chain's drop,
    // or dropped by the kernel outright where forwarding is off. Refused
    // here instead, once the rules above have rewritten or marked every
    // request for a published port.
    let vips: std::collections::BTreeSet<Ipv4Addr> =
        mapped.iter().map(|(vip, ..)| *vip).chain(terminated.iter().map(|(vip, ..)| *vip)).collect();
    let mut refuse = vec![
        iifname_is(ifname),
        in_list(payload("ip", "daddr"), vips.into_iter().map(addr).collect()),
        lacks_mark(meta(MetaKey::Mark)),
    ];
    refuse.extend(refuse_tcp());
    objects.push(rule(t, PRE_CHAIN, refuse));
    // The node's own clients. A `route` chain, so the kernel routes the
    // packet again after its destination changed: it was headed for the
    // mesh interface (see `routes`, which routes this node's own service
    // addresses there) and is now local. Never filtered by the grants: a
    // program on this host reaches the backend directly anyway.
    objects.push(chain(t, OUT_CHAIN, NfChainType::Route, NfHook::Output, PRIO_RAW));
    for (vip, dest, map, _) in &mapped {
        objects.push(rule(t, OUT_CHAIN, forward_rewrite(*vip, *dest, map)));
    }
    // Without these a Caddy on this host's [::]:443 would answer them.
    for (vip, map, _) in &terminated {
        objects.push(rule(t, OUT_CHAIN, forward_rewrite(*vip, *vip, map)));
    }
    // Conntrack exists from here on: carry the packet's mark onto its flow,
    // where the filter and the reply rewrite can see it for every packet
    // in both directions.
    for (name, kind, hook) in [
        (MARK_PRE_CHAIN, NfChainType::Filter, NfHook::Prerouting),
        (MARK_OUT_CHAIN, NfChainType::Route, NfHook::Output),
    ] {
        objects.push(chain(t, name, kind, hook, PRIO_MANGLE));
        objects.push(rule(t, name, vec![has_mark(meta(MetaKey::Mark)), add_mark(ct("mark", None))]));
    }
    // Replies, after every NAT hook has restored what the container
    // runtime changed: postrouting for replies leaving the host (to the
    // mesh, or locally generated), input for replies to the node's own
    // clients that came back from a container.
    for (name, hook) in [(REV_POST_CHAIN, NfHook::Postrouting), (REV_IN_CHAIN, NfHook::Input)] {
        objects.push(chain(t, name, NfChainType::Filter, hook, PRIO_AFTER_NAT));
        for (vip, dest, map, _) in &mapped {
            objects.push(rule(t, name, reverse_rewrite(*vip, *dest, map)));
        }
        for (vip, map, _) in &terminated {
            objects.push(rule(t, name, reverse_rewrite(*vip, *vip, map)));
        }
    }
    let remote: Vec<_> = rules
        .iter()
        .filter_map(|r| match r {
            ServiceRule::Mapped { map, .. } => map.addr.map(|dest| (dest, *map)),
            ServiceRule::Terminated { .. } => None,
        })
        .collect();
    if !remote.is_empty() {
        objects.push(chain(t, MASQ_CHAIN, NfChainType::NAT, NfHook::Postrouting, PRIO_SRCNAT));
        for (dest, map) in &remote {
            objects.push(rule(t, MASQ_CHAIN, masquerade(ifname, *dest, map)));
        }
    }

    Nftables { objects: objects.into() }
}

/// The carry interface's own table (PLAN.md M39): what reaches this host
/// through a relayed session gets exactly what the same peer would get
/// over the mesh interface — its grants on the service addresses, replies
/// to this node's own connections, and a refusal for everything else. It
/// forwards nothing but a service's own flows (PLAN.md #278), as the mesh
/// interface's table does: a mapping onto a container's published port or
/// a LAN address is forwarded to it. The rewrites' marking, reply and
/// masquerade chains in the mesh interface's table aren't tied to an
/// interface, so they serve these flows too.
fn carry_table(
    carry: &str,
    mapped: &[(Ipv4Addr, Ipv4Addr, PortMap, &Sources)],
    terminated: &[(Ipv4Addr, PortMap, &Sources)],
) -> Vec<NfObject<'static>> {
    let name = table_name(carry);
    let t = name.as_str();
    let mut objects: Vec<NfObject<'static>> = delete_table_cmds(t).into();
    objects.push(NfObject::CmdObject(NfCmd::Add(NfListObject::Table(table(t)))));
    let accept = || Statement::Accept(None::<Accept>);
    let has_service_addresses = !mapped.is_empty() || !terminated.is_empty();

    objects.push(chain(t, CHAIN_NAME, NfChainType::Filter, NfHook::Input, 0));
    objects.extend(ungranted_service_packets(t, CHAIN_NAME, carry));
    objects.push(rule(t, CHAIN_NAME, vec![iifname_is(carry), established_or_related(), accept()]));
    if has_service_addresses {
        objects.push(rule(t, CHAIN_NAME, vec![iifname_is(carry), has_mark(ct("mark", None)), accept()]));
    }
    let mut refuse = vec![iifname_is(carry)];
    refuse.extend(refuse_tcp());
    objects.push(rule(t, CHAIN_NAME, refuse));
    objects.push(rule(t, CHAIN_NAME, vec![iifname_is(carry), Statement::Drop(None::<Drop>)]));

    objects.push(chain(t, FORWARD_CHAIN, NfChainType::Filter, NfHook::Forward, 0));
    objects.extend(ungranted_service_packets(t, FORWARD_CHAIN, carry));
    if !mapped.is_empty() {
        objects.push(rule(t, FORWARD_CHAIN, vec![iifname_is(carry), has_mark(ct("mark", None)), accept()]));
    }
    objects.push(rule(t, FORWARD_CHAIN, vec![iifname_is(carry), Statement::Drop(None::<Drop>)]));

    if !has_service_addresses {
        return objects;
    }
    objects.push(chain(t, PRE_CHAIN, NfChainType::Filter, NfHook::Prerouting, PRIO_RAW));
    let rewrites = mapped
        .iter()
        .map(|(vip, dest, map, sources)| (*vip, *dest, map, *sources))
        .chain(terminated.iter().map(|(vip, map, sources)| (*vip, *vip, map, *sources)));
    for (vip, dest, map, sources) in rewrites {
        let mut expr = vec![iifname_is(carry)];
        match sources {
            None => {}
            Some(list) if list.is_empty() => continue,
            Some(list) => expr.push(in_list(payload("ip", "saddr"), list.iter().map(|a| addr(*a)).collect())),
        }
        expr.extend(forward_rewrite(vip, dest, map));
        objects.push(rule(t, PRE_CHAIN, expr));
    }
    let vips: std::collections::BTreeSet<Ipv4Addr> =
        mapped.iter().map(|(vip, ..)| *vip).chain(terminated.iter().map(|(vip, ..)| *vip)).collect();
    let mut refuse = vec![
        iifname_is(carry),
        in_list(payload("ip", "daddr"), vips.into_iter().map(addr).collect()),
        lacks_mark(meta(MetaKey::Mark)),
    ];
    refuse.extend(refuse_tcp());
    objects.push(rule(t, PRE_CHAIN, refuse));
    objects
}

/// The transaction `teardown` sends: remove the table if present, nothing
/// else. Unlike the netlink version this replaces, removing a table that
/// was never created is not a special case — the add-then-delete pair
/// handles it, so there is no empty batch that could hang (see PLAN.md
/// decisions log for that bug).
pub(crate) fn teardown_batch(table: &str) -> Nftables<'static> {
    Nftables {
        objects: Vec::from(delete_table_cmds(table)).into(),
    }
}


impl FirewallBackend for NftablesBackend {
    type Error = NftablesError;

    /// Full-replace in one atomic transaction: the previous table (if any)
    /// is deleted and the table/chain/rules recreated from scratch. Service
    /// rules and transit forwarding pairs (PLAN.md M23) apply together, in
    /// the same transaction, so a mid-cycle failure can never leave them
    /// disagreeing about which cycle they reflect.
    fn apply(&mut self, rules: &[ServiceRule], forwarding: &Forwarding) -> Result<(), Self::Error> {
        // Under the lock from here: a phone session's index learned while
        // this batch is built is either in it or added after it (see
        // `PhoneDivert`).
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.divert.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut forwarding = forwarding.clone();
        if let Some(phones) = forwarding.phone_relay.as_mut().filter(|_| forwarding.relay_self.is_some()) {
            phones.indexes = state.indexes.iter().copied().collect();
        }
        let batch = apply_batch_with(&self.ifname, self.carry.as_deref(), &self.own, rules, &forwarding);
        match self.nft.apply(&batch) {
            Ok(()) => {
                state.active = forwarding
                    .phone_relay
                    .as_ref()
                    .filter(|_| forwarding.relay_self.is_some())
                    .map(|p| (table_name(&self.ifname), p.divert_port));
                state.stale = 0;
                *last = Some(batch);
                Ok(())
            }
            Err(e @ NftError::Failed { .. })
                if e.to_string().contains("Operation not permitted")
                    && rules.iter().any(|r| matches!(r, ServiceRule::Mapped { .. })) =>
            {
                Err(NftablesError::RewriteRefused(e))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Removes this interface's table entirely, if present — and forgets
    /// it, so nothing restores a table that was meant to go.
    fn teardown(&mut self) -> Result<(), Self::Error> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        *last = None;
        self.divert.state.lock().unwrap_or_else(|e| e.into_inner()).active = None;
        self.nft.apply(&teardown_batch(&table_name(&self.ifname)))?;
        if let Some(carry) = &self.carry {
            self.nft.apply(&teardown_batch(&table_name(carry)))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const NODE: Ipv4Addr = Ipv4Addr::new(100, 90, 0, 2);
    const VIP: Ipv4Addr = Ipv4Addr::new(100, 90, 0, 50);
    const TLS_PORT: u16 = wireserve_types::TLS_LISTEN_PORT;

    /// This node relaying `pairs` (PLAN.md M39) — with none, nothing but
    /// the default-deny.
    fn fwd(pairs: &[RelayForward]) -> Forwarding {
        Forwarding { relay: pairs.to_vec(), relay_self: Some(NODE), ..Forwarding::default() }
    }

    fn as_json(batch: &Nftables<'_>) -> Value {
        serde_json::to_value(batch).unwrap()
    }

    fn iif(ifname: &str) -> Value {
        json!({"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": ifname}})
    }

    fn table_json() -> Value {
        json!({"family": "inet", "name": "wireserve.wg0"})
    }

    fn rule_in(chain: &str, expr: Value) -> Value {
        json!({"add": {"rule": {
            "family": "inet", "table": "wireserve.wg0", "chain": chain, "expr": expr
        }}})
    }

    fn rule_json(expr: Value) -> Value {
        rule_in("wireserve-in", expr)
    }

    fn chain_json(name: &str, kind: &str, hook: &str, prio: i32) -> Value {
        json!({"add": {"chain": {
            "family": "inet", "table": "wireserve.wg0", "name": name,
            "type": kind, "hook": hook, "prio": prio, "policy": "accept"
        }}})
    }

    fn established() -> Value {
        json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}})
    }

    fn in_addrs(protocol: &str, field: &str, addrs: &[&str]) -> Value {
        json!({"match": {"op": "in", "left": {"payload": {"protocol": protocol, "field": field}}, "right": {"set": addrs}}})
    }

    /// The mesh's default-deny at the end of the input chain: TCP refused,
    /// the rest dropped.
    fn input_deny() -> [Value; 2] {
        [
            rule_json(json!([iif("wg0"), refuse_tcp_json()[0], refuse_tcp_json()[1]])),
            rule_json(json!([iif("wg0"), {"drop": null}])),
        ]
    }

    fn refuse_tcp_json() -> [Value; 2] {
        [
            json!({"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": "tcp"}}),
            json!({"reject": {"type": "tcp reset"}}),
        ]
    }

    /// The matches of `ungranted_service_packets` on `ifname`: a packet its
    /// client sends on a flow a service address admitted, unmarked now.
    fn ungranted(ifname: &str) -> Vec<Value> {
        vec![
            iif(ifname),
            json!({"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "original"}}),
            json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["new", "established"]}}),
            has_mark(json!({"ct": {"key": "mark"}})),
            json!({"match": {"op": "!=", "left": {"&": [{"meta": {"key": "mark"}}, SERVICE_MARK]}, "right": SERVICE_MARK}}),
        ]
    }

    /// Its two rules: TCP refused, the rest dropped.
    fn ungranted_rules(ifname: &str) -> [Value; 2] {
        let mut refuse = ungranted(ifname);
        refuse.extend(refuse_tcp_json());
        let mut drop = ungranted(ifname);
        drop.push(json!({"drop": null}));
        [Value::Array(refuse), Value::Array(drop)]
    }

    /// `ungranted_exit_packets` with no exit rules: every exit flow left
    /// from an earlier ruleset is cut.
    fn no_exit_left() -> Value {
        json!([
            iif("wg0"),
            {"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "original"}},
            {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, EXIT_MARK]}, "right": EXIT_MARK}},
            {"drop": null},
        ])
    }

    fn prelude() -> Vec<Value> {
        let mut out = vec![
            json!({"add": {"table": table_json()}}),
            json!({"delete": {"table": table_json()}}),
            json!({"add": {"table": table_json()}}),
            chain_json("wireserve-in", "filter", "input", 0),
        ];
        out.extend(ungranted_rules("wg0").map(rule_json));
        out.push(rule_json(json!([iif("wg0"), established(), {"accept": null}])));
        out
    }

    fn forward(extra: Vec<Value>) -> Vec<Value> {
        let mut out = vec![chain_json("wireserve-fwd", "filter", "forward", 0)];
        out.extend(ungranted_rules("wg0").map(|r| rule_in("wireserve-fwd", r)));
        out.push(rule_in("wireserve-fwd", no_exit_left()));
        out.push(rule_in("wireserve-fwd", json!([iif("wg0"), established(), {"accept": null}])));
        out.extend(extra);
        out.push(rule_in("wireserve-fwd", json!([iif("wg0"), {"drop": null}])));
        out
    }

    fn mapped(map: &str) -> ServiceRule {
        ServiceRule::Mapped {
            vip: VIP,
            node: NODE,
            map: map.parse().unwrap(),
            sources: None,
        }
    }

    #[test]
    fn apply_with_no_services_is_default_deny_on_the_interface_only() {
        let mut expected = prelude();
        expected.extend(input_deny());
        expected.extend(forward(vec![]));
        assert_eq!(as_json(&apply_batch("wg0", &[], &fwd(&[]))), json!({ "nftables": expected }));
    }



    fn pair(n: u8) -> RelayForward {
        RelayForward {
            a: wireserve_types::RelayEnd { ip4: format!("100.90.{n}.1").parse().unwrap(), relay_port: 41001, carry_port: 50001 },
            c: wireserve_types::RelayEnd { ip4: format!("100.90.{n}.3").parse().unwrap(), relay_port: 41003, carry_port: 50003 },
        }
    }

    #[test]
    fn no_relay_pairs_is_byte_for_byte_the_plain_default_deny() {
        assert_eq!(apply_batch("wg0", &[], &fwd(&[])), apply_batch("wg0", &[], &fwd(&[])));
        let mut expected = prelude();
        expected.extend(input_deny());
        expected.extend(forward(vec![]));
        assert_eq!(as_json(&apply_batch("wg0", &[], &fwd(&[]))), json!({ "nftables": expected }));
    }

    fn has_mark(key: Value) -> Value {
        json!({"match": {"op": "==", "left": {"&": [key, SERVICE_MARK]}, "right": SERVICE_MARK}})
    }

    fn mangle(key: Value, value: Value) -> Value {
        json!({"mangle": {"key": key, "value": value}})
    }

    fn field(protocol: &str, name: &str) -> Value {
        json!({"payload": {"protocol": protocol, "field": name}})
    }

    #[test]
    fn a_mapped_service_gets_the_rewrite_in_both_directions() {
        let batch = as_json(&apply_batch("wg0", &[mapped("80:5080")], &fwd(&[])));
        let objects = batch["nftables"].as_array().unwrap();
        let rules_of = |chain: &str| -> Vec<Value> {
            objects
                .iter()
                .filter_map(|o| o.pointer("/add/rule"))
                .filter(|r| r["chain"] == chain)
                .map(|r| r["expr"].clone())
                .collect()
        };
        let chains: Vec<(String, String, String, i64)> = objects
            .iter()
            .filter_map(|o| o.pointer("/add/chain"))
            .map(|c| {
                (
                    c["name"].as_str().unwrap().into(),
                    c["type"].as_str().unwrap().into(),
                    c["hook"].as_str().unwrap().into(),
                    c["prio"].as_i64().unwrap(),
                )
            })
            .collect();
        let chain = |n: &str, t: &str, h: &str, p: i64| (n.to_string(), t.to_string(), h.to_string(), p);
        assert_eq!(
            chains,
            [
                chain("wireserve-in", "filter", "input", 0),
                chain("wireserve-fwd", "filter", "forward", 0),
                chain("svc-pre", "filter", "prerouting", -300),
                chain("svc-out", "route", "output", -300),
                chain("svc-mark-pre", "filter", "prerouting", -150),
                chain("svc-mark-out", "route", "output", -150),
                chain("svc-rev-post", "filter", "postrouting", 300),
                chain("svc-rev-in", "filter", "input", 300),
            ]
        );

        let meta_mark = json!({"meta": {"key": "mark"}});
        let ct_mark = json!({"ct": {"key": "mark"}});
        let rewrite = vec![
            json!({"match": {"op": "==", "left": field("ip", "daddr"), "right": "100.90.0.50"}}),
            json!({"match": {"op": "==", "left": field("tcp", "dport"), "right": 80}}),
            mangle(field("ip", "daddr"), json!("100.90.0.2")),
            mangle(field("tcp", "dport"), json!(5080)),
            mangle(meta_mark.clone(), json!({"|": [meta_mark, SERVICE_MARK]})),
        ];
        let mut from_mesh = vec![iif("wg0")];
        from_mesh.extend(rewrite.clone());
        let [l4proto, reject] = refuse_tcp_json();
        let refuse = json!([
            iif("wg0"),
            in_addrs("ip", "daddr", &["100.90.0.50"]),
            {"match": {"op": "!=", "left": {"&": [meta_mark, SERVICE_MARK]}, "right": SERVICE_MARK}},
            l4proto,
            reject,
        ]);
        assert_eq!(rules_of("svc-pre"), [Value::Array(from_mesh), refuse]);
        assert_eq!(rules_of("svc-out"), [Value::Array(rewrite)]);

        let carry = json!([has_mark(json!({"meta": {"key": "mark"}})), mangle(ct_mark.clone(), json!({"|": [ct_mark, SERVICE_MARK]}))]);
        assert_eq!(rules_of("svc-mark-pre"), std::slice::from_ref(&carry));
        assert_eq!(rules_of("svc-mark-out"), [carry]);

        let back = json!([
            {"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "reply"}},
            has_mark(json!({"ct": {"key": "mark"}})),
            {"match": {"op": "==", "left": field("ip", "saddr"), "right": "100.90.0.2"}},
            {"match": {"op": "==", "left": field("tcp", "sport"), "right": 5080}},
            mangle(field("ip", "saddr"), json!("100.90.0.50")),
            mangle(field("tcp", "sport"), json!(80)),
        ]);
        assert_eq!(rules_of("svc-rev-post"), std::slice::from_ref(&back));
        assert_eq!(rules_of("svc-rev-in"), [back]);

        // Only a marked flow gets through, never the target port itself, and
        // only while the rewrite above still marks what its client sends.
        let accept_marked = json!([iif("wg0"), has_mark(json!({"ct": {"key": "mark"}})), {"accept": null}]);
        let input = rules_of("wireserve-in");
        assert_eq!(input[..2], ungranted_rules("wg0"));
        assert_eq!(input[3], accept_marked);
        assert!(!input.iter().any(|r| r.to_string().contains("5080")), "{input:?}");
        let fwd = rules_of("wireserve-fwd");
        assert_eq!(fwd[..2], ungranted_rules("wg0"));
        assert_eq!(fwd[4], accept_marked);
        assert!(!fwd.iter().any(|r| r.to_string().contains("5080")), "{fwd:?}");
    }

    fn rules_in(batch: &Value, chain: &str) -> Vec<Value> {
        batch["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.pointer("/add/rule"))
            .filter(|r| r["chain"] == chain)
            .map(|r| r["expr"].clone())
            .collect()
    }

    #[test]
    fn a_mapping_onto_another_address_rewrites_to_it_and_masquerades() {
        let batch = as_json(&apply_batch("wg0", &[mapped("443:192.168.178.1:80"), mapped("8080:5080")], &fwd(&[])));
        let meta_mark = json!({"meta": {"key": "mark"}});
        assert_eq!(
            rules_in(&batch, "svc-pre")[0],
            json!([
                iif("wg0"),
                {"match": {"op": "==", "left": field("ip", "daddr"), "right": "100.90.0.50"}},
                {"match": {"op": "==", "left": field("tcp", "dport"), "right": 443}},
                mangle(field("ip", "daddr"), json!("192.168.178.1")),
                mangle(field("tcp", "dport"), json!(80)),
                mangle(meta_mark.clone(), json!({"|": [meta_mark, SERVICE_MARK]})),
            ])
        );
        // The node-local mapping beside it still goes to the node.
        assert!(rules_in(&batch, "svc-pre")[1].to_string().contains(r#""value":"100.90.0.2""#));
        assert!(rules_in(&batch, "svc-rev-post")[0]
            .to_string()
            .contains(r#"{"match":{"left":{"payload":{"field":"saddr","protocol":"ip"}},"op":"==","right":"192.168.178.1"}}"#));

        // Only the remote one is masqueraded, only its first packet (still
        // marked), and never out of the mesh interface.
        assert_eq!(
            rules_in(&batch, "svc-masq"),
            [json!([
                has_mark(json!({"meta": {"key": "mark"}})),
                {"match": {"op": "==", "left": field("ip", "daddr"), "right": "192.168.178.1"}},
                {"match": {"op": "==", "left": field("tcp", "dport"), "right": 80}},
                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "wg0"}},
                {"masquerade": null},
            ])]
        );
        let chain = batch["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.pointer("/add/chain"))
            .find(|c| c["name"] == "svc-masq")
            .unwrap();
        assert_eq!((&chain["type"], &chain["hook"], &chain["prio"]), (&json!("nat"), &json!("postrouting"), &json!(100)));
    }

    #[test]
    fn only_a_mapping_onto_another_address_gets_a_masquerade_chain() {
        let batch = as_json(&apply_batch("wg0", &[mapped("80:5080")], &fwd(&[]))).to_string();
        assert!(!batch.contains("svc-masq") && !batch.contains("masquerade"), "{batch}");
    }

    #[test]
    fn a_guarded_interface_forwards_only_our_own_flows() {
        let forwarding = Forwarding { guarded: vec!["eth0".into(), "wg0".into()], ..Forwarding::default() };
        let batch = as_json(&apply_batch("wg0", &[mapped("443:192.168.178.1:80")], &forwarding));
        let fwd_rules = rules_in(&batch, "wireserve-fwd");
        assert_eq!(
            fwd_rules[0],
            json!([
                iif("eth0"),
                {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                // Neither ours nor an exit's (PLAN.md M27): both arrive on an
                // interface the agent owns.
                {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, SERVICE_MARK | EXIT_MARK]}, "right": 0}},
                {"drop": null},
            ])
        );
        // Never the mesh interface: that would drop every transit flow. What
        // the mesh interface refuses by the mark is a flow that carries one.
        assert_eq!(fwd_rules[4], json!([iif("wg0"), established(), {"accept": null}]));
        for r in fwd_rules.iter().filter(|r| r[0] == iif("wg0")) {
            for stmt in r.as_array().unwrap() {
                if stmt.pointer("/match/left/&/0/ct/key") == Some(&json!("mark")) {
                    assert!(stmt["match"]["op"] == "==" && stmt["match"]["right"] != 0, "{r}");
                }
            }
        }
    }

    // ---- PLAN.md M33: terminated on this node ----

    fn terminated(map: &str) -> ServiceRule {
        ServiceRule::Terminated { vip: VIP, map: map.parse().unwrap(), port: TLS_PORT, sources: None }
    }

    #[test]
    fn a_terminated_service_is_rewritten_to_the_terminator_and_closed_to_the_lan() {
        let batch = as_json(&apply_batch("wg0", &[terminated("443:32400")], &fwd(&[])));
        let text = batch.to_string();
        // 443 on the service address to the terminator's port on the same
        // address (PLAN.md M35), from the mesh and from the node itself; the
        // target never mentioned: the terminator reaches it locally. Then
        // any other port refused (see the mapped service's test).
        let pre = rules_in(&batch, "svc-pre");
        assert_eq!(pre.len(), 2, "{pre:?}");
        assert!(pre[1].to_string().contains("tcp reset"), "{pre:?}");
        let expected = forward_rewrite(VIP, VIP, &"443:11443".parse().unwrap());
        assert_eq!(pre[0], json!([iif("wg0")].into_iter().chain(expected.iter().map(|e| serde_json::to_value(e).unwrap())).collect::<Vec<_>>()));
        let out = rules_in(&batch, "svc-out");
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0], serde_json::to_value(&expected).unwrap());
        assert!(!text.contains("32400"), "{text}");
        // And back: from the terminator's port to 443, on the way out to the
        // mesh and to the node's own clients.
        let back = serde_json::to_value(reverse_rewrite(VIP, VIP, &"443:11443".parse().unwrap())).unwrap();
        for chain in ["svc-rev-post", "svc-rev-in"] {
            let rev = rules_in(&batch, chain);
            assert_eq!(rev.len(), 1, "{rev:?}");
            assert_eq!(rev[0], back);
        }
        // Accepted from the mesh by the mark; dropped from anywhere but the
        // mesh and the host itself, on the service address and on the
        // terminator's port at any address.
        let input = rules_in(&batch, "wireserve-in");
        assert!(input.iter().any(|r| r.to_string().contains("ct") && r.to_string().contains("accept")), "{input:?}");
        let lan_drop = input[0].to_string();
        assert!(
            lan_drop.contains("!=") && lan_drop.contains("\"lo\"") && lan_drop.contains(&VIP.to_string()) && lan_drop.contains("drop"),
            "{lan_drop}"
        );
        let port_drop = input[1].to_string();
        assert!(
            port_drop.contains("!=") && port_drop.contains("\"lo\"") && port_drop.contains("11443") && port_drop.contains("drop"),
            "{port_drop}"
        );
        // Nothing forwarded for it.
        assert!(!rules_in(&batch, "wireserve-fwd").iter().any(|r| r.to_string().contains("mark") && r.to_string().contains("accept")));
    }

    #[test]
    fn this_nodes_own_addresses_are_closed_to_all_but_the_mesh_and_the_host() {
        let own: [IpAddr; 2] = [NODE.into(), "fd00:90::1".parse().unwrap()];
        let batch = as_json(&apply_batch_with("wg0", Some("wg0-t"), &own, &[], &fwd(&[])));
        let input = rules_in(&batch, "wireserve-in");
        let not_mesh = [
            json!({"match": {"left": {"meta": {"key": "iifname"}}, "right": "wg0", "op": "!="}}),
            json!({"match": {"left": {"meta": {"key": "iifname"}}, "right": "lo", "op": "!="}}),
            json!({"match": {"left": {"meta": {"key": "iifname"}}, "right": "wg0-t", "op": "!="}}),
        ];
        for (family, addr) in [("ip", NODE.to_string()), ("ip6", "fd00:90::1".to_string())] {
            let mut expected: Vec<Value> = not_mesh.to_vec();
            expected.push(json!({"match": {"left": {"payload": {"protocol": family, "field": "daddr"}}, "right": addr, "op": "=="}}));
            expected.push(json!({"match": {"left": {"ct": {"key": "state"}}, "right": ["new", "invalid", "untracked"], "op": "in"}}));
            expected.push(json!({"drop": null}));
            assert!(input.contains(&Value::Array(expected)), "{family} {addr}: {input:?}");
        }
        // Without addresses, the default-deny is as it was.
        assert_eq!(as_json(&apply_batch_with("wg0", None, &[], &[], &fwd(&[]))), as_json(&apply_batch("wg0", &[], &fwd(&[]))));
    }

    #[test]
    fn without_a_mapped_service_there_are_no_rewrite_chains() {
        let batch = as_json(&apply_batch("wg0", &[], &fwd(&[]))).to_string();
        assert!(!batch.contains("svc-") && !batch.contains("mangle"), "{batch}");
    }

    #[test]
    fn no_forward_accept_leaves_the_destination_open() {
        // Security review finding #3, pinned structurally: a forward
        // accept keyed on a port alone lets a peer use this host as a
        // relay to anything it routes to. Every accept must be an existing
        // flow, one of our own marked flows, or name its destination.
        let batch = as_json(&apply_batch("wg0", &[terminated("443:22"), mapped("80:5080")], &fwd(&[pair(0)])));
        let forward: Vec<&Value> = batch["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.pointer("/add/rule"))
            .filter(|r| r["chain"] == "wireserve-fwd")
            .collect();
        assert!(forward.len() > 3, "{forward:?}");
        for r in forward {
            let text = r["expr"].to_string();
            if !text.contains("accept") {
                continue;
            }
            let scoped = text.contains(r#""key":"state""#)
                || text.contains(r#"{"ct":{"key":"mark"}}"#)
                || text.contains(r#""field":"daddr""#)
                || text.contains(r#""key":"ip daddr""#)
                || text.contains(r#""key":"ip6 daddr""#);
            assert!(scoped, "forward accept with no destination: {r}");
        }
    }

    fn only(rule: ServiceRule, sources: &[&str]) -> ServiceRule {
        let list: Sources = Some(sources.iter().map(|a| a.parse().unwrap()).collect::<Vec<Ipv4Addr>>().into());
        match rule {
            ServiceRule::Mapped { vip, node, map, .. } => ServiceRule::Mapped { vip, node, map, sources: list },
            ServiceRule::Terminated { vip, map, port, .. } => ServiceRule::Terminated { vip, map, port, sources: list },
        }
    }

    #[test]
    fn a_restricted_service_is_rewritten_for_its_sources_alone() {
        // PLAN.md M36: the source match comes first, so a source left out is
        // never rewritten nor marked, and meets the refusal like any port
        // the address does not publish.
        let rules = [only(mapped("5432"), &["100.90.0.7", "100.90.0.1"]), only(terminated("443:8096"), &["100.90.0.7"])];
        let batch = as_json(&apply_batch("wg0", &rules, &fwd(&[])));
        let pre = rules_in(&batch, "svc-pre");
        assert_eq!(pre.len(), 3, "{pre:?}");
        for r in &pre[..2] {
            let text = r.to_string();
            assert!(text.contains("saddr") && text.contains("100.90.0.7"), "{text}");
            let saddr = text.find("saddr").unwrap();
            assert!(saddr < text.find("mangle").unwrap(), "matched before anything is rewritten: {text}");
        }
        assert!(pre[2].to_string().contains("tcp reset"));
        // The node's own clients reach it unfiltered.
        assert!(rules_in(&batch, "svc-out").iter().all(|r| !r.to_string().contains("saddr")));
    }

    #[test]
    fn a_service_nobody_may_reach_still_refuses_them() {
        let batch = as_json(&apply_batch("wg0", &[only(mapped("5432"), &[])], &fwd(&[])));
        let pre = rules_in(&batch, "svc-pre");
        assert_eq!(pre.len(), 1, "no rewrite, no empty set: {pre:?}");
        let refusal = pre[0].to_string();
        assert!(refusal.contains(&VIP.to_string()) && refusal.contains("tcp reset"), "{refusal}");
        assert_eq!(rules_in(&batch, "svc-out").len(), 1, "the node itself still reaches it");
    }

    #[test]
    fn every_rule_is_scoped_to_the_interface_or_to_a_flow_it_marked() {
        // The accept/drop rules and the inbound rewrite act on the mesh
        // interface only. The rest can't be: the node's own clients never
        // arrive on it, and replies leave on whatever interface. They're
        // scoped instead to what only this agent produces — its own
        // service address as destination, or its own mark.
        let rules = [terminated("8443:22"), mapped("80:5080"), mapped("53:5353/udp"), mapped("443:192.168.178.1:80")];
        for ifname in ["wg0", "wireserve0", "wg-mesh.1"] {
            let batch = as_json(&apply_batch(ifname, &rules, &exit_fwd(&[CLIENT])));
            let rules: Vec<&Value> = batch["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|o| o.pointer("/add/rule"))
                .collect();
            for r in rules {
                let first = &r["expr"][0];
                let text = r["expr"].to_string();
                let ok = match r["chain"].as_str().unwrap() {
                    "wireserve-fwd" | "svc-pre" | "exit-mark" => *first == iif(ifname),
                    // The terminated address's drop is for every interface
                    // but this one: it names the address; so is the drop of
                    // the terminator's own port.
                    "wireserve-in" => {
                        *first == iif(ifname) || text.contains("100.90.0.50") || text.contains(&format!(r#""right":{TLS_PORT}"#))
                    }
                    "exit-masq" => text.contains(&format!(r#""&":[{{"ct":{{"key":"mark"}}}},{EXIT_MARK}]"#)),
                    "svc-masq" => text.contains(&format!(r#""&":[{{"meta":{{"key":"mark"}}}},{SERVICE_MARK}]"#)),
                    "svc-out" => text.starts_with(r#"[{"match":{"left":{"payload":{"field":"daddr","protocol":"ip"}},"op":"==","right":"100.90.0.50"}}"#),
                    "svc-mark-pre" | "svc-mark-out" | "svc-rev-post" | "svc-rev-in" => {
                        text.contains(&format!(r#""&":[{{"meta":{{"key":"mark"}}}},{SERVICE_MARK}]"#))
                            || text.contains(&format!(r#""&":[{{"ct":{{"key":"mark"}}}},{SERVICE_MARK}]"#))
                    }
                    other => panic!("unexpected chain {other}"),
                };
                assert!(ok, "rule not scoped for {ifname}: {r}");
            }
        }
    }

    #[test]
    fn the_mark_is_only_ever_or_ed_in_and_tested_under_its_mask() {
        // Other software uses the packet and conntrack marks too; this
        // agent must never overwrite or compare their bits.
        let forwarding = Forwarding { guarded: vec!["eth0".into()], ..exit_fwd(&[CLIENT]) };
        let batch = as_json(&apply_batch("wg0", &[mapped("80:5080"), mapped("443:192.168.178.1:80")], &forwarding));
        for r in batch["nftables"].as_array().unwrap().iter().filter_map(|o| o.pointer("/add/rule")) {
            for stmt in r["expr"].as_array().unwrap() {
                let text = stmt.to_string();
                if !text.contains(r#""key":"mark""#) {
                    continue;
                }
                let masked_test = stmt.pointer("/match/left/&").is_some();
                let or_set = stmt.pointer("/mangle/value/|").is_some();
                assert!(masked_test || or_set, "mark used without its mask: {stmt}");
            }
        }
    }

    // ---- exit (PLAN.md M27) ----

    const CLIENT: Ipv4Addr = Ipv4Addr::new(100, 90, 0, 9);

    fn exit_fwd(clients: &[Ipv4Addr]) -> Forwarding {
        Forwarding {
            exit: clients.to_vec(),
            mesh_v4: Some((Ipv4Addr::new(100, 90, 0, 0), 24)),
            ..Forwarding::default()
        }
    }

    fn chain_names(batch: &Value) -> Vec<String> {
        batch["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.pointer("/add/chain/name").and_then(Value::as_str).map(String::from))
            .collect()
    }

    #[test]
    fn an_exit_marks_new_internet_flows_from_its_clients_and_masquerades_them() {
        // No service at all: the exit must not ride on the service chains'
        // early return.
        let batch = as_json(&apply_batch("wg0", &[], &exit_fwd(&[CLIENT])));
        let ct_mark = json!({"ct": {"key": "mark"}});
        let mut not_internet: Vec<Value> = wireserve_types::NOT_THE_INTERNET_V4
            .iter()
            .map(|(ip, len)| json!({"prefix": {"addr": ip.to_string(), "len": len}}))
            .collect();
        not_internet.push(json!({"prefix": {"addr": "100.90.0.0", "len": 24}}));
        assert_eq!(
            rules_in(&batch, "exit-mark"),
            vec![json!([
                iif("wg0"),
                in_addrs("ip", "saddr", &["100.90.0.9"]),
                {"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": ["new"]}},
                {"match": {"op": "!=", "left": {"&": [{"meta": {"key": "mark"}}, SERVICE_MARK]}, "right": SERVICE_MARK}},
                {"match": {"op": "!=", "left": field("ip", "daddr"), "right": {"set": not_internet}}},
                mangle(ct_mark.clone(), json!({"|": [ct_mark, EXIT_MARK]})),
            ])]
        );
        assert_eq!(
            rules_in(&batch, "exit-masq"),
            vec![json!([
                {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, EXIT_MARK]}, "right": EXIT_MARK}},
                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "wg0"}},
                {"masquerade": null},
            ])]
        );
        // Accepted just ahead of the interface's final drop, never after it.
        let fwd_rules = rules_in(&batch, "wireserve-fwd");
        let n = fwd_rules.len();
        assert_eq!(fwd_rules[n - 1], json!([iif("wg0"), {"drop": null}]));
        assert_eq!(
            fwd_rules[n - 2],
            json!([
                iif("wg0"),
                {"match": {"op": "!=", "left": {"meta": {"key": "oifname"}}, "right": "wg0"}},
                {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, EXIT_MARK]}, "right": EXIT_MARK}},
                {"accept": null},
            ])
        );
        let chains = chain_names(&batch);
        let pos = |n: &str| chains.iter().position(|c| c == n).unwrap();
        assert!(pos("exit-mark") > pos("wireserve-fwd"));
        let chain = |name: &str| {
            batch["nftables"].as_array().unwrap().iter().find_map(|o| o.pointer("/add/chain").filter(|c| c["name"] == name)).unwrap().clone()
        };
        let mark = chain("exit-mark");
        assert_eq!((&mark["type"], &mark["hook"], &mark["prio"]), (&json!("filter"), &json!("prerouting"), &json!(-150)));
        let masq = chain("exit-masq");
        assert_eq!((&masq["type"], &masq["hook"], &masq["prio"]), (&json!("nat"), &json!("postrouting"), &json!(100)));
    }

    #[test]
    fn no_exit_clients_or_no_mesh_range_means_no_exit_rules_at_all() {
        for forwarding in [
            exit_fwd(&[]),
            Forwarding { mesh_v4: None, ..exit_fwd(&[CLIENT]) },
        ] {
            let batch = as_json(&apply_batch("wg0", &[mapped("80:5080")], &forwarding));
            let text = batch.to_string();
            // Only the rule that cuts what an earlier exit admitted.
            assert!(!text.contains("exit-") && text.matches(&EXIT_MARK.to_string()).count() == 2, "{text}");
            assert!(rules_in(&batch, "wireserve-fwd").contains(&no_exit_left()), "{text}");
            assert_eq!(batch, as_json(&apply_batch("wg0", &[mapped("80:5080")], &Forwarding::default())));
        }
    }

    #[test]
    fn teardown_only_removes_our_table() {
        assert_eq!(
            as_json(&teardown_batch("wireserve.wg0")),
            json!({"nftables": [
                {"add": {"table": table_json()}},
                {"delete": {"table": table_json()}}
            ]})
        );
    }

    // ---- real kernel (unprivileged netns, skipped where unavailable) ----

    fn nft_script(batches: &[Nftables<'_>]) -> String {
        batches
            .iter()
            .map(|b| format!("nft -j -f - <<'JSON'\n{}\nJSON\n", serde_json::to_string(b).unwrap()))
            .collect()
    }

    fn normalised_lines(listing: &str) -> Vec<String> {
        // nft renders a ct-state bitmask as `established,related` (1.1.x)
        // or `{ established, related }` (some older releases) — the same
        // kernel rule either way, so normalise before comparing.
        listing
            .replace("{ established, related }", "established,related")
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    }



    fn phones(indexes: Vec<u32>) -> PhoneRelayRules {
        PhoneRelayRules { listen_port: 51820, divert_port: 42000, mesh_port: 42001, pool: Some(42003..=42066), indexes }
    }

    /// What startup's single replace (`firewall::startup_sequence`) leaves
    /// over a previous run's tables — relay, phone and reflexive chains,
    /// and a set and chain no batch of ours knows — is exactly what it
    /// leaves on a host that never ran us: nothing of the old run is left
    /// over, in the mesh table or the carry table, although no teardown
    /// ran before it.
    #[test]
    fn kernel_the_startup_replace_leaves_nothing_of_a_previous_run() {
        let own = [IpAddr::V4(NODE)];
        let busy = Forwarding {
            relay_self: Some(NODE),
            phone_relay: Some(phones(vec![0x0102_0304])),
            reflexive: Some(ReflexiveRules { listen_port: 51820, divert_port: 42002 }),
            ..fwd(&[pair(0)])
        };
        let previous = apply_batch_with("wg0", Some("wg0c"), &own, &[], &busy);
        let startup = apply_batch_with("wg0", Some("wg0c"), &own, &[], &Forwarding::default());
        let leftovers = "nft add set inet wireserve.wg0 stale '{ type ipv4_addr; }'\n\
                         nft add chain inet wireserve.wg0 stale\n\
                         nft add set inet wireserve.wg0c stale '{ type ipv4_addr; }'\n";
        let replaced = nft_script(&[previous]) + leftovers + &nft_script(std::slice::from_ref(&startup)) + "nft list ruleset";
        let Some(replaced) = crate::platform::linux::netns::run(&replaced) else {
            return;
        };
        let Some(fresh) = crate::platform::linux::netns::run(&(nft_script(&[startup]) + "nft list ruleset")) else {
            return;
        };
        assert!(fresh.contains("table inet wireserve.wg0c"), "{fresh}");
        assert_eq!(normalised_lines(&replaced), normalised_lines(&fresh));
    }

    /// The relays' rules (PLAN.md M39, M49) are accepted by a real kernel —
    /// NAT and tproxy included, which an unprivileged namespace allows.
    #[test]
    fn kernel_accepts_a_carriers_relay_rules() {
        let forwarding = Forwarding { phone_relay: Some(phones(vec![0x0102_0304])), guarded: vec!["eth0".into()], ..fwd(&[pair(0)]) };
        let script = nft_script(&[apply_batch("wg0", &[], &forwarding)]) + "nft list table inet wireserve.wg0";
        let Some(listing) = crate::platform::linux::netns::run(&script) else {
            return;
        };
        let lines = normalised_lines(&listing);
        let ours = "iifname != \"wg0\" iifname != \"lo\" meta nfproto ipv4 udp dport 51820 fib daddr type local";
        for want in [
            "iifname \"wg0\" ip saddr 100.90.0.1 ip daddr 100.90.0.2 udp dport 41003 dnat ip to 100.90.0.3:50003".to_string(),
            "oifname \"wg0\" ip saddr 100.90.0.1 ip daddr 100.90.0.3 udp dport 50003 snat ip to 100.90.0.2:41001".to_string(),
            "iifname \"wg0\" oifname \"wg0\" ip saddr 100.90.0.1 ip daddr 100.90.0.3 udp dport 50003 accept".to_string(),
            format!("{ours} @th,64,32 0x1000000 limit rate 200/second burst 400 packets tproxy ip to :42000 accept"),
            format!("{ours} jump phone-idx"),
            // The index as WireGuard sends it: little-endian.
            "meta l4proto udp @th,64,32 { 0x3000000, 0x4000000 } @th,96,32 0x4030201 tproxy ip to :42000 accept".to_string(),
            "meta l4proto udp @th,64,32 0x2000000 @th,128,32 0x4030201 tproxy ip to :42000 accept".to_string(),
            "iifname \"wg0\" udp dport 42001 accept".to_string(),
            "iifname \"wg0\" udp dport 42003-42066 accept".to_string(),
        ] {
            assert!(lines.contains(&want), "missing `{want}` in:\n{listing}");
        }
        let guard = format!("iifname \"eth0\" meta nfproto ipv4 ct mark & 0x{:08x} == 0x00000000 drop", SERVICE_MARK | EXIT_MARK);
        assert!(lines.contains(&guard), "missing `{guard}` in:\n{listing}");
    }

    /// What a flood leaves behind: indexes replaced again and again do not
    /// pile up as rules, neither in the kernel nor in the batch a restore
    /// replays, while the live one stays diverted throughout.
    #[test]
    fn kernel_replaced_phone_indexes_do_not_pile_up_as_rules() {
        if !crate::platform::linux::netns::reexec("platform::linux::nftables::tests::kernel_replaced_phone_indexes_do_not_pile_up_as_rules") {
            return;
        }
        let mut fw = NftablesBackend::new("wg0").unwrap();
        fw.apply(&[], &Forwarding { phone_relay: Some(phones(vec![])), ..fwd(&[]) }).unwrap();
        let divert = fw.phone_divert();
        let listed = || {
            let out = std::process::Command::new("nft").args(["list", "chain", "inet", "wireserve.wg0", "phone-idx"]).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        divert.add(0x0102_0304);
        for i in 0..300 {
            divert.add(1000 + i);
            divert.retain(&[1000 + i, 0x0102_0304]);
            let rules = listed();
            assert_eq!(rules.matches("0x4030201 tproxy").count(), 2, "the live session's two rules:\n{rules}");
            assert!(rules.matches("tproxy").count() <= 2 * (MAX_STALE + 2), "after {i}:\n{rules}");
        }
        assert_eq!(divert.indexes(), vec![1299, 0x0102_0304]);
        let before = listed();
        assert!(restore(&fw.nft, &fw.last_applied()).unwrap());
        assert_eq!(normalised_lines(&listed()), normalised_lines(&before), "a restore puts back the same");
    }

    /// The reflexive probe's rule (PLAN.md M50) is accepted by a real
    /// kernel, and takes exactly a probe's size and magic off the WireGuard
    /// port.
    #[test]
    fn kernel_accepts_the_reflexive_probes_rule() {
        let forwarding =
            Forwarding { reflexive: Some(ReflexiveRules { listen_port: 51820, divert_port: 42002 }), ..Forwarding::default() };
        let script = nft_script(&[apply_batch("wg0", &[], &forwarding)]) + "nft list table inet wireserve.wg0";
        let Some(listing) = crate::platform::linux::netns::run(&script) else {
            return;
        };
        let lines = normalised_lines(&listing);
        let want = "iifname != \"wg0\" iifname != \"lo\" meta nfproto ipv4 udp dport 51820 udp length 72 \
                    fib daddr type local @th,64,32 0x57535231 limit rate 200/second burst 400 packets tproxy ip to :42002 accept";
        assert!(lines.iter().any(|l| l == want), "missing `{want}` in:\n{listing}");
    }

    #[test]
    fn the_reflexive_chain_is_there_only_while_this_node_answers() {
        let chains = |forwarding: &Forwarding| -> Vec<String> {
            let batch = serde_json::to_value(apply_batch("wg0", &[], forwarding)).unwrap();
            let mut out = Vec::new();
            for item in batch["nftables"].as_array().unwrap() {
                if let Some(name) = item.pointer("/add/chain/name").and_then(|n| n.as_str()) {
                    out.push(name.to_string());
                }
            }
            out
        };
        assert!(!chains(&Forwarding::default()).iter().any(|c| c == REFLEXIVE_PRE_CHAIN));
        let on = Forwarding { reflexive: Some(ReflexiveRules { listen_port: 51820, divert_port: 42002 }), ..Forwarding::default() };
        assert!(chains(&on).iter().any(|c| c == REFLEXIVE_PRE_CHAIN));
    }

    /// No phone rules without this node's mesh address (the sorter's socket
    /// is on it); with it, the jump to the indexes even before there is one.
    #[test]
    fn phone_rules_need_the_mesh_address_and_always_jump_to_the_indexes() {
        let none = Forwarding { phone_relay: Some(phones(vec![])), ..Forwarding::default() };
        let batch = serde_json::to_value(apply_batch("wg0", &[], &none)).unwrap().to_string();
        assert!(!batch.contains("phone-pre") && !batch.contains("tproxy"), "{batch}");
        let some = Forwarding { relay_self: Some("100.90.0.2".parse().unwrap()), phone_relay: Some(phones(vec![])), ..Forwarding::default() };
        let batch = serde_json::to_value(apply_batch("wg0", &[], &some)).unwrap().to_string();
        assert!(batch.contains("tproxy") && batch.contains("\"jump\""), "{batch}");
    }

    /// The relayed nodes' answers are let in at the sorter's main socket and
    /// at its pool's ports, as one range, while the pool is open; at the
    /// main socket alone while it is not.
    #[test]
    fn the_nodes_answers_are_let_in_at_the_main_socket_and_the_pool() {
        let accepted = |forwarding: &Forwarding| -> Vec<serde_json::Value> {
            let batch = serde_json::to_value(apply_batch("wg0", &[], forwarding)).unwrap();
            batch["nftables"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|item| item.pointer("/add/rule"))
                .filter(|r| r["chain"] == CHAIN_NAME && r["expr"].to_string().contains("\"dport\"") && r["expr"].to_string().contains("\"wg0\""))
                .map(|r| r["expr"][1]["match"]["right"].clone())
                .collect()
        };
        let with = Forwarding { relay_self: Some("100.90.0.2".parse().unwrap()), phone_relay: Some(phones(vec![])), ..Forwarding::default() };
        let rights = accepted(&with);
        assert!(rights.contains(&serde_json::json!(42001)), "{rights:?}");
        assert!(rights.contains(&serde_json::json!({"range": [42003, 42066]})), "{rights:?}");
        let mut without = with.clone();
        without.phone_relay.as_mut().unwrap().pool = None;
        let rights = accepted(&without);
        assert!(rights.contains(&serde_json::json!(42001)), "{rights:?}");
        assert!(!rights.iter().any(|r| r.get("range").is_some()), "{rights:?}");
    }

    #[test]
    fn kernel_accepts_the_service_address_chains() {
        let rules = [mapped("80:5080"), mapped("53:5353/udp"), mapped("443:192.168.178.1:80")];
        let forwarding = Forwarding { guarded: vec!["eth0".into()], ..Forwarding::default() };
        let batch = serde_json::to_string(&apply_batch("wg0", &rules, &forwarding)).unwrap();
        let script = format!("nft -j -f - <<'JSON' || true\n{batch}\nJSON\nnft list ruleset");
        let Some((listing, stderr)) = crate::platform::linux::netns::run_capturing(&script) else {
            return;
        };
        if stderr.contains("Operation not permitted") {
            let errors: Vec<&str> = stderr.lines().filter(|l| l.contains("Error:")).collect();
            assert!(!errors.is_empty());
            for e in &errors {
                assert!(e.contains("Could not process rule: Operation not permitted"), "unexpected nft error: {e}\n{stderr}");
            }
            // mangling statements: 5 per forward rewrite (svc-pre, svc-out)
            // and 2 per reverse (svc-rev-post, svc-rev-in), per mapping;
            // nft reports each refused statement once.
            eprintln!("NOTE: payload rewriting refused in this user namespace; checked that nft accepted the JSON");
            return;
        }
        assert!(stderr.trim().is_empty(), "{stderr}");
        let lines = normalised_lines(&listing);
        let has = |l: &str| assert!(lines.iter().any(|x| x == l), "missing `{l}` in:\n{listing}");
        let m = format!("0x{SERVICE_MARK:08x}");
        has("type filter hook prerouting priority raw; policy accept;");
        has("type route hook output priority raw; policy accept;");
        has(&format!("iifname \"wg0\" ip daddr 100.90.0.50 tcp dport 80 ip daddr set 100.90.0.2 tcp dport set 5080 meta mark set meta mark | {m}"));
        has(&format!("ip daddr 100.90.0.50 udp dport 53 ip daddr set 100.90.0.2 udp dport set 5353 meta mark set meta mark | {m}"));
        has(&format!("meta mark & {m} == {m} ct mark set ct mark | {m}"));
        has(&format!("iifname \"wg0\" ct mark & {m} == {m} accept"));
        has(&format!("ct direction reply ct mark & {m} == {m} ip saddr 100.90.0.2 tcp sport 5080 ip saddr set 100.90.0.50 tcp sport set 80"));
        has(&format!("ct direction reply ct mark & {m} == {m} ip saddr 100.90.0.2 udp sport 5353 ip saddr set 100.90.0.50 udp sport set 53"));
        has(&format!("iifname \"wg0\" ip daddr 100.90.0.50 tcp dport 443 ip daddr set 192.168.178.1 tcp dport set 80 meta mark set meta mark | {m}"));
        has(&format!("ct direction reply ct mark & {m} == {m} ip saddr 192.168.178.1 tcp sport 80 ip saddr set 100.90.0.50 tcp sport set 443"));
        has("type nat hook postrouting priority srcnat; policy accept;");
        has(&format!("meta mark & {m} == {m} ip daddr 192.168.178.1 tcp dport 80 oifname != \"wg0\" masquerade"));
        has(&format!("iifname \"eth0\" meta nfproto ipv4 ct mark & 0x{:08x} == 0x00000000 drop", SERVICE_MARK | EXIT_MARK));
    }

    /// A terminated service's rules (PLAN.md M33, M35). As with the mapped
    /// ones (`kernel_accepts_the_service_address_chains`), an unprivileged
    /// namespace refuses the rewrites, and every other rule must still be
    /// accepted; as root the whole listing is checked.
    #[test]
    fn kernel_accepts_a_terminated_service() {
        let batch = serde_json::to_string(&apply_batch("wg0", &[terminated("443:32400")], &fwd(&[]))).unwrap();
        let script = format!("nft -j -f - <<'JSON' || true\n{batch}\nJSON\nnft list ruleset");
        let Some((listing, stderr)) = crate::platform::linux::netns::run_capturing(&script) else {
            return;
        };
        if stderr.contains("Operation not permitted") {
            for e in stderr.lines().filter(|l| l.contains("Error:")) {
                assert!(e.contains("Could not process rule: Operation not permitted"), "unexpected nft error: {e}\n{stderr}");
            }
            eprintln!("NOTE: payload rewriting refused in this user namespace; checked that nft accepted the JSON");
            return;
        }
        assert!(stderr.trim().is_empty(), "{stderr}");
        let lines = normalised_lines(&listing);
        let has = |l: &str| assert!(lines.iter().any(|x| x == l), "missing `{l}` in:\n{listing}");
        let m = format!("0x{SERVICE_MARK:08x}");
        has(&format!("iifname \"wg0\" ip daddr 100.90.0.50 tcp dport 443 ip daddr set 100.90.0.50 tcp dport set 11443 meta mark set meta mark | {m}"));
        has(&format!("ip daddr 100.90.0.50 tcp dport 443 ip daddr set 100.90.0.50 tcp dport set 11443 meta mark set meta mark | {m}"));
        has(&format!("ct direction reply ct mark & {m} == {m} ip saddr 100.90.0.50 tcp sport 11443 ip saddr set 100.90.0.50 tcp sport set 443"));
        has("iifname != \"wg0\" iifname != \"lo\" ip daddr 100.90.0.50 drop");
        has("iifname != \"wg0\" iifname != \"lo\" tcp dport 11443 drop");
        has(&format!("iifname \"wg0\" ip daddr 100.90.0.50 meta mark & {m} != {m} meta l4proto tcp reject with tcp reset"));
        has(&format!("meta mark & {m} == {m} ct mark set ct mark | {m}"));
        has(&format!("iifname \"wg0\" ct mark & {m} == {m} accept"));
    }

    #[test]
    fn kernel_accepts_a_restricted_service() {
        let rules = [only(mapped("5432"), &["100.90.0.7", "100.90.0.8"]), only(mapped("6379"), &[])];
        let batch = serde_json::to_string(&apply_batch("wg0", &rules, &fwd(&[]))).unwrap();
        let script = format!("nft -j -f - <<'JSON' || true\n{batch}\nJSON\nnft list ruleset");
        let Some((listing, stderr)) = crate::platform::linux::netns::run_capturing(&script) else {
            return;
        };
        if stderr.contains("Operation not permitted") {
            for e in stderr.lines().filter(|l| l.contains("Error:")) {
                assert!(e.contains("Could not process rule: Operation not permitted"), "unexpected nft error: {e}\n{stderr}");
            }
            eprintln!("NOTE: payload rewriting refused in this user namespace; checked that nft accepted the JSON");
            return;
        }
        assert!(stderr.trim().is_empty(), "{stderr}");
        let lines = normalised_lines(&listing);
        let m = format!("0x{SERVICE_MARK:08x}");
        let want = format!(
            "iifname \"wg0\" ip saddr {{ 100.90.0.7, 100.90.0.8 }} ip daddr 100.90.0.50 tcp dport 5432 ip daddr set {NODE} tcp dport set 5432 meta mark set meta mark | {m}"
        );
        assert!(lines.iter().any(|x| x == &want), "missing `{want}` in:\n{listing}");
        // Nobody may reach 6379 from the mesh: only the node's own rewrite.
        let rewrites: Vec<_> = lines.iter().filter(|x| x.contains("tcp dport 6379 ip daddr set")).collect();
        assert!(rewrites.len() == 1 && !rewrites[0].starts_with("iifname"), "{listing}");
    }

    #[test]
    fn kernel_accepts_the_masquerade_and_the_guard() {
        let rules = [mapped("443:192.168.178.1:80")];
        let forwarding = Forwarding { guarded: vec!["eth0".into()], ..Forwarding::default() };
        let mut batch = apply_batch("wg0", &rules, &forwarding);
        // Drop the rewriting chains' rules, which need the host's user
        // namespace; what is left must all be accepted.
        batch.objects = batch
            .objects
            .iter()
            .filter(|o| {
                let text = serde_json::to_string(o).unwrap();
                !(text.contains("\"rule\"") && text.contains("mangle"))
            })
            .cloned()
            .collect::<Vec<_>>()
            .into();
        let script = nft_script(&[batch]) + "nft list table inet wireserve.wg0";
        let Some(listing) = crate::platform::linux::netns::run(&script) else {
            return;
        };
        let lines = normalised_lines(&listing);
        let m = format!("0x{SERVICE_MARK:08x}");
        for want in [
            "type nat hook postrouting priority srcnat; policy accept;".to_string(),
            format!("meta mark & {m} == {m} ip daddr 192.168.178.1 tcp dport 80 oifname != \"wg0\" masquerade"),
            format!("iifname \"eth0\" meta nfproto ipv4 ct mark & 0x{:08x} == 0x00000000 drop", SERVICE_MARK | EXIT_MARK),
        ] {
            assert!(lines.contains(&want), "missing `{want}` in:\n{listing}");
        }
    }

    /// The exit against real packets (PLAN.md M27). This namespace is the
    /// gateway; a veth named `wg0` stands in for the mesh interface, since
    /// every rule keys on the name and none on WireGuard itself. Around it:
    /// the client, an "internet" host with no route back into the mesh, and
    /// a LAN host that does have one.
    ///
    /// - the client reaches the internet host, which it can only do
    ///   masqueraded, since that host cannot route to a mesh address;
    /// - it does not reach the LAN host, although forwarding and routing
    ///   would carry it there: private destinations are not the internet;
    /// - nor does it reach what the host forwards its own public address to,
    ///   as Docker does for a published port, or anything else a DNAT of the
    ///   host's leads to (PLAN.md M55);
    /// - the internet host cannot open a connection into the mesh through
    ///   the guarded interface, even with a route to it.
    #[test]
    fn kernel_an_exit_forwards_its_clients_to_the_internet_and_nowhere_else() {
        if !crate::platform::linux::netns::reexec(
            "platform::linux::nftables::tests::kernel_an_exit_forwards_its_clients_to_the_internet_and_nowhere_else",
        ) {
            return;
        }
        let mut hosts = Vec::new();
        for _ in 0..3 {
            hosts.push(std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (client, internet, lan) = (hosts[0].id(), hosts[1].id(), hosts[2].id());
        let setup = format!(
            "ip link set lo up
             ip link add wg0 type veth peer name c0 && ip link set c0 netns {client}
             ip link add eth0 type veth peer name i0 && ip link set i0 netns {internet}
             ip link add lan0 type veth peer name l0 && ip link set l0 netns {lan}
             ip addr add 100.90.0.1/24 dev wg0 && ip link set wg0 up
             ip addr add 203.0.113.1/24 dev eth0 && ip link set eth0 up
             ip addr add 192.168.1.1/24 dev lan0 && ip link set lan0 up
             nsenter -t {client} -n sh -euc 'ip link set lo up; ip addr add 100.90.0.9/24 dev c0; ip link set c0 up; ip route add default via 100.90.0.1'
             nsenter -t {internet} -n sh -euc 'ip link set lo up; ip addr add 203.0.113.2/24 dev i0; ip link set i0 up'
             nsenter -t {lan} -n sh -euc 'ip link set lo up; ip addr add 192.168.1.2/24 dev l0; ip link set l0 up; ip route add 100.90.0.0/24 via 192.168.1.1'
             echo 0 > /proc/sys/net/ipv4/conf/all/forwarding
             for i in wg0 eth0 lan0; do echo 1 > /proc/sys/net/ipv4/conf/$i/forwarding; done
             nft 'add table ip nat; add chain ip nat pre {{ type nat hook prerouting priority dstnat; }}
               add rule ip nat pre ip daddr 203.0.113.1 dnat to 192.168.1.2
               add rule ip nat pre ip daddr 203.0.113.50 dnat to 203.0.113.2'"
        );
        let out = std::process::Command::new("sh").args(["-euc", &setup]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let forwarding = Forwarding { guarded: vec!["eth0".into()], ..exit_fwd(&[CLIENT]) };
        let script = nft_script(&[apply_batch("wg0", &[], &forwarding)]);
        let out = std::process::Command::new("sh").args(["-euc", &script]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let ping = |from: u32, to: &str| {
            std::process::Command::new("nsenter")
                .args(["-t", &from.to_string(), "-n", "ping", "-c3", "-i0.2", "-W1", to])
                .output()
                .unwrap()
                .status
                .success()
        };
        let to_internet = ping(client, "203.0.113.2");
        let to_lan = ping(client, "192.168.1.2");
        let to_published = ping(client, "203.0.113.1");
        let to_redirected = ping(client, "203.0.113.50");
        let _ = std::process::Command::new("nsenter")
            .args(["-t", &internet.to_string(), "-n", "ip", "route", "add", "100.90.0.0/24", "via", "203.0.113.1"])
            .status();
        let into_mesh = ping(internet, "100.90.0.9");
        for mut h in hosts {
            let _ = h.kill();
            let _ = h.wait();
        }
        assert!(to_internet, "the client must reach the internet host, masqueraded");
        assert!(!to_lan, "an exit must not forward to a private address");
        assert!(!to_published, "nor to one the host's own address is forwarded to");
        assert!(!to_redirected, "nor anywhere else the host redirects to");
        assert!(!into_mesh, "the guarded interface must not let anything new into the mesh");
    }

    /// The relay ports' drop (PLAN.md #274) spares this host's own UDP: a
    /// reply to a lookup sent from a relay port arrives, and a packet nobody
    /// asked for on one is still dropped.
    #[test]
    fn kernel_a_lan_neighbour_cannot_reach_the_mesh_address_and_the_host_still_can() {
        if !crate::platform::linux::netns::reexec(
            "platform::linux::nftables::tests::kernel_a_lan_neighbour_cannot_reach_the_mesh_address_and_the_host_still_can",
        ) {
            return;
        }
        let mut outside = std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let pid = outside.id();
        // The LAN on eth0, the mesh address on a stand-in wg0, and a
        // neighbour that routes the mesh address to this host.
        let setup = format!(
            "ip link set lo up
             ip link add eth0 type veth peer name o0 && ip link set o0 netns {pid}
             ip addr add 192.168.50.1/24 dev eth0 && ip addr add 2001:db8::1/64 dev eth0 nodad && ip link set eth0 up
             ip link add wg0 type dummy && ip addr add 100.90.0.1/24 dev wg0 && ip addr add fd00:90::1/64 dev wg0 nodad
             ip link set wg0 up
             nsenter -t {pid} -n sh -euc 'ip link set lo up; ip addr add 192.168.50.2/24 dev o0; ip addr add 2001:db8::2/64 dev o0 nodad
               ip link set o0 up; ip route add 100.90.0.1/32 via 192.168.50.1; ip -6 route add fd00:90::1/128 via 2001:db8::1'"
        );
        let out = std::process::Command::new("sh").args(["-euc", &setup]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // Whether a datagram to `to` arrives at a listener bound there, from
        // the neighbour or from this host.
        let arrives = |to: &str, from_neighbour: bool| -> bool {
            let listener = std::net::UdpSocket::bind((to, 5000)).unwrap();
            listener.set_read_timeout(Some(std::time::Duration::from_millis(700))).unwrap();
            let family = if to.contains(':') { "AF_INET6" } else { "AF_INET" };
            let send = format!("import socket; socket.socket(socket.{family}, socket.SOCK_DGRAM).sendto(b'x', ('{to}', 5000))");
            let pid = pid.to_string();
            let mut cmd = std::process::Command::new(if from_neighbour { "nsenter" } else { "python3" });
            if from_neighbour {
                cmd.args(["-t", &pid, "-n", "python3"]);
            }
            let _ = cmd.args(["-c", &send]).status();
            let mut buf = [0u8; 4];
            listener.recv_from(&mut buf).is_ok()
        };
        // Whether the neighbour's answer to a datagram this host sent from
        // `from`, its mesh address, over the LAN arrives: a flow of this
        // host's own that does not go through the mesh, as the owner's own
        // request to a service on a LAN device does (PLAN.md M26).
        let answer_arrives = |from: &str, neighbour: &str| -> bool {
            let family = if from.contains(':') { "AF_INET6" } else { "AF_INET" };
            let echo = format!(
                "import socket; s = socket.socket(socket.{family}, socket.SOCK_DGRAM); s.bind(('{neighbour}', 5001)); s.settimeout(3)
d, a = s.recvfrom(4); s.sendto(d, a)"
            );
            let mut echo = std::process::Command::new("nsenter")
                .args(["-t", &pid.to_string(), "-n", "python3", "-c", &echo])
                .spawn()
                .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(300));
            let socket = std::net::UdpSocket::bind((from, 0)).unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_millis(700))).unwrap();
            socket.send_to(b"x", (neighbour, 5001)).unwrap();
            let mut buf = [0u8; 4];
            let got = socket.recv_from(&mut buf).is_ok();
            let _ = echo.kill();
            let _ = echo.wait();
            got
        };
        let open_before = arrives("100.90.0.1", true) && arrives("fd00:90::1", true);
        let own: [IpAddr; 2] = ["100.90.0.1".parse().unwrap(), "fd00:90::1".parse().unwrap()];
        let script = nft_script(&[apply_batch_with("wg0", None, &own, &[], &Forwarding::default())]);
        let out = std::process::Command::new("sh").args(["-euc", &script]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let results = [
            arrives("100.90.0.1", true),
            arrives("fd00:90::1", true),
            arrives("100.90.0.1", false),
            arrives("fd00:90::1", false),
            arrives("192.168.50.1", true),
            answer_arrives("100.90.0.1", "192.168.50.2"),
            answer_arrives("fd00:90::1", "2001:db8::2"),
        ];
        let _ = outside.kill();
        let _ = outside.wait();
        assert!(open_before, "without the rule the neighbour gets in: the test is testing something");
        assert_eq!(
            results,
            [false, false, true, true, true, true, true],
            "neighbour v4, v6; host v4, v6; the LAN address itself; answers to the host's own v4, v6"
        );
    }

    /// A service mapped onto another address (PLAN.md M26) is reached from
    /// the carry interface the same way as from the mesh interface: a
    /// relayed peer (M39) has the same grants as a direct one (#278).
    ///
    /// Needs real root: an unprivileged namespace refuses the address
    /// rewrites' payload writes, and then this skips. Run the test binary
    /// itself under sudo to take it.
    #[test]
    fn kernel_a_mapped_service_is_reached_through_the_carry_interface_too() {
        if !crate::platform::linux::netns::reexec(
            "platform::linux::nftables::tests::kernel_a_mapped_service_is_reached_through_the_carry_interface_too",
        ) {
            return;
        }
        let mut hosts = Vec::new();
        for _ in 0..3 {
            hosts.push(std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap());
        }
        let stop = |hosts: Vec<std::process::Child>| {
            for mut h in hosts {
                let _ = h.kill();
                let _ = h.wait();
            }
        };
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (direct, relayed, lan) = (hosts[0].id(), hosts[1].id(), hosts[2].id());
        let setup = format!(
            "ip link set lo up
             ip link add wg0 type veth peer name d0 && ip link set d0 netns {direct}
             ip link add wg0-t type veth peer name r0 && ip link set r0 netns {relayed}
             ip link add lan0 type veth peer name l0 && ip link set l0 netns {lan}
             ip addr add 100.90.0.2/32 dev wg0 && ip link set wg0 up && ip route add 100.90.0.7/32 dev wg0
             ip link set wg0-t up && ip route add 100.90.0.8/32 dev wg0-t src 100.90.0.2
             ip addr add 192.168.1.1/24 dev lan0 && ip link set lan0 up
             nsenter -t {direct} -n sh -euc 'ip link set lo up; ip addr add 100.90.0.7/32 dev d0; ip link set d0 up; ip route add 100.90.0.0/24 via 100.90.0.2 dev d0 onlink'
             nsenter -t {relayed} -n sh -euc 'ip link set lo up; ip addr add 100.90.0.8/32 dev r0; ip link set r0 up; ip route add 100.90.0.0/24 via 100.90.0.2 dev r0 onlink'
             nsenter -t {lan} -n sh -euc 'ip link set lo up; ip addr add 192.168.1.2/24 dev l0; ip link set l0 up'
             echo 0 > /proc/sys/net/ipv4/conf/all/forwarding
             echo 0 > /proc/sys/net/ipv4/conf/wg0-t/forwarding
             for i in wg0 lan0; do echo 1 > /proc/sys/net/ipv4/conf/$i/forwarding; done"
        );
        let out = std::process::Command::new("sh").args(["-euc", &setup]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // The veths stand in for WireGuard interfaces, which have no ARP:
        // the clients route through the host's address (Linux answers ARP
        // for it on any interface), never on-link to the service address,
        // which nothing would answer for.
        // 100.90.0.50:80 is 192.168.1.2:8080 on the LAN.
        let rule = ServiceRule::Mapped { vip: VIP, node: NODE, map: "80:192.168.1.2:8080".parse().unwrap(), sources: None };
        let forwarding = Forwarding { guarded: vec!["lan0".into()], ..Forwarding::default() };
        let script = nft_script(&[apply_batch_with("wg0", Some("wg0-t"), &[], &[rule], &forwarding)]);
        let out = std::process::Command::new("sh").args(["-euc", &script]).output().unwrap();
        // As real root the rewrites are allowed, so a refusal there is a failure.
        if !crate::platform::linux::netns::real_root() && String::from_utf8_lossy(&out.stderr).contains("Operation not permitted") {
            eprintln!("SKIPPED: the address rewrites need real root (run the test binary under sudo)");
            stop(hosts);
            return;
        }
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let mut server = std::process::Command::new("nsenter")
            .args(["-t", &lan.to_string(), "-n", "python3", "-c"])
            .arg(
                "import socket\n\
                 s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
                 s.bind(('192.168.1.2', 8080)); s.listen()\n\
                 while True:\n    c, _ = s.accept(); c.sendall(b'hello'); c.close()\n",
            )
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let fetch = |from: u32| {
            let out = std::process::Command::new("nsenter")
                .args(["-t", &from.to_string(), "-n", "python3", "-c"])
                .arg(format!("import socket; s = socket.create_connection(('{VIP}', 80), timeout=2); print(s.recv(16).decode())"))
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let through_mesh = fetch(direct);
        // IPv4 forwards only what arrives on an interface that forwards: the
        // agent turns the carry interface's switch on too (PLAN.md #279).
        let carry_not_forwarding = fetch(relayed);
        crate::firewall::ip_forward::set_enabled("wg0-t", true);
        let through_carry = fetch(relayed);
        let _ = server.kill();
        let _ = server.wait();
        stop(hosts);
        assert_eq!(through_mesh, "hello", "a direct peer reaches the LAN target");
        assert_eq!(carry_not_forwarding, "", "without the carry interface forwarding, nothing gets through it");
        assert_eq!(through_carry, "hello", "a relayed peer reaches it the same way");
    }

    #[test]
    fn a_flow_the_grants_no_longer_admit_is_refused_ahead_of_every_accept() {
        // Services or not, on both interfaces, input and forward alike: a
        // flow an earlier ruleset marked outlives it.
        for rules in [vec![], vec![only(mapped("5432"), &["100.90.0.7"])], vec![terminated("443:32400")]] {
            let batch = as_json(&apply_batch_with("wg0", Some("wg0-t"), &[], &rules, &fwd(&[])));
            for (table, ifname) in [("wireserve.wg0", "wg0"), ("wireserve.wg0-t", "wg0-t")] {
                for chain in ["wireserve-in", "wireserve-fwd"] {
                    let expr: Vec<Value> = batch["nftables"].as_array().unwrap().iter()
                        .filter_map(|o| o.pointer("/add/rule"))
                        .filter(|r| r["table"] == table && r["chain"] == chain)
                        .map(|r| r["expr"].clone())
                        .collect();
                    let mine: Vec<&Value> = expr.iter().filter(|r| r[0] == iif(ifname)).collect();
                    assert_eq!(mine[..2], ungranted_rules(ifname).iter().collect::<Vec<_>>(), "{table} {chain}: {expr:?}");
                }
            }
        }
    }

    #[test]
    fn an_exit_cuts_the_flows_of_a_device_that_is_no_longer_its_client() {
        let batch = as_json(&apply_batch("wg0", &[], &exit_fwd(&[CLIENT])));
        let fwd_rules = rules_in(&batch, "wireserve-fwd");
        let established_at = fwd_rules.iter().position(|r| *r == json!([iif("wg0"), established(), {"accept": null}])).unwrap();
        assert_eq!(
            fwd_rules[established_at - 1],
            json!([
                iif("wg0"),
                {"match": {"op": "==", "left": {"ct": {"key": "direction"}}, "right": "original"}},
                {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, EXIT_MARK]}, "right": EXIT_MARK}},
                {"match": {"op": "!=", "left": field("ip", "saddr"), "right": {"set": ["100.90.0.9"]}}},
                {"drop": null},
            ])
        );
        // And those the host redirects, just as far ahead.
        assert_eq!(
            fwd_rules[established_at - 2],
            json!([
                iif("wg0"),
                {"match": {"op": "==", "left": {"&": [{"ct": {"key": "mark"}}, EXIT_MARK]}, "right": EXIT_MARK}},
                {"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}},
                {"drop": null},
            ])
        );
        // `exit off`, or the device moved to another exit: all of them.
        let off = rules_in(&as_json(&apply_batch("wg0", &[], &exit_fwd(&[]))), "wireserve-fwd");
        let established_at = off.iter().position(|r| *r == json!([iif("wg0"), established(), {"accept": null}])).unwrap();
        assert_eq!(off[established_at - 1], no_exit_left());
    }

    /// The node's own address and port, and a LAN target's, alongside the
    /// service addresses that lead there (PLAN.md #217, M26), against real
    /// packets. This namespace is the node, on a veth named `wg0` in place of
    /// the mesh interface; around it a client and a LAN host. The client holds
    /// four connections open, all granted; then the node's rules are replaced
    /// with two of the three services' grants narrowed to another device,
    /// and the client sends one of those flows to the node's own address and
    /// the target port, the other to the LAN host, as an uncooperative client
    /// that read both off the directory would:
    ///
    /// - the flow that keeps sending to the service address is refused;
    /// - so are both that skip it, although conntrack knows them as
    ///   established;
    /// - the flow whose grant stands keeps working across the replace, and a
    ///   fresh connection to it is made.
    ///
    /// Needs real root, like the carry interface's test above.
    #[test]
    fn kernel_a_flow_whose_grant_was_taken_away_is_cut_however_the_client_addresses_it() {
        if !crate::platform::linux::netns::reexec(
            "platform::linux::nftables::tests::kernel_a_flow_whose_grant_was_taken_away_is_cut_however_the_client_addresses_it",
        ) {
            return;
        }
        let mut hosts = Vec::new();
        for _ in 0..2 {
            hosts.push(std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (client, lan) = (hosts[0].id(), hosts[1].id());
        let sh = |script: &str| std::process::Command::new("sh").args(["-euc", script]).output().unwrap();
        let setup = format!(
            "ip link set lo up
             ip link add wg0 type veth peer name c0 && ip link set c0 netns {client}
             ip link add lan0 type veth peer name l0 && ip link set l0 netns {lan}
             ip addr add 100.90.0.2/32 dev wg0 && ip link set wg0 up && ip route add 100.90.0.7/32 dev wg0
             ip addr add 192.168.1.1/24 dev lan0 && ip link set lan0 up
             nsenter -t {client} -n sh -euc 'ip link set lo up; ip addr add 100.90.0.7/32 dev c0; ip link set c0 up
               ip route add 100.90.0.0/24 via 100.90.0.2 dev c0 onlink; ip route add 192.168.1.0/24 via 100.90.0.2 dev c0 onlink'
             nsenter -t {lan} -n sh -euc 'ip link set lo up; ip addr add 192.168.1.2/24 dev l0; ip link set l0 up'
             echo 0 > /proc/sys/net/ipv4/conf/all/forwarding
             for i in wg0 lan0; do echo 1 > /proc/sys/net/ipv4/conf/$i/forwarding; done"
        );
        let out = sh(&setup);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        // db: 100.90.0.50:5432 to the node's own 5432; web: .51:80 to its
        // 8080; lan: .52:80 to 192.168.1.2:9000. All granted to the client
        // at first; then db and lan only to another device.
        let rules = |db_and_lan: &[&str]| {
            let at = |vip: Ipv4Addr, map: &str| ServiceRule::Mapped { vip, node: NODE, map: map.parse().unwrap(), sources: None };
            vec![
                only(at(VIP, "5432"), db_and_lan),
                only(at(Ipv4Addr::new(100, 90, 0, 51), "80:8080"), &["100.90.0.7"]),
                only(at(Ipv4Addr::new(100, 90, 0, 52), "80:192.168.1.2:9000"), db_and_lan),
            ]
        };
        let forwarding = Forwarding { guarded: vec!["lan0".into()], ..Forwarding::default() };
        let stop = |hosts: Vec<std::process::Child>| {
            for mut h in hosts {
                let _ = h.kill();
                let _ = h.wait();
            }
        };
        let out = sh(&nft_script(&[apply_batch("wg0", &rules(&["100.90.0.7"]), &forwarding)]));
        if !crate::platform::linux::netns::real_root() && String::from_utf8_lossy(&out.stderr).contains("Operation not permitted") {
            eprintln!("SKIPPED: the address rewrites need real root (run the test binary under sudo)");
            stop(hosts);
            return;
        }
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let echo_server = |addr: &str, ports: &[u16]| {
            format!(
                "import socket, threading\n\
                 def serve(port):\n    \
                     l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(('{addr}', port)); l.listen()\n    \
                     while True:\n        \
                         c, _ = l.accept()\n        \
                         threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(64), b'')], daemon=True).start()\n\
                 for p in {ports:?}: threading.Thread(target=serve, args=(p,), daemon=True).start()\n\
                 threading.Event().wait()\n"
            )
        };
        let mut servers = vec![
            std::process::Command::new("python3").args(["-c", &echo_server("0.0.0.0", &[5432, 8080])]).spawn().unwrap(),
            std::process::Command::new("nsenter")
                .args(["-t", &lan.to_string(), "-n", "python3", "-c", &echo_server("192.168.1.2", &[9000])])
                .spawn()
                .unwrap(),
        ];
        std::thread::sleep(std::time::Duration::from_millis(500));
        // Each flow echoes one message before the replace and one after.
        let mut session = std::process::Command::new("nsenter")
            .args(["-t", &client.to_string(), "-n", "python3", "-c"])
            .arg(
                "import json, socket, sys\n\
                 def echo(s, msg):\n    \
                     try:\n        \
                         s.sendall(msg); return s.recv(64) == msg\n    \
                     except OSError:\n        \
                         return False\n\
                 def connect(addr, port):\n    \
                     return socket.create_connection((addr, port), timeout=2)\n\
                 flows = {'db': connect('100.90.0.50', 5432), 'db_readdressed': connect('100.90.0.50', 5432),\n         \
                          'web': connect('100.90.0.51', 80), 'lan_readdressed': connect('100.90.0.52', 80)}\n\
                 before = {k: echo(s, b'one') for k, s in flows.items()}\n\
                 print(json.dumps({'before': before, 'ports': {k: s.getsockname()[1] for k, s in flows.items()}}), flush=True)\n\
                 sys.stdin.readline()\n\
                 after = {k: echo(s, b'two') for k, s in flows.items()}\n\
                 try:\n    \
                     after['web_fresh'] = echo(connect('100.90.0.51', 80), b'three')\n\
                 except OSError:\n    \
                     after['web_fresh'] = False\n\
                 print(json.dumps(after), flush=True)\n",
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = std::io::BufRead::lines(std::io::BufReader::new(session.stdout.take().unwrap()));
        let before: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        let port = |flow: &str| before["ports"][flow].as_u64().unwrap();

        let out = sh(&nft_script(&[apply_batch("wg0", &rules(&["100.90.0.8"]), &forwarding)]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        // The client's own rewrite, from its next packet on: the same flow,
        // addressed past the service address. Stateless, as the node's is;
        // the replies still come from the service address.
        let readdress = format!(
            "nft add table ip readdress
             nft add chain ip readdress out '{{ type route hook output priority -300; }}'
             nft add rule ip readdress out tcp sport {} ip daddr 100.90.0.50 counter ip daddr set 100.90.0.2
             nft add rule ip readdress out tcp sport {} ip daddr 100.90.0.52 counter ip daddr set 192.168.1.2 tcp dport set 9000",
            port("db_readdressed"),
            port("lan_readdressed"),
        );
        let out = sh(&format!("nsenter -t {client} -n sh -euc \"{readdress}\""));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        std::io::Write::write_all(session.stdin.as_mut().unwrap(), b"\n").unwrap();
        let after: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        let counters = sh(&format!("nsenter -t {client} -n nft list chain ip readdress out"));
        let counters = String::from_utf8_lossy(&counters.stdout).to_string();
        let _ = session.kill();
        let _ = session.wait();
        for mut s in servers.drain(..) {
            let _ = s.kill();
            let _ = s.wait();
        }
        stop(hosts);

        assert_eq!(
            before["before"],
            json!({"db": true, "db_readdressed": true, "web": true, "lan_readdressed": true}),
            "every flow works while granted"
        );
        let sent: Vec<u64> = counters
            .lines()
            .filter_map(|l| l.split("counter packets ").nth(1))
            .map(|n| n.split(' ').next().unwrap().parse().unwrap())
            .collect();
        assert!(sent.len() == 2 && sent.iter().all(|n| *n > 0), "the client did send both flows past the service address: {counters}");
        assert_eq!(
            after,
            json!({"db": false, "db_readdressed": false, "web": true, "lan_readdressed": false, "web_fresh": true}),
            "db at its service address, db at the node's own address, web across the replace, the LAN target \
             at its own address, a fresh connection to web"
        );
    }

    /// `exit off` for one device (PLAN.md M27) cuts the connections it has
    /// open through the exit, and leaves another device's alone. This
    /// namespace is the exit, as in the test above; both devices are one
    /// namespace with two mesh addresses, each connection bound to one.
    #[test]
    fn kernel_an_exit_cuts_a_flow_once_the_device_is_no_longer_its_client() {
        if !crate::platform::linux::netns::reexec("platform::linux::nftables::tests::kernel_an_exit_cuts_a_flow_once_the_device_is_no_longer_its_client") {
            return;
        }
        let mut hosts = Vec::new();
        for _ in 0..2 {
            hosts.push(std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (devices, internet) = (hosts[0].id(), hosts[1].id());
        let setup = format!(
            "ip link set lo up
             ip link add wg0 type veth peer name c0 && ip link set c0 netns {devices}
             ip link add eth0 type veth peer name i0 && ip link set i0 netns {internet}
             ip addr add 100.90.0.1/24 dev wg0 && ip link set wg0 up
             ip addr add 203.0.113.1/24 dev eth0 && ip link set eth0 up
             nsenter -t {devices} -n sh -euc 'ip link set lo up; ip addr add 100.90.0.9/24 dev c0; ip addr add 100.90.0.10/24 dev c0
               ip link set c0 up; ip route add default via 100.90.0.1'
             nsenter -t {internet} -n sh -euc 'ip link set lo up; ip addr add 203.0.113.2/24 dev i0; ip link set i0 up'
             echo 0 > /proc/sys/net/ipv4/conf/all/forwarding
             for i in wg0 eth0; do echo 1 > /proc/sys/net/ipv4/conf/$i/forwarding; done"
        );
        let sh = |script: &str| std::process::Command::new("sh").args(["-euc", script]).output().unwrap();
        let out = sh(&setup);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let other = Ipv4Addr::new(100, 90, 0, 10);
        let exit_for = |clients: &[Ipv4Addr]| Forwarding { guarded: vec!["eth0".into()], ..exit_fwd(clients) };
        let out = sh(&nft_script(&[apply_batch("wg0", &[], &exit_for(&[CLIENT, other]))]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

        let server = std::process::Command::new("nsenter")
            .args(["-t", &internet.to_string(), "-n", "python3", "-c"])
            .arg(
                "import socket, threading\n\
                 l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(('203.0.113.2', 7000)); l.listen()\n\
                 while True:\n    \
                     c, _ = l.accept()\n    \
                     threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(64), b'')], daemon=True).start()\n",
            )
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let mut session = std::process::Command::new("nsenter")
            .args(["-t", &devices.to_string(), "-n", "python3", "-c"])
            .arg(
                "import json, socket, sys\n\
                 def echo(s, msg):\n    \
                     try:\n        \
                         s.sendall(msg); return s.recv(64) == msg\n    \
                     except OSError:\n        \
                         return False\n\
                 def connect(src):\n    \
                     return socket.create_connection(('203.0.113.2', 7000), timeout=2, source_address=(src, 0))\n\
                 def fresh(src):\n    \
                     try:\n        \
                         return echo(connect(src), b'three')\n    \
                     except OSError:\n        \
                         return False\n\
                 flows = {'off': connect('100.90.0.9'), 'on': connect('100.90.0.10')}\n\
                 print(json.dumps({k: echo(s, b'one') for k, s in flows.items()}), flush=True)\n\
                 sys.stdin.readline()\n\
                 after = {k: echo(s, b'two') for k, s in flows.items()}\n\
                 after.update({'off_fresh': fresh('100.90.0.9'), 'on_fresh': fresh('100.90.0.10')})\n\
                 print(json.dumps(after), flush=True)\n",
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = std::io::BufRead::lines(std::io::BufReader::new(session.stdout.take().unwrap()));
        let before: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        let out = sh(&nft_script(&[apply_batch("wg0", &[], &exit_for(&[other]))]));
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        std::io::Write::write_all(session.stdin.as_mut().unwrap(), b"\n").unwrap();
        let after: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        for mut p in [session, server].into_iter().chain(hosts) {
            let _ = p.kill();
            let _ = p.wait();
        }
        assert_eq!(before, json!({"off": true, "on": true}), "both devices reach the internet through the exit");
        assert_eq!(
            after,
            json!({"off": false, "on": true, "off_fresh": false, "on_fresh": true}),
            "the open connection and a fresh one of the device that left; the other's, across the replace and fresh"
        );
    }

    // ---- end-to-end relay (PLAN.md M39) ----

    fn relay_pair() -> RelayForward {
        RelayForward {
            a: wireserve_types::RelayEnd { ip4: "100.90.0.1".parse().unwrap(), relay_port: 41001, carry_port: 50001 },
            c: wireserve_types::RelayEnd { ip4: "100.90.0.3".parse().unwrap(), relay_port: 41003, carry_port: 50003 },
        }
    }

    #[test]
    fn a_relayed_pair_is_sent_on_to_the_other_sides_carry_port_from_the_senders_relay_port() {
        let batch = as_json(&apply_batch("wg0", &[], &fwd(&[relay_pair()])));
        let udp = |port: u16| json!({"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": port}});
        let ip = |field: &str, a: &str| json!({"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": field}}, "right": a}});
        let oif = json!({"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "wg0"}});
        assert_eq!(rules_in(&batch, "relay-pre"), [
            json!([iif("wg0"), ip("saddr", "100.90.0.1"), ip("daddr", "100.90.0.2"), udp(41003),
                {"dnat": {"addr": "100.90.0.3", "family": "ip", "port": 50003}}]),
            json!([iif("wg0"), ip("saddr", "100.90.0.3"), ip("daddr", "100.90.0.2"), udp(41001),
                {"dnat": {"addr": "100.90.0.1", "family": "ip", "port": 50001}}]),
        ]);
        assert_eq!(rules_in(&batch, "relay-post"), [
            json!([oif, ip("saddr", "100.90.0.1"), ip("daddr", "100.90.0.3"), udp(50003),
                {"snat": {"addr": "100.90.0.2", "family": "ip", "port": 41001}}]),
            json!([oif, ip("saddr", "100.90.0.3"), ip("daddr", "100.90.0.1"), udp(50001),
                {"snat": {"addr": "100.90.0.2", "family": "ip", "port": 41003}}]),
        ]);
        // Only that UDP is forwarded, and nothing else between the two.
        let fwd = rules_in(&batch, "wireserve-fwd");
        assert!(fwd.contains(&json!([iif("wg0"), oif, ip("saddr", "100.90.0.1"), ip("daddr", "100.90.0.3"), udp(50003), {"accept": null}])), "{fwd:?}");
        assert!(!serde_json::to_string(&fwd).unwrap().contains("\"set\""), "no address-set forward as transit has: {fwd:?}");
    }

    #[test]
    fn no_relay_rules_without_this_nodes_own_address_or_any_pair() {
        let without_self = Forwarding { relay_self: None, ..fwd(&[relay_pair()]) };
        for f in [without_self, fwd(&[])] {
            let batch = serde_json::to_string(&apply_batch("wg0", &[], &f)).unwrap();
            assert!(!batch.contains("relay-") && !batch.contains("nat\""), "{batch}");
        }
    }

    #[test]
    fn a_relayed_session_may_reach_the_carry_port_and_nothing_else_opens() {
        let forwarding = Forwarding { relay_ends: vec![50003], ..Forwarding::default() };
        let batch = as_json(&apply_batch("wg0", &[], &forwarding));
        let rules = rules_in(&batch, "wireserve-in");
        let open = json!([iif("wg0"), {"match": {"op": "in", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": {"set": [50003]}}}, {"accept": null}]);
        let at = rules.iter().position(|r| *r == open).expect("carry port accepted");
        assert_eq!(rules.last().unwrap(), &json!([iif("wg0"), {"drop": null}]));
        assert!(at < rules.len() - 2, "before the refusal and the drop");
    }

    #[test]
    fn the_carry_interface_gets_its_own_default_deny_and_the_same_grants() {
        let rules = [only(mapped("5432"), &["100.90.0.7"])];
        let batch = as_json(&apply_batch_with("wg0", Some("wg0-t"), &[], &rules, &fwd(&[])));
        let in_table = |table: &str, chain: &str| -> Vec<Value> {
            batch["nftables"].as_array().unwrap().iter()
                .filter_map(|o| o.pointer("/add/rule"))
                .filter(|r| r["table"] == table && r["chain"] == chain)
                .map(|r| r["expr"].clone())
                .collect()
        };
        let input = in_table("wireserve.wg0-t", "wireserve-in");
        // A relayed client loses an ungranted flow the same way (see
        // `ungranted_service_packets`).
        assert_eq!(input[..2], ungranted_rules("wg0-t"));
        assert_eq!(input[2], json!([iif("wg0-t"), established(), {"accept": null}]));
        assert_eq!(input.last().unwrap(), &json!([iif("wg0-t"), {"drop": null}]));
        // A mapped service's own flows go on to its target (PLAN.md #278),
        // and nothing else.
        let [refuse, drop] = ungranted_rules("wg0-t");
        assert_eq!(
            in_table("wireserve.wg0-t", "wireserve-fwd"),
            [
                refuse,
                drop,
                json!([iif("wg0-t"), has_mark(json!({"ct": {"key": "mark"}})), {"accept": null}]),
                json!([iif("wg0-t"), {"drop": null}]),
            ]
        );
        let none = as_json(&apply_batch_with("wg0", Some("wg0-t"), &[], &[terminated("443:32400")], &fwd(&[])));
        let forwards: Vec<&Value> = none["nftables"].as_array().unwrap().iter()
            .filter_map(|o| o.pointer("/add/rule"))
            .filter(|r| r["table"] == "wireserve.wg0-t" && r["chain"] == "wireserve-fwd")
            .filter(|r| r["expr"].to_string().contains("accept"))
            .collect();
        assert!(forwards.is_empty(), "without a mapped service it forwards nothing: {forwards:?}");
        let pre = serde_json::to_string(&in_table("wireserve.wg0-t", "svc-pre")).unwrap();
        assert!(pre.contains("100.90.0.7") && pre.contains("wg0-t"), "the same grant: {pre}");
        // The mesh interface's own table is unchanged by it.
        assert_eq!(in_table("wireserve.wg0", "wireserve-in").last().unwrap(), &json!([iif("wg0"), {"drop": null}]));
    }

    #[test]
    fn a_terminated_address_is_not_dropped_for_the_carry_interface() {
        let batch = serde_json::to_string(&apply_batch_with("wg0", Some("wg0-t"), &[], &[terminated("443:32400")], &fwd(&[]))).unwrap();
        assert_eq!(batch.matches(r#""right":"wg0-t","op":"!=""#).count(), 2, "both non-mesh drops exempt it: {batch}");
    }

    /// The relay against real WireGuard (PLAN.md M39). This namespace is the
    /// carrier B, with nothing but the rules `apply_batch` writes for it; A
    /// and C each run a mesh interface to B and a carry interface whose only
    /// peer is the other, dialled at B. They reach each other in both
    /// directions — whoever starts — while B forwards UDP and never an
    /// ICMP packet: it can't see inside.
    #[test]
    fn kernel_a_carrier_relays_a_session_it_cannot_read() {
        if !crate::platform::linux::netns::reexec("platform::linux::nftables::tests::kernel_a_carrier_relays_a_session_it_cannot_read") {
            return;
        }
        if std::process::Command::new("wg").arg("--version").output().is_err() {
            crate::platform::linux::netns::skip("no wg binary");
            return;
        }
        let mut hosts = Vec::new();
        for _ in 0..2 {
            hosts.push(std::process::Command::new("unshare").args(["-n", "sleep", "60"]).spawn().unwrap());
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let (a, c) = (hosts[0].id(), hosts[1].id());
        let sh = |script: &str| {
            let out = std::process::Command::new("sh").args(["-euc", script]).output().unwrap();
            assert!(out.status.success(), "{script}\n{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap()
        };
        let keys = sh("for n in a b c; do k=$(wg genkey); echo $k $(echo $k | wg pubkey); done");
        let keys: Vec<Vec<&str>> = keys.lines().map(|l| l.split(' ').collect()).collect();
        let (ka, kb, kc) = (keys[0][0], keys[1][0], keys[2][0]);
        let (pa, pb, pc) = (keys[0][1], keys[1][1], keys[2][1]);
        // Underlay: A — B — C, and no way from A to C but through B.
        sh(&format!(
            "ip link set lo up
             ip link add ab type veth peer name ba && ip link set ba netns {a}
             ip link add cb type veth peer name bc && ip link set bc netns {c}
             ip addr add 10.1.0.2/24 dev ab && ip link set ab up
             ip addr add 10.2.0.2/24 dev cb && ip link set cb up
             nsenter -t {a} -n sh -euc 'ip link set lo up; ip addr add 10.1.0.1/24 dev ba; ip link set ba up'
             nsenter -t {c} -n sh -euc 'ip link set lo up; ip addr add 10.2.0.3/24 dev bc; ip link set bc up'
             ip link add wg0 type wireguard && ip addr add 100.90.0.2/32 dev wg0
             echo {kb} > /tmp/.kb && wg set wg0 private-key /tmp/.kb listen-port 51820 \
               peer {pa} allowed-ips 100.90.0.1/32 endpoint 10.1.0.1:51820 \
               peer {pc} allowed-ips 100.90.0.3/32 endpoint 10.2.0.3:51820 && rm /tmp/.kb
             ip link set wg0 up && ip route add 100.90.0.1/32 dev wg0 && ip route add 100.90.0.3/32 dev wg0
             echo 1 > /proc/sys/net/ipv4/conf/wg0/forwarding"
        ));
        // The carrier's table is in place before anyone dials it, as in a
        // real mesh, where it holds from the agent's start: a packet that
        // meets its drop is never tracked, so the first packet after the
        // relay rules arrive is the one that sets the flow's translation.
        sh(&nft_script(&[apply_batch("wg0", &[], &fwd(&[relay_pair()]))]));
        // A and C alike: mesh interface to B, carry interface to the other.
        for (pid, me, k, other, other_pub, other_relay, carry, other_carry) in [
            (a, "100.90.0.1", ka, "100.90.0.3", pc, 41003, 50001, 50003),
            (c, "100.90.0.3", kc, "100.90.0.1", pa, 41001, 50003, 50001),
        ] {
            let underlay_b = if pid == a { "10.1.0.2" } else { "10.2.0.2" };
            sh(&format!(
                "nsenter -t {pid} -n sh -euc '
                 ip link add wg0 type wireguard; ip addr add {me}/32 dev wg0
                 echo {k} > /tmp/.k{pid}; wg set wg0 private-key /tmp/.k{pid} listen-port 51820 \
                   peer {pb} allowed-ips 100.90.0.2/32 endpoint {underlay_b}:51820 persistent-keepalive 25
                 ip link set wg0 up; ip route add 100.90.0.2/32 dev wg0
                 ip link add wg0-t type wireguard; ip link set wg0-t mtu 1340
                 wg set wg0-t private-key /tmp/.k{pid} listen-port {carry} \
                   peer {other_pub} allowed-ips {other}/32 endpoint 100.90.0.2:{other_relay} persistent-keepalive 25
                 rm /tmp/.k{pid}
                 ip link set wg0-t up; ip route add {other}/32 dev wg0-t src {me}'"
            ));
            let _ = other_carry;
            // Its own tables: default-deny on both interfaces, the carry port
            // open to the mesh, and pings let in as a declared service would be.
            let batch = apply_batch_with("wg0", Some("wg0-t"), &[], &[], &Forwarding { relay_ends: vec![carry], ..Forwarding::default() });
            sh(&format!(
                "nsenter -t {pid} -n sh -euc '{}'",
                nft_script(&[batch]).replace('\'', "'\\''")
                    + "nft insert rule inet wireserve.wg0-t wireserve-in iifname wg0-t icmp type echo-request accept"
            ));
        }
        sh("nft add table inet probe
            nft add chain inet probe f '{ type filter hook forward priority -10; }'
            nft add rule inet probe f meta l4proto icmp counter
            nft add rule inet probe f meta l4proto udp counter");
        let ping = |from: u32, to: &str| {
            std::process::Command::new("nsenter")
                .args(["-t", &from.to_string(), "-n", "ping", "-c3", "-i0.3", "-W3", to])
                .output()
                .unwrap()
                .status
                .success()
        };
        let a_to_c = ping(a, "100.90.0.3");
        let c_to_a = ping(c, "100.90.0.1");
        let counters = sh("nft list chain inet probe f");
        for mut h in hosts {
            let _ = h.kill();
            let _ = h.wait();
        }
        assert!(a_to_c, "A reaches C through the relay");
        assert!(c_to_a, "and C reaches A");
        let count = |proto: &str| -> u64 {
            let line = counters.lines().find(|l| l.contains(&format!("l4proto {proto}"))).unwrap();
            line.split("packets ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap()
        };
        assert_eq!(count("icmp"), 0, "the carrier never sees the pings: {counters}");
        assert!(count("udp") > 0, "only the session's UDP: {counters}");
    }

    #[test]
    fn kernel_apply_twice_replaces_rather_than_accumulates() {
        // Relay rules only filter and NAT, which an unprivileged namespace allows.
        let script = nft_script(&[apply_batch("wg0", &[], &fwd(&[pair(1)])), apply_batch("wg0", &[], &fwd(&[pair(2)]))])
            + "nft list table inet wireserve.wg0";
        let Some(listing) = crate::platform::linux::netns::run(&script) else {
            return;
        };
        assert!(!listing.contains("100.90.1."), "{listing}");
        assert!(listing.contains("ip saddr 100.90.2.1 ip daddr 100.90.2.3 udp dport 50003 accept"), "{listing}");
        assert_eq!(listing.matches("chain wireserve-in").count(), 1, "{listing}");
    }

    #[test]
    fn kernel_teardown_works_with_and_without_an_existing_table() {
        // Teardown on a fresh namespace (no table yet) must succeed — the
        // case that hung the old netlink implementation — and teardown
        // after apply must leave nothing behind.
        let script = nft_script(&[
            teardown_batch("wireserve.wg0"),
            apply_batch("wg0", &[], &fwd(&[])),
            teardown_batch("wireserve.wg0"),
        ])
            + "nft list ruleset";
        let Some(listing) = crate::platform::linux::netns::run(&script) else {
            return;
        };
        assert_eq!(listing.trim(), "");
    }

    #[test]
    fn every_interface_gets_its_own_table() {
        for ifname in ["wg0", "wireserve1"] {
            let batch = as_json(&apply_batch(ifname, &[mapped("80:5080")], &fwd(&[])));
            for object in batch["nftables"].as_array().unwrap() {
                let body = object.get("add").or_else(|| object.get("delete")).unwrap();
                let table = match body.get("table") {
                    Some(t) => &t["name"],
                    None => &body.as_object().unwrap().values().next().unwrap()["table"],
                };
                assert_eq!(*table, json!(format!("wireserve.{ifname}")), "{object}");
            }
        }
    }

    #[test]
    fn kernel_two_interfaces_keep_separate_tables() {
        let script = nft_script(&[
            apply_batch("wireserve0", &[], &fwd(&[pair(1)])),
            apply_batch("wireserve1", &[], &fwd(&[pair(2)])),
            apply_batch("wireserve0", &[], &fwd(&[pair(3)])),
            teardown_batch("wireserve.wireserve0"),
        ]) + "nft list ruleset";
        let Some(listing) = crate::platform::linux::netns::run(&script) else {
            return;
        };
        assert!(!listing.contains("wireserve.wireserve0"), "{listing}");
        assert!(listing.contains("table inet wireserve.wireserve1"), "{listing}");
        assert!(listing.contains("iifname \"wireserve1\" oifname \"wireserve1\" ip saddr 100.90.2.1 ip daddr 100.90.2.3 udp dport 50003 accept"), "{listing}");
    }
}
