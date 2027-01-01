use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::sync::{mpsc, Mutex};
use wireserve_agent::ipc::{client, protocol::IpcRequest, AgentContext};
use wireserve_agent::state::AgentState;
use wireserve_agent::firewall::InteropHandle;
use wireserve_agent::paths::{self, Instance};
use wireserve_agent::{address, firewall, ifname, lock, platform, poll_loop, register, wg::WgInterface};
use wireserve_types::{FirewallBackend, PortMap};

#[derive(Parser)]
#[command(
    name = "wireserve",
    version,
    about = "Joins this machine to a wireserve mesh and publishes its services",
    allow_external_subcommands = true,
    override_usage = "wireserve [OPTIONS] <SERVICE> [PORT]... [--group GROUP] [--always-sign-in]\n       \
                      wireserve [OPTIONS] <SERVICE> off\n       \
                      wireserve [OPTIONS] <COMMAND>",
    after_help = SERVICE_HELP
)]
struct Cli {
    /// The agent instance to act on, for several meshes on one host
    // Each instance is a separate node with its own state, interface,
    // firewall rules and hosts-file block. The default instance uses the
    // paths a single agent always has.
    #[arg(long, global = true, env = "WIRESERVE_INSTANCE", default_value = paths::DEFAULT_INSTANCE, value_parser = parse_instance)]
    instance: Instance,
    #[command(subcommand)]
    command: Command,
}

const SERVICE_HELP: &str = "\
Services:
  <SERVICE> <PORT>...  Publish a service, or replace its ports
  <SERVICE> off        Stop publishing a service
  <SERVICE>            Show a service

  PORT is [PUBLIC:][ADDRESS:]TARGET[/tcp|/udp]. ADDRESS is an IPv4 address on
  this node's network; without it, TARGET is a port on this node.

  wireserve web 80:5080
  wireserve dns 53/udp 53/tcp
  wireserve router 443:192.168.1.1:80
  wireserve grafana 443:3000 --always-sign-in
  wireserve web off

  --always-sign-in is for a backend that reads who is calling from the
  identity headers: only people who sign in reach its 443, and each is
  named. Without it, no request names anyone.";

/// Shared by `join` and `install` — the latter does everything the former
/// does, plus installs the binary and systemd unit around it, so both
/// take exactly the same bootstrap arguments.
#[derive(clap::Args)]
struct JoinArgs {
    /// The coordinator's URL; asked for if left out
    coordinator_url: Option<String>,
    /// The join token, or `-` to read it from stdin; asked for if left out
    // Security review S7: a token passed directly on the command line lands
    // in shell history and is visible to any local user via `ps` for as
    // long as the process is alive — hence `-`, the file and the prompt.
    join_token: Option<String>,
    /// Read the join token from this file
    #[arg(long, value_name = "FILE", conflicts_with = "join_token")]
    join_token_file: Option<std::path::PathBuf>,
    /// The UDP port WireGuard listens on [default: the first free one from 51820]
    // On a re-join, this instance's previous port; never one another
    // instance on this host has.
    #[arg(long, value_name = "PORT")]
    listen_port: Option<u16>,
    /// The address other nodes reach this one at, if the coordinator can't tell
    // Without it the coordinator learns one from the address this node
    // polls from and from its startup probe; a fixed public address or a
    // forwarded port does better.
    #[arg(long = "endpoint", value_name = "HOST:PORT")]
    endpoint_addr: Option<String>,
    /// Allow a coordinator URL over plain http on a network you trust
    // Refused otherwise for a non-loopback host: the join token, this
    // node's bearer token and the peer directory would all cross the
    // network unprotected. Remembered for the daemon.
    #[arg(long)]
    allow_plaintext_http: bool,
}

#[derive(clap::Args)]
struct InstallArgs {
    #[command(flatten)]
    join: JoinArgs,
    /// The local port HTTPS is served on [default: 11443]
    // PLAN.md M35: clients still use 443, which the agent rewrites to this
    // port. Without it: the one it has, or the first free one above 11443
    // for a named instance.
    #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1..))]
    tls_port: Option<u16>,
}

#[derive(Subcommand)]
enum Command {
    /// Join a mesh with a token from `wireserve-admin node create`
    // The keypair is generated locally; only the public key leaves.
    Join(JoinArgs),
    /// Install wireserve as a service and join a mesh (needs root, or an elevated terminal on Windows)
    // Linux: installs the binary to /usr/local/bin and the right unit for
    // this instance (plain, or the `@.service` template for a named
    // instance), creates the `wireserve` group whose members can run the
    // other commands without sudo, then joins. Quadlet/podman deployments
    // install by hand, per `deploy/quadlet/`. Windows: the binary and
    // wireguard.dll into %ProgramFiles%\wireserve and a Windows Service
    // per instance (`winservice`), then joins.
    Install(InstallArgs),
    /// Run the agent in the foreground
    Daemon {
        /// Seconds between polls of the coordinator
        #[arg(long, value_name = "SECS", default_value_t = 20)]
        poll_interval_secs: u64,
        /// The WireGuard interface to use, kept for later starts; `auto` to let it choose again
        // Without it, the instance keeps the name it used last, or picks the
        // first free one of wireserve0..wireserve15. A name given here is
        // pinned: used exactly, on this and every later start, or the daemon
        // refuses to start.
        #[arg(long, value_parser = parse_ifname_flag)]
        ifname: Option<ifname::Flag>,
        /// Run under the service manager: the Service Control Manager on Windows (`install` sets this up)
        #[arg(long, hide = true)]
        service: bool,
    },
    /// Relay traffic for nodes that can't reach each other (also needs an admin's approval)
    // PLAN.md M23. A live toggle: takes effect next poll, no rejoin. Off by
    // default; a node with metered traffic should never turn it on.
    Transit {
        #[command(subcommand)]
        action: Toggle,
    },
    /// Let devices send all their internet traffic out through this node
    // PLAN.md M27. A device uses it only once an admin exports it with
    // `wireserve-admin device create --exit`, and the node must already be
    // an approved carrier (`transit on`).
    Exit {
        #[command(subcommand)]
        action: Toggle,
    },
    /// Show this node's services and peers
    // From the daemon's cache of the last poll — no network call.
    Status {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Use the coordinator at its new address; the node keeps its name, addresses and services (needs root)
    // PLAN.md M54. For a coordinator that moved with its database. Another
    // mesh's coordinator does not know this node and is refused.
    SetAddress {
        /// Its new address, e.g. https://mesh.example.com
        #[arg(value_name = "URL")]
        url: String,
    },
    /// Remove this node's interface, firewall rules and hosts entries, and stop the agent
    Leave,
    /// Run the TLS terminator
    // PLAN.md M33/M35: serves each of this node's services published on TCP
    // 443 with TLS on the service's own address, with a certificate it
    // obtains itself. Run by the `wireserve-tls` unit, as its own
    // unprivileged user, on the socket `wireserve-tls.socket` holds for it.
    // `tls-serve` is its name from before M44, still in hand-installed units.
    #[command(hide = true, alias = "tls-serve")]
    TlsDaemon {
        /// Where certificates and the ACME account are kept
        #[arg(long, value_name = "DIR", env = "STATE_DIRECTORY")]
        state_dir: Option<std::path::PathBuf>,
        // Trust this CA for the ACME server itself — a test CA such as
        // Pebble. Never needed for Let's Encrypt.
        #[arg(long, value_name = "PEM", env = "WIRESERVE_ACME_CA_FILE", hide = true)]
        acme_ca_file: Option<std::path::PathBuf>,
        #[arg(long, default_value_t = 5, hide = true)]
        check_in_secs: u64,
        // The port to listen on when not started by `wireserve-tls.socket`,
        // which otherwise decides it. Service addresses' 443 is rewritten to
        // whichever it is. Not on Windows, which listens on each service
        // address's 443 and 80 (PLAN.md M52).
        #[arg(long, env = "WIRESERVE_TLS_PORT", default_value_t = wireserve_types::TLS_LISTEN_PORT, hide = true)]
        port: u16,
        /// Run under the service manager: the Service Control Manager on Windows (`install` sets this up)
        #[arg(long, hide = true)]
        service: bool,
    },
    /// `wireserve <service> ...`: everything that isn't one of the commands
    /// above. See [`ServiceArgs`].
    #[command(external_subcommand)]
    Service(Vec<String>),
}

// `wireserve <service> [PORT]...` (PLAN.md M44): the service is the
// command. Parsed separately from [`Cli`], from the words clap hands
// [`Command::Service`].
/// Publish, change, withdraw or show one of this node's services
#[derive(Parser, Debug, PartialEq)]
#[command(
    name = "wireserve <service>",
    no_binary_name = true,
    override_usage = "wireserve <SERVICE> [PORT]... [--group GROUP] [--always-sign-in]\n       wireserve <SERVICE> off",
    after_help = SERVICE_HELP
)]
struct ServiceArgs {
    /// The service's name
    name: String,
    /// The ports to publish, or `off` to stop publishing
    #[arg(value_name = "PORT")]
    ports: Vec<String>,
    /// Put a new service in this group instead of `default`
    // Only the first time: after that an admin decides its groups.
    #[arg(long, value_name = "GROUP")]
    group: Option<String>,
    /// Its backend reads the identity headers: only people who sign in reach its 443, each one named
    #[arg(long)]
    always_sign_in: bool,
    /// The agent instance to act on
    #[arg(long, value_parser = parse_instance)]
    instance: Option<Instance>,
}

/// What `wireserve <service> ...` asks for.
#[derive(Debug, PartialEq)]
enum ServiceAction {
    Show,
    Declare { ports: Vec<String>, group: Option<String>, always_sign_in: bool },
    Withdraw,
}

impl ServiceArgs {
    fn action(&self) -> Result<ServiceAction, String> {
        match self.ports.as_slice() {
            [] if self.group.is_some() => Err("--group needs the service's ports".into()),
            [] if self.always_sign_in => Err("--always-sign-in needs the service's ports".into()),
            [] => Ok(ServiceAction::Show),
            [off] if off == "off" => match (&self.group, self.always_sign_in) {
                (Some(_), _) => Err("--group has nothing to do with withdrawing a service".into()),
                (_, true) => Err("--always-sign-in has nothing to do with withdrawing a service".into()),
                (None, false) => Ok(ServiceAction::Withdraw),
            },
            ports if ports.iter().any(|p| p == "off") => {
                Err("`off` withdraws a service and goes alone, without ports".into())
            }
            ports => Ok(ServiceAction::Declare {
                ports: ports.to_vec(),
                group: self.group.clone(),
                always_sign_in: self.always_sign_in,
            }),
        }
    }
}

#[derive(Subcommand)]
enum Toggle {
    /// Turn it on
    On,
    /// Turn it off
    Off,
}

/// Initialises logging with `info` as the floor rather than tracing's own
/// default.
///
/// `tracing_subscriber::fmt::init()` builds an `EnvFilter` from `RUST_LOG`,
/// and an unset `RUST_LOG` yields a filter that passes `ERROR` only. That
/// is a reasonable default for a library and the wrong one here: this is a
/// daemon whose whole job is to notice things, and its warnings are how
/// an operator learns that the firewall backend was compiled out, that a
/// directory entry was refused, or that poll cycles have been failing for
/// an hour. Filtered out by default, a silent agent and a working one look
/// identical. `RUST_LOG`
/// still overrides this in either direction.
fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

/// `daemon --service` or `tls-daemon --service`: the agent or its TLS
/// terminator, under the platform's service manager (see
/// `platform::service::run`). The process's exit code.
fn run_service(cli: Cli) -> i32 {
    let instance = cli.instance;
    let tls = matches!(cli.command, Command::TlsDaemon { .. });
    let command = std::sync::Mutex::new(Some(cli.command));
    let runs = instance.clone();
    wireserve_agent::platform::service::run(&instance, tls, move || {
        let runtime = match tokio::runtime::Runtime::new() {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "could not start the async runtime");
                return 1;
            }
        };
        let result = match command.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() {
            Some(Command::Daemon { poll_interval_secs, ifname, .. }) => {
                runtime.block_on(cmd_daemon(&runs, poll_interval_secs, ifname))
            }
            Some(Command::TlsDaemon { state_dir, acme_ca_file, check_in_secs, port, .. }) => {
                runtime.block_on(cmd_tls_daemon(&runs, state_dir, acme_ca_file, check_in_secs, port))
            }
            _ => Err("only `daemon --service` and `tls-daemon --service` run as a service".into()),
        };
        match result {
            Ok(()) => 0,
            Err(e) => {
                tracing::error!(error = %e, "stopped");
                1
            }
        }
    })
}

fn parse_ifname_flag(s: &str) -> Result<ifname::Flag, wireserve_agent::wg::InvalidIfname> {
    let flag = ifname::Flag::parse(s);
    if let ifname::Flag::Name(n) = &flag {
        wireserve_agent::wg::validate_ifname(n)?;
    }
    Ok(flag)
}

fn parse_instance(name: &str) -> Result<Instance, paths::InvalidInstance> {
    Instance::new(name)
}

fn main() {
    let cli = Cli::parse();
    // A service hands the process to the Service Control Manager before
    // anything else, and logs to a file: it has no console.
    if matches!(&cli.command, Command::Daemon { service: true, .. } | Command::TlsDaemon { service: true, .. }) {
        std::process::exit(run_service(cli));
    }
    init_logging();
    let runtime = tokio::runtime::Runtime::new().expect("could not start the async runtime");
    runtime.block_on(run(cli));
}

async fn run(cli: Cli) {
    let instance = cli.instance;

    let result = match cli.command {
        Command::Join(args) => cmd_join(&instance, args).await,
        Command::Install(args) => cmd_install(&instance, args).await,
        Command::Daemon {
            poll_interval_secs,
            ifname,
            ..
        } => {
            cmd_daemon(&instance, poll_interval_secs, ifname).await
        }
        Command::TlsDaemon { state_dir, acme_ca_file, check_in_secs, port, .. } => {
            cmd_tls_daemon(&instance, state_dir, acme_ca_file, check_in_secs, port).await
        }
        Command::Service(words) => cmd_service(&instance, &words).await,
        Command::Transit { action } => cmd_transit(&instance, action).await,
        Command::Exit { action } => cmd_exit(&instance, action).await,
        Command::Status { json } => cmd_status(&instance, json).await,
        Command::SetAddress { url } => cmd_set_address(&instance, &url).await,
        Command::Leave => cmd_leave(&instance).await,
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// `tls-daemon`: the TLS terminator (PLAN.md M33), until stopped.
async fn cmd_tls_daemon(
    instance: &Instance,
    state_dir: Option<std::path::PathBuf>,
    acme_ca_file: Option<std::path::PathBuf>,
    check_in_secs: u64,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let state_dir = wireserve_agent::platform::paths::named_state_dir(state_dir).unwrap_or_else(|| instance.tls_state_dir());
    let run = wireserve_tls::run(wireserve_tls::Options {
        socket: instance.tls_socket_path(),
        state_dir,
        ca_file: acme_ca_file,
        check_in_every: Duration::from_secs(check_in_secs.max(1)),
        port,
    });
    // The service's stop on Windows; under systemd, SIGTERM as it is.
    let run = async {
        tokio::select! {
            result = run => result,
            () = wireserve_agent::platform::service::stop_requested() => Ok(()),
        }
    };
    run.await.map_err(Into::into)
}

async fn cmd_join(instance: &Instance, args: JoinArgs) -> Result<(), Box<dyn std::error::Error>> {
    let JoinArgs { coordinator_url, join_token, join_token_file, listen_port, endpoint_addr, allow_plaintext_http } =
        args;
    // Held across the whole join: a daemon running on this instance would
    // otherwise keep using (and saving) the identity this is replacing.
    let _lock = lock::lock_instance(instance)?;
    let coordinator_url = resolve_coordinator_url(coordinator_url, is_interactive())?;
    // Before asking for the token, so a refused URL costs no typing.
    register::check_coordinator_transport(&coordinator_url, allow_plaintext_http)?;
    let join_token = resolve_join_token(join_token, join_token_file, is_interactive())?;
    let state_path = instance.state_path();
    // A re-join keeps the interface and port this instance already uses.
    let previous = AgentState::load(&state_path).unwrap_or_default();
    let listen_port = match listen_port {
        Some(port) => port,
        None => {
            let reserved: std::collections::BTreeSet<u16> = paths::other_instances(instance)
                .into_iter()
                .filter_map(|(_, s)| s.listen_port)
                .collect();
            register::choose_listen_port(previous.listen_port, &reserved, register::udp_port_is_free)
                .ok_or("no free UDP port from 51820 up for WireGuard to listen on; pass --listen-port")?
        }
    };
    let state = register::join(register::JoinParams {
        coordinator_url: &coordinator_url,
        join_token: &join_token,
        listen_port,
        endpoint_addr,
        state_path: &state_path,
        ifname: previous.ifname,
        ifname_pinned: previous.ifname_pinned,
        allow_plaintext_http,
    })
    .await?;
    println!(
        "joined as ip4={} ip6={}",
        state.ip4.unwrap_or_default(),
        state.ip6.unwrap_or_default()
    );
    Ok(())
}

/// `install`: the platform's (`platform::unix::install::run`, systemd;
/// `platform::windows::install::run`, the Service Control Manager), joining
/// through exactly the same `cmd_join` a plain `wireserve join` runs — the
/// token prompt and every other bit of that behaviour lives in one place.
async fn cmd_install(instance: &Instance, args: InstallArgs) -> Result<(), Box<dyn std::error::Error>> {
    let InstallArgs { join: args, tls_port } = args;
    let request = wireserve_agent::platform::install::Request {
        coordinator_url: args.coordinator_url.clone(),
        allow_plaintext_http: args.allow_plaintext_http,
        join_args_given: args.coordinator_url.is_some() || args.join_token.is_some() || args.join_token_file.is_some(),
        tls_port,
    };
    wireserve_agent::platform::install::run(instance, request, || cmd_join(instance, args)).await
}


/// Whether stdin is an interactive terminal — the gate for every prompt
/// `join` can make. A script or CI invocation (stdin redirected from a
/// file, closed, or piped) never blocks waiting for input: it hits the
/// same error it always did.
fn is_interactive() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

/// Resolves the coordinator URL: the positional argument if given,
/// otherwise a prompt when running interactively (`interactive`, which the
/// caller asks [`is_interactive`] for: a test must never prompt, whatever
/// console it runs in), otherwise a clear error.
fn resolve_coordinator_url(
    positional: Option<String>,
    interactive: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(url) = positional {
        if !url.is_empty() {
            return Ok(url);
        }
    }
    if interactive {
        eprint!("Coordinator URL (e.g. https://wireserve.example.com): ");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let url = line.trim().to_string();
        if !url.is_empty() {
            return Ok(url);
        }
    }
    Err("no coordinator URL given — pass it as an argument".into())
}

/// Resolves the join token from (in order): `--join-token-file`, the
/// positional argument being literally `-` (read one line from stdin), the
/// positional argument itself, or — running interactively, with neither of
/// those given (`interactive`, as for the URL) — a masked prompt. Security
/// review S7.
fn resolve_join_token(
    positional: Option<String>,
    file: Option<std::path::PathBuf>,
    interactive: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(path) = file {
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| format!("could not read join token file {}: {e}", path.display()))?;
        return Ok(contents.trim().to_string());
    }
    match positional.as_deref() {
        Some("-") => {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            Ok(line.trim().to_string())
        }
        Some(token) => Ok(token.to_string()),
        None => {
            if interactive {
                let token = rpassword::prompt_password(
                    "Join token (from 'wireserve-admin node create'): ",
                )?;
                let token = token.trim().to_string();
                if !token.is_empty() {
                    return Ok(token);
                }
            }
            Err("no join token given — pass it as an argument, '-' to read from stdin, \
                 or --join-token-file <path>"
                .into())
        }
    }
}

async fn cmd_daemon(
    instance: &Instance,
    poll_interval_secs: u64,
    ifname_flag: Option<ifname::Flag>,
) -> Result<(), Box<dyn std::error::Error>> {
    // First, before anything is looked at or changed: one daemon per
    // instance. Held until the process exits.
    let _lock = lock::lock_instance(instance)?;

    let state_path = instance.state_path();
    let mut state = AgentState::load(&state_path)?;
    if state.bearer_token.is_none() {
        return Err("not registered — run `wireserve join` first".into());
    }
    register::check_coordinator_transport(
        state.coordinator_url.as_deref().unwrap_or_default(),
        state.allow_plaintext_http,
    )?;
    let Some(mesh) = &state.mesh else {
        return Err("this node has no pinned mesh range — run `wireserve join` again".into());
    };
    // Joined before `join` checked this, or the coordinator moved to an
    // address inside the range since.
    wireserve_agent::mesh::check_coordinator_outside(mesh, state.coordinator_url.as_deref().unwrap_or_default())
        .await?;

    let ip4: std::net::Ipv4Addr = state.ip4.clone().unwrap_or_default().parse()?;
    let ip6: std::net::Ipv6Addr = state.ip6.clone().unwrap_or_default().parse()?;
    let listen_port = state.listen_port.unwrap_or(register::DEFAULT_LISTEN_PORT);
    let private_key = state.private_key.clone().unwrap_or_default();
    let mut coordinator_url = state.coordinator_url.clone().unwrap_or_default();

    // Which interface. Claimed here and held for the life of the process,
    // before any firewall state keyed on the name is touched — see
    // `ifname` for the rules.
    let reserved: std::collections::BTreeMap<String, String> = paths::other_instances(instance)
        .into_iter()
        .filter_map(|(other, s)| s.ifname.map(|n| (n, other.name().to_string())))
        .collect();
    let choice = ifname::choose(
        &ifname::Request {
            flag: ifname_flag.as_ref(),
            stored: state.ifname.as_deref(),
            stored_pinned: state.ifname_pinned,
            reserved: &reserved,
        },
        |name| ifname::probe_host(name, &private_key),
    )?;
    let ifname = choice.ifname.clone();
    tracing::info!(instance = instance.name(), %ifname, source = ?choice.source, pinned = choice.pinned, "using interface");
    choice.claim.hold();
    remove_leftover_interfaces(&ifname, state.ifname.as_deref(), &private_key);
    // Two meshes on one host with overlapping address ranges would fight
    // over routes; this node's own address on another interface is the
    // one clash that is certain, and cheap to see before anything changes.
    for addr in [std::net::IpAddr::V4(ip4), std::net::IpAddr::V6(ip6)] {
        match wireserve_agent::wg::interfaces_with_address(addr, &ifname) {
            Ok(others) if !others.is_empty() => {
                return Err(format!(
                    "this node's mesh address {addr} is already assigned to {} — most likely \
                     another mesh on this host uses the same address range. Give the meshes' \
                     coordinators non-overlapping ranges (WIRESERVE_NET_V4_CIDR / \
                     WIRESERVE_NET_V6_PREFIX)",
                    others.join(", ")
                )
                .into());
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(error = %e, "could not check whether the mesh address is already in use"),
        }
    }
    if state.ifname.as_deref() != Some(ifname.as_str()) || state.ifname_pinned != choice.pinned {
        state.ifname = Some(ifname.clone());
        state.ifname_pinned = choice.pinned;
        state.save(&state_path)?;
    }

    let mut wg = WgInterface::new(&ifname)?;
    let mut endpoint_tracker = wireserve_agent::wg::EndpointTracker::default();

    // The carry interface relayed sessions run on (PLAN.md M39). Its name
    // is checked before any firewall state names it: one that belongs to
    // something else is left alone entirely, and this node then simply
    // can't be relayed to.
    //
    // Its name is claimed like the mesh interface's: every agent's interop
    // removes tagged rules for a name no running agent claims, and that
    // includes this agent's own mesh-interface worker, which deleted the
    // carry's rules as fast as the carry's worker put them back — each
    // round a burst of nftables events and firewall-cmd calls, which kept
    // firewalld busy for as long as the agent ran.
    let carry = wireserve_agent::wg::carry_ifname(&ifname);
    let carry = match WgInterface::new(&carry).map(|c| c.classify(&private_key)) {
        Ok(wireserve_agent::wg::Slot::Free | wireserve_agent::wg::Slot::Ours) => match lock::IfnameClaim::take(&carry) {
            Ok(Ok(claim)) => {
                claim.hold();
                Some(carry)
            }
            Ok(Err(holder)) => {
                tracing::warn!(%carry, %holder, "not using the carry interface: sessions with this node can't be relayed");
                None
            }
            Err(e) => {
                tracing::warn!(%carry, error = %e, "not using the carry interface: sessions with this node can't be relayed");
                None
            }
        },
        Ok(wireserve_agent::wg::Slot::Foreign(reason)) => {
            tracing::warn!(%carry, %reason, "not using the carry interface: sessions with this node can't be relayed");
            None
        }
        Err(e) => {
            tracing::warn!(%carry, error = %e, "not using the carry interface: sessions with this node can't be relayed");
            None
        }
    };

    // The ranges pinned at join: Windows blocks them as a whole for as long
    // as the node is joined, past this process (`platform::windows::wfp`).
    let mesh = state.mesh.as_ref().and_then(wireserve_types::MeshRanges::parse);
    let mut fw = platform::firewall::backend(&ifname, carry.clone(), &[ip4.into(), ip6.into()], mesh.as_ref(), instance)?;

    // Spec §5: teardown-then-deny-all must run before the first successful
    // apply() from a poll response — the interface must never come up
    // permissive-by-default. Both in one atomic replace, so an interface a
    // crashed run left up is never without a table either (see
    // `firewall::startup_sequence`).
    //
    // Ordered strictly before `bring_up`, not merely before the first
    // poll. The rules are matched on the interface *name*
    // (`meta iifname`), which nftables is happy to accept for a name that
    // does not exist yet, so there is no reason to let the interface
    // exist for even an instant without its default-deny in place. The
    // previous order happened to be safe — a freshly configured
    // interface has no peers, so the kernel drops everything inbound
    // anyway — but that is a property of WireGuard's own behaviour rather
    // than of the guarantee spec §5 asks for, and it would quietly stop
    // holding if bring-up ever restored a peer set.
    //
    // The ownership preflight comes before all of it, and the host
    // firewall interop (other firewalls on the host letting the mesh
    // interface through to our table) right after our own default-deny —
    // see `firewall::guarded_bring_up` for why that order, and what is
    // undone if bring-up fails.
    //
    // NAT-traversal step 2 (PLAN.md decisions log #90+): the one-shot
    // reflexive-address probe MUST run here, before `bring_up` claims
    // `listen_port` in the kernel — see `reflexive` module doc for why
    // it can never run again for the life of this process. IPv4 only, and
    // run even on a node with working IPv6: its IPv4-only peers can't use
    // that, and without this address can't reach it at all (PLAN.md
    // decisions log #207).
    //
    // The same probe tells whether this node is dialable from outside
    // (PLAN.md M40), from whether the coordinator's second answer, from a
    // port this node never sent to, gets in.
    let learned = wireserve_agent::reflexive::learn_waiting(
        &coordinator_url,
        listen_port,
        wireserve_agent::reflexive::PROBE_TIMEOUT,
        wireserve_agent::reflexive::UNREACHABLE_WAIT_MAX,
    )
    .await;
    let own_reflexive_addr = learned.addr;
    let own_dialable_v4 = learned.dialable;
    tracing::info!(reflexive_addr = ?own_reflexive_addr, dialable = ?own_dialable_v4, "one-shot reflexive-address probe");

    // Where the interop restores our own table from, if something else on
    // the host removes it (see `platform::firewall::OwnTable`).
    let own_table = platform::firewall::own_table(&fw);
    let mut interop = firewall::guarded_bring_up(
        &mut fw,
        &mut wg,
        |wg| wg.preflight(&private_key).map_err(Into::into),
        || firewall::Interops {
            carry: carry
                .as_deref()
                .map(|c| platform::firewall::start_interop(c, firewall::ForwardWanted::default(), own_table.clone())),
            main: platform::firewall::start_interop(&ifname, firewall::ForwardWanted::of(&state), own_table),
        },
        |wg| {
            wg.bring_up(&private_key, ip4, ip6, listen_port)
                .map_err(Into::<Box<dyn std::error::Error>>::into)
        },
        |wg| wg.classify(&private_key) == wireserve_agent::wg::Slot::Ours,
    )?;
    // The interface exists now (see `platform::firewall::after_bring_up`).
    platform::firewall::after_bring_up(&mut fw)?;
    if carry.is_some() {
        match wg.bring_up_carry(&private_key, ip4, ip6, state.carry_port) {
            Ok(port) => {
                tracing::info!(carry = ?carry, port, "carry interface up");
                if state.carry_port != Some(port) {
                    state.carry_port = Some(port);
                    state.save(&state_path)?;
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not bring up the carry interface: sessions with this node can't be relayed"),
        }
    }

    let (shutdown_tx, mut shutdown_rx) = mpsc::channel(1);
    // F1 (security review, round 2): exactly ONE in-memory copy of the
    // agent state, shared by the poll loop and the IPC server. The
    // previous design kept two copies and re-synced them at cycle
    // boundaries, which still silently dropped any declaration or withdrawal
    // issued while a poll request was in flight (the copy-back after the
    // poll overwrote it).
    // A crashed run leaves its terminator's local routes behind (PLAN.md
    // M33): the kernel keeps them, and nothing else records them. Swept
    // before the first poll, which adds back whatever is still wanted.
    sweep_local_routes(&mut state, &state_path);

    let shared_state = Arc::new(Mutex::new(state));
    // A bounded timeout so a hung coordinator connection can never pin the
    // poll loop (and with it `leave`, which is handled by the same
    // `select!`) indefinitely.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    // The TLS terminator's own socket (PLAN.md M33).
    let tls_link = Arc::new(wireserve_agent::tls_link::TlsLink::default());
    // Phones relayed on this node's WireGuard port (PLAN.md M49), once a
    // poll says this node carries any.
    #[cfg(target_os = "linux")]
    let phone_relay = poll_loop::PhoneRelayHandle {
        relay: wireserve_agent::phone_relay::io::PhoneRelay::default(),
        divert: fw.phone_divert(),
        reflexive: wireserve_agent::reflexive_responder::Responder::default(),
    };
    {
        let ctx = wireserve_agent::ipc::tls::TlsContext {
            state: shared_state.clone(),
            link: tls_link.clone(),
            client: client.clone(),
        };
        let path = instance.tls_socket_path();
        let terminator = wireserve_agent::platform::ipc::terminator(instance);
        let serving = async move { wireserve_agent::ipc::tls::serve(ctx, &path, terminator).await };
        tokio::spawn(async move {
            if let Err(e) = serving.await {
                tracing::error!(error = %e, "TLS terminator socket exited");
            }
        });
    }
    let moved = Arc::new(tokio::sync::Notify::new());
    let ipc_ctx = AgentContext {
        moved: moved.clone(),
        state: shared_state.clone(),
        state_path: state_path.clone(),
        instance: instance.name().to_string(),
        ifname: ifname.clone(),
        reflexive_unknown: own_reflexive_addr.is_none(),
        shutdown: shutdown_tx,
        client: Some(client.clone()),
    };
    let socket_path = instance.socket_path();
    let ipc_socket_path = socket_path.clone();
    tokio::spawn(async move {
        if let Err(e) = wireserve_agent::ipc::server::serve(ipc_ctx, &ipc_socket_path).await {
            tracing::error!(error = %e, "IPC server exited");
        }
    });

    let hosts_path = paths::hosts_path();
    let mut interval = tokio::time::interval(Duration::from_secs(poll_interval_secs));
    // A poll that overran (a 30 s timeout) is not made up for by polling again
    // at once: an overloaded coordinator would never get a moment's relief.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Polls in a row the coordinator could not answer, and the earliest an
    // early wake-up (below) may poll again while backing off from them.
    let mut coordinator_failures: u32 = 0;
    // What the last poll left this node holding of the shared directory.
    let mut held_directory: Option<wireserve_agent::held::Held> = None;
    // What the last poll's firewall apply put in place, which a poll the
    // coordinator does not answer still narrows to what this node offers.
    // Empty at start: the startup deny-all has nothing to narrow.
    let mut last_applied: Option<poll_loop::LastApplied> = None;
    let mut not_before = tokio::time::Instant::now();
    // Between polls, the kernel's receive counters: a peer whose path goes
    // quiet is noticed within seconds, not at the next poll.
    let mut liveness = tokio::time::interval(wireserve_agent::wg::LIVENESS_CHECK_INTERVAL);
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // What quiet peers are nudged from (`wg::NUDGE_AFTER`): this node's mesh
    // address, so their WireGuard takes it as this node's.
    let nudge_socket = match tokio::net::UdpSocket::bind((ip4, 0)).await {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(error = %e, "could not open the socket quiet peers are nudged from: a peer that keeps alive less often than this node may count as unreachable and be relayed");
            None
        }
    };

    // F9 follow-up: how many 401s in a row it takes before the daemon
    // concludes it has really been revoked. A single 401 could also be a
    // coordinator momentarily running against the wrong database (a
    // restore from backup, a wiped volume) — tearing the whole mesh down
    // on the first one would turn that operator mistake into every node
    // dropping off at once. Three consecutive 401s (about a minute at the
    // default interval) is still a tight bound for a genuine revoke.
    const UNAUTHORIZED_STREAK_TO_TEARDOWN: u32 = 3;
    let mut unauthorized_streak: u32 = 0;

    // Whether a cycle has written the hosts file (or found it current) in
    // this run — what tells a hosts file that *became* read-only (a lost
    // bind mount, see `PollError::hosts_read_only`) from one that always
    // was, e.g. a container's `-v /etc/hosts:/etc/hosts:ro`. Only the
    // first is worth restarting over; restarting for the second would
    // just loop.
    let mut hosts_synced = false;

    // SIGTERM (systemd stop) / SIGINT: tear down the interface, firewall
    // table and hosts block the same way `leave` does, but keep the state
    // file (bearer token, keys, last directory) intact — a stopped daemon
    // isn't maintaining/reconciling/firewalling anything, so it shouldn't
    // leave a live-looking interface sitting on the host. The next `daemon`
    // start rejoins the mesh with the same identity, without needing
    // `join` again.
    let mut shutdown = wireserve_agent::platform::service::Shutdown::listen()?;

    loop {
        tokio::select! {
            () = shutdown.requested() => {
                tracing::info!("termination signal received — tearing down");
                teardown_everything(&mut fw, &mut interop, &mut wg, &hosts_path, instance.hosts_label(), &socket_path, &shared_state, &state_path, false).await;
                break;
            }
            // `set-address` (PLAN.md M54): poll there now, and count nothing
            // the old address answered, or did not, against the new one. The
            // directory held is dropped rather than built on: the new
            // coordinator may run on a copy of the database from before it.
            () = moved.notified() => {
                coordinator_url = shared_state.lock().await.coordinator_url.clone().unwrap_or_default();
                tracing::info!(%coordinator_url, "the coordinator has a new address");
                held_directory = None;
                coordinator_failures = 0;
                unauthorized_streak = 0;
                not_before = tokio::time::Instant::now();
                interval.reset_immediately();
            }
            // The interval.
            scheduled = async {
                tokio::select! {
                    _ = interval.tick() => true,
                    // A peer's path just went dead: ask for its relay now.
                    () = async {
                        loop {
                            liveness.tick().await;
                            let tunnel = wireserve_agent::wg::tunnel_peers(wg.ifname()).unwrap_or_default();
                            let rx = tunnel.iter().map(|t| (t.pubkey.as_str(), t.rx_bytes));
                            let now = std::time::Instant::now();
                            if endpoint_tracker.observe_rx(rx, now) {
                                break;
                            }
                            if let Some(socket) = &nudge_socket {
                                wireserve_agent::wg::nudge(socket, &endpoint_tracker.peers_to_nudge(now)).await;
                            }
                        }
                    } => false,
                }
            } => {
                // Backing off from a coordinator that could not answer: only
                // the schedule, which backing off moved, may poll it again.
                if !scheduled && tokio::time::Instant::now() < not_before {
                    continue;
                }
                let mut ctx = poll_loop::PollContext {
                    client: &client,
                    coordinator_url: &coordinator_url,
                    hosts_path: &hosts_path,
                    hosts_label: instance.hosts_label(),
                    state_path: &state_path,
                    wg: &mut wg,
                    firewall: &mut fw,
                    endpoint_tracker: &mut endpoint_tracker,
                    own_reflexive_addr: own_reflexive_addr.as_deref(),
                    tls: Some(&tls_link),
                    own_dialable_v4,
                    #[cfg(target_os = "linux")]
                    phone_relay: Some(&phone_relay),
                    #[cfg(not(target_os = "linux"))]
                    phone_relay: None,
                    held: &mut held_directory,
                    applied: &mut last_applied,
                };
                let result = poll_loop::run_once(&mut ctx, &shared_state).await;
                // Safety net for host-firewall changes the interop's own
                // change monitor can't see (legacy iptables, firewalld) —
                // and the place the transit opt-in and target-address
                // services are re-read, since `transit on` and a declaration
                // mutate a running daemon and the host firewall's FORWARD
                // hook has to follow them.
                interop.tick(firewall::ForwardWanted::of(&*shared_state.lock().await));

                // The interface this daemon made is gone or someone else's
                // (`WgInterface::check`). As for a lost hosts-file mount
                // below, exiting non-zero is the recovery: `Restart=on-failure`
                // brings the agent up again through its deny-first startup.
                // Teardown leaves an interface it did not make alone.
                if let Err(e) = &result {
                    if e.is_interface_lost() {
                        tracing::error!(error = %e, "the WireGuard interface is gone; tearing down and exiting");
                        teardown_everything(&mut fw, &mut interop, &mut wg, &hosts_path, instance.hosts_label(), &socket_path, &shared_state, &state_path, false).await;
                        return Err(e.to_string().into());
                    }
                }

                match &result {
                    Err(e) if e.is_coordinator_trouble() => {
                        coordinator_failures = coordinator_failures.saturating_add(1);
                        let wait = wireserve_agent::backoff::delay(
                            Duration::from_secs(poll_interval_secs),
                            coordinator_failures,
                            rand::random::<f64>(),
                        );
                        not_before = tokio::time::Instant::now() + wait;
                        interval.reset_after(wait);
                        tracing::warn!(failures = coordinator_failures, wait_secs = wait.as_secs(), "coordinator did not answer; backing off");
                    }
                    // It answered, even if with a refusal.
                    _ => coordinator_failures = 0,
                }

                match &result {
                    Ok(_) => hosts_synced = true,
                    Err(e) if e.hosts_synced() => hosts_synced = true,
                    Err(e) if hosts_synced && e.hosts_read_only() => {
                        // Exiting non-zero is the recovery: the unit's
                        // `Restart=on-failure` sets the sandbox — and with
                        // it the hosts-file mount — up again from scratch.
                        tracing::error!(
                            error = %e,
                            path = %hosts_path.display(),
                            "the hosts file became read-only after it had been written in this \
                             run — under the systemd unit that means something on the host \
                             replaced it and this unit's mount of it was dropped; exiting so \
                             the service manager restarts the agent with a fresh one"
                        );
                        teardown_everything(&mut fw, &mut interop, &mut wg, &hosts_path, instance.hosts_label(), &socket_path, &shared_state, &state_path, false).await;
                        return Err("hosts file became read-only; restart required".into());
                    }
                    Err(_) => {}
                }

                match result {
                    Ok(_) => {
                        unauthorized_streak = 0;
                        tracing::info!("poll cycle succeeded");
                    }
                    // The old address, answering a poll sent before the
                    // node was given the new one.
                    Err(e)
                        if e.is_unauthorized()
                            && shared_state.lock().await.coordinator_url.as_deref() != Some(coordinator_url.as_str()) => {}
                    Err(e) if e.is_unauthorized() => {
                        unauthorized_streak += 1;
                        if unauthorized_streak < UNAUTHORIZED_STREAK_TO_TEARDOWN {
                            tracing::warn!(
                                streak = unauthorized_streak,
                                "poll rejected with 401 — will tear down after {} consecutive",
                                UNAUTHORIZED_STREAK_TO_TEARDOWN
                            );
                            continue;
                        }
                        // F9: a sustained 401 means this node's bearer
                        // token no longer works — a revoke. Retrying
                        // forever with a dead token and a stale peer set
                        // serves no purpose; tear down the interface,
                        // firewall, hosts block and socket the same way
                        // `leave` does, and stop. Unlike `leave`, the
                        // state file (keys, last directory) is kept, so an
                        // operator can inspect what the node last saw and
                        // nothing irreversible happens from the daemon's
                        // side; `join` with a fresh token from
                        // `wireserve-admin node rejoin` overwrites it anyway.
                        tracing::error!(
                            "poll rejected with 401 {} times in a row — this node has been \
                             revoked; tearing down and stopping (run `wireserve join` \
                             again with a fresh token from `wireserve-admin node rejoin` to rejoin)",
                            UNAUTHORIZED_STREAK_TO_TEARDOWN
                        );
                        teardown_everything(&mut fw, &mut interop, &mut wg, &hosts_path, instance.hosts_label(), &socket_path, &shared_state, &state_path, false).await;
                        break;
                    }
                    Err(e) => tracing::error!(error = %e, "poll cycle failed, will retry next interval"),
                }
            }
            _ = shutdown_rx.recv() => {
                tracing::info!("leave requested, tearing down");
                teardown_everything(&mut fw, &mut interop, &mut wg, &hosts_path, instance.hosts_label(), &socket_path, &shared_state, &state_path, true).await;
                // What the platform keeps past a stop for a joined node —
                // Windows' blocks — goes once it is not, and only after the
                // interface it guarded.
                platform::firewall::after_leave(&mut fw);
                break;
            }
        }
    }

    Ok(())
}

/// Removes the service addresses (PLAN.md M33, M52) a previous run left
/// the host holding (see `platform::host_addresses::left_behind`).
fn sweep_local_routes(state: &mut AgentState, state_path: &std::path::Path) {
    let range = state.mesh.as_ref().and_then(wireserve_types::MeshRanges::parse);
    let stale = platform::host_addresses::left_behind(&state.local_routes, range.as_ref());
    if stale.is_empty() {
        return;
    }
    tracing::info!(routes = ?stale, "removing local routes a previous run left behind");
    platform::host_addresses::remove(&stale);
    state.local_routes.clear();
    if let Err(e) = state.save(state_path) {
        tracing::warn!(error = %e, "failed to record the swept local routes");
    }
}

/// Tears down this node's own interfaces (by private key) under any name
/// but `chosen` — left behind when a run died without tearing down, and
/// the instance has since moved to another name (or come up on a
/// `wireserve*` name for the first time, leaving a pre-instances `wg0`) —
/// together with the firewall state kept for them. Each name is claimed
/// first, so nothing a running agent uses is touched.
fn remove_leftover_interfaces(chosen: &str, previous: Option<&str>, private_key: &str) {
    for name in ifname::leftover_names(chosen, previous) {
        let ifname::Probe::Usable { claim, ours: true } = ifname::probe_host(&name, private_key) else {
            continue;
        };
        tracing::info!(ifname = %name, "removing this node's own interface left behind under another name");
        // In the order a stop uses (`firewall::guarded_tear_down`): the
        // interface, still up with its peers, goes before its table does,
        // and keeps the table if it can't be removed.
        platform::firewall::remove_leftover(&name, || match WgInterface::new(&name).map(|mut wg| wg.teardown()) {
            Ok(Ok(())) => true,
            Ok(Err(e)) | Err(e) => {
                tracing::warn!(ifname = %name, error = %e, "could not remove it; keeping its firewall table");
                false
            }
        });
        platform::firewall::remove_leftover_carry(&name, private_key);
        drop(claim);
    }
}

/// Shared by both the `leave` IPC path and F9's revoked-node auto-teardown:
/// removes the managed hosts-file block, the host-firewall interop, the
/// WireGuard interface, the firewall table, the IPC socket, and resets
/// local state to a clean default (security review F2 — spec §4.6 says `leave` "tears down
/// interface, firewall, hosts block," but the original implementation did
/// only the last two; the socket and lingering secrets in state were also
/// flagged). Every step best-effort: a failure partway through (e.g. the
/// interface already gone) must not stop the rest from running. That goes
/// for waiting too: the hosts file comes first, so the names are gone before
/// what they point at, and gives up after seconds when someone keeps it
/// locked (PLAN.md M55).
#[allow(clippy::too_many_arguments)]
async fn teardown_everything<F: FirewallBackend>(
    fw: &mut F,
    interop: &mut impl InteropHandle,
    wg: &mut WgInterface,
    hosts_path: &std::path::Path,
    hosts_label: Option<&str>,
    socket_path: &std::path::Path,
    state: &Mutex<AgentState>,
    state_path: &std::path::Path,
    reset_state: bool,
) where
    F::Error: std::fmt::Display,
{
    if let Err(e) = wireserve_agent::hosts::remove_block(hosts_path, hosts_label) {
        tracing::warn!(error = %e, "failed to remove managed hosts-file block during teardown");
    }
    // Forwarding this agent turned on for service targets (PLAN.md M26)
    // goes off before the table guarding it does, and is forgotten, so
    // nothing is left forwarding unguarded.
    {
        let mut state = state.lock().await;
        if !state.forwarding_owned.is_empty() {
            firewall::ip_forward::release_egress(&state.forwarding_owned.iter().cloned().collect());
            state.forwarding_owned.clear();
            if let Err(e) = state.save(state_path) {
                tracing::warn!(error = %e, "failed to record released forwarding during teardown");
            }
        }
    }
    // The host firewall closes back first, then the interfaces go, and only
    // then our own table: neither interface is ever up, with its peers,
    // while nothing of ours default-denies it (see
    // `firewall::guarded_tear_down`). If the interfaces can't be removed,
    // the table stays.
    let interfaces_gone = match firewall::guarded_tear_down(fw, interop, || wg.teardown()) {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(
                error = %e,
                "failed to remove the WireGuard interface during teardown — keeping its firewall \
                 table and local routes, so it stays default-denied"
            );
            false
        }
    };
    // The service addresses stop being this host's own (PLAN.md M33, M52)
    // — after the firewall, which marked traffic for them, and so kept
    // with it while an interface may still be up. The next start sweeps
    // them.
    if interfaces_gone {
        let mut state = state.lock().await;
        if !state.local_routes.is_empty() {
            platform::host_addresses::remove(&state.local_routes);
            state.local_routes.clear();
            if let Err(e) = state.save(state_path) {
                tracing::warn!(error = %e, "failed to record removed local routes during teardown");
            }
        }
    }
    if socket_path.exists() {
        if let Err(e) = std::fs::remove_file(socket_path) {
            tracing::warn!(error = %e, "failed to remove IPC socket during teardown");
        }
    }
    // On an explicit `leave`, reset local state (bearer token, keys,
    // declared services) rather than leaving secrets for a node that no
    // longer considers itself part of the mesh sitting on disk
    // indefinitely. The revoked-node path deliberately keeps it.
    if !reset_state {
        // The directory goes to disk only now and then while running
        // (`AgentState::save_directory_if_due`); a stop writes the latest, so
        // that a restart starts from it.
        if let Err(e) = state.lock().await.save(state_path) {
            tracing::warn!(error = %e, "failed to save local state during teardown");
        }
        return;
    }
    let mut state = state.lock().await;
    *state = AgentState::default();
    if let Err(e) = state.save(state_path) {
        tracing::warn!(error = %e, "failed to reset local state during teardown");
    }
}

/// A service's port arguments, each a [`PortMap`].
fn parse_service_ports(args: &[String]) -> Result<Vec<PortMap>, String> {
    args.iter().map(|a| a.parse::<PortMap>()).collect()
}

/// `wireserve <service> ...` — the words after the binary's own options.
async fn cmd_service(instance: &Instance, words: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = match ServiceArgs::try_parse_from(words) {
        Ok(args) => args,
        Err(e) => e.exit(),
    };
    let instance = args.instance.as_ref().unwrap_or(instance);
    match args.action()? {
        ServiceAction::Show => cmd_show(instance, &args.name).await,
        ServiceAction::Declare { ports, group, always_sign_in } => {
            cmd_declare(instance, args.name, &ports, group, always_sign_in).await
        }
        ServiceAction::Withdraw => cmd_withdraw(instance, args.name).await,
    }
}

/// Ports web apps usually listen on.
const USUAL_WEB_PORTS: [u16; 15] = [3000, 5000, 5001, 8000, 8008, 8080, 8081, 8088, 8096, 8123, 8888, 8920, 9000, 9090, 32400];

/// A mapping that publishes a usual web port as itself while the service
/// has no port 80 (PLAN.md #328): one the terminator does not guard.
fn web_port_published_raw(ports: &[wireserve_types::PortMap]) -> Option<wireserve_types::PortMap> {
    if ports.iter().any(wireserve_types::is_http_map) {
        return None;
    }
    ports.iter().copied().find(|m| m.proto == wireserve_types::Proto::Tcp && USUAL_WEB_PORTS.contains(&m.public))
}

/// An error answer as an error, so the exit status says it failed.
fn into_result(resp: wireserve_agent::ipc::IpcResponse) -> Result<wireserve_agent::ipc::IpcResponse, Box<dyn std::error::Error>> {
    match resp {
        wireserve_agent::ipc::IpcResponse::Error { message } => Err(message.into()),
        other => Ok(other),
    }
}

async fn cmd_declare(
    instance: &Instance,
    name: String,
    ports: &[String],
    group: Option<String>,
    always_sign_in: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let ports = parse_service_ports(ports)?;
    wireserve_types::validate_service_ports(&ports)?;
    let unguarded = web_port_published_raw(&ports);
    into_result(client::call(&instance.socket_path(), &IpcRequest::Serve { name, ports, group, always_sign_in }).await?)?;
    // "ok" alone overstates what just happened: the declaration is queued
    // locally and only reaches the coordinator on the next poll, and if
    // that coordinator requires approval it will sit pending until an
    // admin acts. The agent cannot know which until it polls, so say what
    // is actually true and point at where the answer shows up.
    println!("ok — queued; takes effect on the next poll the coordinator answers");
    if let Some(m) = unguarded {
        println!(
            "  {} is a usual web app's port: publish it as 80:{} instead (`wireserve <name> 80:{} ...`). On 80 the \
             terminator refuses requests a page on another site starts, and DNS rebinding; on {} any page a mesh user \
             opens can act on it as their device",
            m.public, m.target, m.target, m.public
        );
    }
    println!(
        "  if this coordinator requires admin approval, `wireserve status` will show \
         it as pending until an admin approves it"
    );
    Ok(())
}

async fn cmd_withdraw(instance: &Instance, name: String) -> Result<(), Box<dyn std::error::Error>> {
    into_result(client::call(&instance.socket_path(), &IpcRequest::Unserve { name: name.clone() }).await?)?;
    // Closed on the next poll whether or not the coordinator answers it; the
    // name is freed only once one does.
    println!("ok — {name} is withdrawn on the next poll, and its name is free for other nodes once the coordinator hears of it");
    println!("  `wireserve {name} <port>...` publishes it again");
    Ok(())
}

async fn cmd_show(instance: &Instance, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    match into_result(client::call(&instance.socket_path(), &IpcRequest::List).await?)? {
        wireserve_agent::ipc::IpcResponse::List(view) => match wireserve_agent::ipc::render::render_service(&view, name) {
            Some(out) => {
                print!("{out}");
                Ok(())
            }
            None => Err(format!(
                "no service named {name} — `wireserve {name} <port>...` publishes one, `wireserve status` lists them all"
            )
            .into()),
        },
        other => {
            print_response(other);
            Ok(())
        }
    }
}

async fn cmd_transit(instance: &Instance, action: Toggle) -> Result<(), Box<dyn std::error::Error>> {
    let enabled = matches!(action, Toggle::On);
    let resp = client::call(&instance.socket_path(), &IpcRequest::TransitCapable { enabled }).await?;
    if matches!(resp, wireserve_agent::ipc::IpcResponse::Ok) {
        if enabled {
            println!(
                "ok — transit enabled; this node carries traffic only once an admin approves \
                 it (`wireserve-admin transit approve <node>`), from the next poll after that"
            );
            if !firewall::ip_forward::ipv6_per_interface_supported() {
                println!(
                    "note: this kernel cannot forward IPv6 on one interface alone \
                     (force_forwarding needs Linux 6.17), so this node carries IPv4 only"
                );
            }
        } else {
            println!("ok — transit disabled; takes effect on the next poll");
        }
        return Ok(());
    }
    print_response(resp);
    Ok(())
}

async fn cmd_exit(instance: &Instance, action: Toggle) -> Result<(), Box<dyn std::error::Error>> {
    let enabled = matches!(action, Toggle::On);
    let resp = client::call(&instance.socket_path(), &IpcRequest::ExitCapable { enabled }).await?;
    if matches!(resp, wireserve_agent::ipc::IpcResponse::Ok) {
        if enabled {
            println!(
                "ok — exit enabled; devices exported with `wireserve-admin device create --exit` \
                 through this node will send their internet traffic out from here, under this \
                 host's own address, from the next poll the coordinator answers. IPv4 only: their \
                 IPv6 is dropped here."
            );
        } else {
            println!("ok — exit disabled; takes effect on the next poll");
        }
        return Ok(());
    }
    print_response(resp);
    Ok(())
}

async fn cmd_status(instance: &Instance, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client::call(&instance.socket_path(), &IpcRequest::List).await?;
    match resp {
        wireserve_agent::ipc::IpcResponse::List(view) if json => {
            println!("{}", serde_json::to_string_pretty(&view)?);
        }
        wireserve_agent::ipc::IpcResponse::List(view) => {
            print!("{}", wireserve_agent::ipc::render::render(&view, chrono::Utc::now()));
        }
        other => print_response(other),
    }
    Ok(())
}

/// `set-address` (PLAN.md M54). The new address is checked here; then the
/// daemon is told, which holds the state in memory and would write over a
/// file changed underneath it. Without one running, the file is changed
/// under the instance's lock.
async fn cmd_set_address(instance: &Instance, url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let url = address::parse(url)?;
    let state_path = instance.state_path();
    if std::fs::File::open(&state_path).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) {
        return Err(format!("could not read {}: run this as root (on Windows, from an elevated terminal)", state_path.display()).into());
    }
    let state = AgentState::load(&state_path)?;
    address::check(&url, &state).await?;
    match lock::lock_instance(instance) {
        Ok(_lock) => {
            // Read again: a daemon may have saved it and stopped meanwhile.
            let mut state = AgentState::load(&state_path)?;
            state.coordinator_url = Some(url.clone());
            state.save(&state_path)?;
            println!("ok: this node uses the coordinator at {url} once its agent is started; it isn't running now");
        }
        Err(lock::LockError::Busy { .. }) => {
            let bearer = state.bearer_token.unwrap_or_default();
            let request = IpcRequest::SetAddress { url: url.clone(), bearer };
            match client::call(&instance.socket_path(), &request).await? {
                wireserve_agent::ipc::IpcResponse::Error { message } => return Err(message.into()),
                _ => println!("ok: this node uses the coordinator at {url} now; its name, addresses and services stay"),
            }
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

async fn cmd_leave(instance: &Instance) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client::call(&instance.socket_path(), &IpcRequest::Leave).await?;
    // What the platform does after it: Windows removes the services.
    if matches!(resp, wireserve_agent::ipc::IpcResponse::Ok) {
        wireserve_agent::platform::service::after_leave(instance)?;
    }
    print_response(resp);
    Ok(())
}

fn print_response(resp: wireserve_agent::ipc::IpcResponse) {
    match resp {
        wireserve_agent::ipc::IpcResponse::Ok => println!("ok"),
        wireserve_agent::ipc::IpcResponse::Error { message } => eprintln!("error: {message}"),
        wireserve_agent::ipc::IpcResponse::List(view) => {
            println!("{}", serde_json::to_string_pretty(&view).unwrap_or_default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wireserve_types::Proto;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_string()).collect()
    }

    fn service(words: &[&str]) -> ServiceArgs {
        ServiceArgs::try_parse_from(words).unwrap()
    }

    fn top(words: &[&str]) -> Command {
        Cli::try_parse_from(std::iter::once("wireserve").chain(words.iter().copied())).unwrap().command
    }

    #[test]
    fn the_cli_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        ServiceArgs::command().debug_assert();
    }

    #[test]
    fn a_word_that_is_no_command_is_a_service() {
        let Command::Service(words) = top(&["web", "80:5080", "--group", "g"]) else { panic!("not a service") };
        assert_eq!(words, args(&["web", "80:5080", "--group", "g"]));
        let s = service(&["web", "80:5080", "--group", "g"]);
        assert_eq!(
            s.action().unwrap(),
            ServiceAction::Declare { ports: args(&["80:5080"]), group: Some("g".into()), always_sign_in: false }
        );
    }

    #[test]
    fn off_withdraws_and_no_ports_shows() {
        assert_eq!(service(&["web", "off"]).action().unwrap(), ServiceAction::Withdraw);
        assert_eq!(service(&["web"]).action().unwrap(), ServiceAction::Show);
    }

    #[test]
    fn off_goes_alone() {
        assert!(service(&["web", "80", "off"]).action().is_err());
        assert!(service(&["web", "off", "--group", "g"]).action().is_err());
        let ports = |p: &[&str]| p.iter().map(|m| m.parse().unwrap()).collect::<Vec<wireserve_types::PortMap>>();
        assert_eq!(web_port_published_raw(&ports(&["8096"])).map(|m| m.public), Some(8096));
        assert_eq!(web_port_published_raw(&ports(&["80:8096", "8096"])), None, "it has a port 80");
        assert_eq!(web_port_published_raw(&ports(&["22", "443:3000"])), None);
        assert!(service(&["web", "--group", "g"]).action().is_err());
    }

    #[test]
    fn the_instance_can_follow_the_service_name() {
        let s = service(&["web", "80", "--instance", "work"]);
        assert_eq!(s.instance.unwrap().name(), "work");
    }

    #[test]
    fn commands_still_win_over_services() {
        assert!(matches!(top(&["exit", "on"]), Command::Exit { action: Toggle::On }));
        assert!(matches!(top(&["status"]), Command::Status { json: false }));
        assert!(matches!(top(&["set-address", "https://a"]), Command::SetAddress { url } if url == "https://a"));
        assert!(matches!(top(&["tls-serve"]), Command::TlsDaemon { .. }));
    }

    #[test]
    fn every_command_is_a_reserved_service_name() {
        use clap::CommandFactory;
        for sub in Cli::command().get_subcommands() {
            for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
                assert!(
                    wireserve_agent::RESERVED_SERVICE_NAMES.contains(&name),
                    "`{name}` can be declared as a service but `wireserve {name}` runs the command"
                );
            }
        }
    }

    #[test]
    fn serve_takes_port_mappings() {
        assert_eq!(
            parse_service_ports(&args(&["53/udp", "53/tcp", "8080:8000"])).unwrap(),
            vec![
                PortMap { public: 53, target: 53, proto: Proto::Udp, addr: None },
                PortMap { public: 53, target: 53, proto: Proto::Tcp, addr: None },
                PortMap { public: 8080, target: 8000, proto: Proto::Tcp, addr: None },
            ]
        );
        assert_eq!(parse_service_ports(&args(&["80:5080"])).unwrap(), vec!["80:5080".parse().unwrap()]);
    }

    #[test]
    fn serve_rejects_a_bad_mapping() {
        assert!(parse_service_ports(&args(&["80:5080", "nope"])).is_err());
    }

    // ---- S7: resolve_join_token ----

    #[test]
    fn resolve_join_token_prefers_file_over_positional() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        std::fs::write(&path, "jtk_from_file\n").unwrap();

        let token = resolve_join_token(Some("jtk_positional".into()), Some(path), false).unwrap();
        assert_eq!(token, "jtk_from_file");
    }

    #[test]
    fn resolve_join_token_uses_positional_when_no_file() {
        let token = resolve_join_token(Some("jtk_abc".into()), None, false).unwrap();
        assert_eq!(token, "jtk_abc");
    }

    #[test]
    fn resolve_join_token_errors_when_nothing_given() {
        assert!(resolve_join_token(None, None, false).is_err());
    }

    #[test]
    fn resolve_join_token_errors_on_unreadable_file() {
        let path = std::path::PathBuf::from("/nonexistent/path/for/test/token");
        assert!(resolve_join_token(None, Some(path), false).is_err());
    }

    // ---- resolve_coordinator_url ----

    #[test]
    fn resolve_coordinator_url_uses_positional_when_given() {
        let url = resolve_coordinator_url(Some("https://wireserve.example.com".into()), false).unwrap();
        assert_eq!(url, "https://wireserve.example.com");
    }

    #[test]
    fn resolve_coordinator_url_errors_when_nothing_given_and_not_interactive() {
        // Not `is_interactive()`: an elevated Windows test run has a console
        // of its own, and prompted there.
        assert!(resolve_coordinator_url(None, false).is_err());
    }
}
