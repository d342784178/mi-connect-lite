//! `mcl` — the mi-connect-lite command line entry point.
//!
//! This binary is the only executable in the workspace. Milestone M0 gives it
//! just enough surface to prove the crates link and to make the crate split
//! inspectable; later milestones add `discover`, `import`, `receive` and
//! `serve` subcommands on top of the same skeleton.

mod rpc;
mod service;

use std::process::ExitCode;
use std::time::{Duration, Instant};

use mc_daemon::{
    VERSION, computer_txt, config, flag_value, link_tick, load_config, native_mirror, native_send,
    now_millis, receive_probe,
};
use mc_discovery::browser::Browser;
use mc_discovery::responder::Responder;
use mc_proto::did::DidShort;
use mc_proto::discovery::{
    Advert, MEDIUM_TYPE_OBSERVED, TXT_KEY_DEBUG_INFO, TXT_KEY_TIMESTAMP, TxtRecord,
};

/// Crate inventory: name and responsibility for every workspace crate.
///
/// Kept as data rather than generated so `mcl crates` works even when a crate
/// is feature-gated out of the dependency graph.
const CRATES: &[(&str, &str)] = &[
    (mc_proto::CRATE, mc_proto::ROLE),
    (mc_discovery::CRATE, mc_discovery::ROLE),
    (mc_identity::CRATE, mc_identity::ROLE),
    (mc_transport::CRATE, mc_transport::ROLE),
    (mc_express::CRATE, mc_express::ROLE),
    (mc_clipboard::CRATE, mc_clipboard::ROLE),
    (mc_ble::CRATE, mc_ble::ROLE),
    (mc_mirror::CRATE, mc_mirror::ROLE),
];

/// Milestone roadmap, mirroring the plan the daemon is being built against.
const MILESTONES: &[(&str, &str)] = &[
    ("M0", "workspace scaffold"),
    ("M1", "mc-proto: TLV, frame headers, mDNS app data codecs"),
    ("M2", "mc-discovery: browse and advertise _lyra-mdns._udp"),
    ("M3", "mc-identity: trust material import, device identity"),
    (
        "M4",
        "mc-transport: TCP endpoint, reliable delivery, frame encryption",
    ),
    ("M6", "mc-express: receive files end to end"),
    ("M7", "mc-daemon: launchd background service"),
    ("M8", "mc-express: send files to the phone"),
    ("M9", "mc-clipboard: cross-device clipboard sync"),
];

fn main() -> ExitCode {
    if let Err(error) = mc_identity::storage::migrate_legacy_storage() {
        eprintln!("mcl: warning: legacy credential migration failed: {error}");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    run_command(&args)
}

#[allow(clippy::too_many_lines)]
fn run_command(args: &[String]) -> ExitCode {
    let command = args.first().map_or("help", String::as_str);

    match command {
        "--version" | "-V" | "version" => {
            println!("mcl {VERSION}");
        }
        "crates" => {
            let width = CRATES.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
            for (name, role) in CRATES {
                println!("{name:<width$}  {role}");
            }
        }
        "plan" => {
            for (id, summary) in MILESTONES {
                println!("{id}  {summary}");
            }
        }
        "did" => {
            let mut form = None;
            let mut value = None;
            for arg in args.iter().skip(1) {
                match arg.as_str() {
                    "--long" => form = Some(Form::Long),
                    "--short" => form = Some(Form::Short),
                    other if other.starts_with('-') => {
                        eprintln!("mcl: unknown option `{other}`");
                        return ExitCode::FAILURE;
                    }
                    other => value = Some(other),
                }
            }
            let Some(value) = value else {
                eprintln!("mcl: `did` needs a device id");
                return ExitCode::FAILURE;
            };
            match show_did(value, form) {
                Ok(()) => {}
                Err(err) => {
                    eprintln!("mcl: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        "config" => {
            if let Err(error) = show_config(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "install" => {
            if let Err(error) = install(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "uninstall" => {
            if let Err(error) = uninstall() {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "serve" => {
            if let Err(error) = serve(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "rpc" => {
            if let Err(error) = rpc::run() {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "status" => show_status(),
        "account" => match show_account() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        },
        "login" => {
            if let Err(error) = login_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "cert-enroll" => {
            if let Err(error) = cert_enroll_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "cert-status" => {
            if let Err(error) = cert_status_command() {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "device" => {
            if let Err(error) = device(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "receive-probe" => {
            if let Err(error) = receive_probe_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "native-serve" => {
            if let Err(error) = native_serve_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "native-send" => {
            if let Err(error) = native_send_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "native-clipboard" => {
            if let Err(error) = native_clipboard_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "native-mirror" | "camera-probe" => {
            if let Err(error) = native_mirror_command(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "express-extract" => {
            let result = match &args[1..] {
                [key, id, output, captures @ ..] if !captures.is_empty() => {
                    extract_express_stream(key, id, output, captures)
                }
                _ => Err("usage: express-extract KEY_FILE STREAM_ID OUTPUT CAPTURE ...".to_owned()),
            };
            if let Err(error) = result {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "express-frame" => {
            let result = match args.get(1) {
                Some(path) => show_express_frame(path),
                None => Err("express-frame needs a plaintext TLV frame file".to_owned()),
            };
            if let Err(error) = result {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "express-records" => {
            let result = match &args[1..] {
                [path] => show_express_records(path, None),
                [path, option, key_path] if option == "--key-file" => {
                    show_express_records(path, Some(key_path.as_str()))
                }
                _ => Err("usage: express-records <stream> [--key-file FILE]".to_owned()),
            };
            if let Err(error) = result {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "listen" => {
            if let Err(error) = listen(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "answer" => {
            if let Err(error) = answer(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "auth-probe" => {
            if let Err(error) = auth_probe(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "probe-link" => {
            if let Err(error) = probe_link(args) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "pcap" => {
            let Some(path) = args.get(1) else {
                eprintln!("mcl: `pcap` needs a capture file");
                return ExitCode::FAILURE;
            };
            match summarize_capture(path) {
                Ok(()) => {}
                Err(message) => {
                    eprintln!("mcl: {message}");
                    return ExitCode::FAILURE;
                }
            }
        }
        "kcp" => {
            let Some(hex_text) = args.get(1) else {
                eprintln!("mcl: `kcp` needs a hex datagram");
                return ExitCode::FAILURE;
            };
            match decode_kcp(hex_text) {
                Ok(()) => {}
                Err(message) => {
                    eprintln!("mcl: {message}");
                    return ExitCode::FAILURE;
                }
            }
        }
        "bind" => {
            let really = args.iter().any(|arg| arg == "--really");
            let sid = flag_value(args, "--sid").unwrap_or_else(|| "micloud".to_owned());
            let listen = flag_value(args, "--listen")
                .and_then(|text| text.parse().ok())
                .unwrap_or(0);
            let resource = flag_value(args, "--resource");
            if let Err(error) = bind(really, &sid, listen, resource) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "dm-probe" => match dm_probe(args.iter().any(|arg| arg == "--bind-dummy")) {
            Ok(()) => {}
            Err(error) => {
                eprintln!("mcl: dm-probe failed: {error}");
                return ExitCode::FAILURE;
            }
        },
        "token" => {
            let sid = args.get(1).map_or("micloud", String::as_str);
            let really = args.iter().any(|arg| arg == "--really");
            if let Err(error) = mint_token(sid, really) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "passport" => {
            let sid = args.get(1).map_or("miclaw", String::as_str);
            if let Err(error) = show_passport(sid) {
                eprintln!("mcl: {error}");
                return ExitCode::FAILURE;
            }
        }
        "discover" => {
            let seconds = match flag_seconds(args) {
                Ok(seconds) => seconds,
                Err(message) => {
                    eprintln!("mcl: {message}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(error) = discover(seconds) {
                eprintln!("mcl: discover failed: {error}");
                return ExitCode::FAILURE;
            }
        }
        "advertise" => {
            let template = match flag_value(args, "--from-appdata") {
                Some(text) => match mc_proto::discovery::Advert::from_base64(&text) {
                    Ok(template) => Some(template),
                    Err(error) => {
                        eprintln!("mcl: --from-appdata is not a valid AppData advert: {error}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let did = match flag_did(args) {
                Ok(did) => did,
                Err(message) => {
                    eprintln!("mcl: {message}");
                    return ExitCode::FAILURE;
                }
            };
            let clone = flag_value(args, "--clone").map(std::path::PathBuf::from);
            let name = flag_value(args, "--name").unwrap_or_else(|| "mcl".to_owned());
            if let Err(error) = advertise(did, template, clone.as_deref(), &name, args) {
                eprintln!("mcl: advertise failed: {error}");
                return ExitCode::FAILURE;
            }
        }
        "help" | "--help" | "-h" => print_help(),
        other => {
            eprintln!("mcl: unknown command `{other}`");
            eprintln!("try `mcl help`");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

fn print_help() {
    println!("mcl {VERSION} — Xiaomi HyperConnect (lyra) daemon");
    println!();
    println!("USAGE:");
    println!("    mcl <COMMAND>");
    println!();
    println!("COMMANDS:");
    println!("    login       sign in to a Xiaomi account via QR code without the official app");
    println!("                --open           open the QR image in the default browser");
    println!("                --no-enroll      save account.json without enrolling Cert2/Cert3");
    println!("                --force          re-enroll Cert2/Cert3 even if already present");
    println!("    account     show the local Xiaomi account material (redacted)");
    println!("    cert-enroll enroll our own P-256 keypair with Xiaomi cloud CA (--force)");
    println!("    cert-status show the locally enrolled Xiaomi-signed certificate bundle");
    println!("    config      show the configuration (--init writes a default file)");
    println!("    install     install and load the launchd agent");
    println!("    serve       run the background service (--once for a single pass)");
    println!("    rpc         run the JSON-lines control surface on stdin/stdout");
    println!("    status      show service state");
    println!("    uninstall   unload and remove the launchd agent");
    println!("    advertise   publish this Mac as a lyra peer (Ctrl-C to stop)");
    println!("    crates      list workspace crates and their responsibilities");
    println!("    discover    browse for lyra peers [--seconds N]");
    println!("    bind        mint a token and bind the relay (needs --really)");
    println!("                --listen <secs>  stay connected and print relay messages");
    println!("                --resource <r>   override the bind resource string");
    println!("    dm-probe    TLS handshake with the cloud relay (no credentials)");
    println!("    kcp <hex>   decode a captured link datagram");
    println!("    pcap <file> summarise and decode a capture");
    println!(
        "    native-serve [--dir PATH] [--did ID] [--name NAME] [--port N] [--peer IP] [--no-clipboard] [--notify] [--connect IP:PORT]"
    );
    println!(
        "                run the independent native Lyra receiver + clipboard bridge (no Xiaomi app needed)"
    );
    println!(
        "    native-send [--to <did|name|ip:port>] [--did ID] [--name NAME] [--timeout N] <file>..."
    );
    println!("                send files over native Lyra / miexpress without the Xiaomi app");
    println!(
        "    native-clipboard [--to <did|name|ip:port>] [--did ID] [--name NAME] [--seconds N]"
    );
    println!("                run independent native bidirectional clipboard sync with a peer");
    println!("    camera-probe --to <did|name|ip:port> [--lens front|back] [--hardware <id>]");
    println!("                query camera versions or briefly test an associated lens");
    println!("    native-mirror [--to <did|name|ip:port>] [--did ID] [--name NAME] [--seconds N]");
    println!("                run independent native PhoneMirror (LiveScreen) probe with a peer");
    println!("                run bidirectional native clipboard sync with a Lyra peer");
    println!(
        "    receive-probe --did ID [--peer IP] [--reply-offer | --confirm-link | --receive] [--dir PATH] [--clone FILE] [--port N] [--seconds N]"
    );
    println!("    express-extract KEY_FILE STREAM_ID OUTPUT CAPTURE ... recover a captured file");
    println!("    express-frame <file>   inspect a plaintext Express TLV frame");
    println!("    express-records <file> [--key-file FILE] inspect a reassembled Express stream");
    println!("    listen      capture Express TCP records [--port N] [--dir PATH]");
    println!("    passport    dry-run the service-token exchange for a sid");
    println!("    token <sid> do the real exchange (needs --really)");
    println!("    did <id>    decode a lyra device id (--long / --short to disambiguate)");
    println!("    plan        print the milestone roadmap");
    println!("    version     print the version");
    println!("    help        print this message");
    println!();
    println!("OPTIONS:");
    println!("    --did <id>          device id to advertise (default 0F1E2D3C)");
    println!("    --clone <file>      publish a computer advert cloned from a captured one");
    println!("    --link-port <port>  replace the KCP port in the cloned advert");
    println!("    --name <name>       name to publish with --clone (default mcl)");
    println!("    --from-appdata <b64> rebadge a captured peer's advert instead of a placeholder");
    println!("    --seconds <n>   how long to browse (default 10)");
}

/// Which textual form a device id argument is in.
///
/// Both forms are exactly eight characters, so they cannot be told apart by
/// length. The default rule is that an all-uppercase-hex argument is read as a
/// short id, because the chance of a random six-byte long id happening to be
/// eight uppercase hex characters is about one in 370,000. `--long` and
/// `--short` override the guess.
#[derive(Debug, Clone, Copy)]
enum Form {
    Long,
    Short,
}

/// Decodes either device-id form and prints everything derived from it.
fn show_did(value: &str, form: Option<Form>) -> Result<(), mc_proto::did::DidError> {
    let looks_like_hex = value
        .chars()
        .all(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
    let use_long = match form {
        Some(Form::Long) => true,
        Some(Form::Short) => false,
        None => !looks_like_hex,
    };

    let short = if use_long {
        let long = mc_proto::did::DidLong::parse(value)?;
        println!("long        {long}");
        println!("bytes       {}", hex(long.as_bytes()));
        println!("trailer     {}", hex(&long.trailer()));
        long.short()
    } else {
        mc_proto::did::DidShort::parse(value)?
    };
    println!("short       {short}");
    println!("instance    {}", short.mdns_instance());
    println!("hostname    {}", short.mdns_hostname());
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a String cannot fail.
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Default device id to advertise: this Mac's lyra id, as recorded by the vendor
/// app in `my_device_id=0F1E2D3C`.
const DEFAULT_DID: &str = "0F1E2D3C";

fn flag_seconds(args: &[String]) -> Result<u64, String> {
    let mut seconds = 10_u64;
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--seconds" {
            let value = iter.next().ok_or("`--seconds` needs a value")?;
            seconds = value
                .parse()
                .map_err(|_| format!("`{value}` is not a whole number of seconds"))?;
        }
    }
    Ok(seconds)
}

fn flag_did(args: &[String]) -> Result<DidShort, String> {
    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--did" {
            let value = iter.next().ok_or("`--did` needs a value")?;
            return DidShort::parse(value).map_err(|error| error.to_string());
        }
    }
    DidShort::parse(DEFAULT_DID).map_err(|error| error.to_string())
}

/// Browses for peers until the deadline, printing each as it becomes reachable.
fn discover(seconds: u64) -> std::io::Result<()> {
    let mut browser = Browser::new()?;
    println!(
        "browsing _lyra-mdns._udp for {seconds}s on {} interface(s)",
        browser.interfaces().len()
    );
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut announced: Vec<DidShort> = Vec::new();
    while Instant::now() < deadline {
        browser.query_if_due()?;
        browser.poll()?;
        for peer in browser.peers().iter() {
            if announced.contains(&peer.did) {
                continue;
            }
            let advert = peer.advert().map_or_else(
                || "none".to_owned(),
                |advert| {
                    format!(
                        "{}B account={}",
                        advert.as_bytes().len(),
                        hex(&advert.account_hash())
                    )
                },
            );
            if let Some(advert) = peer.advert() {
                use base64::Engine as _;
                println!(
                    "          appdata={}",
                    base64::engine::general_purpose::STANDARD.encode(advert.as_bytes())
                );
            }
            if let Some(error) = peer.advert_error() {
                println!("          invalid AppData: {error}");
            }
            println!(
                "{:>8}  {:<12} host={} port={} advert={} addrs={:?}",
                peer.did.to_text(),
                peer.model_name().unwrap_or("?"),
                peer.host.as_deref().unwrap_or("-"),
                peer.port
                    .map_or_else(|| "-".to_owned(), |port| port.to_string()),
                advert,
                peer.addresses,
            );
            announced.push(peer.did);
        }
    }
    println!("{} peer(s) seen", browser.peers().len());
    Ok(())
}

/// Publishes this Mac on mDNS and answers questions until interrupted.
fn advertise(
    did: DidShort,
    template: Option<Advert>,
    clone_file: Option<&std::path::Path>,
    name: &str,
    args: &[String],
) -> std::io::Result<()> {
    if let Some(path) = clone_file {
        let port = if args.iter().any(|arg| arg == "--link-port") {
            Some(
                flag_value(args, "--link-port")
                    .and_then(|value| value.parse::<std::num::NonZeroU16>().ok())
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "--link-port needs a nonzero UDP port",
                        )
                    })?
                    .get(),
            )
        } else {
            None
        };
        let record = computer_txt(path, did, name, port)?;
        println!("advertising {did} {name:?}, KCP port override {port:?}");
        return serve_advert(did, record);
    }
    if args.iter().any(|arg| arg == "--link-port") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--link-port requires --clone",
        ));
    }

    let (advert, shape) = match template {
        Some(template) => (
            template.rebadge(did, template.account_hash(), "mi-connect-lite"),
            "rebadged from a captured peer",
        ),
        None => (
            Advert::synthetic(did, [0xA1, 0xB2], "mi-connect-lite", 0),
            "synthetic placeholder",
        ),
    };
    let advert_bytes = advert.as_bytes().len();
    let mut txt = TxtRecord {
        advert: Some(advert),
        medium_type: Some(MEDIUM_TYPE_OBSERVED),
        ..TxtRecord::default()
    };
    txt.insert(TXT_KEY_DEBUG_INFO, "{msg:hello, ifname:probe}");
    txt.insert(
        TXT_KEY_TIMESTAMP,
        &std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_millis())
            .to_string(),
    );

    println!("advertising {did}; advert {shape} ({advert_bytes} bytes)");
    serve_advert(did, txt)
}

/// Announces a TXT record until the process is stopped.
fn serve_advert(did: DidShort, txt: TxtRecord) -> std::io::Result<()> {
    let mut responder = Responder::new(did, txt)?;
    responder.announce()?;
    println!(
        "announcing on {} address(es); Ctrl-C to stop",
        mc_discovery::socket::local_ipv4().len(),
    );
    loop {
        responder.announce_if_due()?;
        responder.poll()?;
    }
}

/// Prints the standalone local Xiaomi account summary (redacted).
fn show_account() -> Result<(), mc_identity::account::AccountError> {
    let (material, path) = mc_identity::account::AccountMaterial::load_standalone()?;
    println!("source      standalone ({})", path.display());
    println!("user id     {}", mask(&material.user_id));
    println!("uid hash    {}", material.uid_hash_hex());
    println!(
        "cUserId     {}",
        material
            .c_user_id
            .as_deref()
            .map_or_else(|| "absent".to_owned(), mask)
    );
    println!("device id   {}", mask(&material.device_id));
    println!("pass token  {} bytes", material.pass_token.len());
    println!(
        "storage     {}",
        material.storage.as_ref().map_or_else(
            || "absent".to_owned(),
            |bytes| format!("{} bytes", bytes.len())
        )
    );
    println!("complete    {}", material.is_complete());
    println!();
    println!(
        "next: run `mcl cert-enroll` to obtain Xiaomi-signed Cert2/Cert3 for same-account trust"
    );
    Ok(())
}

/// Signs in to a Xiaomi account via Passport QR long-polling without the official app.
fn login_command(args: &[String]) -> Result<(), String> {
    let open_browser = args.iter().any(|arg| arg == "--open");
    let no_enroll = args.iter().any(|arg| arg == "--no-enroll");
    let force_enroll = args.iter().any(|arg| arg == "--force");

    let session = mc_identity::passport::start_qr_login(
        mc_identity::passport::PASSPORT_ORIGIN,
        mc_identity::tokens::SID_LYRA,
        "HyperConnect/1.0",
    )
    .map_err(|error| error.to_string())?;

    println!(
        "Xiaomi Passport QR login (expires in {}s):",
        session.timeout_secs
    );
    if !session.qr_tips.is_empty() {
        println!("  {}", session.qr_tips);
    }
    println!("  QR image : {}", session.qr_image_url);
    println!("  Login URL: {}", session.login_url);
    if open_browser {
        let _ = std::process::Command::new("open")
            .arg(&session.qr_image_url)
            .status();
    } else {
        println!(
            "  tip: open the QR image URL in a browser (or pass `--open`) and scan with your Xiaomi phone"
        );
    }
    println!("Waiting for confirmation on your Xiaomi phone...");

    let result = mc_identity::passport::poll_qr_login(&session, "HyperConnect/1.0")
        .map_err(|error| error.to_string())?;

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let stored = mc_identity::account::StoredAccount {
        user_id: result.user_id,
        c_user_id: result.c_user_id,
        pass_token: result.pass_token,
        device_id: mc_identity::passport::generate_passport_device_id(),
        logged_in_at_unix: now_unix,
    };
    let account_path = mc_identity::account::StoredAccount::default_path();
    stored
        .save(&account_path)
        .map_err(|error| error.to_string())?;
    println!(
        "saved standalone Xiaomi account to {} (user {}, uid_hash {})",
        account_path.display(),
        mask(&stored.user_id),
        mc_identity::account::uid_hash_hex(&stored.user_id),
    );

    if no_enroll {
        println!("next: run `mcl cert-enroll` to issue Xiaomi-signed Cert2/Cert3");
        return Ok(());
    }

    let cert_path = mc_identity::cloud_cert::IdentityCertBundle::default_path();
    if cert_path.exists() && !force_enroll {
        println!(
            "certificate bundle already present at {} (pass `--force` to re-enroll)",
            cert_path.display()
        );
        return Ok(());
    }
    let cloud_session = mc_identity::cloud_cert::CloudSession::from_stored_account(&account_path)
        .map_err(|error| error.to_string())?;
    let bundle = mc_identity::cloud_cert::enroll_device_certs(
        mc_identity::cloud_cert::DEFAULT_CLOUD_ORIGIN,
        &cloud_session,
    )
    .map_err(|error| error.to_string())?;
    bundle.save(&cert_path).map_err(|error| error.to_string())?;
    println!(
        "enrolled Xiaomi-signed Lyra certificates at {} (did_short {}, uid_hash {})",
        cert_path.display(),
        bundle.did_short,
        bundle.uid_hash_hex
    );
    Ok(())
}

/// Enrolls a fresh P-256 keypair with Xiaomi's cloud CA and saves `identity.json`.
fn cert_enroll_command(args: &[String]) -> Result<(), String> {
    let force = args.iter().any(|arg| arg == "--force");
    let path = mc_identity::cloud_cert::IdentityCertBundle::default_path();
    if path.exists() && !force {
        let existing = mc_identity::cloud_cert::IdentityCertBundle::load(&path)
            .map_err(|error| error.to_string())?;
        println!("already enrolled at {}", path.display());
        println!("  uid_hash   {}", existing.uid_hash_hex);
        println!("  did_short  {}", existing.did_short);
        println!("  did_long   {}", existing.did_long);
        println!("  cert2      {} bytes PEM", existing.cert2_pem.len());
        println!("  cert3      {} bytes PEM", existing.cert3_pem.len());
        println!("pass `--force` to enroll a fresh device keypair and certificate");
        return Ok(());
    }

    let account_path = mc_identity::account::StoredAccount::default_path();
    let session = mc_identity::cloud_cert::CloudSession::from_stored_account(&account_path)
        .map_err(|error| error.to_string())?;
    let source_label = format!("standalone ({})", account_path.display());
    let origin = mc_identity::cloud_cert::DEFAULT_CLOUD_ORIGIN;
    let bundle = mc_identity::cloud_cert::enroll_device_certs(origin, &session)
        .map_err(|error| error.to_string())?;
    bundle.save(&path).map_err(|error| error.to_string())?;

    println!(
        "enrolled Xiaomi-signed Lyra certificates at {} (source: {source_label})",
        path.display()
    );
    println!("  uid_hash   {}", bundle.uid_hash_hex);
    println!("  did_short  {}", bundle.did_short);
    println!("  did_long   {}", bundle.did_long);
    println!("  cert2      {} bytes PEM", bundle.cert2_pem.len());
    println!("  cert3      {} bytes PEM", bundle.cert3_pem.len());
    Ok(())
}

/// Displays the locally enrolled Xiaomi-signed certificate bundle.
fn cert_status_command() -> Result<(), String> {
    let path = mc_identity::cloud_cert::IdentityCertBundle::default_path();
    let bundle = mc_identity::cloud_cert::IdentityCertBundle::load(&path)
        .map_err(|error| error.to_string())?;
    println!("bundle      {}", path.display());
    println!("user id     {}", mask(&bundle.user_id));
    println!("uid hash    {}", bundle.uid_hash_hex);
    println!("did short   {}", bundle.did_short);
    println!("did long    {}", bundle.did_long);
    println!("device type {}", bundle.device_type);
    println!(
        "cert2       {} bytes DER",
        bundle.cert2_der().map_err(|e| e.to_string())?.len()
    );
    println!(
        "cert3       {} bytes DER",
        bundle.cert3_der().map_err(|e| e.to_string())?.len()
    );
    println!("enrolled at {}", bundle.enrolled_at_unix);
    Ok(())
}

/// Keeps only the edges of an identifier visible.
fn mask(value: &str) -> String {
    let characters: Vec<char> = value.chars().collect();
    if characters.len() <= 4 {
        return "****".to_owned();
    }
    let head: String = characters.iter().take(2).collect();
    let tail: String = characters.iter().skip(characters.len() - 2).collect();
    format!("{head}****{tail}")
}

/// Prints what the service-token exchange would send, without sending it.
///
/// Deliberately a dry run: minting a token spends a live credential and can trip
/// account risk controls, so it stays an explicit, separate action.
fn show_passport(sid: &str) -> Result<(), mc_identity::account::AccountError> {
    use mc_identity::passport;

    let (material, _) = mc_identity::account::AccountMaterial::load_standalone()?;
    let cookies = passport::AccountCookies {
        user_id: material.user_id.clone(),
        c_user_id: String::new(),
        pass_token: material.pass_token.clone(),
        device_id: material.device_id.clone(),
    };

    println!("sid         {sid}");
    println!(
        "step 1      GET {}",
        passport::service_login_url(passport::PASSPORT_ORIGIN, sid)
    );
    println!("cookie      {}", redact_cookie_header(&cookies.header()));
    println!(
        "step 2      <location>&clientSign=<base64 sha1 of nonce&ssecurity>&_userIdNeedEncrypt=true"
    );
    println!("result      a `{sid}_serviceToken` cookie");
    println!();
    println!("not sent: this is a dry run");
    Ok(())
}

/// Keeps cookie names and drops the values.
fn redact_cookie_header(header: &str) -> String {
    header
        .split("; ")
        .map(|pair| match pair.split_once('=') {
            Some((name, value)) => {
                if name == "locale" {
                    pair.to_owned()
                } else {
                    format!("{name}=<{} chars>", value.len())
                }
            }
            None => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Mints a service token. Requires `--really` because it spends a live
/// credential and performs network I/O.
fn mint_token(sid: &str, really: bool) -> Result<(), mc_identity::account::AccountError> {
    use mc_identity::passport;

    let (material, _) = mc_identity::account::AccountMaterial::load_standalone()?;
    if !really {
        println!("refusing to spend a live credential without --really");
        println!("would request a service token for sid `{sid}`");
        return Ok(());
    }
    let cookies = passport::AccountCookies {
        user_id: material.user_id.clone(),
        c_user_id: String::new(),
        pass_token: material.pass_token.clone(),
        device_id: material.device_id.clone(),
    };
    let user_agent = format!("mcl/{}", env!("CARGO_PKG_VERSION"));
    match passport::fetch_service_token(passport::PASSPORT_ORIGIN, sid, &cookies, &user_agent) {
        Ok(token) => {
            println!("service token for `{sid}`: {} bytes", token.len());
            if let Some(c_user_id) = token.c_user_id {
                println!("cUserId       {}", mask(&c_user_id));
            }
            Ok(())
        }
        Err(error) => {
            eprintln!("exchange failed: {error}");
            Ok(())
        }
    }
}

/// Connects to the cloud relay and reports the TLS handshake. Uses no credential.
fn dm_probe(bind_dummy: bool) -> Result<(), mc_identity::dm::client::SessionError> {
    use mc_identity::dm;
    let pinned: Option<std::net::SocketAddr> = std::env::var("MCL_DM_ADDR")
        .ok()
        .and_then(|text| text.parse().ok());
    match pinned {
        Some(address) => println!("connecting {}:{} via {address}", dm::HOST, dm::PORT),
        None => println!("connecting {}:{}", dm::HOST, dm::PORT),
    }
    let connection = match pinned {
        Some(address) => dm::client::Connection::open_at(
            dm::HOST,
            address,
            0,
            "mcl-probe".to_owned(),
            dm::DOMAIN,
        )?,
        None => dm::client::Connection::open_default(0, "mcl-probe".to_owned())?,
    };
    println!("handshake   complete={}", connection.is_connected());
    if let Some(version) = connection.protocol_version() {
        println!("tls version {version:?}");
    }
    if let Some(suite) = connection.cipher_suite() {
        println!("cipher      {:?}", suite.suite());
    }
    if bind_dummy {
        // A deliberately invalid token: the point is to see whether the relay
        // parses our bind message well enough to reject it with a structured
        // verdict, which is the only way to check the encoding without spending a
        // real credential.
        println!("bind        sending CBIND with an invalid token");
        let mut connection = connection;
        let (model, os) = dm::bind_identity();
        match connection.bind(
            "invalid-token-for-encoding-check",
            "",
            model,
            os,
            "0F1E2D3C",
            "zh_CN",
        ) {
            Ok(reply) => println!("bind        unexpectedly accepted: {reply:?}"),
            Err(error) => println!("bind        rejected: {error}"),
        }
        return Ok(());
    }
    println!("no packets sent");
    drop(connection);
    Ok(())
}

/// Runs the whole cloud session: mint a token, then bind the relay.
///
/// Refuses without `--really` because both halves spend a live credential and
/// talk to Xiaomi's servers. The ssecurity the bind signature needs comes out of
/// the same exchange, which is why this cannot be split into two commands.
#[allow(clippy::too_many_lines)]
fn bind(
    really: bool,
    sid: &str,
    listen: u64,
    resource_override: Option<String>,
) -> Result<(), mc_identity::account::AccountError> {
    use mc_identity::{dm, passport};

    let (material, _) = mc_identity::account::AccountMaterial::load_standalone()?;
    if !really {
        println!("refusing to spend a live credential without --really");
        println!(
            "would mint a `{sid}` token, then bind {}:{}",
            dm::HOST,
            dm::PORT
        );
        return Ok(());
    }

    let cookies = passport::AccountCookies {
        user_id: material.user_id.clone(),
        c_user_id: String::new(),
        pass_token: material.pass_token.clone(),
        device_id: material.device_id.clone(),
    };
    let user_agent = format!("mcl/{}", env!("CARGO_PKG_VERSION"));
    println!("minting `{sid}` service token");
    let minted =
        passport::fetch_service_token(passport::PASSPORT_ORIGIN, sid, &cookies, &user_agent)
            .map_err(|error| mc_identity::account::AccountError::Storage(error.to_string()))?;
    println!(
        "minted      token {} bytes, ssecurity {} bytes",
        minted.token.len(),
        minted.ssecurity.len()
    );
    let (token, ssecurity) = (minted.token, minted.ssecurity);

    let user_id: u64 = material.user_id.parse().unwrap_or(0);
    let resource = resource_override.unwrap_or_else(|| format!("mcl-{}", material.device_id));
    let pinned: Option<std::net::SocketAddr> = std::env::var("MCL_DM_ADDR")
        .ok()
        .and_then(|text| text.parse().ok());
    let mut connection = match pinned {
        Some(address) => {
            println!("relay pinned to {address} (MCL_DM_ADDR)");
            dm::client::Connection::open_at(dm::HOST, address, user_id, resource, dm::DOMAIN)
        }
        None => dm::client::Connection::open_default(user_id, resource),
    }
    .map_err(|error| convert(&error))?;
    println!("connected   {:?}", connection.protocol_version());

    let (model, os) = dm::bind_identity();
    match connection.bind(&token, &ssecurity, model, os, &material.device_id, "zh_CN") {
        Ok(reply) => {
            println!("bind        accepted");
            println!("challenge   {}", reply.challenge.unwrap_or_default());
            println!("host        {}", reply.host.unwrap_or_default());
            if listen > 0 {
                println!();
                println!("listening {listen}s for relay messages");
                let until = std::time::Instant::now() + std::time::Duration::from_secs(listen);
                let mut next_ping = std::time::Instant::now();
                while std::time::Instant::now() < until {
                    if std::time::Instant::now() >= next_ping {
                        match connection.send_ping() {
                            Ok(()) => println!("  -> ping"),
                            Err(error) => println!("  -> ping failed: {error}"),
                        }
                        next_ping = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    }
                    match connection.recv() {
                        Ok(packet) => {
                            let command = mc_identity::dm::Response::decode(&packet.header)
                                .ok()
                                .and_then(|header| header.command())
                                .map_or_else(|| "?".to_owned(), |dir| dir.as_wire().to_owned());
                            println!(
                                "  <- cmd={command} header={}B payload={}B",
                                packet.header.len(),
                                packet.payload.len()
                            );
                            if !packet.payload.is_empty() {
                                println!(
                                    "     payload {}",
                                    hex(&packet.payload[..packet.payload.len().min(96)])
                                );
                            }
                        }
                        Err(error) => {
                            println!("  <- read ended: {error}");
                            break;
                        }
                    }
                }
            }
        }
        Err(error) => println!("bind        rejected: {error}"),
    }
    Ok(())
}

fn convert(error: &mc_identity::dm::client::SessionError) -> mc_identity::account::AccountError {
    mc_identity::account::AccountError::Storage(error.to_string())
}

/// Decodes a captured KCP datagram into segments and link envelopes.
fn decode_kcp(hex_text: &str) -> Result<(), String> {
    use mc_proto::kcp::{CONV, Segment};
    use mc_transport::link::{Envelope, KIND_ENCRYPTED, KIND_KEEPALIVE, parse_keepalive};

    let cleaned: String = hex_text.chars().filter(char::is_ascii_hexdigit).collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err("hex datagram has an odd number of digits".to_owned());
    }
    let bytes: Vec<u8> = (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).map_err(|error| hex_error(&error)))
        .collect::<Result<_, _>>()?;

    let segments = Segment::parse_all(&bytes, CONV);
    if segments.is_empty() {
        return Err("no lyra segments in that datagram".to_owned());
    }
    println!("{} segment(s), conv 0x{CONV:08X}", segments.len());
    for (index, segment) in segments.iter().enumerate() {
        println!(
            "  [{}] {:<4} sn={} una={} ts={} window={} payload={}B",
            index + 1,
            format!("{:?}", segment.command),
            segment.sequence,
            segment.unacknowledged,
            segment.timestamp,
            segment.window,
            segment.payload.len()
        );
        if segment.payload.is_empty() {
            continue;
        }
        match Envelope::parse(&segment.payload) {
            Ok((envelope, used)) => {
                let kind = match envelope.kind {
                    KIND_KEEPALIVE => "keepalive",
                    KIND_ENCRYPTED => "encrypted",
                    _ => "unknown",
                };
                println!(
                    "      envelope kind={} ({kind}) version={} body={}B{suffix}",
                    envelope.kind,
                    envelope.version,
                    envelope.body.len(),
                    suffix = if used == segment.payload.len() {
                        ""
                    } else {
                        " (with trailing bytes)"
                    }
                );
                if envelope.kind == KIND_KEEPALIVE {
                    match parse_keepalive(&envelope.body) {
                        Ok(keepalive) => println!(
                            "      keepalive variant={} counter={} echoed={:?}",
                            keepalive.variant, keepalive.counter, keepalive.echoed
                        ),
                        Err(error) => println!("      keepalive unreadable: {error}"),
                    }
                }
            }
            Err(error) => println!("      envelope unreadable: {error}"),
        }
    }
    Ok(())
}

/// Renders a hex parse failure.
fn hex_error(error: &std::num::ParseIntError) -> String {
    format!("not a hex datagram: {error}")
}

/// Summary of one flow in a capture.
#[derive(Default)]
struct FlowSummary {
    datagrams: usize,
    segments: usize,
    keepalives: usize,
    encrypted: usize,
    unsupported: usize,
}

/// Lists the flows in a capture and decodes lyra link traffic.
fn summarize_capture(path: &str) -> Result<(), String> {
    use std::collections::BTreeMap;

    use mc_proto::kcp::{CONV, Segment};
    use mc_transport::capture;
    use mc_transport::link::{Envelope, KIND_ENCRYPTED, KIND_KEEPALIVE};

    let bytes = std::fs::read(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let datagrams =
        capture::datagrams(&bytes).map_err(|error| format!("not a usable capture: {error}"))?;
    println!("{} UDP datagram(s) in {path}", datagrams.len());

    let mut flows: BTreeMap<String, FlowSummary> = BTreeMap::new();

    for datagram in &datagrams {
        let mut ends = [
            format!("{}:{}", datagram.source.0, datagram.source.1),
            format!("{}:{}", datagram.destination.0, datagram.destination.1),
        ];
        ends.sort();
        let key = format!("{} <-> {}", ends[0], ends[1]);
        let summary = flows.entry(key).or_default();
        summary.datagrams += 1;

        let segments = Segment::parse_all(&datagram.payload, CONV);
        if segments.is_empty() {
            summary.unsupported += 1;
            continue;
        }
        for segment in &segments {
            summary.segments += 1;
            let Ok((envelope, _)) = Envelope::parse(&segment.payload) else {
                continue;
            };
            match envelope.kind {
                KIND_KEEPALIVE => summary.keepalives += 1,
                KIND_ENCRYPTED => summary.encrypted += 1,
                _ => {}
            }
        }
    }

    for (flow, summary) in flows {
        println!(
            "  {flow}\n    datagrams={} segments={} keepalives={} encrypted={} non-lyra={}",
            summary.datagrams,
            summary.segments,
            summary.keepalives,
            summary.encrypted,
            summary.unsupported
        );
    }
    Ok(())
}

/// Prints the configuration, or writes a default one.
fn show_config(args: &[String]) -> Result<(), String> {
    let path = flag_value(args, "--config")
        .map_or_else(config::Config::default_path, std::path::PathBuf::from);
    if args.iter().any(|arg| arg == "--init") {
        if path.exists() {
            return Err(format!("{} already exists", path.display()));
        }
        let config = config::Config::default();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        std::fs::write(&path, config.to_toml()).map_err(|error| error.to_string())?;
        println!("wrote {}", path.display());
        return Ok(());
    }
    let config = config::Config::load(&path).map_err(|error| error.to_string())?;
    println!("path        {}", path.display());
    let device = config
        .device_id()
        .map_or_else(|_| "invalid".to_owned(), |did| did.to_text());
    println!("device id   {device}");
    println!("receive dir {}", config.receive_directory().display());
    println!("interval    {} ms", config.discovery.interval_ms);
    Ok(())
}

/// Writes the `LaunchAgent` and loads it (macOS).
#[cfg(unix)]
fn install(args: &[String]) -> Result<(), String> {
    let binary = std::env::current_exe().map_err(|error| error.to_string())?;
    let config_path = flag_value(args, "--config")
        .map_or_else(config::Config::default_path, std::path::PathBuf::from);
    let agent = service::agent_path();
    if let Some(parent) = agent.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    if let Some(parent) = service::log_path().parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let text = service::plist(&binary, &config_path);
    std::fs::write(&agent, text).map_err(|error| error.to_string())?;
    println!("wrote {}", agent.display());

    let domain = format!("gui/{}", user_id());
    // Remove an older copy first so `bootstrap` is deterministic. A missing
    // job is expected on the first install, so its stderr is ignored.
    let _ = std::process::Command::new("/bin/launchctl")
        .args(["bootout", &domain, &agent.display().to_string()])
        .output();
    let bootstrap = std::process::Command::new("/bin/launchctl")
        .args(["bootstrap", &domain, &agent.display().to_string()])
        .status();
    if matches!(&bootstrap, Ok(exit) if exit.success()) {
        println!("launchctl bootstrap: ok");
    } else {
        // Older macOS versions only know `load`.
        let fallback = std::process::Command::new("/bin/launchctl")
            .args(["load", "-w", &agent.display().to_string()])
            .status();
        if !fallback.is_ok_and(|exit| exit.success()) {
            return Err("launchctl could not load the agent".to_owned());
        }
        println!("launchctl load: ok");
    }
    // `bootstrap` starts the job; `kickstart` also restarts one that was
    // already loaded but stopped.
    let _ = std::process::Command::new("/bin/launchctl")
        .args(["kickstart", "-k", &format!("{domain}/{}", service::LABEL)])
        .status();
    println!("log         {}", service::log_path().display());
    Ok(())
}

/// Registers a Run-key autostart entry (Windows).
///
/// Windows has no per-user launchd equivalent in the box, so the daemon is
/// launched at logon from `HKCU\...\Run`. The Run key starts the daemon once
/// per logon and does not restart it after a crash; for supervision use the
/// Tauri tray app or run `mcl serve` under a task.
#[cfg(windows)]
fn install(args: &[String]) -> Result<(), String> {
    let binary = std::env::current_exe().map_err(|error| error.to_string())?;
    let inbox = flag_value(args, "--dir").map_or_else(
        || config::home_dir().join("Downloads").join("MiConnect"),
        std::path::PathBuf::from,
    );
    std::fs::create_dir_all(&inbox).map_err(|error| error.to_string())?;
    if let Some(parent) = service::log_path().parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let value = service::autostart_command(&binary, &inbox);
    let output = std::process::Command::new("reg")
        .args([
            "add",
            service::RUN_KEY,
            "/v",
            service::AUTOSTART_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            &value,
            "/f",
        ])
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "reg add failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    println!(
        "registered {}\\{}",
        service::RUN_KEY,
        service::AUTOSTART_VALUE
    );
    println!("command     {value}");
    println!("log         {}", service::log_path().display());
    Ok(())
}

/// Unloads and removes the `LaunchAgent` (macOS).
#[cfg(unix)]
fn uninstall() -> Result<(), String> {
    let agent = service::agent_path();
    let _ = std::process::Command::new("/bin/launchctl")
        .args([
            "bootout",
            &format!("gui/{}", user_id()),
            &agent.display().to_string(),
        ])
        .status();
    let _ = std::process::Command::new("/bin/launchctl")
        .args(["unload", "-w", &agent.display().to_string()])
        .status();
    match std::fs::remove_file(&agent) {
        Ok(()) => println!("removed {}", agent.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            println!("no agent at {}", agent.display());
        }
        Err(error) => return Err(error.to_string()),
    }
    Ok(())
}

/// Removes the Run-key autostart entry (Windows).
#[cfg(windows)]
fn uninstall() -> Result<(), String> {
    let output = std::process::Command::new("reg")
        .args([
            "delete",
            service::RUN_KEY,
            "/v",
            service::AUTOSTART_VALUE,
            "/f",
        ])
        .output()
        .map_err(|error| error.to_string())?;
    if output.status.success() {
        println!("removed {}\\{}", service::RUN_KEY, service::AUTOSTART_VALUE);
    } else {
        println!("no autostart entry under {}", service::RUN_KEY);
    }
    Ok(())
}

/// Reports whether the autostart entry is registered and whether the log
/// exists (Windows).
#[cfg(windows)]
fn show_status() {
    println!(
        "autostart   {}\\ {}",
        service::RUN_KEY,
        service::AUTOSTART_VALUE
    );
    let query = std::process::Command::new("reg")
        .args(["query", service::RUN_KEY, "/v", service::AUTOSTART_VALUE])
        .output();
    let registered = query.as_ref().is_ok_and(|out| out.status.success());
    println!("registered  {registered}");
    if let Ok(out) = &query {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().find(|line| line.contains("REG_SZ")) {
            let value = line.split("REG_SZ").nth(1).unwrap_or("").trim();
            println!("command     {value}");
        }
    }
    let log = service::log_path();
    println!(
        "log         {}{}",
        log.display(),
        if log.exists() { "" } else { " (absent)" }
    );
}

/// The current user's uid, for launchctl's `gui/<uid>` domain.
#[cfg(unix)]
fn user_id() -> u32 {
    // `id -u` avoids pulling in a libc dependency for one number.
    std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(501)
}

/// Reports whether the agent is loaded and whether the log exists (macOS).
#[cfg(unix)]
fn show_status() {
    let agent = service::agent_path();
    println!(
        "agent       {}{}",
        agent.display(),
        if agent.exists() { "" } else { " (absent)" }
    );
    // `launchctl list <label>` only searches the legacy domain; `print` on the
    // gui domain is the reliable check for a user agent.
    let label = format!("gui/{}/{}", user_id(), service::LABEL);
    let printed = std::process::Command::new("/bin/launchctl")
        .args(["print", &label])
        .output();
    let loaded = printed.as_ref().is_ok_and(|out| out.status.success());
    println!("loaded      {loaded}");
    if let Ok(out) = &printed {
        let text = String::from_utf8_lossy(&out.stdout);
        let state = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("state = "))
            .unwrap_or("-");
        let pid = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("pid = "))
            .unwrap_or("-");
        if loaded {
            println!("state       {state} (pid {pid})");
        }
    }
    let log = service::log_path();
    println!(
        "log         {}{}",
        log.display(),
        match std::fs::metadata(&log) {
            Ok(meta) => format!(" ({} bytes)", meta.len()),
            Err(_) => " (absent)".to_owned(),
        }
    );
}

/// Runs the native background service.
fn serve(args: &[String]) -> Result<(), String> {
    let config = load_config(args).map_err(|error| error.to_string())?;
    let mut native_args = args.to_vec();
    if !config.hyperconnect.auto_accept {
        native_args.push("--no-auto-accept".to_owned());
    }
    native_serve_command(&native_args).map_err(|error| error.to_string())
}

/// Sends a link keepalive to a discovered peer and prints whatever comes back.
///
/// This is the shortest possible test of the transport: one datagram out, any
/// reply printed. It uses the same `Endpoint` the daemon does, so a reply proves
/// the framing is right rather than only that the peer is reachable.
#[allow(clippy::too_many_lines)]
fn probe_link(args: &[String]) -> Result<(), String> {
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    let seconds: u64 = flag_value(args, "--seconds")
        .and_then(|text| text.parse().ok())
        .unwrap_or(10);
    let config = load_config(args).map_err(|error| error.to_string())?;

    let mut browser = mc_discovery::browser::Browser::new()
        .map_err(|error| format!("cannot start discovery: {error}"))?
        .with_interval(config.interval());
    let deadline = Instant::now() + Duration::from_secs(seconds.min(30));
    // Discovery depends on the phone answering mDNS, which it only does with the
    // screen on; --to skips that and uses an address directly.
    let pinned = flag_value(args, "--to");
    println!("looking for a peer with an address and a link port…");
    let mut target = pinned.and_then(|text| {
        let (did, address) = text.split_once('=')?;
        Some((
            mc_proto::did::DidShort::parse(did).ok()?,
            address.parse().ok()?,
        ))
    });
    while Instant::now() < deadline && target.is_none() {
        browser.query_if_due().map_err(|error| error.to_string())?;
        browser.poll().map_err(|error| error.to_string())?;
        target = browser.peers().iter().find_map(|peer| {
            let address = peer.addresses.first()?;
            let port = peer.link_port()?;
            Some((peer.did, std::net::SocketAddr::from((*address, port))))
        });
    }
    let (did, address) = target.ok_or("no peer with an address and a link port")?;
    println!("peer {did} at {address}");

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|error| error.to_string())?;

    let started = Instant::now();
    let now = link_tick(started);

    let mut endpoint = mc_transport::endpoint::Endpoint::new();
    // A link opens with the plaintext greeting, not a keepalive.
    // Field-for-field with the captured greeting: the phone answers ours with or
    // without these, but a real peer sends them, and the capability fields may be
    // what decides whether it offers its services.
    // Advertise the port we listen on, so the phone can open a channel *to us*.
    // The captured phone connects back to a port the Mac told it about, and the
    // only field we have seen carrying a port is this one.
    let listen_port: u16 = flag_value(args, "--listen-port")
        .and_then(|text| text.parse().ok())
        .unwrap_or(0);
    let advert = mc_proto::discovery::Advert::synthetic(
        mc_proto::did::DidShort::parse("0F1E2D3C").expect("literal"),
        [0xA1, 0xB2],
        "mcl",
        listen_port,
    );
    let mut key_block = mc_proto::pb::Encoder::new();
    key_block.bytes(1, &[0u8; 8]).bytes(2, &[0u8; 32]);
    let greeting = mc_proto::hello::Hello {
        message_id: now_millis(),
        role: 1,
        body_field: 3,
        sent_at_ms: now_millis(),
        device: mc_proto::hello::DeviceInfo {
            device_id: config.device_id().map_or_default(|did| did.to_text()),
            marker: 1,
            account_hash: "A1B2".to_owned(),
            device_type: u64::from(mc_proto::platform::lyra_device_type()),
            name: "mcl".to_owned(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            sdk_version: "0".to_owned(),
            hardware: mc_proto::hello::platform_hardware().to_owned(),
            extras: vec![
                (9, mc_proto::pb::Field::Varint(262_274)),
                (
                    10,
                    mc_proto::pb::Field::Bytes(vec![0x0d, 0x01, 0x10, 0x00, 0x00]),
                ),
                (12, mc_proto::pb::Field::Bytes(vec![0x08, 0x01])),
                (13, mc_proto::pb::Field::Varint(256)),
            ],
        },
        // The captured greeting carries a 44-byte key block here, not the mDNS
        // advert: inner field 1 is eight bytes and field 2 is thirty-two.
        // Field 8 must keep the 44-byte key block: replacing it with the mDNS advert
        // makes the phone accept the greeting and say nothing back.
        advert: key_block.into_vec(),
        extras: vec![
            (3, mc_proto::pb::Field::Varint(256)),
            (5, mc_proto::pb::Field::Varint(128)),
            (
                6,
                mc_proto::pb::Field::Bytes(vec![0x08, 0x80, 0x02, 0x2a, 0x00]),
            ),
            (
                6,
                mc_proto::pb::Field::Bytes(vec![0x08, 0x80, 0x40, 0x2a, 0x00]),
            ),
            (7, mc_proto::pb::Field::Bytes(Vec::new())),
        ],
    };
    let _ = advert;
    let greeting_bytes = greeting.to_bytes();
    let greeting_datagram = endpoint
        .send(&greeting_bytes, now)
        .map_err(|error| error.to_string())?;
    println!("-> greeting {} bytes", greeting_datagram.len());
    socket
        .send_to(&greeting_datagram, address)
        .map_err(|error| error.to_string())?;

    // Announce a service of our own. The phone is free to ignore it, but if it
    // answers, the channel protocol is observable on hardware we control.
    let announce = args.iter().any(|arg| arg == "--announce");
    if announce {
        let message = build_announcement("com.xiaomi.hyperConnect:miLyraShareTransfer");
        match endpoint.send(&message, now) {
            Ok(datagram) => {
                println!("-> announcement {} bytes", datagram.len());
                let _ = socket.send_to(&datagram, address);
            }
            Err(error) => println!("   cannot announce: {error}"),
        }
    }

    let counter = endpoint.take_counter();
    let body = mc_transport::endpoint::Endpoint::build_ping(counter);
    let envelope = mc_transport::endpoint::Endpoint::keepalive_envelope(&body);
    let now = link_tick(started);
    let datagram = endpoint
        .send(&envelope, now)
        .map_err(|error| error.to_string())?;
    println!(
        "-> {} bytes: {}",
        datagram.len(),
        hex_head(&datagram, datagram.len())
    );
    socket
        .send_to(&datagram, address)
        .map_err(|error| error.to_string())?;

    let mut buffer = [0_u8; 2048];
    let mut bytes_in = 0_u64;
    let mut datagrams_in = 0_u64;
    let mut next_ping = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let now = link_tick(started);
        // Keep talking: a peer that recognises us may start its own keepalive.
        if Instant::now() >= next_ping {
            let counter = endpoint.take_counter();
            let body = mc_transport::endpoint::Endpoint::build_ping(counter);
            let envelope = mc_transport::endpoint::Endpoint::keepalive_envelope(&body);
            match endpoint.send(&envelope, now) {
                Ok(datagram) => {
                    println!("-> ping counter={counter} ({} bytes)", datagram.len());
                    let _ = socket.send_to(&datagram, address);
                }
                Err(error) => println!("   cannot send: {error}"),
            }
            next_ping = Instant::now() + Duration::from_secs(5);
        }
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) if from == address => {
                let now = link_tick(started);
                datagrams_in += 1;
                bytes_in += length as u64;
                println!(
                    "<- {} bytes from {from}: {}",
                    length,
                    hex_head(&buffer[..length], 32)
                );
                // Parse first so the counters are visible even when the session
                // will not accept the segment.
                for segment in
                    mc_proto::kcp::Segment::parse_all(&buffer[..length], mc_proto::kcp::CONV)
                {
                    println!(
                        "   cmd={:?} frg={} wnd=0x{:04x} ts={} sn={} una={} len={}",
                        segment.command,
                        segment.fragment,
                        segment.window,
                        segment.timestamp,
                        segment.sequence,
                        segment.unacknowledged,
                        segment.payload.len()
                    );
                }
                let received = endpoint.receive(&buffer[..length], now);
                // Acknowledge immediately; without this the peer retransmits.
                if let Ok(reply) = endpoint.flush(now)
                    && !reply.is_empty()
                {
                    let _ = socket.send_to(&reply, address);
                }
                match received {
                    Ok(messages) => {
                        for message in messages {
                            match mc_proto::hello::Hello::parse(&message.bytes) {
                                Ok(hello) if !hello.device.device_id.is_empty() => println!(
                                    "   greeting id={} device={} name={:?} type={} hw={:?} app={:?}",
                                    hello.message_id,
                                    hello.device.device_id,
                                    hello.device.name,
                                    hello.device.device_type,
                                    hello.device.hardware,
                                    hello.device.app_version
                                ),
                                Ok(hello) => {
                                    println!(
                                        "   message kind={:?} len={} id={}",
                                        message.kind,
                                        message.bytes.len(),
                                        hello.message_id
                                    );
                                    if message.bytes.len() > 60 {
                                        println!("      raw: {}", hex_head(&message.bytes, 260));
                                    }
                                    // Answer the peer's keepalive so the session stays up.
                                    if let Some(counter) = message
                                        .keepalive_body()
                                        .as_deref()
                                        .and_then(mc_transport::endpoint::keepalive_request_counter)
                                    {
                                        let own = endpoint.take_counter();
                                        let body = mc_transport::endpoint::Endpoint::build_pong_v5(
                                            own, counter,
                                        );
                                        let envelope =
                                            mc_transport::endpoint::Endpoint::keepalive_envelope(
                                                &body,
                                            );
                                        if let Ok(reply) = endpoint.send(&envelope, now) {
                                            let _ = socket.send_to(&reply, address);
                                            println!("   -> pong echo={counter}");
                                        }
                                    }
                                }
                                Err(_) => {
                                    let variant = message
                                        .keepalive_body()
                                        .as_deref()
                                        .and_then(mc_transport::endpoint::keepalive_variant);
                                    println!(
                                        "   message kind={:?} len={} variant={:?}",
                                        message.kind,
                                        message.bytes.len(),
                                        variant
                                    );
                                    if message.bytes.len() > 60 {
                                        println!("      raw: {}", hex_head(&message.bytes, 260));
                                    }
                                    // Answer the peer's keepalive so the session stays up.
                                    if let Some(counter) = message
                                        .keepalive_body()
                                        .as_deref()
                                        .and_then(mc_transport::endpoint::keepalive_request_counter)
                                    {
                                        let own = endpoint.take_counter();
                                        let body = mc_transport::endpoint::Endpoint::build_pong_v5(
                                            own, counter,
                                        );
                                        let envelope =
                                            mc_transport::endpoint::Endpoint::keepalive_envelope(
                                                &body,
                                            );
                                        if let Ok(reply) = endpoint.send(&envelope, now) {
                                            let _ = socket.send_to(&reply, address);
                                            println!("   -> pong echo={counter}");
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(error) => println!("   cannot parse: {error}"),
                }
            }
            Ok(_) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    println!("{datagrams_in} datagram(s), {bytes_in} byte(s) in reply");
    if datagrams_in == 0 {
        println!("no reply — an existing session is likely bound to the vendor app's port");
    }
    Ok(())
}

/// Renders up to `limit` bytes as hex.
fn hex_head(bytes: &[u8], limit: usize) -> String {
    use std::fmt::Write as _;
    bytes[..bytes.len().min(limit)]
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Builds a kind-17 service announcement, field for field as the capture shows.
fn build_announcement(service: &str) -> Vec<u8> {
    use mc_proto::pb::Encoder;

    // The key block that travels with a service: eight bytes and thirty-two.
    let mut key = Encoder::new();
    key.bytes(1, &[0xA1; 8]).bytes(2, &[0xB2; 32]);

    let mut block = Encoder::new();
    block
        .varint(1, 10_000)
        .varint(2, 16)
        .varint(3, 25)
        .text(4, service)
        .bytes(5, key.as_slice())
        .bytes(6, &[0u8; 16]);
    let block = block.into_vec();

    let mut group = Encoder::new();
    group.varint(1, 5).bytes(6, &block);
    let group = group.into_vec();

    let mut inner = Encoder::new();
    inner.varint(1, 4).varint(3, now_millis()).bytes(5, &group);
    let inner = inner.into_vec();

    let mut wrapper = Encoder::new();
    wrapper.bytes(1, &inner);
    let wrapper = wrapper.into_vec();

    let mut outer = Encoder::new();
    outer.bytes(2, &wrapper);
    let body = outer.into_vec();

    let mut message = vec![mc_proto::announce::KIND, mc_proto::announce::VERSION];
    let total = 4 + body.len();
    message.extend_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    message.extend_from_slice(&body);
    message
}

/// The pairing channel handshake, captured when a link is established.
///
/// It is plaintext and identical on every capture, which is what makes it worth
/// trying: if the phone answers it, the pairing exchange is between the phone and
/// us rather than something only the vendor app can start.
const AUTH_HANDSHAKE: &str = "0101ffff0000002e0000010000000000002400030000000004000000c400030001000000040000000100030002000000040000ff00";

/// Knocks on the phone's pairing channel and prints whatever answers.
fn auth_probe(args: &[String]) -> Result<(), String> {
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    let seconds: u64 = flag_value(args, "--seconds")
        .and_then(|text| text.parse().ok())
        .unwrap_or(10);
    let config = load_config(args).map_err(|error| error.to_string())?;

    let mut browser = mc_discovery::browser::Browser::new()
        .map_err(|error| format!("cannot start discovery: {error}"))?
        .with_interval(config.interval());
    let deadline = Instant::now() + Duration::from_secs(seconds.min(30));
    let mut address = None;
    while Instant::now() < deadline && address.is_none() {
        browser.query_if_due().map_err(|error| error.to_string())?;
        browser.poll().map_err(|error| error.to_string())?;
        address = browser.peers().iter().find_map(|peer| {
            let ip = peer.addresses.first()?;
            // The pairing channel sits next to the link; both are fixed ports the
            // phone listens on.
            Some(std::net::SocketAddr::from((*ip, AUTH_PORT)))
        });
    }
    let address = address.ok_or("no peer discovered")?;
    println!("pairing channel at {address}");

    // Announce ourselves on the link first: the pairing channel may only answer a
    // device it has just seen.
    if let Some(link_port) = browser
        .peers()
        .iter()
        .find_map(mc_discovery::peer::PeerRecord::link_port)
    {
        let link: std::net::SocketAddr = std::net::SocketAddr::from((address.ip(), link_port));
        let link_socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
        let mut link_endpoint = mc_transport::endpoint::Endpoint::new();
        let greeting = mc_proto::hello::Hello::default().to_bytes();
        if let Ok(datagram) = link_endpoint.send(&greeting, 1) {
            let _ = link_socket.send_to(&datagram, link);
            println!("-> greeting to {link}");
        }
        // Give the phone a moment to register the greeting.
        std::thread::sleep(Duration::from_millis(400));
    }

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|error| error.to_string())?;

    let frame: Vec<u8> = (0..AUTH_HANDSHAKE.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&AUTH_HANDSHAKE[i..i + 2], 16).unwrap_or(0))
        .collect();
    let mut endpoint = mc_transport::endpoint::Endpoint::new();
    let datagram = endpoint
        .send(&frame, 1)
        .map_err(|error| error.to_string())?;
    println!("-> handshake {} bytes", datagram.len());
    socket
        .send_to(&datagram, address)
        .map_err(|error| error.to_string())?;

    let mut buffer = [0_u8; 4096];
    let mut seen = 0_u32;
    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) => {
                seen += 1;
                println!(
                    "<- {} bytes from {from}: {}",
                    length,
                    hex_head(&buffer[..length], 80)
                );
                if let Ok(reply) = endpoint.flush(1)
                    && !reply.is_empty()
                {
                    let _ = socket.send_to(&reply, address);
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    println!("{seen} datagram(s) in reply");
    if seen == 0 {
        println!("no answer — the pairing channel may only serve known peers");
    }
    Ok(())
}

/// The port the pairing channel answers on, seen on every capture.
const AUTH_PORT: u16 = 35236;

/// Answers a service offer with an announcement carrying this client's key.
///
/// The phone offers `miLyraShareTransfer` to a client it does not know when it is
/// open to one. The vendor app answers with a 154-byte announcement that carries its
/// public key; this sends the same shape with ours and logs whatever follows.
#[allow(clippy::too_many_lines)]
fn answer(args: &[String]) -> Result<(), String> {
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    let seconds: u64 = flag_value(args, "--seconds")
        .and_then(|text| text.parse().ok())
        .unwrap_or(30);
    let config = load_config(args).map_err(|error| error.to_string())?;
    let key = mc_identity::device_key::DeviceKey::load_or_create(
        &mc_identity::device_key::DeviceKey::default_path(),
    )
    .map_err(|error| error.to_string())?;
    let point = key.public_point();
    println!(
        "device key {}… ({} bytes)",
        hex_head(&point, 4),
        point.len()
    );

    let pinned = flag_value(args, "--to").ok_or("--to <did>=<ip:port> is required")?;
    let (did_text, address) = pinned.split_once('=').ok_or("--to must be did=ip:port")?;
    let did = mc_proto::did::DidShort::parse(did_text).map_err(|error| error.to_string())?;
    let address: std::net::SocketAddr = address
        .parse()
        .map_err(|error: std::net::AddrParseError| error.to_string())?;
    println!("peer {did} at {address}");

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|error| error.to_string())?;

    let started = Instant::now();
    let now = link_tick(started);
    let mut endpoint = mc_transport::endpoint::Endpoint::new();
    let greeting = mc_proto::hello::Hello {
        message_id: now_millis(),
        role: 1,
        body_field: 3,
        sent_at_ms: now_millis(),
        device: mc_proto::hello::DeviceInfo {
            device_id: config.device_id().map_or_default(|id| id.to_text()),
            marker: 1,
            account_hash: "A1B2".to_owned(),
            device_type: u64::from(mc_proto::platform::lyra_device_type()),
            name: "mcl".to_owned(),
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
            sdk_version: "0".to_owned(),
            hardware: mc_proto::hello::platform_hardware().to_owned(),
            extras: Vec::new(),
        },
        advert: Vec::new(),
        extras: Vec::new(),
    };
    let greeting = endpoint
        .send(&greeting.to_bytes(), now)
        .map_err(|error| error.to_string())?;
    socket
        .send_to(&greeting, address)
        .map_err(|error| error.to_string())?;
    println!("-> greeting");

    let deadline = Instant::now() + Duration::from_secs(seconds.min(120));
    let mut buffer = [0_u8; 4096];
    let mut announced = false;
    let mut answered = false;
    let mut kinds: std::collections::BTreeMap<u8, u32> = std::collections::BTreeMap::new();
    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) if from == address => {
                let now = link_tick(started);
                let Ok(messages) = endpoint.receive(&buffer[..length], now) else {
                    continue;
                };
                if let Ok(reply) = endpoint.flush(now)
                    && !reply.is_empty()
                {
                    let _ = socket.send_to(&reply, from);
                }
                // Announce unprompted once the peer has spoken: waiting for an offer
                // means waiting for the phone to decide, which it does only sometimes.
                if !messages.is_empty() && !announced {
                    announced = true;
                    for (label, reply) in [
                        ("ack", mc_proto::announce::build_offer_ack(now_millis())),
                        (
                            "status",
                            mc_proto::announce::build_status_reply(now_millis(), false),
                        ),
                        (
                            "key",
                            mc_proto::announce::build_key_reply(
                                &key.public_digest(),
                                &point,
                                now_millis(),
                            ),
                        ),
                    ] {
                        if let Ok(datagram) = endpoint.send(&reply, now) {
                            let _ = socket.send_to(&datagram, from);
                            println!("-> {label} unprompted ({} bytes)", reply.len());
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                for message in messages {
                    let kind = message.kind.unwrap_or(0);
                    *kinds.entry(kind).or_insert(0) += 1;
                    if kind != mc_proto::announce::KIND {
                        continue;
                    }
                    let advert = mc_proto::announce::Announcement::parse(&message.bytes);
                    let Ok(advert) = advert else { continue };
                    let offers = advert.names();
                    if offers.is_empty() {
                        continue;
                    }
                    println!("<- peer offers {offers:?}");
                    if answered {
                        continue;
                    }
                    let reply = mc_proto::announce::build_key_reply(
                        &key.public_digest(),
                        &point,
                        now_millis(),
                    );
                    match endpoint.send(&reply, now) {
                        Ok(datagram) => {
                            let _ = socket.send_to(&datagram, from);
                            println!("-> our key announcement ({} bytes)", datagram.len());
                            answered = true;
                        }
                        Err(error) => println!("   cannot answer: {error}"),
                    }
                }
            }
            Ok(_) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    println!("kinds seen: {kinds:?}");
    if !answered {
        println!("no service offer arrived — the peer must be open to new clients");
    }
    let _ = mc_identity::device_key::DeviceKey::default_path();
    Ok(())
}

/// Starts the discovery and physical-link receiver for a bounded test.
fn receive_probe_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let template = flag_value(args, "--clone");
    if template.is_none() && args.iter().any(|arg| arg == "--clone") {
        return Err("--clone needs a computer AppData file".into());
    }
    let did = flag_value(args, "--did").ok_or("--did <local device id> is required")?;
    let peer = flag_value(args, "--peer");
    if peer.is_none() && args.iter().any(|arg| arg == "--peer") {
        return Err("--peer needs a phone IPv4 address".into());
    }
    let peer = peer.map(|value| value.parse()).transpose()?;
    let mode = if args.iter().any(|arg| arg == "--receive") {
        receive_probe::OfferMode::ReceiveFiles
    } else if args.iter().any(|arg| arg == "--confirm-link") {
        receive_probe::OfferMode::ConfirmLink
    } else if args.iter().any(|arg| arg == "--reply-offer") {
        receive_probe::OfferMode::ExchangeKeys
    } else {
        receive_probe::OfferMode::Observe
    };
    if matches!(
        mode,
        receive_probe::OfferMode::ExchangeKeys | receive_probe::OfferMode::ConfirmLink
    ) && peer.is_none()
    {
        return Err(
            "--reply-offer and --confirm-link require an explicit --peer IPv4 address".into(),
        );
    }
    let name = flag_value(args, "--name").unwrap_or_else(|| "mcl".to_owned());
    let port = flag_value(args, "--port").map_or(Ok(0), |value| value.parse::<u16>())?;
    let duration = Duration::from_secs(flag_seconds(args)?);
    let inbox_dir = flag_value(args, "--dir").map_or_else(
        || config::Config::default().receive_directory(),
        std::path::PathBuf::from,
    );
    let auto_accept = !args.iter().any(|arg| arg == "--no-auto-accept");
    let clipboard = !args.iter().any(|arg| arg == "--no-clipboard")
        && mode == receive_probe::OfferMode::ReceiveFiles;
    receive_probe::run_with_options(&receive_probe::ReceiveOptions {
        template: template.as_deref().map(std::path::Path::new),
        identity: DidShort::parse(&did)?,
        name: &name,
        phone: peer.map(std::net::IpAddr::V4),
        port,
        duration: Some(duration),
        offer_mode: mode,
        inbox_dir,
        auto_accept,
        clipboard,
        external_clipboard: false,
        notification_sync: false,
        identity_bundle: None,
    })
}

/// Loads the locally enrolled Xiaomi-signed certificate bundle unless `--no-account` is set.
fn load_identity_bundle(args: &[String]) -> Option<mc_identity::cloud_cert::IdentityCertBundle> {
    if args.iter().any(|arg| arg == "--no-account") {
        return None;
    }
    let path = mc_identity::cloud_cert::IdentityCertBundle::default_path();
    mc_identity::cloud_cert::IdentityCertBundle::load(&path).ok()
}

/// Runs the standalone native Lyra file receiver and clipboard bridge without any vendor SDK.
fn native_serve_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config(args)?;
    let identity_bundle = load_identity_bundle(args);
    let did = match flag_value(args, "--did") {
        Some(raw) => DidShort::parse(&raw)?,
        None => match identity_bundle
            .as_ref()
            .and_then(|bundle| bundle.parsed_did_short().ok())
        {
            Some(enrolled) => enrolled,
            None => config.device_id()?,
        },
    };
    let name =
        flag_value(args, "--name").unwrap_or_else(mc_daemon::platform::cli_default_device_name);
    let peer = flag_value(args, "--peer")
        .map(|value| value.parse::<std::net::Ipv4Addr>())
        .transpose()?
        .map(std::net::IpAddr::V4);
    let port = flag_value(args, "--port").map_or(Ok(0), |value| value.parse::<u16>())?;
    let duration = flag_value(args, "--seconds")
        .map(|raw| raw.parse::<u64>())
        .transpose()?
        .map(Duration::from_secs);
    let inbox_dir = flag_value(args, "--dir")
        .map_or_else(|| config.receive_directory(), std::path::PathBuf::from);
    let auto_accept = !args.iter().any(|arg| arg == "--no-auto-accept");
    let clipboard = !args.iter().any(|arg| arg == "--no-clipboard");
    let notification_sync = args.iter().any(|arg| arg == "--notify");
    if notification_sync && identity_bundle.is_none() {
        return Err("通知同步需要先登录小米账号并签发证书".into());
    }
    let connect_peer = flag_value(args, "--connect")
        .map(|raw| raw.parse::<std::net::SocketAddr>())
        .transpose()?;
    let options = receive_probe::ReceiveOptions {
        template: None,
        identity: did,
        name: &name,
        phone: peer,
        port,
        duration,
        offer_mode: receive_probe::OfferMode::ReceiveFiles,
        inbox_dir,
        auto_accept,
        clipboard,
        external_clipboard: false,
        notification_sync,
        identity_bundle,
    };
    if let Some(target) = connect_peer {
        let stop = mc_daemon::install_signal_flag().map_err(std::io::Error::other)?;
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = tx.send(receive_probe::ServiceCommand::ConnectMesh(target));
        receive_probe::run_with_stop_and_commands(&options, &stop, Some(&rx), None)?;
        Ok(())
    } else {
        receive_probe::run_with_options(&options)
    }
}

/// Resolves `--to <did|name|ip:port>` either directly or via `_lyra-mdns._udp` discovery.
fn resolve_native_peer(
    identity: DidShort,
    target: Option<&str>,
    discovery_timeout: Duration,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    if let Some(raw) = target
        && let Ok(addr) = raw.parse::<std::net::SocketAddr>()
    {
        return Ok(addr);
    }
    let (label, addr) = native_send::discover_peer(identity, target, discovery_timeout)?;
    println!("Discovered Lyra peer {label} at {addr}");
    Ok(addr)
}

/// Sends one or more local files over the independent native Lyra / miexpress stack.
fn native_send_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config(args)?;
    let identity_bundle = load_identity_bundle(args);
    let identity = match flag_value(args, "--did") {
        Some(raw) => DidShort::parse(&raw)?,
        None => match identity_bundle
            .as_ref()
            .and_then(|bundle| bundle.parsed_did_short().ok())
        {
            Some(enrolled) => enrolled,
            None => config.device_id()?,
        },
    };
    let name =
        flag_value(args, "--name").unwrap_or_else(mc_daemon::platform::cli_default_device_name);
    let target = flag_value(args, "--to");
    let timeout = Duration::from_secs(
        flag_value(args, "--timeout")
            .map(|raw| raw.parse::<u64>())
            .transpose()?
            .unwrap_or(120),
    );

    let mut files = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--to" | "--did" | "--name" | "--timeout" | "--config" => {
                i += 2;
            }
            "--no-account" => {
                i += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option `{other}`").into());
            }
            path => {
                files.push(std::path::PathBuf::from(path));
                i += 1;
            }
        }
    }
    if files.is_empty() {
        return Err(
            "usage: mcl native-send [--to <did|name|ip:port>] [--timeout N] <file>...".into(),
        );
    }
    let peer = resolve_native_peer(identity, target.as_deref(), Duration::from_secs(5))?;
    let report = native_send::send_files(&native_send::SendOptions {
        identity,
        name,
        peer,
        files,
        timeout,
        identity_bundle,
    })?;
    println!(
        "Sent {} file(s) ({} bytes, task {})",
        report.files_sent, report.total_bytes, report.task_id
    );
    Ok(())
}

/// Runs native bidirectional clipboard synchronization with a discovered or pinned peer.
fn native_clipboard_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config(args)?;
    let identity_bundle = load_identity_bundle(args);
    let identity = match flag_value(args, "--did") {
        Some(raw) => DidShort::parse(&raw)?,
        None => match identity_bundle
            .as_ref()
            .and_then(|bundle| bundle.parsed_did_short().ok())
        {
            Some(enrolled) => enrolled,
            None => config.device_id()?,
        },
    };
    let name =
        flag_value(args, "--name").unwrap_or_else(mc_daemon::platform::cli_default_device_name);
    let target = flag_value(args, "--to");
    let duration = flag_value(args, "--seconds")
        .map(|raw| raw.parse::<u64>())
        .transpose()?
        .map(Duration::from_secs);
    let peer = resolve_native_peer(identity, target.as_deref(), Duration::from_secs(5))?;
    let stop = mc_daemon::install_signal_flag().map_err(std::io::Error::other)?;
    native_send::sync_clipboard(
        &native_send::ClipboardSyncOptions {
            identity,
            name,
            peer,
            duration,
            timeout: Duration::from_secs(15),
            identity_bundle,
        },
        &stop,
    )
}

/// Runs native `PhoneMirror` (`LiveScreen`) probing and prints stream/config events.
fn native_mirror_command(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let config = load_config(args)?;
    let identity_bundle = load_identity_bundle(args);
    let identity = match flag_value(args, "--did") {
        Some(raw) => DidShort::parse(&raw)?,
        None => match identity_bundle
            .as_ref()
            .and_then(|bundle| bundle.parsed_did_short().ok())
        {
            Some(enrolled) => enrolled,
            None => config.device_id()?,
        },
    };
    let name =
        flag_value(args, "--name").unwrap_or_else(mc_daemon::platform::cli_default_device_name);
    let target = flag_value(args, "--to");
    let duration = flag_value(args, "--seconds")
        .map(|raw| raw.parse::<u64>())
        .transpose()?
        .map(Duration::from_secs);
    let camera = args.first().is_some_and(|s| s == "camera-probe");
    if camera && target.is_none() {
        return Err("camera-probe requires --to".into());
    }
    let peer = resolve_native_peer(identity, target.as_deref(), Duration::from_secs(5))?;
    if camera {
        let bundle = identity_bundle.as_ref().ok_or("需要同账号登录")?;
        let result = mc_daemon::native_camera::probe(
            identity,
            &name,
            peer,
            bundle,
            flag_value(args, "--hardware").as_deref(),
            flag_value(args, "--lens")
                .as_deref()
                .map(mc_daemon::native_camera::Lens::Facing),
        )?;
        println!("camera capabilities: {result}");
        return Ok(());
    }
    let stop = mc_daemon::install_signal_flag().map_err(std::io::Error::other)?;
    println!("Connecting native mirror to {peer} (Ctrl-C to stop)...");
    native_mirror::run_mirror_blocking(
        &native_mirror::MirrorOptions {
            identity,
            name,
            peer,
            identity_bundle,
            width: 1080,
            height: 2400,
            duration,
            trust_rsa_pub_pkcs1: None,
            touch_id_available: false,
            inbox_dir: None,
            on_file_received: None,
            sync_clipboard: false,
        },
        &stop,
        None,
        |au| {
            if au.is_keyframe {
                println!(
                    "<= mirror IDR keyframe ({:?}, {} bytes)",
                    au.codec,
                    au.annex_b.len()
                );
            }
        },
        |state| {
            println!("* mirror state: {state:?}");
        },
    )
}

/// Reports the selector and immediate field layout of one plaintext frame.
fn show_express_frame(path: &str) -> Result<(), String> {
    use std::io::Read as _;

    let limit = mc_express::ingress::MAX_RECORD_LEN;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("{path}: {error}"))?;
    if bytes.len() > limit {
        return Err(format!("{path}: frame exceeds {limit} bytes"));
    }
    describe_express_frame(&bytes).map_err(|error| format!("{path}: {error}"))
}

fn describe_express_frame(bytes: &[u8]) -> Result<(), mc_proto::express_frame::FrameError> {
    let frame = mc_proto::express_frame::Frame::decode(bytes)?;
    let operation = match frame.selector {
        1 => " (handshake)",
        3 => " (stream-send)",
        4 => " (stream-receive-begin)",
        5 => " (stream-receive-end)",
        256 => " (streamlet)",
        _ => "",
    };
    println!("selector {}{operation}", frame.selector);
    if let Some(body) = frame.body {
        println!(
            "  tag {} type {:#06x} length {}",
            body.tag,
            body.kind,
            body.value.len()
        );
        for field in body.fields() {
            let field = field?;
            println!(
                "    tag {} type {:#06x} length {}",
                field.tag,
                field.kind,
                field.value.len()
            );
        }
    }
    Ok(())
}

/// Reports the record boundaries of a reassembled data-plane stream.
fn show_express_records(path: &str, key_path: Option<&str>) -> Result<(), String> {
    let decoder = key_path.map(read_express_key).transpose()?;
    let file = std::fs::File::open(path).map_err(|error| format!("{path}: {error}"))?;
    let mut stream = mc_express::ingress::RecordReader::new(std::io::BufReader::new(file));
    let mut offset = 0;
    let mut count = 0;
    while let Some(record) = stream
        .next_record()
        .map_err(|error| format!("{offset}: {error}"))?
    {
        let length = record.payload.len();
        println!("{offset:>10}  {length:>8} payload bytes");
        if let Some(decoder) = &decoder {
            let plaintext = decoder
                .decode(&record.payload)
                .map_err(|error| format!("record at {offset}: {error}"))?;
            describe_express_frame(&plaintext)
                .map_err(|error| format!("record at {offset}: {error}"))?;
        }
        offset += record.header.len() + length;
        count += 1;
    }
    println!("{count} record(s), {offset} framed bytes");
    Ok(())
}

fn read_express_key(path: &str) -> Result<mc_express::crypto::PayloadDecoder, String> {
    use std::io::Read as _;

    let mut raw_key = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(33).read_to_end(&mut raw_key))
        .map_err(|error| format!("{path}: {error}"))?;
    mc_express::crypto::PayloadDecoder::new(&raw_key).map_err(|error| format!("{path}: {error}"))
}

fn extract_express_stream(
    key: &str,
    id: &str,
    output: &str,
    captures: &[String],
) -> Result<(), String> {
    use std::io::BufReader;
    use std::path::Path;

    let decoder = read_express_key(key)?;
    let id = id.parse::<i32>().map_err(|_| "invalid Express stream ID")?;
    let captures = captures
        .iter()
        .map(|path| {
            std::fs::File::open(path)
                .map(BufReader::new)
                .map_err(|error| format!("{path}: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let target = Path::new(output);
    let directory = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged =
        tempfile::NamedTempFile::new_in(directory).map_err(|error| format!("{output}: {error}"))?;
    let length = mc_express::stream::assemble(captures, &decoder, id, staged.as_file_mut())
        .map_err(|error| error.to_string())?;
    staged
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    staged
        .persist_noclobber(target)
        .map_err(|error| format!("{output}: {}", error.error))?;
    println!("recovered stream {id}: {length} bytes -> {output}");
    Ok(())
}

/// Captures Express data connections for offline analysis.
fn listen(args: &[String]) -> Result<(), String> {
    let port: u16 = flag_value(args, "--port")
        .and_then(|text| text.parse().ok())
        .unwrap_or(0);
    let directory = flag_value(args, "--dir").map_or_else(
        || {
            let home = std::env::var_os("HOME")
                .map_or_else(|| std::path::PathBuf::from("."), std::path::PathBuf::from);
            home.join("Downloads").join("mcl")
        },
        std::path::PathBuf::from,
    );
    let mut receiver = mc_express::receiver::Receiver::bind(&format!("0.0.0.0:{port}"), &directory)
        .map_err(|error| error.to_string())?;
    let address = receiver
        .local_address()
        .map_err(|error| error.to_string())?;
    println!(
        "listening on {address}, storing bodies under {}",
        directory.display()
    );
    loop {
        match receiver.accept() {
            Ok(accepted) if accepted.records > 0 => println!(
                "data connection: {} record(s), {} encoded payload bytes{}",
                accepted.records,
                accepted.body_len,
                accepted
                    .stored_at
                    .as_ref()
                    .map_or_default(|path| format!(" -> {}", path.display()))
            ),
            Ok(_) => println!("connection contained no records"),
            Err(error) => println!("accept failed: {error}"),
        }
    }
}

/// Runs as a visible device: greets a peer, keeps the session alive and answers.
///
/// The phone lists computers it has heard from by name, so a client that greets once
/// and exits appears in its share sheet and then cannot be reached. This keeps a
/// fixed port bound and the session answered for as long as it runs.
#[allow(clippy::too_many_lines)]
fn device(args: &[String]) -> Result<(), String> {
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    let port: u16 = flag_value(args, "--port")
        .and_then(|text| text.parse().ok())
        .unwrap_or(47000);
    let config = load_config(args).map_err(|error| error.to_string())?;
    // The phone appears to remember devices by id, so --did makes it possible to ask
    // whether a fresh identity changes what it offers.
    let own_did = match flag_value(args, "--did") {
        Some(text) => mc_proto::did::DidShort::parse(&text).unwrap_or_else(|_| {
            config
                .device_id()
                .unwrap_or_else(|_| mc_proto::did::DidShort::parse("0F1E2D3C").expect("literal"))
        }),
        None => config
            .device_id()
            .unwrap_or_else(|_| mc_proto::did::DidShort::parse("0F1E2D3C").expect("literal")),
    };
    let key = mc_identity::device_key::DeviceKey::load_or_create(
        &mc_identity::device_key::DeviceKey::default_path(),
    )
    .map_err(|error| error.to_string())?;
    let point = key.public_point();

    let pinned = flag_value(args, "--to").ok_or("--to <did>=ip:port is required")?;
    let (did_text, address) = pinned.split_once('=').ok_or("--to must be did=ip:port")?;
    let did = mc_proto::did::DidShort::parse(did_text).map_err(|error| error.to_string())?;
    let address: std::net::SocketAddr = address
        .parse()
        .map_err(|error: std::net::AddrParseError| error.to_string())?;

    // The account hash says which account a device belongs to, and the phone
    // publishes its own in the advert. Sending the same two bytes is what makes this
    // client look like the same account's device rather than a stranger's; a
    // placeholder hash is what it sends otherwise.
    let account_hash = flag_value(args, "--account-hash")
        .or_else(|| {
            let mut browser = mc_discovery::browser::Browser::new().ok()?;
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(4) {
                browser.query_if_due().ok()?;
                browser.poll().ok()?;
                if let Some(peer) = browser.peers().iter().find(|peer| peer.did == did)
                    && let Some(advert) = peer.advert()
                {
                    let bytes = advert.account_hash();
                    return Some(format!("{:02X}{:02X}", bytes[0], bytes[1]));
                }
            }
            None
        })
        .unwrap_or_else(|| "A1B2".to_owned());
    println!("account hash {account_hash}");

    let socket = UdpSocket::bind(format!("0.0.0.0:{port}")).map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(Duration::from_millis(300)))
        .map_err(|error| error.to_string())?;
    println!(
        "device listening on {} as {:?}, peer {did} at {address}",
        socket.local_addr().map_or_default(|a| a.to_string()),
        "mcl",
    );
    println!("public key {}…", hex_head(&point, 4));

    let started = Instant::now();
    let greet = |endpoint: &mut mc_transport::endpoint::Endpoint| {
        let now = link_tick(started);
        let hello = mc_proto::hello::Hello {
            message_id: now_millis(),
            role: 1,
            body_field: 3,
            sent_at_ms: now_millis(),
            device: mc_proto::hello::DeviceInfo {
                device_id: own_did.to_text(),
                marker: 1,
                account_hash: account_hash.clone(),
                device_type: u64::from(mc_proto::platform::lyra_device_type()),
                name: "mcl".to_owned(),
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                sdk_version: "0".to_owned(),
                hardware: mc_proto::hello::platform_hardware().to_owned(),
                extras: Vec::new(),
            },
            // Field 8 of the app's greeting is a 44-byte block: eight bytes and
            // thirty-two, the same shape it uses for a key elsewhere. Ours carries
            // this client's identity, which is the one thing the app has that we did
            // not until now.
            advert: {
                let mut block = mc_proto::pb::Encoder::new();
                block
                    .bytes(1, &key.public_digest()[..8])
                    .bytes(2, &key.public_digest());
                block.into_vec()
            },
            extras: vec![
                (3, mc_proto::pb::Field::Varint(256)),
                (5, mc_proto::pb::Field::Varint(128)),
                (
                    6,
                    mc_proto::pb::Field::Bytes(vec![0x08, 0x80, 0x02, 0x2a, 0x00]),
                ),
                (
                    6,
                    mc_proto::pb::Field::Bytes(vec![0x08, 0x80, 0x40, 0x2a, 0x00]),
                ),
                (7, mc_proto::pb::Field::Bytes(Vec::new())),
            ],
        };
        match endpoint.send(&hello.to_bytes(), now) {
            Ok(datagram) => Some(datagram),
            Err(error) => {
                println!("cannot greet: {error}");
                None
            }
        }
    };

    let mut endpoint = mc_transport::endpoint::Endpoint::new();
    if let Some(datagram) = greet(&mut endpoint) {
        let _ = socket.send_to(&datagram, address);
    }

    let mut buffer = [0_u8; 4096];
    let mut last_greeting = Instant::now();
    let mut heard_from_peer = false;
    let mut answered_offer = false;
    let mut announced = false;
    // Answering only when asked is the shape the phone accepts.
    let quiet = args.iter().any(|arg| arg == "--quiet");
    // Answering every keepalive may be what keeps the peer asking; --no-pong tests it.
    let no_pong = args.iter().any(|arg| arg == "--no-pong");
    let mut greets_sent = 1_u32;
    let mut last_heard = Instant::now();
    let mut last_report = Instant::now();
    let mut kinds: std::collections::BTreeMap<u8, u32> = std::collections::BTreeMap::new();
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) if from == address => {
                let now = link_tick(started);
                let Ok(messages) = endpoint.receive(&buffer[..length], now) else {
                    continue;
                };
                heard_from_peer = true;
                last_heard = Instant::now();
                if let Ok(reply) = endpoint.flush(now)
                    && !reply.is_empty()
                {
                    let _ = socket.send_to(&reply, from);
                }
                // Announce unprompted once the peer speaks. Waiting for an offer means
                // waiting for the phone to decide, and it only sometimes does.
                if !announced && !quiet {
                    announced = true;
                    for (label, reply) in [
                        ("ack", mc_proto::announce::build_offer_ack(now_millis())),
                        (
                            "status",
                            mc_proto::announce::build_status_reply(now_millis(), false),
                        ),
                        (
                            "key",
                            mc_proto::announce::build_key_reply(
                                &key.public_digest(),
                                &point,
                                now_millis(),
                            ),
                        ),
                    ] {
                        if let Ok(datagram) = endpoint.send(&reply, now) {
                            let _ = socket.send_to(&datagram, from);
                            println!("-> {label} unprompted ({} bytes)", reply.len());
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                for message in messages {
                    let kind = message.kind.unwrap_or(0);
                    let seen = kinds.entry(kind).or_insert(0);
                    *seen += 1;
                    // Log everything that is not a keepalive; the channel traffic is
                    // the interesting part and silence there is a real signal.
                    let is_keepalive = message.keepalive_body().is_some();
                    if *seen == 1 || !is_keepalive {
                        let preview = hex_head(&message.bytes, 32);
                        println!("kind {kind} ({} bytes) {}", message.bytes.len(), preview);
                    }
                    // Answer keepalives so the peer keeps the session.
                    if let Some(counter) = message
                        .keepalive_body()
                        .as_deref()
                        .and_then(mc_transport::endpoint::keepalive_request_counter)
                        .filter(|_| !no_pong)
                    {
                        let own = endpoint.take_counter();
                        // Variant 5 is the answer that ends the exchange; keeping the
                        // request's variant turns it into a storm, so it is not the
                        // default.
                        let body = if args.iter().any(|arg| arg == "--pong-v4") {
                            mc_transport::endpoint::Endpoint::build_pong(own, counter)
                        } else {
                            mc_transport::endpoint::Endpoint::build_pong_v5(own, counter)
                        };
                        let envelope = mc_transport::endpoint::Endpoint::keepalive_envelope(&body);
                        if let Ok(reply) = endpoint.send(&envelope, now) {
                            let _ = socket.send_to(&reply, from);
                        }
                    }
                    // Anything encrypted is the channel talking, and its shape is
                    // what a client has to reproduce.
                    if kind == 41 {
                        println!(
                            "kind 41 ({} bytes) {}",
                            message.bytes.len(),
                            hex_head(&message.bytes, 32)
                        );
                    }
                    if kind == mc_proto::announce::KIND
                        && !answered_offer
                        && let Ok(advert) = mc_proto::announce::Announcement::parse(&message.bytes)
                    {
                        let offers = advert.names();
                        if let Some(peer_key) = advert.device_key() {
                            println!("phone published a point: {}", hex_head(&peer_key, 16));
                            match key.shared_secret(&peer_key) {
                                Ok(secret) => println!(
                                    "ecdh shared secret {}… ({} bytes)",
                                    hex_head(&secret, 8),
                                    secret.len()
                                ),
                                Err(error) => println!("cannot agree a secret: {error}"),
                            }
                        } else {
                            println!("phone's announcement carried no point");
                        }
                        if !offers.is_empty() {
                            println!("<- offer {offers:?}");
                            // The app answers with several messages in order: a
                            // short acknowledgement, its login status and finally
                            // the key. Sending only the key left the phone with
                            // nothing to act on.
                            let replies = [
                                ("ack", mc_proto::announce::build_offer_ack(now_millis())),
                                (
                                    "status",
                                    mc_proto::announce::build_status_reply(now_millis(), false),
                                ),
                                (
                                    "key",
                                    mc_proto::announce::build_key_reply(
                                        &key.public_digest(),
                                        &point,
                                        now_millis(),
                                    ),
                                ),
                            ];
                            for (label, reply) in replies {
                                match endpoint.send(&reply, now) {
                                    Ok(datagram) => {
                                        let _ = socket.send_to(&datagram, from);
                                        println!("-> {label} ({} bytes)", reply.len());
                                    }
                                    Err(error) => println!("   cannot send {label}: {error}"),
                                }
                                std::thread::sleep(Duration::from_millis(20));
                            }
                            answered_offer = true;
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error.to_string()),
        }
        // Drive retransmissions even when recv_from timed out.
        if let Ok(datagram) = endpoint.flush(link_tick(started))
            && !datagram.is_empty()
        {
            let _ = socket.send_to(&datagram, address);
        }
        // A fresh greeting resets the peer's side. Wait for a period of silence.
        let idle = if heard_from_peer {
            last_heard.elapsed() > Duration::from_secs(60)
        } else {
            last_greeting.elapsed() > Duration::from_secs(20)
        };
        if idle {
            endpoint = mc_transport::endpoint::Endpoint::new();
            announced = false;
            answered_offer = false;
            if let Some(datagram) = greet(&mut endpoint) {
                let _ = socket.send_to(&datagram, address);
                greets_sent += 1;
                println!(
                    "greeted ({greets_sent}) after {}s of quiet",
                    if heard_from_peer {
                        last_heard.elapsed().as_secs()
                    } else {
                        last_greeting.elapsed().as_secs()
                    }
                );
            }
            last_greeting = Instant::now();
            heard_from_peer = false;
        }
        if last_report.elapsed() > Duration::from_secs(30) {
            println!("status: kinds {kinds:?}");
            last_report = Instant::now();
        }
    }
}
