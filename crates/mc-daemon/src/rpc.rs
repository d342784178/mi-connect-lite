//! JSON-lines control surface for desktop integrations.
//!
//! One JSON object per line on stdin, one JSON object per line on stdout.
//! Long-running work (send and mirror) runs on worker threads so status and
//! discovery stay responsive.

use base64::Engine as _;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mc_daemon::{VERSION, native_mirror, native_send, platform};
use mc_identity::account::AccountMaterial;
use mc_identity::cloud_cert::IdentityCertBundle;
use mc_proto::did::DidShort;
use serde_json::{json, Value};

static NEXT_MIRROR: AtomicU64 = AtomicU64::new(1);

type MirrorStop = Arc<AtomicBool>;

struct Runtime {
    mirror: Mutex<Option<MirrorStop>>,
}

fn emit(value: &Value) {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if writeln!(out, "{value}").is_err() {
        return;
    }
    let _ = out.flush();
}

fn reply(id: &Value, data: Value) {
    emit(&json!({"id": id, "ok": true, "data": data}));
}

fn fail(id: &Value, error: &str) {
    emit(&json!({"id": id, "ok": false, "error": error}));
}

fn event(value: Value) {
    emit(&value);
}

fn field_u64(request: &Value, key: &str, default: u64) -> u64 {
    request.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn field_u32(request: &Value, key: &str, default: u32) -> u32 {
    request
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(default)
}

fn field_string(request: &Value, key: &str) -> Option<String> {
    request.get(key).and_then(Value::as_str).map(ToOwned::to_owned)
}

fn load_bundle() -> Option<IdentityCertBundle> {
    IdentityCertBundle::load(&IdentityCertBundle::default_path()).ok()
}

fn load_account() -> Option<AccountMaterial> {
    AccountMaterial::load_standalone().ok().map(|(material, _)| material)
}

fn resolve_identity(bundle: Option<&IdentityCertBundle>) -> Result<DidShort, String> {
    if let Some(did) = bundle.and_then(|value| value.parsed_did_short().ok()) {
        return Ok(did);
    }
    let path = mc_daemon::config::Config::default_path();
    let config = mc_daemon::config::Config::load(&path).map_err(|error| error.to_string())?;
    config.device_id().map_err(|error| error.to_string())
}

fn resolve_peer(did: DidShort, target: Option<&str>, seconds: u64) -> Result<std::net::SocketAddr, String> {
    if let Some(raw) = target {
        if let Ok(addr) = raw.parse::<std::net::SocketAddr>() {
            return Ok(addr);
        }
    }
    let (label, addr) = native_send::discover_peer(did, target, Duration::from_secs(seconds))
        .map_err(|error| error.to_string())?;
    event(json!({"event": "peer_discovered", "label": label, "peer": addr.to_string()}));
    Ok(addr)
}

fn handle_status(id: &Value) {
    let account = load_account();
    let bundle = load_bundle();
    let did = bundle
        .as_ref()
        .and_then(|value| value.parsed_did_short().ok())
        .map(|value| value.to_text());
    reply(
        id,
        json!({
            "version": VERSION,
            "logged_in": account.as_ref().is_some_and(AccountMaterial::is_complete),
            "uid_hash": account.as_ref().map(AccountMaterial::uid_hash_hex),
            "cert_enrolled": bundle.is_some(),
            "did": did,
        }),
    );
}

fn handle_discover(id: &Value, request: &Value) -> Result<(), String> {
    let seconds = field_u64(request, "seconds", 5).clamp(1, 60);
    let bundle = load_bundle();
    let did = resolve_identity(bundle.as_ref())?;
    let account = load_account();
    let uid_hash = account.as_ref().map(AccountMaterial::uid_hash_hex);
    let peers = native_send::discover_peers(did, uid_hash.as_deref(), Duration::from_secs(seconds))
        .map_err(|error| error.to_string())?;
    let _ = native_send::save_cached_peers(&native_send::default_peer_cache_path(), &peers);
    reply(id, json!({"peers": peers}));
    Ok(())
}

fn handle_send(id: &Value, request: Value) -> Result<(), String> {
    let files: Vec<PathBuf> = request
        .get("files")
        .and_then(Value::as_array)
        .ok_or_else(|| "send requires a files array".to_owned())?
        .iter()
        .filter_map(Value::as_str)
        .map(PathBuf::from)
        .collect();
    if files.is_empty() {
        return Err("send requires at least one file".to_owned());
    }
    let target = field_string(&request, "to");
    let timeout = field_u64(&request, "timeout", 120).clamp(1, 600);
    let bundle = load_bundle();
    let did = resolve_identity(bundle.as_ref())?;
    let name = field_string(&request, "name").unwrap_or_else(platform::cli_default_device_name);
    let id = id.clone();
    thread::spawn(move || {
        let result = resolve_peer(did, target.as_deref(), 5).and_then(|peer| {
            native_send::send_files(&native_send::SendOptions {
                identity: did,
                name,
                peer,
                files,
                timeout: Duration::from_secs(timeout),
                identity_bundle: bundle,
            })
            .map_err(|error| error.to_string())
        });
        match result {
            Ok(report) => reply(&id, json!({"sent": true, "report": report})),
            Err(error) => fail(&id, &error),
        }
    });
    Ok(())
}

fn stop_mirror(runtime: &Runtime) {
    if let Ok(mut guard) = runtime.mirror.lock() {
        if let Some(flag) = guard.take() {
            flag.store(true, Ordering::Release);
        }
    }
}

fn handle_mirror_start(id: &Value, request: Value, runtime: Arc<Runtime>) -> Result<(), String> {
    let target = field_string(&request, "to");
    let seconds = request.get("seconds").and_then(Value::as_u64);
    let width = field_u32(&request, "width", 1080);
    let height = field_u32(&request, "height", 2400);
    let sync_clipboard = request
        .get("sync_clipboard")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let media = request.get("media").and_then(Value::as_bool).unwrap_or(false);
    let bundle = load_bundle();
    let did = resolve_identity(bundle.as_ref())?;
    let name = field_string(&request, "name").unwrap_or_else(platform::cli_default_device_name);
    let mirror_id = NEXT_MIRROR.fetch_add(1, Ordering::Relaxed);
    let stop = Arc::new(AtomicBool::new(false));
    {
        let mut guard = runtime.mirror.lock().map_err(|_| "mirror lock poisoned".to_owned())?;
        if let Some(previous) = guard.replace(Arc::clone(&stop)) {
            previous.store(true, Ordering::Release);
        }
    }
    reply(id, json!({"mirror_id": mirror_id, "starting": true}));
    thread::spawn(move || {
        let result = resolve_peer(did, target.as_deref(), 5).and_then(|peer| {
            let options = native_mirror::MirrorOptions {
                identity: did,
                name,
                peer,
                identity_bundle: bundle,
                width,
                height,
                duration: seconds.map(Duration::from_secs),
                trust_rsa_pub_pkcs1: None,
                touch_id_available: false,
                inbox_dir: None,
                on_file_received: None,
                sync_clipboard,
            };
            let video_mirror_id = mirror_id;
            let audio_mirror_id = mirror_id;
            let state_mirror_id = mirror_id;
            native_mirror::run_mirror_blocking_with_audio(
                &options,
                &stop,
                None,
                move |unit| {
                    if media {
                        event(json!({
                            "event": "mirror_video",
                            "mirror_id": video_mirror_id,
                            "codec": format!("{:?}", unit.codec),
                            "key": unit.is_keyframe,
                            "pts": unit.pts_90khz,
                            "bytes": unit.annex_b.len(),
                            "data": base64::engine::general_purpose::STANDARD.encode(&unit.annex_b),
                        }));
                    } else if unit.is_keyframe {
                        event(json!({
                            "event": "mirror_keyframe",
                            "mirror_id": video_mirror_id,
                            "codec": format!("{:?}", unit.codec),
                            "bytes": unit.annex_b.len(),
                        }));
                    }
                },
                move |unit| {
                    if media {
                        event(json!({
                            "event": "mirror_audio",
                            "mirror_id": audio_mirror_id,
                            "codec": format!("{:?}", unit.codec),
                            "sample_rate": unit.sample_rate,
                            "channels": unit.channels,
                            "frame_count": unit.frame_count,
                            "pts": unit.pts_90khz,
                            "bytes": unit.data.len(),
                            "data": base64::engine::general_purpose::STANDARD.encode(&unit.data),
                        }));
                    }
                },
                move |state| {
                    event(json!({
                        "event": "mirror_state",
                        "mirror_id": state_mirror_id,
                        "state": state,
                    }));
                },
            )
            .map_err(|error| error.to_string())
        });
        match result {
            Ok(()) => event(json!({"event": "mirror_done", "mirror_id": mirror_id, "ok": true})),
            Err(error) => event(json!({"event": "mirror_done", "mirror_id": mirror_id, "ok": false, "error": error})),
        }
    });
    Ok(())
}

fn handle_mirror_stop(id: &Value, runtime: &Runtime) {
    let stopped = runtime
        .mirror
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .is_some_and(|flag| {
            flag.store(true, Ordering::Release);
            true
        });
    reply(id, json!({"stopped": stopped}));
}

fn dispatch(runtime: &Arc<Runtime>, request: Value) {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let cmd = request
        .get("cmd")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    match cmd.as_str() {
        "ping" => reply(&id, json!({"pong": true, "version": VERSION})),
        "status" => handle_status(&id),
        "discover" => {
            if let Err(error) = handle_discover(&id, &request) {
                fail(&id, &error);
            }
        }
        "send" => {
            if let Err(error) = handle_send(&id, request) {
                fail(&id, &error);
            }
        }
        "mirror_start" => {
            if let Err(error) = handle_mirror_start(&id, request, Arc::clone(runtime)) {
                fail(&id, &error);
            }
        }
        "mirror_stop" => handle_mirror_stop(&id, runtime),
        "shutdown" => {
            stop_mirror(runtime);
            reply(&id, json!({"bye": true}));
        }
        other => fail(&id, &format!("unknown command `{other}`")),
    }
}

/// Runs the JSON-lines RPC loop until stdin closes or a `shutdown` request.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Arc::new(Runtime {
        mirror: Mutex::new(None),
    });
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => {
                let shutdown = request.get("cmd").and_then(Value::as_str) == Some("shutdown");
                dispatch(&runtime, request);
                if shutdown {
                    break;
                }
            }
            Err(error) => emit(&json!({
                "id": Value::Null,
                "ok": false,
                "error": format!("invalid JSON: {error}"),
            })),
        }
    }
    stop_mirror(&runtime);
    Ok(())
}
