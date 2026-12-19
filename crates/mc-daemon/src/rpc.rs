//! JSON-lines control surface for desktop integrations.
//!
//! One JSON object per line on stdin, one JSON object per line on stdout.
//! Long-running work (send and mirror) runs on worker threads so status and
//! discovery stay responsive.

use base64::Engine as _;
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mc_core::mirror::{AppDisplayScale, initial_app_viewport, normalize_app_viewport};
use mc_daemon::native_mirror::{MirrorController, MirrorInputCommand, MirrorStateEvent};
use mc_daemon::{VERSION, native_mirror, native_send, platform};
use mc_identity::account::AccountMaterial;
use mc_identity::cloud_cert::IdentityCertBundle;
use mc_mirror::wire::{CommandType, MouseAction, TouchAction};
use mc_proto::did::DidShort;
use serde_json::{json, Value};

static NEXT_MIRROR: AtomicU64 = AtomicU64::new(1);
static NEXT_APP: AtomicU64 = AtomicU64::new(1);

/// One live whole-screen mirror session.
///
/// `controller` is filled in by the worker once peer discovery completes.
/// Until then the handle only reserves the id, so a `mirror_stop` arriving
/// during discovery still cancels that session (the worker notices the entry
/// is gone and discards the controller it just created).
struct MirrorHandle {
    controller: Option<MirrorController>,
    mirror_id: u64,
}

struct Runtime {
    mirror: Mutex<Option<MirrorHandle>>,
    apps: Arc<Mutex<HashMap<u64, MirrorController>>>,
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

fn field_i32(request: &Value, key: &str, default: i32) -> i32 {
    request
        .get(key)
        .and_then(Value::as_i64)
        .and_then(|value| i32::try_from(value).ok())
        .unwrap_or(default)
}

fn field_bool(request: &Value, key: &str, default: bool) -> bool {
    request.get(key).and_then(Value::as_bool).unwrap_or(default)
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

/// Tears down the active whole-screen handle and reports whether one existed.
/// Dropping the controller signals `stop` and joins its worker, which may still
/// be inside the handshake deadline, so the drop runs off-thread to keep the
/// RPC loop responsive and to avoid holding the runtime lock during a join.
fn stop_mirror(runtime: &Runtime) -> bool {
    let taken = if let Ok(mut guard) = runtime.mirror.lock() {
        guard.take()
    } else {
        None
    };
    let stopped = taken.is_some();
    if let Some(handle) = taken {
        thread::spawn(move || drop(handle));
    }
    stopped
}

/// Same as [`stop_mirror`], for every application sub-screen.
fn stop_apps(runtime: &Runtime) {
    let taken = if let Ok(mut guard) = runtime.apps.lock() {
        std::mem::take(&mut *guard)
    } else {
        HashMap::new()
    };
    thread::spawn(move || drop(taken));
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
    // Reserve the session id synchronously so mirror_stop can cancel it even
    // while peer discovery is still running on the worker.
    {
        let mut guard = runtime.mirror.lock().map_err(|_| "mirror lock poisoned".to_owned())?;
        if let Some(previous) = guard.replace(MirrorHandle {
            controller: None,
            mirror_id,
        }) {
            // A previous session may have a controller mid-handshake; tear it
            // down off-thread so a new mirror_start never blocks on its join.
            thread::spawn(move || drop(previous));
        }
    }
    reply(id, json!({"mirror_id": mirror_id, "starting": true}));

    let worker_rt = Arc::clone(&runtime);
    thread::spawn(move || {
        let outcome = resolve_peer(did, target.as_deref(), 5).and_then(|peer| {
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
            let state_rt = Arc::clone(&worker_rt);
            // MirrorController owns the windows channel that application
            // sub-screens need. Its worker emits `Stopped` for both clean
            // shutdown and errors, which is where mirror_done is emitted.
            let controller = MirrorController::start_with_audio(
                options,
                move |unit| {
                    if media {
                        event(json!({
                            "event": "mirror_video",
                            "mirror_id": mirror_id,
                            "codec": format!("{:?}", unit.codec),
                            "key": unit.is_keyframe,
                            "pts": unit.pts_90khz,
                            "bytes": unit.annex_b.len(),
                            "data": base64::engine::general_purpose::STANDARD.encode(&unit.annex_b),
                        }));
                    } else if unit.is_keyframe {
                        event(json!({
                            "event": "mirror_keyframe",
                            "mirror_id": mirror_id,
                            "codec": format!("{:?}", unit.codec),
                            "bytes": unit.annex_b.len(),
                        }));
                    }
                },
                move |unit| {
                    if media {
                        event(json!({
                            "event": "mirror_audio",
                            "mirror_id": mirror_id,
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
                    let stopped_reason = match &state {
                        MirrorStateEvent::Stopped { reason } => Some(reason.clone()),
                        _ => None,
                    };
                    event(json!({
                        "event": "mirror_state",
                        "mirror_id": mirror_id,
                        "state": state,
                    }));
                    if let Some(reason) = stopped_reason {
                        if reason == "stopped" {
                            event(json!({"event": "mirror_done", "mirror_id": mirror_id, "ok": true}));
                        } else {
                            event(json!({
                                "event": "mirror_done",
                                "mirror_id": mirror_id,
                                "ok": false,
                                "error": reason,
                            }));
                        }
                        // Dropping the controller joins the mirror worker, so
                        // cleanup must run off that worker to avoid self-join.
                        let cleanup_rt = Arc::clone(&state_rt);
                        thread::spawn(move || {
                            if let Ok(mut guard) = cleanup_rt.mirror.lock() {
                                if guard.as_ref().is_some_and(|h| h.mirror_id == mirror_id) {
                                    guard.take();
                                }
                            }
                        });
                    }
                },
            );
            let mut pending = Some(controller);
            if let Ok(mut guard) = worker_rt.mirror.lock() {
                if guard
                    .as_ref()
                    .is_some_and(|h| h.mirror_id == mirror_id && h.controller.is_none())
                {
                    if let Some(handle) = guard.as_mut() {
                        handle.controller = pending.take();
                    }
                }
            }
            // If the session was stopped or replaced during discovery, the
            // controller is dropped here (on this worker, not the mirror
            // worker) and its Drop tears down the newly started mirror.
            drop(pending);
            Ok(())
        });
        if let Err(error) = outcome {
            event(json!({
                "event": "mirror_done",
                "mirror_id": mirror_id,
                "ok": false,
                "error": error,
            }));
            if let Ok(mut guard) = worker_rt.mirror.lock() {
                if guard.as_ref().is_some_and(|h| h.mirror_id == mirror_id) {
                    guard.take();
                }
            }
        }
    });
    Ok(())
}

fn handle_mirror_stop(id: &Value, runtime: &Runtime) {
    let stopped = stop_mirror(runtime);
    reply(id, json!({"stopped": stopped}));
}

/// Handle one input command destined for the active mirror session.
/// The wire actions mirror `mc_mirror::wire` enums; numeric values are used so
/// the JS client does not need to know the enum names.
fn handle_mirror_input(id: &Value, request: &Value, runtime: &Runtime) -> Result<(), String> {
    let wanted_id = request.get("mirror_id").and_then(Value::as_u64);
    let kind = field_string(request, "action").unwrap_or_default();
    let cmd = match kind.as_str() {
        "mouse" => {
            let raw = field_string(request, "button").unwrap_or_else(|| "move".to_owned());
            let action = match raw.as_str() {
                "left_down" | "leftDown" => MouseAction::LeftDown,
                "left_up" | "leftUp" => MouseAction::LeftUp,
                "right_down" | "rightDown" => MouseAction::RightDown,
                "right_up" | "rightUp" => MouseAction::RightUp,
                "double" | "left_double" => MouseAction::LeftDoubleClick,
                "move" => MouseAction::Move,
                "wheel_forward" | "wheelForward" => MouseAction::WheelForward,
                "wheel_backward" | "wheelBackward" => MouseAction::WheelBackward,
                "wheel_left" | "wheelLeft" => MouseAction::WheelLeft,
                "wheel_right" | "wheelRight" => MouseAction::WheelRight,
                other => return Err(format!("unknown mouse button `{other}`")),
            };
            MirrorInputCommand::Mouse {
                action,
                x: field_i32(request, "x", 0),
                y: field_i32(request, "y", 0),
                scroll_delta: field_i32(request, "scroll", 0),
            }
        }
        "touch" => {
            let raw = field_string(request, "touch").unwrap_or_else(|| "down".to_owned());
            let action = match raw.as_str() {
                "down" => TouchAction::Down,
                "up" => TouchAction::Up,
                "move" => TouchAction::Move,
                "cancel" => TouchAction::Cancel,
                other => return Err(format!("unknown touch action `{other}`")),
            };
            MirrorInputCommand::Touch {
                action,
                x: field_i32(request, "x", 0),
                y: field_i32(request, "y", 0),
            }
        }
        "command" => {
            let raw = field_string(request, "name").unwrap_or_default();
            let command_type = match raw.as_str() {
                "home" => CommandType::Home,
                "back" => CommandType::Back,
                "menu" => CommandType::Menu,
                other => return Err(format!("unknown nav command `{other}`")),
            };
            MirrorInputCommand::Command {
                command_type,
                down: field_bool(request, "down", true),
            }
        }
        "key" => MirrorInputCommand::Key {
            code: field_i32(request, "code", 0),
            meta: field_i32(request, "meta", 0),
            down: field_bool(request, "down", true),
            text: field_string(request, "text").unwrap_or_default(),
        },
        "resize" => MirrorInputCommand::ResizeApplication {
            width: field_u32(request, "width", 0),
            height: field_u32(request, "height", 0),
            density: field_u32(request, "density", 0),
        },
        other => return Err(format!("unknown input action `{other}`")),
    };
    // A sub-screen player sends its own `app_id`; route the command to that
    // controller. Without `app_id` the command targets the whole-screen mirror
    // exactly as before.
    if let Some(app_id) = request.get("app_id").and_then(Value::as_u64) {
        let apps = runtime.apps.lock().map_err(|_| "apps lock poisoned".to_owned())?;
        let controller = apps
            .get(&app_id)
            .ok_or_else(|| format!("no active application sub-screen {app_id}"))?;
        if !controller.send_input(cmd) {
            return Err("application input channel closed".to_owned());
        }
        reply(id, json!({"sent": true}));
        return Ok(());
    }
    let guard = runtime.mirror.lock().map_err(|_| "mirror lock poisoned".to_owned())?;
    let handle = guard.as_ref().ok_or_else(|| "no active mirror session".to_owned())?;
    if let Some(want) = wanted_id {
        if handle.mirror_id != want {
            return Err(format!("mirror_id mismatch: active {}, got {want}", handle.mirror_id));
        }
    }
    let controller = handle
        .controller
        .as_ref()
        .ok_or_else(|| "mirror session is still starting".to_owned())?;
    if !controller.send_input(cmd) {
        return Err("mirror input channel closed".to_owned());
    }
    reply(id, json!({"sent": true}));
    Ok(())
}

/// Queries the phone's recent applications. The same-account service-channel
/// handshake can take ~6 seconds, so it runs on a worker thread and replies
/// there, keeping the RPC loop responsive.
fn handle_mirror_recent(id: &Value, request: Value) -> Result<(), String> {
    let target = field_string(&request, "to");
    let name = field_string(&request, "name").unwrap_or_else(platform::cli_default_device_name);
    let bundle = load_bundle();
    let did = resolve_identity(bundle.as_ref())?;
    let reply_id = id.clone();
    thread::spawn(move || {
        let outcome = resolve_peer(did, target.as_deref(), 5).and_then(|peer| {
            let options = native_mirror::MirrorOptions {
                identity: did,
                name,
                peer,
                identity_bundle: bundle,
                width: 1080,
                height: 2400,
                duration: None,
                trust_rsa_pub_pkcs1: None,
                touch_id_available: false,
                inbox_dir: None,
                on_file_received: None,
                sync_clipboard: false,
            };
            native_mirror::query_recent(&options).map_err(|error| error.to_string())
        });
        match outcome {
            Ok(apps) => reply(&reply_id, json!({"apps": apps})),
            Err(error) => fail(&reply_id, &error),
        }
    });
    Ok(())
}

/// Opens an application sub-screen inside the active whole-screen mirror.
/// Each sub-screen gets its own id and an independent controller in `Runtime.apps`.
fn handle_mirror_app_start(id: &Value, request: &Value, runtime: Arc<Runtime>) -> Result<(), String> {
    let package = field_string(request, "package").unwrap_or_default();
    if package.is_empty() {
        return Err("mirror_app_start requires a package".to_owned());
    }
    let width = field_u32(request, "width", 0);
    let height = field_u32(request, "height", 0);
    let density = field_u32(request, "density", 0);
    let viewport = if width > 0 && height > 0 {
        normalize_app_viewport(width, height, density)
    } else {
        initial_app_viewport(AppDisplayScale::default())
    };
    let app_id = NEXT_APP.fetch_add(1, Ordering::Relaxed);

    let video_app_id = app_id;
    let audio_app_id = app_id;
    let state_app_id = app_id;
    let video_pkg = package.clone();
    let audio_pkg = package.clone();
    let state_pkg = package.clone();
    let state_apps = Arc::clone(&runtime.apps);

    let child = {
        let guard = runtime.mirror.lock().map_err(|_| "mirror lock poisoned".to_owned())?;
        let handle = guard
            .as_ref()
            .ok_or_else(|| "请从主投屏窗口打开应用：主投屏未启动".to_owned())?;
        let controller = handle
            .controller
            .as_ref()
            .ok_or_else(|| "主投屏尚未就绪，请稍后重试".to_owned())?;
        controller.open_window_with_viewport(
            package.clone(),
            viewport,
            move |unit| {
                event(json!({
                    "event": "mirror_app_video",
                    "app_id": video_app_id,
                    "package": video_pkg,
                    "codec": format!("{:?}", unit.codec),
                    "key": unit.is_keyframe,
                    "pts": unit.pts_90khz,
                    "bytes": unit.annex_b.len(),
                    "data": base64::engine::general_purpose::STANDARD.encode(&unit.annex_b),
                }));
            },
            move |unit| {
                event(json!({
                    "event": "mirror_app_audio",
                    "app_id": audio_app_id,
                    "package": audio_pkg,
                    "codec": format!("{:?}", unit.codec),
                    "sample_rate": unit.sample_rate,
                    "channels": unit.channels,
                    "pts": unit.pts_90khz,
                    "bytes": unit.data.len(),
                    "data": base64::engine::general_purpose::STANDARD.encode(&unit.data),
                }));
            },
            move |state| {
                let stopped = matches!(&state, MirrorStateEvent::Stopped { .. });
                event(json!({
                    "event": "mirror_app_state",
                    "app_id": state_app_id,
                    "package": state_pkg,
                    "state": state,
                }));
                if stopped {
                    // The sub-screen worker emits Stopped; cleanup must run on
                    // another thread because dropping the controller joins it.
                    let cleanup_apps = Arc::clone(&state_apps);
                    thread::spawn(move || {
                        if let Ok(mut guard) = cleanup_apps.lock() {
                            guard.remove(&state_app_id);
                        }
                    });
                }
            },
        )?
    };
    {
        let mut apps = runtime.apps.lock().map_err(|_| "apps lock poisoned".to_owned())?;
        let _ = apps.insert(app_id, child);
    }
    reply(id, json!({"app_id": app_id, "package": package}));
    Ok(())
}

fn handle_mirror_app_stop(id: &Value, request: &Value, runtime: &Runtime) -> Result<(), String> {
    let app_id = request
        .get("app_id")
        .and_then(Value::as_u64)
        .ok_or_else(|| "mirror_app_stop requires app_id".to_owned())?;
    let taken = if let Ok(mut guard) = runtime.apps.lock() {
        guard.remove(&app_id)
    } else {
        return Err("apps lock poisoned".to_owned());
    };
    let stopped = taken.is_some();
    if let Some(controller) = taken {
        thread::spawn(move || drop(controller));
    }
    reply(id, json!({"stopped": stopped}));
    Ok(())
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
        "mirror_input" => {
            if let Err(error) = handle_mirror_input(&id, &request, runtime) {
                fail(&id, &error);
            }
        }
        "mirror_recent" => {
            if let Err(error) = handle_mirror_recent(&id, request) {
                fail(&id, &error);
            }
        }
        "mirror_app_start" => {
            if let Err(error) = handle_mirror_app_start(&id, &request, Arc::clone(runtime)) {
                fail(&id, &error);
            }
        }
        "mirror_app_stop" => {
            if let Err(error) = handle_mirror_app_stop(&id, &request, runtime) {
                fail(&id, &error);
            }
        }
        "shutdown" => {
            stop_mirror(runtime);
            stop_apps(runtime);
            reply(&id, json!({"bye": true}));
        }
        other => fail(&id, &format!("unknown command `{other}`")),
    }
}

/// Runs the JSON-lines RPC loop until stdin closes or a `shutdown` request.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = Arc::new(Runtime {
        mirror: Mutex::new(None),
        apps: Arc::new(Mutex::new(HashMap::new())),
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
    stop_apps(&runtime);
    Ok(())
}
