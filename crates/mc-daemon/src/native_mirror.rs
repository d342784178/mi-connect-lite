//! Native `PhoneMirror` / `LiveScreen` (秒享桌面) client over Lyra + `MiPlay` WFD RTSP.
//!
//! Opens a secondary encrypted Lyra channel to `com.xiaomi.mirror:cast`, exchanges
//! `duo.screen.*` control messages, spawns [`mc_mirror::wfd_rtsp::run_wfd_client`] once the
//! phone advertises its RTSP `port`, and forwards touch/mouse/keyboard/navigation commands back to
//! the phone.

mod subscreen;
use base64::Engine as _;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subscreen::Subscreen;
pub use subscreen::{PhoneApp, query_recent};

use mc_clipboard::pasteboard::SystemPasteboard;
use mc_clipboard::sync::ClipboardBridge;
use mc_identity::cloud_cert::IdentityCertBundle;
use mc_mirror::audio::AudioAccessUnit;
use mc_mirror::ts_demux::VideoAccessUnit;
use mc_mirror::wfd_rtsp::{WfdConfig, WfdEvent, run_wfd_client_with_refresh};
use mc_mirror::wire::{
    self, ClipDataFormat, CommandType, DragAction, DuoScreenTrust, MSG_CLIPBOARD, MSG_COMMAND,
    MSG_DRAG, MSG_FINGER, MSG_INPUT_STATE, MSG_KEYBOARD, MSG_MOUSE, MSG_SCREEN_ACTION,
    MSG_SCREEN_CONFIG_CHANGED, MSG_SCREEN_PERMISSION, MSG_SIMPLE_EVENT, MSG_TRUST,
    MSG_VALUE_CHANGED, MouseAction, ProtoClipData, ProtoClipDataFile, ProtoClipDataItem,
    ProtoClipboard, ProtoCommand, ProtoDrag, ProtoFinger, ProtoKeyEvent, ProtoKeyboard, ProtoMouse,
    ProtoScreenAction, ProtoScreenConfigurationChanged, ProtoScreenPermission, ProtoSimpleEvent,
    ProtoValueChanged, ScreenActionKind, ScreenConfiguration, TouchAction, trust_msg_type,
    value_changed_type,
};
use mc_proto::channel::ChannelPayload;
use mc_proto::did::DidShort;

use crate::native_send::{ChannelClient, negotiate_service_channel};
use crate::receive_probe::{MirrorPrimaryBridge, SynergyEvent};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const INTERACTIVE_POLL_INTERVAL: Duration = Duration::from_millis(5);
const WFD_RECONNECT_ATTEMPTS: usize = 3;

/// Callback delivering a completed ordinary phone share from the mirror
/// primary to the UI's normal receiver event queue.
pub type MirrorFileReceivedCallback = Arc<dyn Fn(PathBuf, String, u64) + Send + Sync>;

/// Options to start a `PhoneMirror` (`LiveScreen`) session with a phone peer.
#[derive(Clone)]
pub struct MirrorOptions {
    /// Local short device ID.
    pub identity: DidShort,
    /// Display name presented during handshake.
    pub name: String,
    /// Target phone UDP address (`ip:port`).
    pub peer: SocketAddr,
    /// Optional Xiaomi-signed certificate bundle for same-account `AccountPairHandshake`.
    pub identity_bundle: Option<IdentityCertBundle>,
    /// Requested logical width hint (pixels).
    pub width: u32,
    /// Requested logical height hint (pixels).
    pub height: u32,
    /// Optional auto-stop timeout (used by CLI diagnostics).
    pub duration: Option<Duration>,
    /// Optional cached local RSA-2048 PKCS#1 public key (270B DER) for `MiTrustService`.
    pub trust_rsa_pub_pkcs1: Option<Vec<u8>>,
    /// Whether macOS Touch ID is currently available on this host.
    pub touch_id_available: bool,
    /// Directory where a phone share completed on the mirror primary is
    /// published. `None` keeps the legacy mirror probe behaviour without
    /// accepting normal share-file offers.
    pub inbox_dir: Option<PathBuf>,
    /// Callback for a completed phone share on the mirror primary. The UI
    /// forwards this into the same service event queue used by the receiver,
    /// so history, the main panel banner and the Windows toast stay unchanged
    /// instead of drawing an extra banner inside the mirror window.
    pub on_file_received: Option<MirrorFileReceivedCallback>,
    /// Whether this mirror session should exchange clipboard text with the
    /// phone over the cast channel's `ProtoClipboard` messages.
    pub sync_clipboard: bool,
}

/// File descriptor carried by a cross-device drag-and-drop operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DragFileEntry {
    /// Local filesystem path (Mac -> phone) or remote URI (phone -> Mac).
    pub path: String,
    /// File basename (`lastPathComponent`).
    pub name: String,
    /// File size in bytes.
    pub size: u64,
}

/// Lifecycle state transitions reported to the UI / CLI.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MirrorStateEvent {
    /// Connecting to Lyra `com.xiaomi.mirror:cast`.
    Connecting,
    /// Control channel open; waiting for phone stream setup or user confirmation.
    AwaitingPhoneConfirmation,
    /// Phone configured mirror screen and RTSP server port.
    Configured {
        /// Phone-assigned session ID.
        session_id: u64,
        /// Phone-assigned virtual screen ID.
        screen_id: u32,
        /// Video width in pixels.
        width: u32,
        /// Video height in pixels.
        height: u32,
        /// Phone WFD RTSP TCP port.
        mirror_port: u32,
        /// Whether phone screen is landscape.
        is_landscape: bool,
    },
    /// Active WFD RTSP stream receiving video frames.
    Streaming {
        /// Video width in pixels.
        width: u32,
        /// Video height in pixels.
        height: u32,
        /// Video codec name (`"h264"` or `"hevc"`).
        codec: String,
    },
    /// Cross-device unlock status reported by `ProtoValueChanged` / `Duo_Screen_Trust`.
    TrustStatus {
        /// Whether the phone keyguard is currently locked.
        locked: bool,
        /// Whether this Mac is bound for biometric unlock on the phone.
        bound: bool,
        /// Phone trust feature enable status (`1` = enabled).
        enable_status: u32,
        /// Whether Touch ID / remote authentication is in progress.
        authenticating: bool,
        /// Human-readable status text for the mirror window.
        message: String,
    },
    /// Host biometric/key action required by `MiTrustService` on the mirror primary link.
    TrustAuthRequest {
        /// Correlation ID for `MirrorInputCommand::SubmitTrustResponse`.
        request_id: u64,
        /// `"bind"` or `"auth"`.
        operation: String,
        /// Phone device ID.
        peer_did: String,
        /// Challenge prefix hex for `"auth"`, or empty string for `"bind"`.
        payload_hex: String,
    },
    /// Phone reported whether the current drag target accepts a drop.
    DragAcceptable {
        /// Drag session identifier.
        session_id: u64,
        /// Whether drop is currently accepted at the pointer location.
        acceptable: bool,
    },
    /// Outgoing Mac -> phone drag transfer progress or result.
    DragStatus {
        /// Drag session identifier.
        session_id: u64,
        /// `"sending"`, `"sent"`, `"cancelled"`, or `"failed"`.
        phase: String,
        /// Human-readable status text.
        message: String,
    },
    /// Phone initiated or updated a Phone -> Mac drag-out session (`MSG_DRAG`).
    DragFromPhone {
        /// Phone-assigned drag session identifier.
        session_id: u64,
        /// Source virtual display ID.
        screen_id: u32,
        /// `"start"`, `"shadow"`, `"cancel"`, `"finish"`, or `"clean"`.
        action: String,
        /// Files offered by the phone on `"start"`.
        files: Vec<DragFileEntry>,
        /// Optional inline UTF-8 text offered by the phone on `"start"`.
        text: Option<String>,
        /// Optional base64-encoded drag shadow image bytes.
        shadow_base64: Option<String>,
    },
    /// One Phone -> Mac dragged file finished arriving over `pcmanager:synergy`.
    DragFileReceived {
        /// Associated drag session identifier (`0` if omitted by peer).
        session_id: u64,
        /// Sanitized file name.
        filename: String,
        /// Local staged file path ready to move/copy to the drop destination.
        path: String,
        /// Total received size in bytes.
        bytes: u64,
    },
    /// Mirror session ended cleanly or with an error.
    Stopped {
        /// Human-readable reason (`"stopped"` or error text).
        reason: String,
    },
}

/// Input event forwarded from Mac mirror window to the phone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MirrorInputCommand {
    /// Resize the application display to a new pixel viewport and optional density (`0` = native).
    ResizeApplication {
        /// Requested width.
        width: u32,
        /// Requested height.
        height: u32,
        /// Requested virtual display density in dpi (`0` = phone default).
        density: u32,
    },
    /// Mouse click / move / wheel event.
    Mouse {
        /// Mouse action code matching [`MouseAction`].
        action: MouseAction,
        /// Phone X pixel coordinate.
        x: i32,
        /// Phone Y pixel coordinate.
        y: i32,
        /// Scroll wheel delta.
        scroll_delta: i32,
    },
    /// Single-finger touch down/move/up.
    Touch {
        /// Touch action code matching [`TouchAction`].
        action: TouchAction,
        /// Phone X pixel coordinate.
        x: i32,
        /// Phone Y pixel coordinate.
        y: i32,
    },
    /// One Android touch event with every current pointer.
    TouchFrame(ProtoFinger),
    /// Android navigation command (`Home`, `Back`, `Menu`).
    Command {
        /// Navigation button command.
        command_type: CommandType,
        /// Pressed (`true`) or released (`false`).
        down: bool,
    },
    /// Keyboard event or UTF-8 text input.
    Key {
        /// Android keycode.
        code: i32,
        /// Modifier bitmask.
        meta: i32,
        /// Pressed (`true`) or released (`false`).
        down: bool,
        /// Optional UTF-8 character/string payload.
        text: String,
    },
    /// Triggers `Duo_Screen_Trust` one-time bind confirmation on the phone.
    TrustBind {
        /// Whether to show unlock/bind prompt UI on the phone.
        unlock_ui: bool,
    },
    /// Triggers `Duo_Screen_Trust` Mac Touch ID unlock authentication.
    TrustUnlock {
        /// Whether user explicitly clicked unlock UI in the mirror window.
        unlock_ui: bool,
    },
    /// Delivers the host's Touch ID / RSA key response back into the embedded `MiTrustService`.
    SubmitTrustResponse {
        /// Correlation ID from [`MirrorStateEvent::TrustAuthRequest`].
        request_id: u64,
        /// Whether key generation (`bind`) or Touch ID signing (`auth`) succeeded.
        ok: bool,
        /// Lowercase hex 270B RSA pubkey (`bind`) or 256B RSA signature (`auth`).
        data_hex: String,
        /// Error code sent back to the phone when `ok == false`.
        error_code: i32,
    },
    /// Updates cached RSA public key and Touch ID availability inside the embedded `MiTrustService`.
    UpdateTrustCapability {
        /// Optional lowercase hex of the 270-byte PKCS#1 RSA public key (`None` if unbound).
        rsa_pub_pkcs1_hex: Option<String>,
        /// Whether macOS Touch ID is currently available on this host.
        touch_id_available: bool,
    },
    /// Cross-device drag-and-drop control event (`duo.screen.ProtoDrag`).
    Drag {
        /// Drag session identifier shared across Start/Enter/Move/Leave/Drop/Cancel/Finish.
        session_id: u64,
        /// Drag lifecycle action.
        action: DragAction,
        /// Phone display X pixel coordinate.
        x: i32,
        /// Phone display Y pixel coordinate.
        y: i32,
        /// Files carried on `Start`/`Enter`/`Drop`.
        files: Vec<DragFileEntry>,
        /// Optional inline UTF-8 text payload.
        text: Option<String>,
    },
}

/// Asynchronous mirror controller used by macOS UI (`mc-ffi`).
pub struct MirrorController {
    windows: Option<mpsc::Sender<Subscreen>>,
    peer: SocketAddr,
    stop: Arc<AtomicBool>,
    input_tx: mpsc::Sender<MirrorInputCommand>,
    join: Option<JoinHandle<()>>,
}

impl MirrorController {
    /// Launches a background mirror session on a dedicated worker thread.
    pub fn start(
        options: MirrorOptions,
        on_video: impl Fn(VideoAccessUnit) + Send + Sync + 'static,
        on_state: impl Fn(MirrorStateEvent) + Send + Sync + 'static,
    ) -> Self {
        Self::start_with_audio(options, on_video, |_| {}, on_state)
    }

    /// Launches a mirror session with separate video, audio and state callbacks.
    pub fn start_with_audio(
        options: MirrorOptions,
        on_video: impl Fn(VideoAccessUnit) + Send + Sync + 'static,
        on_audio: impl Fn(AudioAccessUnit) + Send + Sync + 'static,
        on_state: impl Fn(MirrorStateEvent) + Send + Sync + 'static,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peer = options.peer;
        let (windows, requests) = mpsc::channel();
        let (input_tx, input_rx) = mpsc::channel();
        let stop_bg = Arc::clone(&stop);
        let on_video = Arc::new(on_video);
        let on_state = Arc::new(on_state);
        let join = std::thread::Builder::new()
            .name("mcl-mirror".to_owned())
            .spawn(move || {
                let video_cb = Arc::clone(&on_video);
                let state_cb = Arc::clone(&on_state);
                match run_mirror_with_audio(
                    &options,
                    &stop_bg,
                    Some(&input_rx),
                    &requests,
                    move |au| video_cb(au),
                    on_audio,
                    move |st| state_cb(st),
                ) {
                    Ok(()) => on_state(MirrorStateEvent::Stopped {
                        reason: "stopped".to_owned(),
                    }),
                    Err(err) => on_state(MirrorStateEvent::Stopped {
                        reason: err.to_string(),
                    }),
                }
            })
            .ok();

        Self {
            stop,
            windows: Some(windows),
            peer,
            input_tx,
            join,
        }
    }

    /// Queues an input command for immediate transmission on the mirror control channel.
    #[must_use]
    pub fn send_input(&self, cmd: MirrorInputCommand) -> bool {
        self.input_tx.send(cmd).is_ok()
    }

    /// Signals the mirror session to tear down and joins its worker thread.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MirrorController {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Runs a blocking mirror session until `stop` becomes `true` or `options.duration` elapses.
pub fn run_mirror_blocking(
    options: &MirrorOptions,
    stop: &AtomicBool,
    input_rx: Option<&mpsc::Receiver<MirrorInputCommand>>,
    on_video: impl Fn(VideoAccessUnit) + Send + Sync + 'static,
    on_state: impl FnMut(MirrorStateEvent),
) -> Result<(), Box<dyn std::error::Error>> {
    run_mirror_with_audio(
        options,
        stop,
        input_rx,
        &mpsc::channel().1,
        on_video,
        |_| {},
        on_state,
    )
}

/// Like [`run_mirror_blocking`], but also forwards decoded audio access units.
pub fn run_mirror_blocking_with_audio(
    options: &MirrorOptions,
    stop: &AtomicBool,
    input_rx: Option<&mpsc::Receiver<MirrorInputCommand>>,
    on_video: impl Fn(VideoAccessUnit) + Send + Sync + 'static,
    on_audio: impl Fn(AudioAccessUnit) + Send + Sync + 'static,
    on_state: impl FnMut(MirrorStateEvent),
) -> Result<(), Box<dyn std::error::Error>> {
    run_mirror_with_audio(
        options,
        stop,
        input_rx,
        &mpsc::channel().1,
        on_video,
        on_audio,
        on_state,
    )
}

#[allow(clippy::too_many_lines)]
fn run_mirror_with_audio(
    options: &MirrorOptions,
    stop: &AtomicBool,
    input_rx: Option<&mpsc::Receiver<MirrorInputCommand>>,
    requests: &mpsc::Receiver<Subscreen>,
    on_video: impl Fn(VideoAccessUnit) + Send + Sync + 'static,
    on_audio: impl Fn(AudioAccessUnit) + Send + Sync + 'static,
    mut on_state: impl FnMut(MirrorStateEvent),
) -> Result<(), Box<dyn std::error::Error>> {
    on_state(MirrorStateEvent::Connecting);
    let started = Instant::now();
    let deadline = started + HANDSHAKE_TIMEOUT;

    let (primary, mut channel, peer_hello, mirror_tx, shared_mesh) = negotiate_service_channel(
        options.identity,
        &options.name,
        options.peer,
        wire::SERVICE_MIRROR_CAST,
        options.identity_bundle.as_ref(),
        deadline,
        None,
        true,
    )?;
    let user_id = options
        .identity_bundle
        .as_ref()
        .map_or_default(|b| b.user_id.clone());
    let mut primary_bridge = MirrorPrimaryBridge::from_primary(
        primary,
        &peer_hello,
        options.name.clone(),
        options.identity,
        user_id,
        options.trust_rsa_pub_pkcs1.clone(),
        options.touch_id_available,
    )?;
    primary_bridge.restore_shared_mesh(shared_mesh);
    let mut clipboard = (options.sync_clipboard && options.identity_bundle.is_some()).then(|| {
        ClipboardBridge::new_best_effort(options.identity.to_text(), SystemPasteboard::new())
    });
    let mut last_clipboard_poll = Instant::now();
    // Keep the mirror/cast primary able to finish a phone share when HyperOS
    // routes it onto this newer `00150323` registration instead of the
    // receiver socket. Files stay in the staging directory until the window
    // publishes them into the user's inbox.
    if let Some(inbox_dir) = options.inbox_dir.clone() {
        primary_bridge.enable_file_receive(inbox_dir);
    }
    let on_file_received = options.on_file_received.clone();

    on_state(MirrorStateEvent::AwaitingPhoneConfirmation);

    // Give the phone's secondary-channel callback thread ~80ms to install SetSocketPacket
    // before sending the first encrypted OpenMirrorScreen frame.
    for _ in 0..4 {
        let _ = primary_bridge.poll(options.identity_bundle.as_ref(), &|_| {});
        let _ = channel.poll_raw();
        std::thread::sleep(Duration::from_millis(20));
    }

    let initial_session_id = fresh_session_id();

    // Match LiveScreen: send minimal OPEN_MIRROR_SCREEN and query cross-device unlock status.
    let open_action = ProtoScreenAction {
        session_id: initial_session_id,
        screen_id: 0,
        action: ScreenActionKind::OpenMirrorScreen as u32,
        ..ProtoScreenAction::default()
    };
    send_control(&mut channel, MSG_SCREEN_ACTION, &open_action.encode())?;
    let trust_query = DuoScreenTrust::status_query(fresh_session_id());
    let _ = send_control(&mut channel, MSG_TRUST, &trust_query.encode());

    let mut input_rx = input_rx;
    if input_rx.is_some() {
        channel.socket.set_nonblocking(true)?;
    }

    let mut active_session_id = initial_session_id;
    let mut active_screen_id = 0_u32;
    let mut active_width = options.width;
    let mut active_height = options.height;
    let mut active_mirror_port = 0_u32;
    let mut got_config = false;
    let mut reopen_attempts = 0_u8;
    let mut last_open_attempt = Instant::now();
    let mut trust_tracker = TrustUiTracker::new(options.trust_rsa_pub_pkcs1.is_some());

    let video_cb = Arc::new(on_video);
    let audio_cb = Arc::new(on_audio);
    let request_keyframe = Arc::new(AtomicBool::new(false));
    let mut rtsp: Option<VideoWorker> = None;
    let (rtsp_ev_tx, rtsp_ev_rx) = mpsc::channel::<Result<&'static str, String>>();
    let mut active_codec: Option<&'static str> = None;

    let mut child: Option<Subscreen> = None;
    let mut drag_tracker = DragSessionTracker::default();
    let (synergy_upload_tx, synergy_upload_rx) = mpsc::channel::<SynergyEvent>();
    let synergy_ctx = SynergyUploadContext {
        identity_bundle: options.identity_bundle.clone(),
        tx: synergy_upload_tx,
    };
    while !stop.load(Ordering::Relaxed)
        && options
            .duration
            .is_none_or(|limit| started.elapsed() < limit)
    {
        for op in Subscreen::poll(&mut child, requests, &mut channel)? {
            handle_drag_bridge_op(
                op,
                &mut primary_bridge,
                &mut drag_tracker,
                &mut |screen_id, ev| emit_to_screen(screen_id, child.as_ref(), &mut on_state, ev),
            );
        }
        let bridge_events = std::cell::RefCell::new(Vec::new());
        primary_bridge.poll(options.identity_bundle.as_ref(), &|ev| {
            bridge_events.borrow_mut().push(ev);
        })?;
        for ev in bridge_events.into_inner() {
            match ev {
                crate::NativeEvent::TrustAuthRequest {
                    request_id,
                    operation,
                    peer_did,
                    payload_hex,
                } => on_state(MirrorStateEvent::TrustAuthRequest {
                    request_id,
                    operation,
                    peer_did,
                    payload_hex,
                }),
                crate::NativeEvent::FileReceived {
                    path,
                    filename,
                    bytes,
                    ..
                } => {
                    if let Some(callback) = &on_file_received {
                        callback(PathBuf::from(path), filename, bytes);
                    }
                }
                _ => {}
            }
        }
        for synergy_ev in primary_bridge
            .drain_synergy_events()
            .into_iter()
            .chain(synergy_upload_rx.try_iter())
        {
            handle_synergy_event(synergy_ev, &mut drag_tracker, &mut |screen_id, ev| {
                emit_to_screen(screen_id, child.as_ref(), &mut on_state, ev);
            });
        }
        for (session_id, screen_id) in
            drag_tracker.drain_expired_awaiting_finish(Duration::from_secs(10))
        {
            emit_to_screen(
                screen_id,
                child.as_ref(),
                &mut on_state,
                MirrorStateEvent::DragStatus {
                    session_id,
                    phase: "failed".to_owned(),
                    message: "手机未接受该文件投放".to_owned(),
                },
            );
        }

        let retry_wait = if reopen_attempts == 0 {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(3500)
        };
        if !got_config && reopen_attempts < 2 && last_open_attempt.elapsed() >= retry_wait {
            reopen_attempts += 1;
            last_open_attempt = Instant::now();
            eprintln!(
                "-> mirror retrying OpenMirrorScreen after clearing stale session (attempt {reopen_attempts})"
            );
            if reopen_attempts >= 2 {
                let close_action = ProtoScreenAction {
                    session_id: active_session_id,
                    screen_id: active_screen_id,
                    action: ScreenActionKind::CloseScreen as u32,
                    ..ProtoScreenAction::default()
                };
                let _ = send_control(&mut channel, MSG_SCREEN_ACTION, &close_action.encode());
                for _ in 0..8 {
                    let _ = channel.poll_raw();
                    std::thread::sleep(Duration::from_millis(15));
                }
                active_session_id = fresh_session_id();
            }
            let reopen_action = ProtoScreenAction {
                session_id: active_session_id,
                screen_id: 0,
                action: ScreenActionKind::OpenMirrorScreen as u32,
                ..ProtoScreenAction::default()
            };
            send_control(&mut channel, MSG_SCREEN_ACTION, &reopen_action.encode())?;
        }
        trust_tracker.poll_status_retry(&mut channel);

        if let Ok(ev) = rtsp_ev_rx.try_recv() {
            match ev {
                Ok(codec) => {
                    active_codec = Some(codec);
                    on_state(MirrorStateEvent::Streaming {
                        width: active_width,
                        height: active_height,
                        codec: codec.to_owned(),
                    });
                }
                Err(err) => {
                    eprintln!("<- mirror WFD RTSP error: {err}");
                }
            }
        }

        for raw in channel.poll_raw()? {
            let Some(payload) = channel.decode_channel_payload(&raw)? else {
                continue;
            };
            let bytes = match payload {
                ChannelPayload::Bytes(b) | ChannelPayload::Message { payload: b, .. } => b,
                ChannelPayload::StreamEvent { .. } | ChannelPayload::StreamData { .. } => continue,
            };
            let Ok((msg_type, body)) = wire::decode_envelope(&bytes) else {
                continue;
            };
            match msg_type {
                MSG_SCREEN_CONFIG_CHANGED => {
                    if let Ok(cfg) = ProtoScreenConfigurationChanged::decode(body) {
                        if let Some(window) =
                            child.as_mut().filter(|w| w.accepts(&cfg, active_screen_id))
                        {
                            eprintln!(
                                "<- mirror application screen={} config={} port={} size={}x{}",
                                cfg.screen_id, cfg.configuration, cfg.port, cfg.width, cfg.height
                            );
                            window.configure(&mut channel, cfg)?;
                            continue;
                        }
                        // Late replies to closed virtual displays must never redirect main input.
                        if active_mirror_port != 0
                            && cfg.screen_id != 0
                            && cfg.screen_id != active_screen_id
                        {
                            continue;
                        }
                        got_config = true;
                        eprintln!(
                            "<- mirror config screen={} cfg={} {}x{} port={} landscape={}",
                            cfg.screen_id,
                            cfg.configuration,
                            cfg.width,
                            cfg.height,
                            cfg.port,
                            cfg.is_landscape
                        );
                        if cfg.session_id != 0 {
                            active_session_id = cfg.session_id;
                        }
                        if cfg.screen_id != 0 {
                            active_screen_id = cfg.screen_id;
                        }
                        if cfg.width > 0 {
                            active_width = cfg.width;
                        }
                        if cfg.height > 0 {
                            active_height = cfg.height;
                        }
                        if cfg.configuration == ScreenConfiguration::PrepareCheck as u32 {
                            let prep = ProtoScreenAction {
                                session_id: active_session_id,
                                screen_id: active_screen_id,
                                action: ScreenActionKind::PrepareResult as u32,
                                width: options.width,
                                height: options.height,
                                prepare_result: 1,
                                is_support_display_adjust: true,
                                ..ProtoScreenAction::default()
                            };
                            send_control(&mut channel, MSG_SCREEN_ACTION, &prep.encode())?;
                        }
                        if cfg.ack {
                            let ack = ProtoScreenConfigurationChanged {
                                session_id: cfg.session_id,
                                screen_id: cfg.screen_id,
                                configuration: cfg.configuration,
                                ack: true,
                                ..ProtoScreenConfigurationChanged::default()
                            };
                            send_control(&mut channel, MSG_SCREEN_CONFIG_CHANGED, &ack.encode())?;
                        }
                        if let Some(codec) = active_codec.filter(|_| cfg.port == 0) {
                            on_state(MirrorStateEvent::Streaming {
                                width: active_width,
                                height: active_height,
                                codec: codec.to_owned(),
                            });
                        } else {
                            on_state(MirrorStateEvent::Configured {
                                session_id: active_session_id,
                                screen_id: active_screen_id,
                                width: active_width,
                                height: active_height,
                                mirror_port: cfg.port,
                                is_landscape: cfg.is_landscape,
                            });
                        }
                        if cfg.port > 0 && cfg.port != active_mirror_port {
                            active_mirror_port = cfg.port;
                            if (!trust_tracker.status_received
                                || trust_tracker.enable_status == 0
                                || !trust_tracker.bound)
                                && !trust_tracker.re_queried_after_config
                            {
                                trust_tracker.re_queried_after_config = true;
                                let q = DuoScreenTrust::status_query(fresh_session_id());
                                let _ = send_control(&mut channel, MSG_TRUST, &q.encode());
                            }
                            drop(rtsp.take());
                            let Ok(port_u16) = u16::try_from(cfg.port) else {
                                continue;
                            };
                            let server = SocketAddr::new(options.peer.ip(), port_u16);
                            let child_stop = Arc::new(AtomicBool::new(false));
                            let child_stop_bg = Arc::clone(&child_stop);
                            let vcb = Arc::clone(&video_cb);
                            let acb = Arc::clone(&audio_cb);
                            let refresh = Arc::clone(&request_keyframe);
                            let ev_tx = rtsp_ev_tx.clone();
                            let handle = std::thread::Builder::new()
                                .name("mcl-wfd-rtsp".to_owned())
                                .spawn(move || {
                                    let cfg = WfdConfig {
                                        server,
                                        connect_timeout: Duration::from_secs(5),
                                        prefer_tcp_interleaved: false,
                                        auth_key: None,
                                        preferred_video_size: None,
                                        emit_raw_ts: false,
                                    };
                                    let mut last_codec = None;
                                    let mut measured_since = Instant::now();
                                    let mut video_bytes = 0_u64;
                                    let mut video_frames = 0_u64;
                                    let mut reconnect_attempt = 0_usize;
                                    loop {
                                        let res = run_wfd_client_with_refresh(
                                            &cfg,
                                            &child_stop_bg,
                                            &refresh,
                                            |ev| match ev {
                                                WfdEvent::Video(au) => {
                                                    let codec_name = match au.codec {
                                                        mc_mirror::ts_demux::VideoCodec::H264 => {
                                                            "h264"
                                                        }
                                                        mc_mirror::ts_demux::VideoCodec::Hevc => {
                                                            "hevc"
                                                        }
                                                    };
                                                    if last_codec != Some(codec_name) {
                                                        last_codec = Some(codec_name);
                                                        let _ = ev_tx.send(Ok(codec_name));
                                                        measured_since = Instant::now();
                                                        video_bytes = 0;
                                                        video_frames = 0;
                                                    }
                                                    video_bytes += au.annex_b.len() as u64;
                                                    video_frames += 1;
                                                    vcb(au);
                                                    let elapsed_ms =
                                                        measured_since.elapsed().as_millis();
                                                    if elapsed_ms >= 5_000 {
                                                        let kbit_per_sec = u128::from(video_bytes)
                                                            * 8
                                                            / elapsed_ms;
                                                        let fps_tenths =
                                                            u128::from(video_frames) * 10_000
                                                                / elapsed_ms;
                                                        eprintln!(
                                                            "<- WFD video rx {codec_name}: {kbit_per_sec} kbit/s, {}.{} fps",
                                                            fps_tenths / 10,
                                                            fps_tenths % 10
                                                        );
                                                        measured_since = Instant::now();
                                                        video_bytes = 0;
                                                        video_frames = 0;
                                                    }
                                                }
                                                WfdEvent::Audio(au) => acb(au),
                                                WfdEvent::Playing {
                                                    transport,
                                                    presentation_url,
                                                } => {
                                                    reconnect_attempt = 0;
                                                    eprintln!(
                                                        "<- WFD RTSP Playing via {transport:?} ({presentation_url})"
                                                    );
                                                }
                                                WfdEvent::EncryptionParams { enc_type } => {
                                                    eprintln!(
                                                        "<- WFD encryption params: {enc_type}"
                                                    );
                                                }
                                                WfdEvent::TransportStream(_) => {}
                                            },
                                        );
                                        match res {
                                            Ok(()) => {
                                                eprintln!("<- mirror WFD RTSP exited cleanly");
                                                break;
                                            }
                                            Err(err)
                                                if err.is_recoverable()
                                                    && reconnect_attempt
                                                        < WFD_RECONNECT_ATTEMPTS =>
                                            {
                                                let delay =
                                                    wfd_reconnect_delay(reconnect_attempt);
                                                reconnect_attempt += 1;
                                                eprintln!(
                                                    "<- mirror WFD RTSP reset ({err}); reconnecting ({reconnect_attempt}/{WFD_RECONNECT_ATTEMPTS}) after {delay:?}"
                                                );
                                                if !wait_for_wfd_retry(&child_stop_bg, delay) {
                                                    break;
                                                }
                                            }
                                            Err(err) => {
                                                let _ = ev_tx.send(Err(err.to_string()));
                                                break;
                                            }
                                        }
                                    }
                                })
                                ?;
                            rtsp = Some(VideoWorker {
                                stop: child_stop,
                                join: Some(handle),
                            });
                        }
                    }
                }
                MSG_SCREEN_PERMISSION => {
                    if let Ok(perm) = ProtoScreenPermission::decode(body) {
                        println!(
                            "<- mirror permission state={} session={}",
                            perm.permission_state, perm.session_id
                        );
                        match perm.permission_state {
                            3 => on_state(MirrorStateEvent::AwaitingPhoneConfirmation),
                            2 | 4 => {
                                return Err("phone denied mirror permission".into());
                            }
                            _ => {}
                        }
                    }
                }
                MSG_SIMPLE_EVENT => {
                    if let Ok(ev) = ProtoSimpleEvent::decode(body) {
                        println!(
                            "<- mirror simple event={} str={:?} u32={}",
                            ev.event, ev.v_str, ev.v_uint32
                        );
                    }
                }
                MSG_INPUT_STATE => {
                    let _ = body;
                }
                MSG_VALUE_CHANGED => {
                    if let Ok(vc) = ProtoValueChanged::decode(body) {
                        if vc.value_type == value_changed_type::KEYGUARD_LOCK {
                            println!(
                                "<- mirror KEYGUARD_LOCK={} (screen={})",
                                vc.v_bool, vc.screen_id
                            );
                            let just_unlocked = trust_tracker.locked && !vc.v_bool;
                            trust_tracker.on_keyguard_lock(vc.v_bool, &mut channel, &mut on_state);
                            if just_unlocked {
                                request_keyframe.store(true, Ordering::Relaxed);
                            }
                        } else if vc.value_type == value_changed_type::SECURITY_WINDOWS {
                            println!("<- mirror SECURITY_WINDOWS={}", vc.v_bool);
                        }
                    }
                }
                MSG_TRUST => {
                    if let Ok(trust) = DuoScreenTrust::decode(body) {
                        trust_tracker.on_trust_message(&trust, &mut channel, &mut on_state);
                    }
                }
                MSG_DRAG => {
                    if let Ok(drag) = ProtoDrag::decode(body) {
                        handle_incoming_drag(
                            &drag,
                            &mut primary_bridge,
                            &mut drag_tracker,
                            &synergy_ctx,
                            &mut |screen_id, ev| {
                                emit_to_screen(screen_id, child.as_ref(), &mut on_state, ev);
                            },
                        );
                    }
                }
                MSG_CLIPBOARD => match ProtoClipboard::decode(body) {
                    Ok(message) => {
                        if let Some(text) = message.text() {
                            if let Some(bridge) = clipboard.as_mut() {
                                match bridge.apply_remote_text(text) {
                                    Ok(Some(text)) => println!(
                                        "<= mirror clipboard received from phone ({} chars)",
                                        text.chars().count()
                                    ),
                                    Ok(None) => {}
                                    Err(error) => {
                                        eprintln!("<- failed to apply mirror clipboard: {error}");
                                    }
                                }
                            }
                        } else {
                            let items = message.data.as_ref().map_or(0, |data| data.items.len());
                            println!(
                                "<- mirror clipboard type=13 had no inline text (items={items}, {} bytes)",
                                body.len()
                            );
                        }
                    }
                    Err(error) => {
                        eprintln!(
                            "<- mirror clipboard type=13 decode error ({} bytes): {error}",
                            body.len()
                        );
                    }
                },
                other => {
                    println!(
                        "<- mirror control message type={other} ({} bytes)",
                        body.len()
                    );
                }
            }
        }

        if got_config
            && last_clipboard_poll.elapsed() >= Duration::from_millis(80)
            && let Some(bridge) = clipboard.as_mut()
        {
            last_clipboard_poll = Instant::now();
            match bridge.poll_local_text() {
                Ok(Some(text)) => {
                    let message =
                        ProtoClipboard::from_text(active_session_id, active_screen_id, &text);
                    send_control(&mut channel, MSG_CLIPBOARD, &message.encode())?;
                    println!(
                        "-> mirror clipboard sent to phone ({} chars)",
                        text.chars().count()
                    );
                }
                Ok(None) => {}
                Err(error) => eprintln!("<- failed to read local clipboard for mirror: {error}"),
            }
        }

        if let Some(rx) = input_rx {
            // Wait on local input instead of a socket read so a click or drag wakes
            // the worker as soon as it is queued. Continue polling peer traffic on timeout.
            let first = match rx.recv_timeout(INTERACTIVE_POLL_INTERVAL) {
                Ok(cmd) => Some(cmd),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    input_rx = None;
                    channel.socket.set_nonblocking(false)?;
                    None
                }
            };
            for cmd in first.into_iter().chain(rx.try_iter().take(63)) {
                match cmd {
                    MirrorInputCommand::SubmitTrustResponse {
                        request_id,
                        ok,
                        data_hex,
                        error_code,
                    } => {
                        primary_bridge.submit_trust_response(request_id, ok, &data_hex, error_code);
                    }
                    MirrorInputCommand::UpdateTrustCapability {
                        rsa_pub_pkcs1_hex,
                        touch_id_available,
                    } => {
                        primary_bridge.update_trust_capability(
                            rsa_pub_pkcs1_hex.as_deref(),
                            touch_id_available,
                        );
                    }
                    other => {
                        match &other {
                            MirrorInputCommand::TrustBind { .. } => {
                                trust_tracker
                                    .emit(&mut on_state, "请在手机上确认绑定 Mac 触控 ID…");
                            }
                            MirrorInputCommand::TrustUnlock { .. } => {
                                trust_tracker.authenticating = true;
                                trust_tracker.emit(&mut on_state, "正在拉起 Mac 触控 ID 解锁…");
                            }
                            MirrorInputCommand::Drag {
                                session_id,
                                action,
                                files,
                                ..
                            } => {
                                if let Some(op) = drag_bridge_op_for(
                                    active_screen_id,
                                    *session_id,
                                    *action,
                                    files,
                                ) {
                                    handle_drag_bridge_op(
                                        op,
                                        &mut primary_bridge,
                                        &mut drag_tracker,
                                        &mut |screen_id, ev| {
                                            emit_to_screen(
                                                screen_id,
                                                child.as_ref(),
                                                &mut on_state,
                                                ev,
                                            );
                                        },
                                    );
                                }
                            }
                            _ => {}
                        }
                        dispatch_input(&mut channel, active_session_id, active_screen_id, &other)?;
                    }
                }
            }
        }
    }

    // Signal CloseScreen + WFD TEARDOWN + Kind-17 LOGI_CONN_DISCONNECT so the phone tears down
    // both the mirror control stream and Wi-Fi Display server before the next connection.
    let close_action = ProtoScreenAction {
        session_id: fresh_session_id(),
        screen_id: active_screen_id,
        action: ScreenActionKind::CloseScreen as u32,
        ..ProtoScreenAction::default()
    };
    let _ = send_control(&mut channel, MSG_SCREEN_ACTION, &close_action.encode());
    if let Some(worker) = &rtsp {
        worker.stop.store(true, Ordering::Relaxed);
    }
    'drain_close: for _ in 0..16 {
        let _ = primary_bridge.poll(options.identity_bundle.as_ref(), &|_| {});
        if let Ok(raws) = channel.poll_raw() {
            for raw in raws {
                if let Ok(Some(
                    ChannelPayload::Bytes(b) | ChannelPayload::Message { payload: b, .. },
                )) = channel.decode_channel_payload(&raw)
                    && let Ok((MSG_SCREEN_CONFIG_CHANGED, body)) = wire::decode_envelope(&b)
                    && let Ok(cfg) = ProtoScreenConfigurationChanged::decode(body)
                    && cfg.configuration == ScreenConfiguration::OnHide as u32
                {
                    break 'drain_close;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let _ = primary_bridge.send_disconnect(mirror_tx);
    for _ in 0..8 {
        let _ = primary_bridge.poll(options.identity_bundle.as_ref(), &|_| {});
        std::thread::sleep(Duration::from_millis(15));
    }
    drop(rtsp);
    Ok(())
}

// Keep FFI callback storage alive through the last WFD callback even on control errors.
struct VideoWorker {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

fn wfd_reconnect_delay(attempt: usize) -> Duration {
    match attempt {
        0 => Duration::from_millis(250),
        1 => Duration::from_millis(750),
        _ => Duration::from_millis(1_500),
    }
}

fn wait_for_wfd_retry(stop: &AtomicBool, delay: Duration) -> bool {
    let mut remaining = delay;
    while !remaining.is_zero() {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let slice = remaining.min(Duration::from_millis(50));
        std::thread::sleep(slice);
        remaining = remaining.saturating_sub(slice);
    }
    !stop.load(Ordering::Relaxed)
}

impl Drop for VideoWorker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

fn fresh_session_id() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1))
        .max(1)
}

fn send_control(
    channel: &mut ChannelClient,
    msg_type: u8,
    protobuf: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let env = wire::encode_envelope(msg_type, protobuf);
    channel.send_express(&env)
}

fn mouse_button_state(action: MouseAction) -> u32 {
    match action {
        MouseAction::LeftDown | MouseAction::LeftDoubleClick | MouseAction::Move => 1,
        MouseAction::RightDown => 512,
        _ => 0,
    }
}

fn dispatch_input(
    channel: &mut ChannelClient,
    session_id: u64,
    screen_id: u32,
    cmd: &MirrorInputCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        MirrorInputCommand::Mouse {
            action,
            x,
            y,
            scroll_delta,
        } => {
            // Match the official client and HyperClix: desktop mouse events use
            // ProtoMouse rather than touch injection so an EditText click isn't
            // treated as a finger tap that opens the phone IME.
            let msg = ProtoMouse {
                session_id,
                screen_id,
                action: *action,
                state: mouse_button_state(*action),
                x: *x,
                y: *y,
                scroll_delta: *scroll_delta,
                event_time: crate::now_millis(),
            };
            send_control(channel, MSG_MOUSE, &msg.encode())
        }
        MirrorInputCommand::Touch { action, x, y } => {
            let msg = ProtoFinger::single(session_id, screen_id, *action, *x, *y);
            send_control(channel, MSG_FINGER, &msg.encode())
        }
        MirrorInputCommand::TouchFrame(frame) => {
            let msg = ProtoFinger {
                session_id,
                screen_id,
                ..frame.clone()
            };
            send_control(channel, MSG_FINGER, &msg.encode())
        }
        MirrorInputCommand::Command { command_type, down } => {
            let msg = ProtoCommand {
                screen_id,
                down: *down,
                command_type: *command_type,
            };
            send_control(channel, MSG_COMMAND, &msg.encode())
        }
        MirrorInputCommand::Key {
            code,
            meta,
            down,
            text,
        } => {
            let msg = ProtoKeyboard {
                session_id,
                screen_id,
                key_event: (*code != 0).then_some(ProtoKeyEvent {
                    code: *code,
                    meta_info: *meta,
                    down: *down,
                }),
                text: text.clone(),
                is_android_key: *code != 0,
            };
            send_control(channel, MSG_KEYBOARD, &msg.encode())
        }
        MirrorInputCommand::TrustBind { unlock_ui } => {
            let msg = DuoScreenTrust::bind_request(fresh_session_id(), *unlock_ui);
            send_control(channel, MSG_TRUST, &msg.encode())
        }
        MirrorInputCommand::TrustUnlock { unlock_ui } => {
            let msg = DuoScreenTrust::auth_request(fresh_session_id(), *unlock_ui);
            send_control(channel, MSG_TRUST, &msg.encode())
        }
        MirrorInputCommand::Drag {
            session_id,
            action,
            x,
            y,
            files,
            text,
        } => {
            let msg = build_proto_drag(
                *session_id,
                *action,
                screen_id,
                *x,
                *y,
                files,
                text.as_deref(),
            );
            if *action != DragAction::Move {
                println!(
                    "-> mirror drag action={action:?} session={session_id} screen={screen_id} pos=({x},{y}) files={} text_len={}",
                    files.len(),
                    text.as_deref().map_or(0, str::len)
                );
            }
            send_control(channel, MSG_DRAG, &msg.encode())
        }
        MirrorInputCommand::ResizeApplication { .. }
        | MirrorInputCommand::SubmitTrustResponse { .. }
        | MirrorInputCommand::UpdateTrustCapability { .. } => Ok(()),
    }
}

pub(super) enum DragBridgeOp {
    Enqueue {
        screen_id: u32,
        session_id: u64,
        paths: Vec<PathBuf>,
    },
    Cancel {
        session_id: u64,
    },
}

pub(super) fn drag_bridge_op_for(
    screen_id: u32,
    session_id: u64,
    action: DragAction,
    files: &[DragFileEntry],
) -> Option<DragBridgeOp> {
    match action {
        DragAction::Drop if !files.is_empty() => Some(DragBridgeOp::Enqueue {
            screen_id,
            session_id,
            paths: files.iter().map(|f| PathBuf::from(&f.path)).collect(),
        }),
        DragAction::Cancel | DragAction::Clean => Some(DragBridgeOp::Cancel { session_id }),
        _ => None,
    }
}

struct PendingDragUpload {
    screen_id: u32,
    paths: Vec<PathBuf>,
    enqueued_at: Instant,
}

#[derive(Clone)]
struct SynergyUploadContext {
    identity_bundle: Option<IdentityCertBundle>,
    tx: mpsc::Sender<SynergyEvent>,
}

#[derive(Default)]
struct DragSessionTracker {
    awaiting_finish: HashMap<u64, PendingDragUpload>,
    outgoing: HashMap<u64, (usize, usize, u32)>,
    incoming_screens: HashMap<u64, u32>,
    last_incoming_screen: Option<u32>,
}

impl DragSessionTracker {
    fn drain_expired_awaiting_finish(&mut self, timeout: Duration) -> Vec<(u64, u32)> {
        let mut expired = Vec::new();
        self.awaiting_finish.retain(|&session_id, pending| {
            if pending.enqueued_at.elapsed() >= timeout {
                expired.push((session_id, pending.screen_id));
                false
            } else {
                true
            }
        });
        expired
    }
}

fn emit_to_screen(
    screen_id: u32,
    child: Option<&Subscreen>,
    on_main: &mut impl FnMut(MirrorStateEvent),
    event: MirrorStateEvent,
) {
    if let Some(sub) = child.filter(|s| s.owns_screen(screen_id)) {
        sub.emit_state(event);
    } else {
        on_main(event);
    }
}

fn handle_drag_bridge_op(
    op: DragBridgeOp,
    primary_bridge: &mut MirrorPrimaryBridge,
    tracker: &mut DragSessionTracker,
    emit: &mut impl FnMut(u32, MirrorStateEvent),
) {
    match op {
        DragBridgeOp::Enqueue {
            screen_id,
            session_id,
            paths,
        } => {
            let mut valid_paths = Vec::with_capacity(paths.len());
            for path in paths {
                match std::fs::metadata(&path) {
                    Ok(meta) if meta.is_file() => valid_paths.push(path),
                    Ok(_) => {}
                    Err(err) => {
                        emit(
                            screen_id,
                            MirrorStateEvent::DragStatus {
                                session_id,
                                phase: "failed".to_owned(),
                                message: format!("无法读取拖入文件 {}: {err}", path.display()),
                            },
                        );
                        return;
                    }
                }
            }
            let count = valid_paths.len();
            if count == 0 {
                emit(
                    screen_id,
                    MirrorStateEvent::DragStatus {
                        session_id,
                        phase: "failed".to_owned(),
                        message: "没有可发送的常规文件".to_owned(),
                    },
                );
                return;
            }
            tracker.awaiting_finish.insert(
                session_id,
                PendingDragUpload {
                    screen_id,
                    paths: valid_paths,
                    enqueued_at: Instant::now(),
                },
            );
            let message = if count == 1 {
                "正在投放文件到手机…".to_owned()
            } else {
                format!("正在投放 {count} 个文件到手机…")
            };
            emit(
                screen_id,
                MirrorStateEvent::DragStatus {
                    session_id,
                    phase: "sending".to_owned(),
                    message,
                },
            );
        }
        DragBridgeOp::Cancel { session_id } => {
            primary_bridge.cancel_drag_session(session_id);
            let cancelled_screen = tracker
                .awaiting_finish
                .remove(&session_id)
                .map(|p| p.screen_id)
                .or_else(|| tracker.outgoing.remove(&session_id).map(|(_, _, s)| s));
            if let Some(screen_id) = cancelled_screen {
                emit(
                    screen_id,
                    MirrorStateEvent::DragStatus {
                        session_id,
                        phase: "cancelled".to_owned(),
                        message: "已取消文件投放".to_owned(),
                    },
                );
            }
        }
    }
}

fn handle_synergy_event(
    event: SynergyEvent,
    tracker: &mut DragSessionTracker,
    emit: &mut impl FnMut(u32, MirrorStateEvent),
) {
    match event {
        SynergyEvent::FileSent {
            session_id,
            filename,
            ..
        } => {
            if let Some((remaining, total, screen_id)) = tracker.outgoing.get_mut(&session_id) {
                *remaining = remaining.saturating_sub(1);
                let target_screen = *screen_id;
                let total_files = *total;
                if *remaining == 0 {
                    tracker.outgoing.remove(&session_id);
                    let message = if total_files <= 1 {
                        format!("已投放 {filename}")
                    } else {
                        format!("已投放 {total_files} 个文件")
                    };
                    emit(
                        target_screen,
                        MirrorStateEvent::DragStatus {
                            session_id,
                            phase: "sent".to_owned(),
                            message,
                        },
                    );
                }
            }
        }
        SynergyEvent::SendFailed {
            session_id,
            filename,
            error,
        } => {
            let screen_id = tracker
                .outgoing
                .remove(&session_id)
                .map_or(0, |(_, _, s)| s);
            emit(
                screen_id,
                MirrorStateEvent::DragStatus {
                    session_id,
                    phase: "failed".to_owned(),
                    message: format!("投放 {filename} 失败: {error}"),
                },
            );
        }
        SynergyEvent::FileReceived {
            session_id,
            filename,
            path,
            bytes,
        } => {
            let screen_id = tracker
                .incoming_screens
                .get(&session_id)
                .copied()
                .or(tracker.last_incoming_screen)
                .unwrap_or(0);
            emit(
                screen_id,
                MirrorStateEvent::DragFileReceived {
                    session_id,
                    filename,
                    path: path.to_string_lossy().into_owned(),
                    bytes,
                },
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn handle_incoming_drag(
    drag: &ProtoDrag,
    primary_bridge: &mut MirrorPrimaryBridge,
    tracker: &mut DragSessionTracker,
    synergy_ctx: &SynergyUploadContext,
    emit: &mut impl FnMut(u32, MirrorStateEvent),
) {
    let file_count = drag.data.as_ref().map_or(0, |d| d.files.len());
    println!(
        "<- mirror drag action={:?} session={} screen={} acceptable={} files={} shadow={}",
        drag.action,
        drag.session_id,
        drag.screen_id,
        drag.acceptable,
        file_count,
        drag.shadow.len()
    );
    match drag.action {
        DragAction::Acceptable => {
            let screen_id = tracker
                .outgoing
                .get(&drag.session_id)
                .map_or(drag.screen_id, |(_, _, s)| *s);
            emit(
                screen_id,
                MirrorStateEvent::DragAcceptable {
                    session_id: drag.session_id,
                    acceptable: drag.acceptable,
                },
            );
        }
        DragAction::Start => {
            tracker
                .incoming_screens
                .insert(drag.session_id, drag.screen_id);
            tracker.last_incoming_screen = Some(drag.screen_id);
            let mut files = Vec::new();
            let mut text = None;
            if let Some(clip) = &drag.data {
                for f in &clip.files {
                    files.push(DragFileEntry {
                        path: f.url.clone(),
                        name: f.name.clone(),
                        size: f.size,
                    });
                }
                for item in &clip.items {
                    if item.format == ClipDataFormat::Text && !item.content.is_empty() {
                        text = Some(String::from_utf8_lossy(&item.content).into_owned());
                        break;
                    }
                }
            }
            let shadow_base64 = (!drag.shadow.is_empty())
                .then(|| base64::engine::general_purpose::STANDARD.encode(&drag.shadow));
            emit(
                drag.screen_id,
                MirrorStateEvent::DragFromPhone {
                    session_id: drag.session_id,
                    screen_id: drag.screen_id,
                    action: "start".to_owned(),
                    files,
                    text,
                    shadow_base64,
                },
            );
        }
        DragAction::Shadow => {
            if !drag.shadow.is_empty() {
                let screen_id = tracker
                    .incoming_screens
                    .get(&drag.session_id)
                    .copied()
                    .unwrap_or(drag.screen_id);
                let shadow_base64 =
                    Some(base64::engine::general_purpose::STANDARD.encode(&drag.shadow));
                emit(
                    screen_id,
                    MirrorStateEvent::DragFromPhone {
                        session_id: drag.session_id,
                        screen_id,
                        action: "shadow".to_owned(),
                        files: Vec::new(),
                        text: None,
                        shadow_base64,
                    },
                );
            }
        }
        DragAction::Finish => {
            if let Some(pending) = tracker.awaiting_finish.remove(&drag.session_id) {
                let count = pending.paths.len();
                let screen_id = pending.screen_id;
                match primary_bridge.start_outbound_synergy(
                    drag.session_id,
                    pending.paths,
                    synergy_ctx.identity_bundle.as_ref(),
                    synergy_ctx.tx.clone(),
                ) {
                    Ok(()) => {
                        tracker
                            .outgoing
                            .insert(drag.session_id, (count, count, screen_id));
                    }
                    Err(error) => {
                        emit(
                            screen_id,
                            MirrorStateEvent::DragStatus {
                                session_id: drag.session_id,
                                phase: "failed".to_owned(),
                                message: format!("发起协同传输失败: {error}"),
                            },
                        );
                    }
                }
                return;
            }
            let screen_id = tracker
                .incoming_screens
                .remove(&drag.session_id)
                .unwrap_or(drag.screen_id);
            emit(
                screen_id,
                MirrorStateEvent::DragFromPhone {
                    session_id: drag.session_id,
                    screen_id,
                    action: "finish".to_owned(),
                    files: Vec::new(),
                    text: None,
                    shadow_base64: None,
                },
            );
        }
        DragAction::Cancel | DragAction::Clean => {
            primary_bridge.cancel_drag_session(drag.session_id);
            if drag.session_id == 0 {
                let mut cancelled: Vec<(u64, u32)> = tracker
                    .awaiting_finish
                    .drain()
                    .map(|(sid, p)| (sid, p.screen_id))
                    .collect();
                cancelled.extend(tracker.outgoing.drain().map(|(sid, (_, _, s))| (sid, s)));
                for (sid, s) in cancelled {
                    emit(
                        s,
                        MirrorStateEvent::DragStatus {
                            session_id: sid,
                            phase: "cancelled".to_owned(),
                            message: "手机已取消文件投放".to_owned(),
                        },
                    );
                }
            } else {
                let cancelled_screen = tracker
                    .awaiting_finish
                    .remove(&drag.session_id)
                    .map(|p| p.screen_id)
                    .or_else(|| tracker.outgoing.remove(&drag.session_id).map(|(_, _, s)| s));
                if let Some(s) = cancelled_screen {
                    emit(
                        s,
                        MirrorStateEvent::DragStatus {
                            session_id: drag.session_id,
                            phase: "cancelled".to_owned(),
                            message: "手机已取消文件投放".to_owned(),
                        },
                    );
                }
            }
            let screen_id = tracker
                .incoming_screens
                .remove(&drag.session_id)
                .unwrap_or(drag.screen_id);
            let action = if drag.action == DragAction::Clean {
                "clean"
            } else {
                "cancel"
            };
            emit(
                screen_id,
                MirrorStateEvent::DragFromPhone {
                    session_id: drag.session_id,
                    screen_id,
                    action: action.to_owned(),
                    files: Vec::new(),
                    text: None,
                    shadow_base64: None,
                },
            );
        }
        DragAction::Enter | DragAction::Leave | DragAction::Move | DragAction::Drop => {}
    }
}

fn build_proto_drag(
    session_id: u64,
    action: DragAction,
    screen_id: u32,
    x: i32,
    y: i32,
    files: &[DragFileEntry],
    text: Option<&str>,
) -> ProtoDrag {
    let include_data = matches!(
        action,
        DragAction::Start | DragAction::Enter | DragAction::Drop
    );
    let data = if include_data && (!files.is_empty() || text.is_some_and(|t| !t.is_empty())) {
        let clip_files = files
            .iter()
            .map(|entry| ProtoClipDataFile {
                url: file_path_to_url(&entry.path),
                name: entry.name.clone(),
                size: entry.size,
                icon: Vec::new(),
            })
            .collect();
        let mut items = Vec::new();
        if let Some(t) = text.filter(|t| !t.is_empty()) {
            let bytes = t.as_bytes().to_vec();
            let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            items.push(ProtoClipDataItem {
                format: ClipDataFormat::Text,
                content: bytes,
                url: String::new(),
                size,
                text_type: "text/plain".to_owned(),
            });
        }
        Some(ProtoClipData {
            files: clip_files,
            items,
        })
    } else {
        None
    };
    ProtoDrag {
        session_id,
        action,
        screen_id,
        x,
        y,
        data,
        shadow: Vec::new(),
        acceptable: false,
    }
}

fn file_path_to_url(path: &str) -> String {
    if path.starts_with("file://") || path.starts_with("content://") {
        return path.to_owned();
    }
    let mut out = String::with_capacity(path.len() + 16);
    out.push_str("file://");
    for &b in path.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("%{b:02X}"));
        }
    }
    out
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct TrustUiTracker {
    has_local_key: bool,
    locked: bool,
    bound: bool,
    enable_status: u32,
    authenticating: bool,
    auto_unlock_sent: bool,
    status_received: bool,
    re_queried_after_config: bool,
    status_retry_count: u8,
    next_status_retry_at: Option<Instant>,
}

impl TrustUiTracker {
    fn new(has_local_key: bool) -> Self {
        Self {
            has_local_key,
            bound: has_local_key,
            ..Self::default()
        }
    }

    fn poll_status_retry(&mut self, channel: &mut ChannelClient) {
        if let Some(due) = self.next_status_retry_at
            && Instant::now() >= due
            && self.status_retry_count < 3
        {
            self.status_retry_count += 1;
            self.next_status_retry_at = None;
            let q = DuoScreenTrust::status_query(fresh_session_id());
            let _ = send_control(channel, MSG_TRUST, &q.encode());
        }
    }

    fn apply_status_event(&mut self, enable_status: u32, bind_status: u32) {
        self.status_received = true;
        self.enable_status = enable_status;
        match bind_status {
            0 => {
                self.bound = true;
                self.status_retry_count = 0;
                self.next_status_retry_at = None;
            }
            1 => {
                self.bound = false;
                self.next_status_retry_at = None;
            }
            2 if self.has_local_key => {
                // `bind_status == 2` can be a transient check failure before MiTrustService settles.
                self.bound = true;
                if self.status_retry_count < 3 {
                    self.next_status_retry_at = Some(Instant::now() + Duration::from_millis(1200));
                }
            }
            _ => {
                self.bound = false;
            }
        }
        println!(
            "<- mirror Duo_Screen_Trust status: enable={enable_status} bind_status={bind_status} (bound={})",
            self.bound
        );
    }

    fn apply_keyguard_lock(&mut self, locked: bool) -> &'static str {
        self.locked = locked;
        if !locked {
            self.authenticating = false;
            self.auto_unlock_sent = false;
        }
        if locked { "手机已锁屏" } else { "" }
    }

    fn apply_auth_event(&mut self, code: u32) -> &'static str {
        self.authenticating = false;
        if code == 0 {
            if self.locked {
                "触控 ID 验证通过，正在解锁手机…"
            } else {
                ""
            }
        } else {
            "触控 ID 解锁已取消或失败，可点击重试"
        }
    }

    fn on_keyguard_lock(
        &mut self,
        locked: bool,
        channel: &mut ChannelClient,
        on_state: &mut impl FnMut(MirrorStateEvent),
    ) {
        let note = self.apply_keyguard_lock(locked);
        self.maybe_auto_unlock(channel);
        self.emit(on_state, note);
    }

    fn on_trust_message(
        &mut self,
        msg: &DuoScreenTrust,
        channel: &mut ChannelClient,
        on_state: &mut impl FnMut(MirrorStateEvent),
    ) {
        match msg.msg_type {
            trust_msg_type::STATUS_EVENT => {
                if let Some(status) = &msg.status_event
                    && let Some(auth) = &status.auth
                {
                    self.apply_status_event(auth.enable_status, auth.bind_status);
                    self.maybe_auto_unlock(channel);
                    let note = if !self.locked {
                        ""
                    } else if self.authenticating {
                        "请使用 Mac 触控 ID 解锁手机…"
                    } else if self.bound {
                        "手机已锁屏，等待触控 ID 验证"
                    } else {
                        "首次使用需在手机上绑定 Mac 触控 ID"
                    };
                    self.emit(on_state, note);
                }
            }
            trust_msg_type::BIND_EVENT => {
                if let Some(ev) = &msg.bind_event {
                    println!(
                        "<- mirror Duo_Screen_Trust bind_event: unbind={} code={}",
                        ev.unbind, ev.code
                    );
                    if !ev.unbind && ev.code == 0 {
                        self.bound = true;
                        self.auto_unlock_sent = false;
                        self.maybe_auto_unlock(channel);
                        self.emit(on_state, "触控 ID 绑定成功");
                    } else if ev.code != 0 {
                        self.emit(on_state, &format!("绑定未完成 (code={})", ev.code));
                    }
                    let q = DuoScreenTrust::status_query(fresh_session_id());
                    let _ = send_control(channel, MSG_TRUST, &q.encode());
                }
            }
            trust_msg_type::AUTH_EVENT => {
                if let Some(ev) = &msg.auth_event {
                    println!("<- mirror Duo_Screen_Trust auth_event: code={}", ev.code);
                    let note = self.apply_auth_event(ev.code);
                    self.emit(on_state, note);
                }
            }
            other => {
                println!("<- mirror Duo_Screen_Trust type={other}");
            }
        }
    }

    fn maybe_auto_unlock(&mut self, channel: &mut ChannelClient) {
        if self.locked
            && self.status_received
            && self.enable_status == 1
            && self.bound
            && !self.auto_unlock_sent
        {
            self.auto_unlock_sent = true;
            self.authenticating = true;
            println!("-> mirror requesting Mac Touch ID phone unlock");
            let req = DuoScreenTrust::auth_request(fresh_session_id(), true);
            if let Err(err) = send_control(channel, MSG_TRUST, &req.encode()) {
                self.authenticating = false;
                eprintln!("-> failed to send Duo_Screen_Trust auth_request: {err}");
            }
        }
    }

    fn emit(&self, on_state: &mut impl FnMut(MirrorStateEvent), message: &str) {
        on_state(MirrorStateEvent::TrustStatus {
            locked: self.locked,
            bound: self.bound,
            enable_status: self.enable_status,
            authenticating: self.authenticating,
            message: message.to_owned(),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use mc_mirror::wire::MouseAction;

    use super::{TrustUiTracker, mouse_button_state, wait_for_wfd_retry, wfd_reconnect_delay};

    #[test]
    fn trust_ui_tracker_keeps_bound_on_transient_status_2_until_confirmed() {
        let mut tracker = TrustUiTracker::new(true);
        assert!(tracker.bound);

        tracker.apply_status_event(1, 2);
        assert!(tracker.bound);
        assert!(tracker.next_status_retry_at.is_some());

        tracker.apply_status_event(1, 0);
        assert!(tracker.bound);
        assert!(tracker.next_status_retry_at.is_none());

        tracker.apply_status_event(1, 1);
        assert!(!tracker.bound);
        assert!(tracker.next_status_retry_at.is_none());

        let mut unbound_tracker = TrustUiTracker::new(false);
        unbound_tracker.apply_status_event(1, 2);
        assert!(!unbound_tracker.bound);
    }

    #[test]
    fn auth_event_zero_keeps_locked_until_keyguard_unlocks_and_sets_unlock_ui_flag() {
        let mut tracker = TrustUiTracker::new(true);
        assert_eq!(tracker.apply_keyguard_lock(true), "手机已锁屏");
        tracker.authenticating = true;
        tracker.auto_unlock_sent = true;

        let msg = tracker.apply_auth_event(0);
        assert!(tracker.locked);
        assert!(!tracker.authenticating);
        assert_eq!(msg, "触控 ID 验证通过，正在解锁手机…");

        assert_eq!(tracker.apply_keyguard_lock(false), "");
        assert!(!tracker.locked);
        assert!(!tracker.auto_unlock_sent);

        let encoded = mc_mirror::wire::DuoScreenTrust::auth_request(1234, true).encode();
        let fields = mc_proto::pb::decode(&encoded).unwrap();
        let auth_action = mc_proto::pb::bytes(&fields, 7).unwrap();
        let action_fields = mc_proto::pb::decode(auth_action).unwrap();
        assert_eq!(mc_proto::pb::varint(&action_fields, 5), Some(1));
    }

    #[test]
    fn build_proto_drag_encodes_percent_encoded_file_urls_and_skips_data_on_move() {
        use super::{DragAction, DragFileEntry, build_proto_drag};
        let files = vec![DragFileEntry {
            path: "/Users/demo/我的 图片.png".to_owned(),
            name: "我的 图片.png".to_owned(),
            size: 1234,
        }];
        let drop = build_proto_drag(99, DragAction::Drop, 2, 300, 800, &files, None);
        let clip = drop.data.expect("drop includes ProtoClipData");
        assert_eq!(clip.files.len(), 1);
        assert!(clip.files[0].url.starts_with("file:///Users/demo/"));
        assert!(clip.files[0].url.contains("%20"));
        assert_eq!(clip.files[0].name, "我的 图片.png");
        assert_eq!(clip.files[0].size, 1234);

        let moved = build_proto_drag(99, DragAction::Move, 2, 310, 810, &files, None);
        assert!(moved.data.is_none());
        assert_eq!((moved.x, moved.y), (310, 810));
    }

    #[test]
    fn synergy_tag_formats_and_parses_session_id() {
        let tag = crate::receive_probe::format_synergy_tag(4242, 3);
        assert_eq!(tag, "{\n    \"sessionId\": 4242,\n    \"count\": 3\n}");
        assert_eq!(crate::receive_probe::parse_synergy_session_id(&tag), 4242);
        assert_eq!(
            crate::receive_probe::parse_synergy_session_id("not-json"),
            0
        );
    }

    #[test]
    fn wfd_reconnect_backoff_is_bounded_and_honors_stop() {
        assert_eq!(wfd_reconnect_delay(0), Duration::from_millis(250));
        assert_eq!(wfd_reconnect_delay(1), Duration::from_millis(750));
        assert_eq!(wfd_reconnect_delay(2), Duration::from_millis(1_500));
        assert_eq!(wfd_reconnect_delay(99), Duration::from_millis(1_500));

        let stop = AtomicBool::new(true);
        assert!(!wait_for_wfd_retry(&stop, Duration::from_millis(10)));
    }

    #[test]
    fn desktop_mouse_state_marks_held_buttons() {
        assert_eq!(mouse_button_state(MouseAction::LeftDown), 1);
        assert_eq!(mouse_button_state(MouseAction::LeftDoubleClick), 1);
        assert_eq!(mouse_button_state(MouseAction::Move), 1);
        assert_eq!(mouse_button_state(MouseAction::LeftUp), 0);
        assert_eq!(mouse_button_state(MouseAction::RightDown), 512);
        assert_eq!(mouse_button_state(MouseAction::RightUp), 0);
        assert_eq!(mouse_button_state(MouseAction::WheelForward), 0);
    }
}
