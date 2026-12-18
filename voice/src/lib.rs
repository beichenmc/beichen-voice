#![forbid(unsafe_code)]
//! `voice` — Independent Rust/WASM proximity-voice guest plugin (compat v20).
//!
//! Runs zero voice-chat logic in `beichenmc` core: uses only the generic
//! capability-gated `beichenmc:udp@0.1.0` off-tick datagram interface and
//! standard `beichenmc:plugin@0.14.0` custom payload / player APIs.
//!
//! Performance profile (50+ players):
//! - Exactly 1 `udp.recv-batch` WIT call per tick (no syscall; drains host ring).
//! - `server.online-players` is called ONLY when datagrams arrived or on the
//!   1-second housekeeping cadence (zero wasted snapshots while silent).
//! - Per-player permissions are cached on join and refreshed every 5 seconds.
//! - All outbound datagrams are flushed in a single `udp.send-batch` call per tick.

use std::collections::HashSet;
use std::sync::LazyLock;

use beichen_plugin_bindings::Guest;
use beichen_plugin_bindings::bindings;
use beichen_plugin_bindings::bindings::beichenmc::plugin::commands::{CommandSender, SenderKind};
use beichen_plugin_bindings::bindings::beichenmc::plugin::events::{self, Event, EventKind};
use beichen_plugin_bindings::bindings::beichenmc::plugin::types::{ChatTarget, GameMode, Priority};
use beichen_plugin_bindings::bindings::beichenmc::plugin::{
    clock, egress, log, player, scheduler, server, storage,
};
use beichen_plugin_bindings::bindings::udp::{self, Datagram};
use parking_lot::Mutex;
use uuid::Uuid;
use voice_core::config::VoiceConfig;
use voice_core::engine::{EngineAction, PlayerPerms, PlayerPos, VoiceEngine};
use voice_core::wire::INCOMING_CHANNELS;

const MAX_RECV_PER_TICK: u32 = 512;
const HOUSEKEEPING_PERIOD_TICKS: u64 = 20;
const PERM_REFRESH_PERIOD_TICKS: u64 = 100;

struct Runtime {
    engine: VoiceEngine,
    udp_handle: Option<u64>,
    tick_task_id: Option<u32>,
    ticks: u64,
    /// Online players currently in spectator mode (maintained via join/quit/GameModeChange)
    /// so per-participant `player::position` lookups avoid `server::online_players()` copies.
    spectators: HashSet<Uuid>,
}

static RUNTIME: LazyLock<Mutex<Option<Runtime>>> = LazyLock::new(|| Mutex::new(None));

fn fetch_perms(uuid_str: &str) -> PlayerPerms {
    PlayerPerms {
        speak: player::has_permission(uuid_str, "voicechat.speak"),
        listen: player::has_permission(uuid_str, "voicechat.listen"),
        groups: player::has_permission(uuid_str, "voicechat.groups"),
        admin: player::has_permission(uuid_str, "voicechat.admin"),
    }
}

fn snapshot_positions_all() -> Vec<PlayerPos> {
    server::online_players()
        .into_iter()
        .filter_map(|p| {
            let uuid = Uuid::parse_str(&p.uuid).ok()?;
            Some(PlayerPos {
                uuid,
                world: p.world,
                x: p.x,
                y: p.y,
                z: p.z,
                is_spectator: p.game_mode.eq_ignore_ascii_case("spectator"),
            })
        })
        .collect()
}

fn snapshot_positions_for(participants: &[(Uuid, bool)]) -> Vec<PlayerPos> {
    let mut out = Vec::with_capacity(participants.len());
    for &(uuid, is_spectator) in participants {
        if let Some(loc) = player::position(&uuid.to_string()) {
            out.push(PlayerPos {
                uuid,
                world: loc.world,
                x: loc.pos.x,
                y: loc.pos.y,
                z: loc.pos.z,
                is_spectator,
            });
        }
    }
    out
}

/// Start or stop the 1-tick timer lazily based on whether any voice session or login timeout is active.
fn sync_tick_timer() {
    let transition = {
        let mut guard = RUNTIME.lock();
        let Some(rt) = guard.as_mut() else {
            return;
        };
        let want = rt.engine.needs_tick_timer();
        if want && rt.tick_task_id.is_none() {
            // Reserve start outside lock below; schedule immediately.
            Some(true)
        } else if !want && rt.tick_task_id.is_some() {
            let id = rt.tick_task_id.take();
            rt.ticks = 0;
            if let Some(tid) = id {
                drop(guard);
                scheduler::cancel_task(tid);
            }
            return;
        } else {
            None
        }
    };
    if transition == Some(true) {
        let tid = scheduler::run_task_timer(1, 1);
        let mut guard = RUNTIME.lock();
        if let Some(rt) = guard.as_mut() {
            if rt.engine.needs_tick_timer() && rt.tick_task_id.is_none() {
                rt.tick_task_id = Some(tid);
            } else {
                drop(guard);
                scheduler::cancel_task(tid);
            }
        } else {
            drop(guard);
            scheduler::cancel_task(tid);
        }
    }
}

/// Render MiniMessage to MC 26.4 JSON while protecting `<player>` placeholders
/// from being stripped by older `beichen-plugin-fmt` releases (pre-v0.4.14).
fn render_mm(mm: &str) -> String {
    if !mm.contains("<player>") {
        return beichen_plugin_fmt::minimessage_to_json(mm);
    }
    const SENTINEL: &str = "__BC_PLAYER_ARG__";
    let protected = mm.replace("<player>", SENTINEL);
    beichen_plugin_fmt::minimessage_to_json(&protected).replace(SENTINEL, "<player>")
}

fn flush_actions(udp_handle: Option<u64>, actions: Vec<EngineAction>) {
    let mut udp_out: Vec<Datagram> = Vec::new();
    for act in actions {
        match act {
            EngineAction::SendPluginMessage {
                player: uuid,
                channel,
                data,
            } => {
                egress::send_plugin_message(&uuid.to_string(), &channel, &data);
            }
            EngineAction::SendUdp { peer, data } => {
                udp_out.push(Datagram { peer, data });
            }
            EngineAction::SendChat {
                player: uuid,
                minimessage,
            } => {
                let target = ChatTarget::Player(uuid.to_string());
                server::send_chat(&target, &render_mm(&minimessage));
            }
            EngineAction::KickPlayer {
                player: uuid,
                reason_mm,
            } => {
                player::kick(
                    &uuid.to_string(),
                    &render_mm(&reason_mm),
                );
            }
        }
    }
    if !udp_out.is_empty()
        && let Some(h) = udp_handle
    {
        let _ = udp::send_batch(h, &udp_out);
    }
}

fn parse_port_from_addr(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')?.1.parse::<u16>().ok()
}

struct VoiceChatPlugin;

impl Guest for VoiceChatPlugin {
    fn on_enable() {
        let cfg_text = storage::read_config("voicechat-server.properties").unwrap_or_default();
        let config = VoiceConfig::parse_properties(&cfg_text);
        let bind_addr = config.socket_bind_addr();

        let (udp_handle, bound_port) = match udp::bind(&bind_addr) {
            Ok((handle, actual_addr)) => {
                let port = parse_port_from_addr(&actual_addr).unwrap_or(config.port);
                log::log(
                    log::Level::Info,
                    &format!(
                        "voicechat: listening on UDP {actual_addr} (compat=20, max_distance={:.0}, whisper={:.0}, host='{}')",
                        config.max_voice_distance, config.whisper_distance, config.voice_host
                    ),
                );
                (Some(handle), port)
            }
            Err(err) => {
                log::log(
                    log::Level::Error,
                    &format!("voicechat: failed to bind UDP {bind_addr}: {err}"),
                );
                (None, config.port)
            }
        };

        events::register(EventKind::PlayerJoin, Priority::Monitor, false);
        events::register(EventKind::PlayerQuit, Priority::Monitor, false);
        events::register(EventKind::GameModeChange, Priority::Monitor, false);
        events::register(EventKind::PluginMessage, Priority::Normal, false);

        for ch in INCOMING_CHANNELS {
            if !events::register_incoming_channel(ch) {
                log::log(
                    log::Level::Warn,
                    &format!("voicechat: failed to register incoming channel {ch}"),
                );
            }
        }

        let force_vc = config.force_voice_chat;
        let mut engine = VoiceEngine::new(config, bound_port);
        let mut spectators = HashSet::new();

        // Seed any already-online players (e.g. hot reload).
        let now_ms = clock::now_millis();
        let mut init_actions = Vec::new();
        for p in server::online_players() {
            if let Ok(uuid) = Uuid::parse_str(&p.uuid) {
                if p.game_mode.eq_ignore_ascii_case("spectator") {
                    spectators.insert(uuid);
                }
                let perms = if force_vc {
                    fetch_perms(&p.uuid)
                } else {
                    PlayerPerms::default()
                };
                init_actions.extend(engine.on_player_join(uuid, p.name, perms, now_ms));
            }
        }
        flush_actions(udp_handle, init_actions);

        let tick_task_id = engine
            .needs_tick_timer()
            .then(|| scheduler::run_task_timer(1, 1));
        *RUNTIME.lock() = Some(Runtime {
            engine,
            udp_handle,
            tick_task_id,
            ticks: 0,
            spectators,
        });
    }

    fn on_disable() {
        for ch in INCOMING_CHANNELS {
            events::unregister_incoming_channel(ch);
        }
        let prev = RUNTIME.lock().take();
        if let Some(rt) = prev {
            if let Some(tid) = rt.tick_task_id {
                scheduler::cancel_task(tid);
            }
            if let Some(h) = rt.udp_handle {
                udp::close(h);
            }
        }
        log::log(log::Level::Info, "voicechat: disabled");
    }

    fn on_event(_handler: u32, event: Event) -> Event {
        let now_ms = clock::now_millis();
        match &event {
            Event::PlayerJoin(e) => {
                if let Ok(uuid) = Uuid::parse_str(&e.player) {
                    let info = server::get_player_info(&e.player);
                    let (name, is_spectator) = match info {
                        Some(i) => (i.name, i.game_mode.eq_ignore_ascii_case("spectator")),
                        None => (e.player.clone(), false),
                    };
                    let force_vc = RUNTIME
                        .lock()
                        .as_ref()
                        .is_some_and(|rt| rt.engine.config.force_voice_chat);
                    let perms = if force_vc {
                        fetch_perms(&e.player)
                    } else {
                        PlayerPerms::default()
                    };
                    let (handle, actions) = {
                        let mut guard = RUNTIME.lock();
                        let Some(rt) = guard.as_mut() else {
                            return event;
                        };
                        if is_spectator {
                            rt.spectators.insert(uuid);
                        } else {
                            rt.spectators.remove(&uuid);
                        }
                        (rt.udp_handle, rt.engine.on_player_join(uuid, name, perms, now_ms))
                    };
                    sync_tick_timer();
                    flush_actions(handle, actions);
                }
            }
            Event::PlayerQuit(e) => {
                if let Ok(uuid) = Uuid::parse_str(&e.player) {
                    let (handle, actions) = {
                        let mut guard = RUNTIME.lock();
                        let Some(rt) = guard.as_mut() else {
                            return event;
                        };
                        rt.spectators.remove(&uuid);
                        (rt.udp_handle, rt.engine.on_player_quit(uuid))
                    };
                    sync_tick_timer();
                    flush_actions(handle, actions);
                }
            }
            Event::GameModeChange(e) => {
                if let Ok(uuid) = Uuid::parse_str(&e.player) {
                    let mut guard = RUNTIME.lock();
                    if let Some(rt) = guard.as_mut() {
                        if e.mode == GameMode::Spectator {
                            rt.spectators.insert(uuid);
                        } else {
                            rt.spectators.remove(&uuid);
                        }
                    }
                }
            }
            Event::PluginMessage(e) => {
                if e.channel.starts_with("voicechat:")
                    && let Ok(uuid) = Uuid::parse_str(&e.player)
                {
                    let need_perms = RUNTIME
                        .lock()
                        .as_ref()
                        .is_some_and(|rt| !rt.engine.has_voice_session(uuid));
                    let initial_perms = need_perms.then(|| fetch_perms(&e.player));
                    let (handle, actions) = {
                        let mut guard = RUNTIME.lock();
                        let Some(rt) = guard.as_mut() else {
                            return event;
                        };
                        if let Some(perms) = initial_perms {
                            rt.engine.update_perms(uuid, perms);
                        }
                        let mut rng = rand::rng();
                        let acts = rt
                            .engine
                            .on_plugin_message(uuid, &e.channel, &e.data, now_ms, &mut rng);
                        (rt.udp_handle, acts)
                    };
                    sync_tick_timer();
                    flush_actions(handle, actions);
                }
            }
            _ => {}
        }
        event
    }

    fn on_command(sender: CommandSender, _label: String, args: Vec<String>) -> bool {
        let sender_uuid = sender.player.as_deref().and_then(|s| Uuid::parse_str(s).ok());
        let is_admin = sender.kind == SenderKind::Console
            || sender
                .player
                .as_deref()
                .is_some_and(|p| player::has_permission(p, "voicechat.admin"));

        let (reply, handle, actions) = {
            let mut guard = RUNTIME.lock();
            let Some(rt) = guard.as_mut() else {
                return true;
            };
            let (msg, acts) = rt.engine.on_command(sender_uuid, is_admin, &args);
            (msg, rt.udp_handle, acts)
        };

        let target = if sender.kind == SenderKind::Console {
            ChatTarget::Console
        } else {
            ChatTarget::Player(sender.player.unwrap_or(sender.name))
        };
        server::send_chat(&target, &render_mm(&reply));
        flush_actions(handle, actions);
        true
    }

    fn on_tab_complete(sender: CommandSender, _label: String, args: Vec<String>) -> Vec<String> {
        let is_admin = sender.kind == SenderKind::Console
            || sender
                .player
                .as_deref()
                .is_some_and(|p| player::has_permission(p, "voicechat.admin"));
        if args.len() <= 1 {
            let prefix = args.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            let mut subs = vec!["status", "list", "leave", "help"];
            if is_admin {
                subs.push("test");
            }
            return subs
                .into_iter()
                .filter(|s| s.starts_with(&prefix))
                .map(str::to_string)
                .collect();
        }
        if args.len() == 2 && args[0].eq_ignore_ascii_case("test") && is_admin {
            let prefix = args[1].to_ascii_lowercase();
            return server::online_players()
                .into_iter()
                .map(|p| p.name)
                .filter(|n| n.to_ascii_lowercase().starts_with(&prefix))
                .collect();
        }
        Vec::new()
    }

    fn on_task(_task: u32) {
        let now_ms = clock::now_millis();
        let handle = {
            let guard = RUNTIME.lock();
            let Some(rt) = guard.as_ref() else {
                return;
            };
            rt.udp_handle
        };

        let rx = match handle {
            Some(h) => udp::recv_batch(h, MAX_RECV_PER_TICK),
            None => Vec::new(),
        };

        let (do_hk, active_for_perms, pos_plan) = {
            let mut guard = RUNTIME.lock();
            let Some(rt) = guard.as_mut() else {
                return;
            };
            rt.ticks = rt.ticks.wrapping_add(1);
            let do_hk = rt.ticks % HOUSEKEEPING_PERIOD_TICKS == 0;
            let do_perms = rt.ticks % PERM_REFRESH_PERIOD_TICKS == 0;
            let active_for_perms = if do_perms {
                rt.engine.active_voice_uuids()
            } else {
                Vec::new()
            };
            let pos_plan = if !rx.is_empty() {
                let connected = rt.engine.connected_voice_uuids();
                let total = rt.engine.session_count();
                if connected.len() < 2 {
                    None
                } else if connected.len() <= 8 || connected.len().saturating_mul(3) < total {
                    let list: Vec<(Uuid, bool)> = connected
                        .into_iter()
                        .map(|u| (u, rt.spectators.contains(&u)))
                        .collect();
                    Some(Some(list))
                } else {
                    Some(None)
                }
            } else {
                None
            };
            (do_hk, active_for_perms, pos_plan)
        };

        // Only snapshot player positions when we actually have UDP traffic and >= 2 voice speakers.
        // Prefer per-participant `player::position` when voice users are a small subset of online players.
        let positions = match pos_plan {
            Some(Some(participants)) => Some(snapshot_positions_for(&participants)),
            Some(None) => Some(snapshot_positions_all()),
            None => None,
        };

        // Only refresh permissions for players with an active/pending voice session (NOT all online players).
        let refreshed_perms = if !active_for_perms.is_empty() {
            Some(
                active_for_perms
                    .into_iter()
                    .map(|uuid| {
                        let perms = fetch_perms(&uuid.to_string());
                        (uuid, perms)
                    })
                    .collect::<Vec<_>>(),
            )
        } else {
            None
        };

        let actions = {
            let mut guard = RUNTIME.lock();
            let Some(rt) = guard.as_mut() else {
                return;
            };
            if let Some(pos) = positions {
                rt.engine.update_positions(pos);
            }
            if let Some(plist) = refreshed_perms {
                for (uuid, perms) in plist {
                    rt.engine.update_perms(uuid, perms);
                }
            }
            let mut rng = rand::rng();
            let mut acts = Vec::new();
            for dgram in rx {
                acts.extend(
                    rt.engine
                        .on_udp_datagram(&dgram.peer, &dgram.data, now_ms, &mut rng),
                );
            }
            if do_hk {
                acts.extend(rt.engine.on_housekeeping(now_ms, &mut rng));
            }
            acts
        };

        if do_hk {
            sync_tick_timer();
        }
        flush_actions(handle, actions);
    }
}

bindings::export!(VoiceChatPlugin with_types_in bindings);
