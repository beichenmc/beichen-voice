//! Pure deterministic compat v20 proximity-voice server state machine.
//!
//! Zero host/WASM dependencies: all inputs (joins, quits, TCP plugin messages,
//! UDP datagrams, player position snapshots, ticks, commands) return a flat list
//! of [`EngineAction`] outputs so both the WASM guest and unit tests share one
//! exact implementation.

use std::collections::HashMap;

use rand::RngCore;
use uuid::Uuid;

use crate::config::VoiceConfig;
use crate::crypto::{SECRET_LEN, SessionCipher, generate_secret};
use crate::wire::{
    C2sTcpPacket, COMPATIBILITY_VERSION, ClientGroup, GroupType, MAX_GROUP_NAME_LEN, PlayerState,
    S2cTcpPacket, SecretPacket, UdpPacket, encode_s2c_udp_inner_with_cipher,
    encode_s2c_udp_with_cipher, minecraft_register_payload, parse_c2s_udp_outer,
};

/// Cached player permissions (refreshed on join and periodically off-packet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlayerPerms {
    pub speak: bool,
    pub listen: bool,
    pub groups: bool,
    pub admin: bool,
}

impl Default for PlayerPerms {
    fn default() -> Self {
        Self {
            speak: true,
            listen: true,
            groups: true,
            admin: false,
        }
    }
}

/// World position snapshot for one online player.
#[derive(Debug, Clone)]
pub struct PlayerPos {
    pub uuid: Uuid,
    pub world: String,
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub is_spectator: bool,
}

/// Side effect emitted by [`VoiceEngine`] for the WASM host shim to execute.
#[derive(Debug, Clone, PartialEq)]
pub enum EngineAction {
    /// Send a raw S2C Minecraft CustomPayload (including `minecraft:register` or `voicechat:*`).
    SendPluginMessage {
        player: Uuid,
        channel: String,
        data: Vec<u8>,
    },
    /// Send an encrypted S2C UDP datagram to `peer` (`ip:port`).
    SendUdp { peer: String, data: Vec<u8> },
    /// Send a chat message (MiniMessage string) to one player.
    SendChat { player: Uuid, minimessage: String },
    /// Kick a player (used when `force_voice_chat = true` and login times out).
    KickPlayer { player: Uuid, reason_mm: String },
}

#[derive(Debug, Clone)]
struct GroupEntry {
    id: Uuid,
    name: String,
    password: Option<String>,
    persistent: bool,
    hidden: bool,
    group_type: GroupType,
}

impl GroupEntry {
    fn to_client(&self) -> ClientGroup {
        ClientGroup {
            id: self.id,
            name: self.name.clone(),
            has_password: self.password.is_some(),
            persistent: self.persistent,
            hidden: self.hidden,
            group_type: self.group_type,
        }
    }
}

#[derive(Debug, Clone)]
struct PlayerSession {
    uuid: Uuid,
    name: String,
    joined_at_ms: i64,
    perms: PlayerPerms,
    secret: Option<[u8; SECRET_LEN]>,
    cipher: Option<SessionCipher>,
    udp_peer: Option<String>,
    authenticated: bool,
    connected: bool,
    disabled: bool,
    group_id: Option<Uuid>,
    last_keepalive_rx_ms: i64,
    last_keepalive_tx_ms: i64,
    /// Sliding 1-second TCP control-plane rate-limit window.
    tcp_window_start_ms: i64,
    tcp_window_count: u32,
    /// Cooldown timestamps for chat notifications (`no-speak`, `no-listen`).
    last_no_speak_warn_ms: i64,
    last_no_listen_warn_ms: i64,
    /// True once `voicechat:secret` was sent (meaning client has the mod).
    mod_detected: bool,
    /// Pending `force_voice_chat` kick already issued.
    kicked_for_timeout: bool,
}

impl PlayerSession {
    fn to_player_state(&self) -> PlayerState {
        PlayerState {
            disabled: self.disabled,
            disconnected: !self.connected,
            uuid: self.uuid,
            name: self.name.clone(),
            group: self.group_id,
        }
    }
}

pub struct VoiceEngine {
    pub config: VoiceConfig,
    /// Actual bound UDP port (resolved when config.port == 0 for tests).
    pub bound_port: u16,
    sessions: HashMap<Uuid, PlayerSession>,
    groups: HashMap<Uuid, GroupEntry>,
    /// Quick lookup of last known positions, updated from host snapshots.
    positions: HashMap<Uuid, PlayerPos>,
}

impl VoiceEngine {
    pub fn new(config: VoiceConfig, bound_port: u16) -> Self {
        Self {
            config,
            bound_port,
            sessions: HashMap::new(),
            groups: HashMap::new(),
            positions: HashMap::new(),
        }
    }

    /// Number of currently UDP-connected voice players.
    pub fn connected_count(&self) -> usize {
        self.sessions.values().filter(|s| s.connected).count()
    }

    /// UUIDs of players with an active or pending voice session (mod detected, secret issued,
    /// authenticated, or connected).
    pub fn active_voice_uuids(&self) -> Vec<Uuid> {
        self.sessions
            .values()
            .filter(|s| s.mod_detected || s.secret.is_some() || s.authenticated || s.connected)
            .map(|s| s.uuid)
            .collect()
    }

    /// UUIDs of players currently UDP-connected to voice chat.
    pub fn connected_voice_uuids(&self) -> Vec<Uuid> {
        self.sessions
            .values()
            .filter(|s| s.connected)
            .map(|s| s.uuid)
            .collect()
    }

    /// Whether `uuid` already has an active or pending voice session.
    pub fn has_voice_session(&self, uuid: Uuid) -> bool {
        self.sessions
            .get(&uuid)
            .is_some_and(|s| s.mod_detected || s.secret.is_some() || s.authenticated || s.connected)
    }

    /// Whether the 1-tick UDP/housekeeping timer needs to be running.
    ///
    /// True when at least one player has an active or pending voice session, or when
    /// `force_voice_chat` is enabled and an online non-admin player is awaiting login timeout.
    pub fn needs_tick_timer(&self) -> bool {
        self.sessions.values().any(|s| {
            s.mod_detected
                || s.secret.is_some()
                || s.authenticated
                || s.connected
                || (self.config.force_voice_chat
                    && !s.perms.admin
                    && !s.kicked_for_timeout)
        })
    }

    /// Number of tracked online sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of active voice groups.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn is_connected(&self, uuid: Uuid) -> bool {
        self.sessions.get(&uuid).is_some_and(|s| s.connected)
    }

    pub fn player_group(&self, uuid: Uuid) -> Option<Uuid> {
        self.sessions.get(&uuid).and_then(|s| s.group_id)
    }

    pub fn update_perms(&mut self, uuid: Uuid, perms: PlayerPerms) {
        if let Some(s) = self.sessions.get_mut(&uuid) {
            s.perms = perms;
        }
    }

    pub fn update_positions(&mut self, positions: impl IntoIterator<Item = PlayerPos>) {
        self.positions.clear();
        for p in positions {
            self.positions.insert(p.uuid, p);
        }
    }

    /// Called when a player joins the Minecraft server.
    pub fn on_player_join(
        &mut self,
        uuid: Uuid,
        name: String,
        perms: PlayerPerms,
        now_ms: i64,
    ) -> Vec<EngineAction> {
        let mut out = Vec::new();
        let session = PlayerSession {
            uuid,
            name,
            joined_at_ms: now_ms,
            perms,
            secret: None,
            cipher: None,
            udp_peer: None,
            authenticated: false,
            connected: false,
            disabled: false,
            group_id: None,
            last_keepalive_rx_ms: now_ms,
            last_keepalive_tx_ms: now_ms,
            tcp_window_start_ms: now_ms,
            tcp_window_count: 0,
            last_no_speak_warn_ms: 0,
            last_no_listen_warn_ms: 0,
            mod_detected: false,
            kicked_for_timeout: false,
        };
        let state = session.to_player_state();
        self.sessions.insert(uuid, session);

        // Advertise incoming voicechat:* channels via minecraft:register so Fabric/NeoForge
        // Simple Voice Chat clients see `ClientPlayNetworking.canSend(REQUEST_SECRET) == true`.
        out.push(EngineAction::SendPluginMessage {
            player: uuid,
            channel: "minecraft:register".to_string(),
            data: minecraft_register_payload(),
        });

        // Notify existing mod clients about the new player's initial disconnected state.
        self.broadcast_tcp_except(&S2cTcpPacket::PlayerState(state), Some(uuid), &mut out);
        out
    }

    /// Called when a player leaves the Minecraft server.
    pub fn on_player_quit(&mut self, uuid: Uuid) -> Vec<EngineAction> {
        let mut out = Vec::new();
        self.positions.remove(&uuid);
        let Some(removed) = self.sessions.remove(&uuid) else {
            return out;
        };
        if let Some(gid) = removed.group_id {
            self.cleanup_group_if_empty(gid, &mut out);
        }
        self.broadcast_tcp_except(&S2cTcpPacket::RemovePlayerState(uuid), Some(uuid), &mut out);
        out
    }

    /// Handle an incoming C2S Minecraft plugin message on one of the `voicechat:*` channels.
    pub fn on_plugin_message(
        &mut self,
        player: Uuid,
        channel: &str,
        data: &[u8],
        now_ms: i64,
        rng: &mut impl RngCore,
    ) -> Vec<EngineAction> {
        let mut out = Vec::new();

        // Enforce TCP control-plane rate limit per player.
        let Some(sess) = self.sessions.get_mut(&player) else {
            return out;
        };
        if now_ms.saturating_sub(sess.tcp_window_start_ms) >= 1_000 {
            sess.tcp_window_start_ms = now_ms;
            sess.tcp_window_count = 0;
        }
        sess.tcp_window_count += 1;
        if sess.tcp_window_count > self.config.tcp_rate_limit {
            return out;
        }

        let Ok(pkt) = C2sTcpPacket::decode(channel, data) else {
            return out;
        };

        match pkt {
            C2sTcpPacket::RequestSecret {
                compatibility_version,
            } => {
                if compatibility_version != COMPATIBILITY_VERSION {
                    out.push(EngineAction::SendChat {
                        player,
                        minimessage: format!(
                            "<gold>[VoiceChat]</gold> <red>Voice chat protocol version mismatch (client compat {compatibility_version}, server expects {COMPATIBILITY_VERSION}).</red>"
                        ),
                    });
                    return out;
                }
                let secret = generate_secret(rng);
                let cipher = SessionCipher::new(&secret);
                let (disconnected_state, active_group) = if let Some(s) =
                    self.sessions.get_mut(&player)
                {
                    let was_connected = s.connected;
                    s.secret = Some(secret);
                    s.cipher = Some(cipher);
                    s.authenticated = false;
                    s.connected = false;
                    s.udp_peer = None;
                    s.mod_detected = true;
                    s.last_keepalive_rx_ms = now_ms;
                    s.last_keepalive_tx_ms = now_ms;
                    if let Some(gid) = s.group_id
                        && !self.groups.contains_key(&gid)
                    {
                        s.group_id = None;
                    }
                    (
                        was_connected.then(|| s.to_player_state()),
                        s.group_id,
                    )
                } else {
                    (None, None)
                };

                if let Some(st) = disconnected_state {
                    self.broadcast_tcp_except(&S2cTcpPacket::PlayerState(st), Some(player), &mut out);
                }

                let advertised_port = if self.config.port == 0 {
                    i32::from(self.bound_port)
                } else {
                    i32::from(self.config.port)
                };

                Self::push_tcp(
                    player,
                    &S2cTcpPacket::Secret(SecretPacket {
                        secret,
                        server_port: advertised_port,
                        player_uuid: player,
                        codec: self.config.codec,
                        mtu_size: self.config.mtu_size,
                        voice_chat_distance: self.config.max_voice_distance,
                        keep_alive: self.config.keep_alive_ms,
                        groups_enabled: self.config.enable_groups,
                        voice_host: self.config.voice_host.clone(),
                        allow_recording: self.config.allow_recording,
                    }),
                    &mut out,
                );

                // Send full PlayerStates snapshot and all non-hidden groups to this client.
                let states: Vec<PlayerState> = self
                    .sessions
                    .values()
                    .map(PlayerSession::to_player_state)
                    .collect();
                Self::push_tcp(player, &S2cTcpPacket::PlayerStates(states), &mut out);

                if self.config.enable_groups {
                    for g in self.groups.values() {
                        if !g.hidden {
                            Self::push_tcp(player, &S2cTcpPacket::AddGroup(g.to_client()), &mut out);
                        }
                    }
                    if let Some(gid) = active_group {
                        Self::push_tcp(
                            player,
                            &S2cTcpPacket::JoinedGroup {
                                group: Some(gid),
                                wrong_password: false,
                            },
                            &mut out,
                        );
                    }
                }
            }
            C2sTcpPacket::UpdateState { disabled } => {
                let state = {
                    let Some(s) = self.sessions.get_mut(&player) else {
                        return out;
                    };
                    s.disabled = disabled;
                    s.to_player_state()
                };
                self.broadcast_tcp(&S2cTcpPacket::PlayerState(state), &mut out);
            }
            C2sTcpPacket::CreateGroup {
                name,
                password,
                group_type,
            } => {
                if !self.config.enable_groups {
                    return out;
                }
                let can_groups = self
                    .sessions
                    .get(&player)
                    .is_some_and(|s| s.perms.groups);
                if !can_groups {
                    out.push(EngineAction::SendChat {
                        player,
                        minimessage: "<gold>[VoiceChat]</gold> <red>You don't have permission to use voice groups.</red>"
                            .to_string(),
                    });
                    return out;
                }
                let trimmed = name.trim();
                if trimmed.is_empty() || trimmed.chars().count() > MAX_GROUP_NAME_LEN {
                    return out;
                }
                let clean_pw = password.filter(|p| !p.is_empty());
                let mut id_bytes = [0u8; 16];
                rng.fill_bytes(&mut id_bytes);
                let gid = uuid::Builder::from_random_bytes(id_bytes).into_uuid();
                let entry = GroupEntry {
                    id: gid,
                    name: trimmed.to_string(),
                    password: clean_pw,
                    persistent: false,
                    hidden: false,
                    group_type,
                };
                let client_group = entry.to_client();
                self.groups.insert(gid, entry);
                self.broadcast_tcp(&S2cTcpPacket::AddGroup(client_group), &mut out);
                self.move_player_to_group(player, Some(gid), false, &mut out);
            }
            C2sTcpPacket::SetGroup { group_id, password } => {
                if !self.config.enable_groups {
                    return out;
                }
                let can_groups = self
                    .sessions
                    .get(&player)
                    .is_some_and(|s| s.perms.groups);
                if !can_groups {
                    out.push(EngineAction::SendChat {
                        player,
                        minimessage: "<gold>[VoiceChat]</gold> <red>You don't have permission to join voice groups.</red>"
                            .to_string(),
                    });
                    return out;
                }
                let current_group = self.player_group(player);
                let Some(group) = self.groups.get(&group_id) else {
                    Self::push_tcp(
                        player,
                        &S2cTcpPacket::JoinedGroup {
                            group: current_group,
                            wrong_password: false,
                        },
                        &mut out,
                    );
                    return out;
                };
                if let Some(expected_pw) = &group.password {
                    if password.as_deref() != Some(expected_pw.as_str()) {
                        Self::push_tcp(
                            player,
                            &S2cTcpPacket::JoinedGroup {
                                group: current_group,
                                wrong_password: true,
                            },
                            &mut out,
                        );
                        return out;
                    }
                }
                self.move_player_to_group(player, Some(group_id), false, &mut out);
            }
            C2sTcpPacket::LeaveGroup => {
                self.move_player_to_group(player, None, false, &mut out);
            }
        }
        out
    }

    /// Handle one incoming raw UDP datagram from `peer` (`ip:port`).
    pub fn on_udp_datagram(
        &mut self,
        peer: &str,
        raw: &[u8],
        now_ms: i64,
        rng: &mut impl RngCore,
    ) -> Vec<EngineAction> {
        let mut out = Vec::new();
        let Ok((player_uuid, encrypted)) = parse_c2s_udp_outer(raw) else {
            return out;
        };
        let Some((secret, cipher)) = self
            .sessions
            .get(&player_uuid)
            .and_then(|s| Some((s.secret?, s.cipher.as_ref()?.clone())))
        else {
            return out;
        };
        let Ok(plaintext) = cipher.decrypt(encrypted) else {
            return out;
        };
        let Ok(pkt) = UdpPacket::decode_inner(&plaintext) else {
            return out;
        };

        match pkt {
            UdpPacket::Authenticate {
                player_uuid: inner_uuid,
                secret: inner_secret,
            } => {
                if inner_uuid != player_uuid || inner_secret != secret {
                    return out;
                }
                if let Some(s) = self.sessions.get_mut(&player_uuid) {
                    s.authenticated = true;
                    s.udp_peer = Some(peer.to_string());
                    s.last_keepalive_rx_ms = now_ms;
                    s.last_keepalive_tx_ms = now_ms;
                }
                if let Ok(bytes) =
                    encode_s2c_udp_with_cipher(&cipher, &UdpPacket::AuthenticateAck, rng)
                {
                    out.push(EngineAction::SendUdp {
                        peer: peer.to_string(),
                        data: bytes,
                    });
                }
            }
            UdpPacket::ConnectionCheck => {
                let (authed, state_changed, new_state) = match self.sessions.get_mut(&player_uuid) {
                    Some(s) if s.authenticated && s.udp_peer.as_deref() == Some(peer) => {
                        s.last_keepalive_rx_ms = now_ms;
                        let was = s.connected;
                        s.connected = true;
                        (true, !was, Some(s.to_player_state()))
                    }
                    _ => (false, false, None),
                };
                if !authed {
                    return out;
                }
                if let Ok(bytes) =
                    encode_s2c_udp_with_cipher(&cipher, &UdpPacket::ConnectionCheckAck, rng)
                {
                    out.push(EngineAction::SendUdp {
                        peer: peer.to_string(),
                        data: bytes,
                    });
                }
                if state_changed
                    && let Some(st) = new_state
                {
                    self.broadcast_tcp(&S2cTcpPacket::PlayerState(st), &mut out);
                }
            }
            UdpPacket::KeepAlive => {
                if let Some(s) = self.sessions.get_mut(&player_uuid)
                    && s.authenticated
                    && s.udp_peer.as_deref() == Some(peer)
                {
                    s.last_keepalive_rx_ms = now_ms;
                }
            }
            UdpPacket::Ping { id, timestamp } => {
                if !self.config.allow_pings {
                    return out;
                }
                let valid = self
                    .sessions
                    .get(&player_uuid)
                    .is_some_and(|s| s.authenticated && s.udp_peer.as_deref() == Some(peer));
                if !valid {
                    return out;
                }
                if let Ok(bytes) =
                    encode_s2c_udp_with_cipher(&cipher, &UdpPacket::Ping { id, timestamp }, rng)
                {
                    out.push(EngineAction::SendUdp {
                        peer: peer.to_string(),
                        data: bytes,
                    });
                }
            }
            UdpPacket::Mic {
                data,
                sequence_number,
                whispering,
            } => {
                self.handle_mic(
                    player_uuid,
                    peer,
                    data,
                    sequence_number,
                    whispering,
                    now_ms,
                    rng,
                    &mut out,
                );
            }
            _ => {}
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_mic(
        &mut self,
        sender_uuid: Uuid,
        peer: &str,
        audio_data: Vec<u8>,
        sequence_number: i64,
        whispering: bool,
        now_ms: i64,
        rng: &mut impl RngCore,
        out: &mut Vec<EngineAction>,
    ) {
        let (sender_group, sender_perms, can_speak_warn) = {
            let Some(s) = self.sessions.get_mut(&sender_uuid) else {
                return;
            };
            if !s.connected || s.disabled || s.udp_peer.as_deref() != Some(peer) {
                return;
            }
            s.last_keepalive_rx_ms = now_ms;
            let warn = !s.perms.speak && now_ms.saturating_sub(s.last_no_speak_warn_ms) >= 30_000;
            if warn {
                s.last_no_speak_warn_ms = now_ms;
            }
            (s.group_id, s.perms, warn)
        };

        if !sender_perms.speak {
            if can_speak_warn {
                out.push(EngineAction::SendChat {
                    player: sender_uuid,
                    minimessage: "<gold>[VoiceChat]</gold> <red>You don't have permission to speak in voice chat.</red>"
                        .to_string(),
                });
            }
            return;
        }

        // Determine group routing and whether proximity routing also runs.
        let mut route_proximity = true;
        if let Some(gid) = sender_group {
            let group_type = self
                .groups
                .get(&gid)
                .map_or(GroupType::Normal, |g| g.group_type);
            // Send to every other connected, non-disabled member of the same group.
            let targets: Vec<(Uuid, String, SessionCipher, bool)> = self
                .sessions
                .values()
                .filter(|r| r.uuid != sender_uuid && r.connected && !r.disabled && r.group_id == Some(gid))
                .filter_map(|r| Some((r.uuid, r.udp_peer.clone()?, r.cipher.as_ref()?.clone(), r.perms.listen)))
                .collect();
            if !targets.is_empty() {
                let group_inner = UdpPacket::GroupSound {
                    channel_id: sender_uuid,
                    sender: sender_uuid,
                    data: audio_data.clone(),
                    sequence_number,
                    category: None,
                }
                .encode_inner();
                for (recv_uuid, recv_peer, recv_cipher, can_listen) in targets {
                    if !can_listen {
                        self.maybe_warn_no_listen(recv_uuid, now_ms, out);
                        continue;
                    }
                    if let Ok(bytes) =
                        encode_s2c_udp_inner_with_cipher(&recv_cipher, &group_inner, rng)
                    {
                        out.push(EngineAction::SendUdp {
                            peer: recv_peer,
                            data: bytes,
                        });
                    }
                }
            }
            route_proximity = group_type == GroupType::Open;
        }

        if !route_proximity {
            return;
        }

        let Some(sender_pos) = self.positions.get(&sender_uuid).cloned() else {
            return;
        };

        let distance = if whispering {
            self.config.whisper_distance
        } else {
            self.config.max_voice_distance
        };
        let effective_range = if self.config.broadcast_range > 0.0 {
            self.config.broadcast_range
        } else {
            distance
        };
        let range_sq = effective_range * effective_range;

        let mut recipients: Vec<(Uuid, String, SessionCipher, bool)> = Vec::new();
        for recv in self.sessions.values() {
            if recv.uuid == sender_uuid || !recv.connected || recv.disabled {
                continue;
            }
            // Skip players already covered by same-group GroupSoundPacket.
            if sender_group.is_some() && recv.group_id == sender_group {
                continue;
            }
            // Players in an ISOLATED group do not hear external proximity voice.
            if let Some(rgid) = recv.group_id
                && self
                    .groups
                    .get(&rgid)
                    .is_some_and(|g| g.group_type == GroupType::Isolated)
            {
                continue;
            }
            let Some(recv_pos) = self.positions.get(&recv.uuid) else {
                continue;
            };
            if recv_pos.world != sender_pos.world {
                continue;
            }
            // Spectator isolation: when disabled, spectators cannot speak to non-spectators.
            if !self.config.spectator_interaction && sender_pos.is_spectator && !recv_pos.is_spectator
            {
                continue;
            }
            let dx = recv_pos.x - sender_pos.x;
            let dy = recv_pos.y - sender_pos.y;
            let dz = recv_pos.z - sender_pos.z;
            if dx * dx + dy * dy + dz * dz > range_sq {
                continue;
            }
            if let (Some(recv_peer), Some(recv_cipher)) = (&recv.udp_peer, &recv.cipher) {
                recipients.push((
                    recv.uuid,
                    recv_peer.clone(),
                    recv_cipher.clone(),
                    recv.perms.listen,
                ));
            }
        }

        if recipients.is_empty() {
            return;
        }

        let sound_inner = UdpPacket::PlayerSound {
            channel_id: sender_uuid,
            sender: sender_uuid,
            data: audio_data,
            sequence_number,
            distance: distance as f32,
            whispering,
            category: None,
        }
        .encode_inner();

        for (recv_uuid, recv_peer, recv_cipher, can_listen) in recipients {
            if !can_listen {
                self.maybe_warn_no_listen(recv_uuid, now_ms, out);
                continue;
            }
            if let Ok(bytes) = encode_s2c_udp_inner_with_cipher(&recv_cipher, &sound_inner, rng) {
                out.push(EngineAction::SendUdp {
                    peer: recv_peer,
                    data: bytes,
                });
            }
        }
    }

    /// Periodic housekeeping (call ~once per second or every few ticks):
    /// - Sends UDP `KeepAlive` to authenticated peers every `keep_alive_ms`.
    /// - Disconnects peers silent for `>= keep_alive_ms * 10`.
    /// - Enforces `force_voice_chat` login timeout if enabled.
    pub fn on_housekeeping(&mut self, now_ms: i64, rng: &mut impl RngCore) -> Vec<EngineAction> {
        let mut out = Vec::new();
        let keep_alive_interval = i64::from(self.config.keep_alive_ms);
        let timeout_ms = keep_alive_interval.saturating_mul(10);
        let mut disconnected_states: Vec<PlayerState> = Vec::new();
        let mut kicks: Vec<Uuid> = Vec::new();

        for sess in self.sessions.values_mut() {
            if sess.authenticated {
                if now_ms.saturating_sub(sess.last_keepalive_rx_ms) >= timeout_ms {
                    let was_connected = sess.connected;
                    sess.authenticated = false;
                    sess.connected = false;
                    sess.udp_peer = None;
                    if was_connected {
                        disconnected_states.push(sess.to_player_state());
                    }
                } else if now_ms.saturating_sub(sess.last_keepalive_tx_ms) >= keep_alive_interval {
                    sess.last_keepalive_tx_ms = now_ms;
                    if let (Some(peer), Some(cipher)) = (&sess.udp_peer, &sess.cipher)
                        && let Ok(bytes) =
                            encode_s2c_udp_with_cipher(cipher, &UdpPacket::KeepAlive, rng)
                    {
                        out.push(EngineAction::SendUdp {
                            peer: peer.clone(),
                            data: bytes,
                        });
                    }
                }
            } else if self.config.force_voice_chat
                && !sess.perms.admin
                && !sess.kicked_for_timeout
                && now_ms.saturating_sub(sess.joined_at_ms) >= self.config.login_timeout_ms
            {
                sess.kicked_for_timeout = true;
                kicks.push(sess.uuid);
            }
        }

        for st in disconnected_states {
            self.broadcast_tcp(&S2cTcpPacket::PlayerState(st), &mut out);
        }
        for uuid in kicks {
            out.push(EngineAction::KickPlayer {
                player: uuid,
                reason_mm: "<gold>[VoiceChat]</gold> <red>You must have a compatible voice chat client (compat v20) connected to play on this server.</red>".to_string(),
            });
        }
        out
    }

    /// Handle `/voicechat <subcommand> [args...]` from a player or console.
    pub fn on_command(
        &mut self,
        sender_uuid: Option<Uuid>,
        is_admin: bool,
        args: &[String],
    ) -> (String, Vec<EngineAction>) {
        let mut out = Vec::new();
        let sub = args.first().map(|s| s.to_ascii_lowercase());
        match sub.as_deref() {
            None | Some("help") => (
                "<gold>[VoiceChat]</gold> <gray>Commands:</gray> <yellow>/voicechat status | test <player> | leave | list</yellow> <dark_gray>(compat v20)</dark_gray>".to_string(),
                out,
            ),
            Some("status") => {
                let msg = format!(
                    "<gold>[VoiceChat]</gold> <green>{}</green><gray>/</gray><white>{}</white> <gray>connected,</gray> <aqua>{}</aqua> <gray>groups, UDP port</gray> <yellow>{}</yellow><gray>, distance</gray> <yellow>{:.0}m</yellow> <gray>(whisper</gray> <yellow>{:.0}m</yellow><gray>).</gray>",
                    self.connected_count(),
                    self.session_count(),
                    self.group_count(),
                    self.bound_port,
                    self.config.max_voice_distance,
                    self.config.whisper_distance
                );
                (msg, out)
            }
            Some("test") => {
                if !is_admin {
                    return (
                        "<gold>[VoiceChat]</gold> <red>You don't have permission to run /voicechat test.</red>".to_string(),
                        out,
                    );
                }
                let Some(target_name) = args.get(1) else {
                    return ("<gold>[VoiceChat]</gold> <yellow>Usage: /voicechat test <player></yellow>".to_string(), out);
                };
                let found = self
                    .sessions
                    .values()
                    .find(|s| s.name.eq_ignore_ascii_case(target_name));
                match found {
                    None => (
                        format!("<gold>[VoiceChat]</gold> <red>Player '{target_name}' is not online.</red>"),
                        out,
                    ),
                    Some(s) => {
                        let status = if s.connected {
                            format!(
                                "<gold>[VoiceChat]</gold> <green>{} is connected to voice chat</green> <gray>(disabled={}, peer={})</gray>",
                                s.name,
                                s.disabled,
                                s.udp_peer.as_deref().unwrap_or("none")
                            )
                        } else if s.mod_detected {
                            format!(
                                "<gold>[VoiceChat]</gold> <yellow>{} has Simple Voice Chat installed, but UDP is NOT connected yet.</yellow>",
                                s.name
                            )
                        } else {
                            format!(
                                "<gold>[VoiceChat]</gold> <red>{} does not have Simple Voice Chat installed.</red>",
                                s.name
                            )
                        };
                        (status, out)
                    }
                }
            }
            Some("list") => {
                let mut names: Vec<String> = self
                    .sessions
                    .values()
                    .filter(|s| s.connected)
                    .map(|s| s.name.clone())
                    .collect();
                names.sort();
                if names.is_empty() {
                    ("<gold>[VoiceChat]</gold> <gray>No players currently connected to voice chat.</gray>".to_string(), out)
                } else {
                    (
                        format!(
                            "<gold>[VoiceChat]</gold> <green>Connected ({}):</green> <white>{}</white>",
                            names.len(),
                            names.join(", ")
                        ),
                        out,
                    )
                }
            }
            Some("leave") => {
                let Some(uuid) = sender_uuid else {
                    return ("<gold>[VoiceChat]</gold> <red>Only players can leave a voice group.</red>".to_string(), out);
                };
                if self.player_group(uuid).is_none() {
                    return ("<gold>[VoiceChat]</gold> <gray>You are not in a voice group.</gray>".to_string(), out);
                }
                self.move_player_to_group(uuid, None, false, &mut out);
                ("<gold>[VoiceChat]</gold> <green>Left voice group.</green>".to_string(), out)
            }
            Some(other) => (
                format!("<gold>[VoiceChat]</gold> <red>Unknown voicechat subcommand '{other}'. Try /voicechat help.</red>"),
                out,
            ),
        }
    }

    fn move_player_to_group(
        &mut self,
        player: Uuid,
        new_group: Option<Uuid>,
        wrong_password: bool,
        out: &mut Vec<EngineAction>,
    ) {
        let (old_group, new_state) = {
            let Some(s) = self.sessions.get_mut(&player) else {
                return;
            };
            let old = s.group_id;
            s.group_id = new_group;
            (old, s.to_player_state())
        };
        Self::push_tcp(
            player,
            &S2cTcpPacket::JoinedGroup {
                group: new_group,
                wrong_password,
            },
            out,
        );
        self.broadcast_tcp(&S2cTcpPacket::PlayerState(new_state), out);
        if let Some(old_gid) = old_group
            && Some(old_gid) != new_group
        {
            self.cleanup_group_if_empty(old_gid, out);
        }
    }

    fn cleanup_group_if_empty(&mut self, gid: Uuid, out: &mut Vec<EngineAction>) {
        let still_occupied = self.sessions.values().any(|s| s.group_id == Some(gid));
        if still_occupied {
            return;
        }
        let removable = self.groups.get(&gid).is_some_and(|g| !g.persistent);
        if removable {
            self.groups.remove(&gid);
            self.broadcast_tcp(&S2cTcpPacket::RemoveGroup(gid), out);
        }
    }

    fn maybe_warn_no_listen(&mut self, player: Uuid, now_ms: i64, out: &mut Vec<EngineAction>) {
        if let Some(s) = self.sessions.get_mut(&player)
            && now_ms.saturating_sub(s.last_no_listen_warn_ms) >= 30_000
        {
            s.last_no_listen_warn_ms = now_ms;
            out.push(EngineAction::SendChat {
                player,
                minimessage: "<gold>[VoiceChat]</gold> <red>You don't have permission to listen to voice chat.</red>"
                    .to_string(),
            });
        }
    }

    fn push_tcp(player: Uuid, pkt: &S2cTcpPacket, out: &mut Vec<EngineAction>) {
        let (ch, data) = pkt.encode();
        out.push(EngineAction::SendPluginMessage {
            player,
            channel: ch.to_string(),
            data,
        });
    }

    fn broadcast_tcp(&self, pkt: &S2cTcpPacket, out: &mut Vec<EngineAction>) {
        self.broadcast_tcp_except(pkt, None, out);
    }

    fn broadcast_tcp_except(
        &self,
        pkt: &S2cTcpPacket,
        except: Option<Uuid>,
        out: &mut Vec<EngineAction>,
    ) {
        let (ch, data) = pkt.encode();
        for sess in self.sessions.values() {
            if Some(sess.uuid) == except || !sess.mod_detected {
                continue;
            }
            out.push(EngineAction::SendPluginMessage {
                player: sess.uuid,
                channel: ch.to_string(),
                data: data.clone(),
            });
        }
    }
}
