//! `voice-core` — Independent pure-Rust voice protocol (`COMPATIBILITY_VERSION = 20`)
//! codecs, AES-128-GCM transport encryption, and voice routing engine.

pub mod config;
pub mod crypto;
pub mod engine;
pub mod wire;

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use uuid::Uuid;

    use crate::config::{Codec, VoiceConfig};
    use crate::crypto::{decrypt_aes_gcm, encrypt_aes_gcm, generate_secret};
    use crate::engine::{EngineAction, PlayerPerms, PlayerPos, VoiceEngine};
    use crate::wire::{
        C2sTcpPacket, COMPATIBILITY_VERSION, ClientGroup, GroupType, PlayerState, S2cTcpPacket,
        SecretPacket, UdpPacket, decode_s2c_udp, encode_c2s_udp,
    };

    fn test_rng() -> StdRng {
        StdRng::seed_from_u64(0xB31C_4E17)
    }

    #[test]
    fn config_parses_properties_file() {
        let raw = r#"
            # Simple Voice Chat server config
            port=25567
            bind_address=*
            max_voice_distance=48.0
            whisper_distance=24.0
            codec=RESTRICTED_LOWDELAY
            mtu_size=1024
            keep_alive=1000
            enable_groups=true
            voice_host=voice.example.com:25567
            allow_recording=false
            spectator_interaction=true
            force_voice_chat=true
            login_timeout=15000
            broadcast_range=64.0
            allow_pings=false
            tcp_rate_limit=32
        "#;
        let cfg = VoiceConfig::parse_properties(raw);
        assert_eq!(cfg.port, 25567);
        assert_eq!(cfg.socket_bind_addr(), "0.0.0.0:25567");
        assert_eq!(cfg.max_voice_distance, 48.0);
        assert_eq!(cfg.whisper_distance, 24.0);
        assert_eq!(cfg.codec, Codec::RestrictedLowdelay);
        assert_eq!(cfg.voice_host, "voice.example.com:25567");
        assert!(!cfg.allow_recording);
        assert!(cfg.spectator_interaction);
        assert!(cfg.force_voice_chat);
        assert_eq!(cfg.login_timeout_ms, 15_000);
        assert_eq!(cfg.broadcast_range, 64.0);
        assert!(!cfg.allow_pings);
        assert_eq!(cfg.tcp_rate_limit, 32);
    }

    #[test]
    fn aes_gcm_roundtrip_and_tamper_rejection() {
        let mut rng = test_rng();
        let secret = generate_secret(&mut rng);
        let msg = b"opus-frame-bytes-123456";
        let mut ct = encrypt_aes_gcm(&secret, msg, &mut rng).unwrap();
        assert_eq!(decrypt_aes_gcm(&secret, &ct).unwrap(), msg);

        // Flip one bit in ciphertext -> GCM authentication must fail.
        ct[14] ^= 0x01;
        assert!(decrypt_aes_gcm(&secret, &ct).is_err());

        // Wrong key must fail.
        let other = generate_secret(&mut rng);
        let ct2 = encrypt_aes_gcm(&secret, msg, &mut rng).unwrap();
        assert!(decrypt_aes_gcm(&other, &ct2).is_err());
    }

    #[test]
    fn tcp_and_udp_packets_roundtrip() {
        let mut rng = test_rng();
        let secret = generate_secret(&mut rng);
        let u1 = Uuid::new_v4();
        let u2 = Uuid::new_v4();
        let gid = Uuid::new_v4();

        // TCP S2C SecretPacket
        let sp = S2cTcpPacket::Secret(SecretPacket {
            secret,
            server_port: 25567,
            player_uuid: u1,
            codec: Codec::Voip,
            mtu_size: 1024,
            voice_chat_distance: 48.0,
            keep_alive: 1000,
            groups_enabled: true,
            voice_host: "voice.example.com:25567".to_string(),
            allow_recording: true,
        });
        let (ch, bytes) = sp.encode();
        assert_eq!(S2cTcpPacket::decode(ch, &bytes).unwrap(), sp);

        // TCP S2C PlayerStates + AddGroup + JoinedGroup
        let states = S2cTcpPacket::PlayerStates(vec![
            PlayerState {
                disabled: false,
                disconnected: false,
                uuid: u1,
                name: "Alice".to_string(),
                group: Some(gid),
            },
            PlayerState {
                disabled: true,
                disconnected: true,
                uuid: u2,
                name: "Bob".to_string(),
                group: None,
            },
        ]);
        let (ch, bytes) = states.encode();
        assert_eq!(S2cTcpPacket::decode(ch, &bytes).unwrap(), states);

        let ag = S2cTcpPacket::AddGroup(ClientGroup {
            id: gid,
            name: "Team Red".to_string(),
            has_password: true,
            persistent: false,
            hidden: false,
            group_type: GroupType::Isolated,
        });
        let (ch, bytes) = ag.encode();
        assert_eq!(S2cTcpPacket::decode(ch, &bytes).unwrap(), ag);

        // TCP C2S CreateGroup + SetGroup + RequestSecret
        let cg = C2sTcpPacket::CreateGroup {
            name: "Squad".to_string(),
            password: Some("s3cr3t".to_string()),
            group_type: GroupType::Open,
        };
        let (ch, bytes) = cg.encode();
        assert_eq!(C2sTcpPacket::decode(ch, &bytes).unwrap(), cg);

        // UDP inner packets
        let udp_cases = vec![
            UdpPacket::Mic {
                data: vec![0xAA, 0xBB, 0xCC],
                sequence_number: 42,
                whispering: true,
            },
            UdpPacket::PlayerSound {
                channel_id: u1,
                sender: u1,
                data: vec![1, 2, 3, 4],
                sequence_number: 99,
                distance: 24.0,
                whispering: true,
                category: Some("players".to_string()),
            },
            UdpPacket::GroupSound {
                channel_id: u1,
                sender: u1,
                data: vec![5, 6, 7],
                sequence_number: 100,
                category: None,
            },
            UdpPacket::LocationSound {
                channel_id: u1,
                sender: u2,
                x: 10.5,
                y: 64.0,
                z: -20.25,
                data: vec![9, 8],
                sequence_number: 101,
                distance: 32.0,
                category: None,
            },
            UdpPacket::Authenticate {
                player_uuid: u1,
                secret,
            },
            UdpPacket::AuthenticateAck,
            UdpPacket::Ping {
                id: u2,
                timestamp: 123456789,
            },
            UdpPacket::KeepAlive,
            UdpPacket::ConnectionCheck,
            UdpPacket::ConnectionCheckAck,
        ];
        for pkt in udp_cases {
            let inner = pkt.encode_inner();
            assert_eq!(UdpPacket::decode_inner(&inner).unwrap(), pkt);
        }
    }

    fn connect_client(
        engine: &mut VoiceEngine,
        uuid: Uuid,
        name: &str,
        peer: &str,
        now_ms: i64,
        rng: &mut StdRng,
    ) -> [u8; 16] {
        let join_actions = engine.on_player_join(uuid, name.to_string(), PlayerPerms::default(), now_ms);
        assert!(join_actions.iter().any(|a| matches!(
            a,
            EngineAction::SendPluginMessage { channel, .. } if channel == "minecraft:register"
        )));

        let (ch, req) = C2sTcpPacket::RequestSecret {
            compatibility_version: COMPATIBILITY_VERSION,
        }
        .encode();
        let tcp_actions = engine.on_plugin_message(uuid, ch, &req, now_ms, rng);
        let secret = tcp_actions
            .iter()
            .find_map(|a| match a {
                EngineAction::SendPluginMessage { channel, data, .. }
                    if channel == "voicechat:secret" =>
                {
                    match S2cTcpPacket::decode(channel, data).ok()? {
                        S2cTcpPacket::Secret(s) => Some(s.secret),
                        _ => None,
                    }
                }
                _ => None,
            })
            .expect("must receive voicechat:secret");

        let auth_raw = encode_c2s_udp(
            uuid,
            &secret,
            &UdpPacket::Authenticate {
                player_uuid: uuid,
                secret,
            },
            rng,
        )
        .unwrap();
        let auth_out = engine.on_udp_datagram(peer, &auth_raw, now_ms, rng);
        assert_eq!(auth_out.len(), 1);
        if let EngineAction::SendUdp { data, .. } = &auth_out[0] {
            assert_eq!(decode_s2c_udp(&secret, data).unwrap(), UdpPacket::AuthenticateAck);
        } else {
            panic!("expected AuthenticateAck");
        }

        let cc_raw = encode_c2s_udp(uuid, &secret, &UdpPacket::ConnectionCheck, rng).unwrap();
        let cc_out = engine.on_udp_datagram(peer, &cc_raw, now_ms, rng);
        assert!(cc_out.iter().any(|a| matches!(a, EngineAction::SendUdp { data, .. } if decode_s2c_udp(&secret, data).ok() == Some(UdpPacket::ConnectionCheckAck))));
        assert!(engine.is_connected(uuid));
        secret
    }

    #[test]
    fn proximity_whisper_dimension_spectator_and_groups() {
        let mut rng = test_rng();
        let mut cfg = VoiceConfig::default();
        cfg.max_voice_distance = 48.0;
        cfg.whisper_distance = 10.0;
        cfg.spectator_interaction = false;
        let mut engine = VoiceEngine::new(cfg, 25567);

        let alice = Uuid::new_v4();
        let bob = Uuid::new_v4();
        let carol = Uuid::new_v4();
        let s_alice = connect_client(&mut engine, alice, "Alice", "127.0.0.1:40001", 1000, &mut rng);
        let s_bob = connect_client(&mut engine, bob, "Bob", "127.0.0.1:40002", 1000, &mut rng);
        let s_carol = connect_client(&mut engine, carol, "Carol", "127.0.0.1:40003", 1000, &mut rng);

        // Alice at (0,64,0), Bob at (20,64,0) [within 48, outside 10], Carol at (100,64,0) [too far]
        engine.update_positions(vec![
            PlayerPos { uuid: alice, world: "minecraft:overworld".into(), x: 0.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: bob, world: "minecraft:overworld".into(), x: 20.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: carol, world: "minecraft:overworld".into(), x: 100.0, y: 64.0, z: 0.0, is_spectator: false },
        ]);

        // Normal speech: Bob hears Alice, Carol does not.
        let mic = encode_c2s_udp(
            alice,
            &s_alice,
            &UdpPacket::Mic {
                data: vec![1, 2, 3],
                sequence_number: 1,
                whispering: false,
            },
            &mut rng,
        )
        .unwrap();
        let out = engine.on_udp_datagram("127.0.0.1:40001", &mic, 1050, &mut rng);
        assert_eq!(out.len(), 1);
        match &out[0] {
            EngineAction::SendUdp { peer, data } => {
                assert_eq!(peer, "127.0.0.1:40002");
                let decoded = decode_s2c_udp(&s_bob, data).unwrap();
                assert!(matches!(decoded, UdpPacket::PlayerSound { sender, data, whispering: false, .. } if sender == alice && data == vec![1, 2, 3]));
            }
            _ => panic!("expected UDP"),
        }

        // Whispering: 20m > 10m whisper distance -> nobody hears.
        let whisper = encode_c2s_udp(
            alice,
            &s_alice,
            &UdpPacket::Mic {
                data: vec![4, 5],
                sequence_number: 2,
                whispering: true,
            },
            &mut rng,
        )
        .unwrap();
        assert!(engine.on_udp_datagram("127.0.0.1:40001", &whisper, 1060, &mut rng).is_empty());

        // Different dimension: Bob in nether -> cannot hear Alice.
        engine.update_positions(vec![
            PlayerPos { uuid: alice, world: "minecraft:overworld".into(), x: 0.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: bob, world: "minecraft:the_nether".into(), x: 1.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: carol, world: "minecraft:overworld".into(), x: 100.0, y: 64.0, z: 0.0, is_spectator: false },
        ]);
        assert!(engine.on_udp_datagram("127.0.0.1:40001", &mic, 1070, &mut rng).is_empty());

        // Spectator isolation: Alice spectator, Bob survival at 1m -> Bob does not hear Alice.
        engine.update_positions(vec![
            PlayerPos { uuid: alice, world: "minecraft:overworld".into(), x: 0.0, y: 64.0, z: 0.0, is_spectator: true },
            PlayerPos { uuid: bob, world: "minecraft:overworld".into(), x: 1.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: carol, world: "minecraft:overworld".into(), x: 100.0, y: 64.0, z: 0.0, is_spectator: false },
        ]);
        assert!(engine.on_udp_datagram("127.0.0.1:40001", &mic, 1080, &mut rng).is_empty());

        // Groups: Alice creates a password-protected ISOLATED group, Carol (100m away) joins it.
        engine.update_positions(vec![
            PlayerPos { uuid: alice, world: "minecraft:overworld".into(), x: 0.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: bob, world: "minecraft:overworld".into(), x: 5.0, y: 64.0, z: 0.0, is_spectator: false },
            PlayerPos { uuid: carol, world: "minecraft:overworld".into(), x: 100.0, y: 64.0, z: 0.0, is_spectator: false },
        ]);
        let (ch, cg) = C2sTcpPacket::CreateGroup {
            name: "Alpha".into(),
            password: Some("pw123".into()),
            group_type: GroupType::Isolated,
        }
        .encode();
        let _ = engine.on_plugin_message(alice, ch, &cg, 2000, &mut rng);
        let gid = engine.player_group(alice).expect("Alice in group");

        // Wrong password rejected.
        let (ch, sg_bad) = C2sTcpPacket::SetGroup {
            group_id: gid,
            password: Some("wrong".into()),
        }
        .encode();
        let bad_res = engine.on_plugin_message(carol, ch, &sg_bad, 2010, &mut rng);
        assert!(bad_res.iter().any(|a| matches!(a, EngineAction::SendPluginMessage { channel, data, .. } if matches!(S2cTcpPacket::decode(channel, data), Ok(S2cTcpPacket::JoinedGroup { group: None, wrong_password: true })))));
        assert_eq!(engine.player_group(carol), None);

        // Right password joins.
        let (ch, sg_ok) = C2sTcpPacket::SetGroup {
            group_id: gid,
            password: Some("pw123".into()),
        }
        .encode();
        let _ = engine.on_plugin_message(carol, ch, &sg_ok, 2020, &mut rng);
        assert_eq!(engine.player_group(carol), Some(gid));

        // Alice speaks -> ONLY Carol gets GroupSoundPacket (100m away!); Bob (5m) does NOT!
        let g_out = engine.on_udp_datagram("127.0.0.1:40001", &mic, 2030, &mut rng);
        assert_eq!(g_out.len(), 1);
        match &g_out[0] {
            EngineAction::SendUdp { peer, data } => {
                assert_eq!(peer, "127.0.0.1:40003");
                let decoded = decode_s2c_udp(&s_carol, data).unwrap();
                assert!(matches!(decoded, UdpPacket::GroupSound { sender, data, .. } if sender == alice && data == vec![1, 2, 3]));
            }
            _ => panic!("expected GroupSound"),
        }

        // Bob (outside group) speaks 5m from Alice -> Alice is in ISOLATED group so she does NOT hear Bob!
        let bob_mic = encode_c2s_udp(
            bob,
            &s_bob,
            &UdpPacket::Mic {
                data: vec![7, 8],
                sequence_number: 1,
                whispering: false,
            },
            &mut rng,
        )
        .unwrap();
        assert!(engine.on_udp_datagram("127.0.0.1:40002", &bob_mic, 2040, &mut rng).is_empty());

        // Keepalive timeout: 10s later Alice & Carol time out and disconnect.
        let hk = engine.on_housekeeping(15_000, &mut rng);
        assert!(!engine.is_connected(alice));
        assert!(hk.iter().any(|a| matches!(a, EngineAction::SendPluginMessage { channel, .. } if channel == "voicechat:state")));
    }

    #[test]
    fn force_voice_chat_kicks_unmodded_non_admin_after_timeout() {
        let mut rng = test_rng();
        let mut cfg = VoiceConfig::default();
        cfg.force_voice_chat = true;
        cfg.login_timeout_ms = 5_000;
        let mut engine = VoiceEngine::new(cfg, 25567);

        let player = Uuid::new_v4();
        let admin = Uuid::new_v4();
        engine.on_player_join(player, "NoMod".into(), PlayerPerms::default(), 1_000);
        engine.on_player_join(
            admin,
            "Admin".into(),
            PlayerPerms {
                admin: true,
                ..PlayerPerms::default()
            },
            1_000,
        );

        assert!(engine.on_housekeeping(4_000, &mut rng).is_empty());
        let acts = engine.on_housekeeping(6_500, &mut rng);
        assert_eq!(acts.len(), 1);
        assert!(matches!(acts[0], EngineAction::KickPlayer { player: p, .. } if p == player));
    }

    #[test]
    fn wire_rejects_oversized_varint_and_malformed_packets() {
        use crate::wire::{BufReader, MAX_OPUS_PAYLOAD_SIZE, parse_c2s_udp_outer};

        // 6-byte VarInt must return Err cleanly without shift-overflow panic.
        let bad_varint = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x00];
        let mut r = BufReader::new(&bad_varint);
        assert!(r.read_varint().is_err());

        // Valid 5-byte VarInt (-1) decodes properly.
        let neg_one = [0xFFu8, 0xFF, 0xFF, 0xFF, 0x0F];
        let mut r2 = BufReader::new(&neg_one);
        assert_eq!(r2.read_varint().unwrap(), -1);

        // Negative byte array length is rejected.
        let mut r3 = BufReader::new(&neg_one);
        assert!(r3.read_byte_slice(1024).is_err());

        // Invalid magic byte in outer UDP datagram.
        assert!(parse_c2s_udp_outer(&[0x00; 24]).is_err());

        // Opus frame up to MAX_OPUS_PAYLOAD_SIZE (1400) round-trips cleanly.
        let big_mic = UdpPacket::Mic {
            data: vec![0xAB; MAX_OPUS_PAYLOAD_SIZE],
            sequence_number: 7,
            whispering: false,
        };
        let encoded = big_mic.encode_inner();
        assert_eq!(UdpPacket::decode_inner(&encoded).unwrap(), big_mic);

        // Opus frame above MAX_OPUS_PAYLOAD_SIZE is rejected.
        let too_big = UdpPacket::Mic {
            data: vec![0xAB; MAX_OPUS_PAYLOAD_SIZE + 1],
            sequence_number: 8,
            whispering: false,
        };
        assert!(UdpPacket::decode_inner(&too_big.encode_inner()).is_err());
    }

    #[test]
    fn lazy_tick_timer_tracks_active_sessions_and_force_voice_chat() {
        let mut rng = test_rng();
        let mut engine = VoiceEngine::new(VoiceConfig::default(), 24454);
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();

        assert!(!engine.needs_tick_timer());
        assert!(engine.active_voice_uuids().is_empty());

        // Non-voice player join does not activate the 1-tick timer when force_voice_chat is off.
        engine.on_player_join(p1, "Vanilla".into(), PlayerPerms::default(), 1_000);
        assert!(!engine.needs_tick_timer());
        assert!(engine.active_voice_uuids().is_empty());

        // First voice handshake activates the timer and marks p1 as an active voice session.
        let req = C2sTcpPacket::RequestSecret {
            compatibility_version: COMPATIBILITY_VERSION,
        };
        let (ch, data) = req.encode();
        engine.on_plugin_message(p1, ch, &data, 2_000, &mut rng);
        assert!(engine.needs_tick_timer());
        assert_eq!(engine.active_voice_uuids(), vec![p1]);
        assert!(engine.connected_voice_uuids().is_empty());

        // Quitting last voice client deactivates the timer again.
        engine.on_player_quit(p1);
        assert!(!engine.needs_tick_timer());
        assert!(engine.active_voice_uuids().is_empty());

        // With force_voice_chat enabled, non-admin join activates the timer for timeout enforcement.
        let mut forced_cfg = VoiceConfig::default();
        forced_cfg.force_voice_chat = true;
        forced_cfg.login_timeout_ms = 5_000;
        let mut forced = VoiceEngine::new(forced_cfg, 24454);
        forced.on_player_join(p2, "NoMod".into(), PlayerPerms::default(), 1_000);
        assert!(forced.needs_tick_timer());
        let acts = forced.on_housekeeping(7_000, &mut rng);
        assert_eq!(acts.len(), 1);
        assert!(!forced.needs_tick_timer());
    }
}
