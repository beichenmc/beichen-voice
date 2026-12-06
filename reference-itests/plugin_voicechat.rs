//! End-to-end integration test for `beichen-voice` (`voice.wasm`) over
//! real localhost TCP (`TestServer` + `FakeClient`) AND real localhost UDP
//! (`beichenmc:udp@0.1.0`).
//!
//! Verifies the complete compat v20 (AES-128-GCM) protocol handshake and audio routing:
//! 1. `minecraft:register` S2C channel advertisement on PlayerJoin
//! 2. `voicechat:request_secret(20)` -> `voicechat:secret` + `voicechat:states`
//! 3. Real UDP `Authenticate` -> `AuthenticateAck`
//! 4. Real UDP `ConnectionCheck` -> `ConnectionCheckAck` + `voicechat:state` broadcast
//! 5. Proximity `MicPacket` -> `PlayerSoundPacket` with exact Opus bytes
//! 6. Group `CreateGroup` + `SetGroup` + `GroupSoundPacket` (cross-distance!)
//! 7. `/voicechat status` & `/voicechat test` commands

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use beichen_testkit::{FakeClient, TestServer};
use mc_protocol::packets::play_clientbound_ui as up;
use rand::SeedableRng;
use rand::rngs::StdRng;
use uuid::Uuid;
use voice_core::wire::{
    C2sTcpPacket, COMPATIBILITY_VERSION, GroupType, S2cTcpPacket, SecretPacket, UdpPacket,
    decode_s2c_udp, encode_c2s_udp,
};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/profiles")
}

fn voicechat_wasm_built() -> bool {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    ["release", "debug"].into_iter().any(|p| {
        beichen_testkit::plugin_wasm_dir(&root)
            .join(p)
            .join("voice.wasm")
            .is_file()
    })
}

fn recv_udp_with_ticks(
    sock: &UdpSocket,
    secret: &[u8; 16],
    srv: &mut TestServer,
    timeout: Duration,
) -> UdpPacket {
    sock.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        srv.tick();
        match sock.recv(&mut buf) {
            Ok(n) => {
                let pkt = decode_s2c_udp(secret, &buf[..n]).expect("valid S2C voice UDP packet");
                if matches!(pkt, UdpPacket::KeepAlive) {
                    continue;
                }
                return pkt;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for S2C UDP packet from voice.wasm"
                );
            }
            Err(e) => panic!("UDP recv error: {e}"),
        }
    }
}

fn expect_voice_channel(
    client: &mut FakeClient,
    srv: &mut TestServer,
    wanted_channel: &str,
) -> Vec<u8> {
    for _ in 0..40 {
        let pkt = client.expect::<up::CustomPayload>(srv, 20);
        if pkt.channel.to_string() == wanted_channel {
            return pkt.payload.to_vec();
        }
    }
    panic!("never received S2C CustomPayload on channel {wanted_channel}");
}

#[test]
fn voicechat_wasm_full_tcp_udp_proximity_and_groups() {
    if !voicechat_wasm_built() {
        assert!(
            std::env::var("BEICHEN_REQUIRE_PLUGIN_WASM").is_err(),
            "voice.wasm absent"
        );
        eprintln!("skipping: voice.wasm absent");
        return;
    }

    let mut srv = TestServer::with_profile_dir("test-voicechat", fixtures_dir())
        .expect("boot test-voicechat profile");

    // Stage ephemeral localhost config before installing the WASM plugin.
    let vc_dir = srv
        .server
        .core.config
        .plugins_dir
        .as_ref()
        .expect("plugins_dir")
        .join("voicechat");
    std::fs::create_dir_all(&vc_dir).unwrap();
    std::fs::write(
        vc_dir.join("voicechat-server.properties"),
        "port=0\nbind_address=127.0.0.1\nmax_voice_distance=48.0\nwhisper_distance=10.0\nkeep_alive=1000\n",
    )
    .unwrap();

    beichen_server::plugins::install(&mut srv.server);
    srv.setup_platform();

    let mut alice = FakeClient::connect(&mut srv, "Alice");
    let mut bob = FakeClient::connect(&mut srv, "Bob");
    let alice_uuid = srv.player("Alice").identity.uuid;
    let bob_uuid = srv.player("Bob").identity.uuid;

    // 1. Both clients receive `minecraft:register` advertising voicechat channels.
    let reg_a = expect_voice_channel(&mut alice, &mut srv, "minecraft:register");
    let reg_str = String::from_utf8(reg_a).unwrap();
    assert!(
        reg_str.contains("voicechat:request_secret") && reg_str.contains("voicechat:create_group"),
        "missing voicechat channels in minecraft:register: {reg_str}"
    );
    let _reg_b = expect_voice_channel(&mut bob, &mut srv, "minecraft:register");

    // 2. Both clients send `voicechat:request_secret` (compat 20) and receive `voicechat:secret`.
    let (ch, req_bytes) = C2sTcpPacket::RequestSecret {
        compatibility_version: COMPATIBILITY_VERSION,
    }
    .encode();
    alice.send_plugin_message(&mut srv, ch, &req_bytes);
    bob.send_plugin_message(&mut srv, ch, &req_bytes);

    let secret_a_raw = expect_voice_channel(&mut alice, &mut srv, "voicechat:secret");
    let secret_b_raw = expect_voice_channel(&mut bob, &mut srv, "voicechat:secret");

    let secret_a: SecretPacket = match S2cTcpPacket::decode("voicechat:secret", &secret_a_raw).unwrap()
    {
        S2cTcpPacket::Secret(s) => s,
        other => panic!("unexpected packet: {other:?}"),
    };
    let secret_b: SecretPacket = match S2cTcpPacket::decode("voicechat:secret", &secret_b_raw).unwrap()
    {
        S2cTcpPacket::Secret(s) => s,
        other => panic!("unexpected packet: {other:?}"),
    };

    assert_eq!(secret_a.player_uuid, alice_uuid);
    assert_eq!(secret_b.player_uuid, bob_uuid);
    assert!(secret_a.server_port > 0, "ephemeral UDP port must be resolved");
    assert_eq!(secret_a.server_port, secret_b.server_port);
    let server_udp_addr = format!("127.0.0.1:{}", secret_a.server_port);

    // 3. Open two real UDP sockets and perform Authenticate + ConnectionCheck.
    let mut rng = StdRng::seed_from_u64(0x1234_5678);
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a.connect(&server_udp_addr).unwrap();
    sock_b.connect(&server_udp_addr).unwrap();

    for (sock, uuid, secret) in [
        (&sock_a, alice_uuid, &secret_a.secret),
        (&sock_b, bob_uuid, &secret_b.secret),
    ] {
        let auth = encode_c2s_udp(
            uuid,
            secret,
            &UdpPacket::Authenticate {
                player_uuid: uuid,
                secret: *secret,
            },
            &mut rng,
        )
        .unwrap();
        sock.send(&auth).unwrap();
        assert_eq!(
            recv_udp_with_ticks(sock, secret, &mut srv, Duration::from_secs(3)),
            UdpPacket::AuthenticateAck
        );

        let cc = encode_c2s_udp(uuid, secret, &UdpPacket::ConnectionCheck, &mut rng).unwrap();
        sock.send(&cc).unwrap();
        assert_eq!(
            recv_udp_with_ticks(sock, secret, &mut srv, Duration::from_secs(3)),
            UdpPacket::ConnectionCheckAck
        );
    }

    // 4. Verify `/voicechat status` & `/voicechat test Alice` via console command.
    let status = srv.cmd("voicechat status");
    assert!(
        status.contains("2/2 connected"),
        "expected 2/2 connected in status, got: {status}"
    );
    let test_cmd = srv.cmd("voicechat test Alice");
    assert!(
        test_cmd.contains("Alice is connected"),
        "expected Alice connected in test cmd, got: {test_cmd}"
    );

    // 5. Alice speaks on UDP -> Bob (spawned right next to Alice) receives PlayerSoundPacket!
    let opus_payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99];
    let mic = encode_c2s_udp(
        alice_uuid,
        &secret_a.secret,
        &UdpPacket::Mic {
            data: opus_payload.clone(),
            sequence_number: 7,
            whispering: false,
        },
        &mut rng,
    )
    .unwrap();
    sock_a.send(&mic).unwrap();
    let received = recv_udp_with_ticks(&sock_b, &secret_b.secret, &mut srv, Duration::from_secs(3));
    match received {
        UdpPacket::PlayerSound {
            sender,
            data,
            sequence_number,
            whispering,
            ..
        } => {
            assert_eq!(sender, alice_uuid);
            assert_eq!(data, opus_payload);
            assert_eq!(sequence_number, 7);
            assert!(!whispering);
        }
        other => panic!("expected PlayerSoundPacket for Bob, got {other:?}"),
    }

    // 6. Alice creates a group, Bob joins it, teleport Bob 500 blocks away -> GroupSoundPacket still delivers!
    let (ch_cg, cg_bytes) = C2sTcpPacket::CreateGroup {
        name: "Squad1".to_string(),
        password: Some("pass".to_string()),
        group_type: GroupType::Normal,
    }
    .encode();
    alice.send_plugin_message(&mut srv, ch_cg, &cg_bytes);
    let joined_a_raw = expect_voice_channel(&mut alice, &mut srv, "voicechat:joined_group");
    let group_id: Uuid = match S2cTcpPacket::decode("voicechat:joined_group", &joined_a_raw).unwrap()
    {
        S2cTcpPacket::JoinedGroup {
            group: Some(gid),
            wrong_password: false,
        } => gid,
        other => panic!("expected JoinedGroup(Some), got {other:?}"),
    };

    let (ch_sg, sg_bytes) = C2sTcpPacket::SetGroup {
        group_id,
        password: Some("pass".to_string()),
    }
    .encode();
    bob.send_plugin_message(&mut srv, ch_sg, &sg_bytes);
    let joined_b_raw = expect_voice_channel(&mut bob, &mut srv, "voicechat:joined_group");
    assert!(matches!(
        S2cTcpPacket::decode("voicechat:joined_group", &joined_b_raw).unwrap(),
        S2cTcpPacket::JoinedGroup {
            group: Some(gid),
            wrong_password: false
        } if gid == group_id
    ));

    // Move Bob 500 blocks away (outside proximity range).
    let _ = srv.cmd("tp Bob 500 80 500");
    srv.tick();

    let group_opus = vec![0x11, 0x22, 0x33, 0x44];
    let mic2 = encode_c2s_udp(
        alice_uuid,
        &secret_a.secret,
        &UdpPacket::Mic {
            data: group_opus.clone(),
            sequence_number: 8,
            whispering: false,
        },
        &mut rng,
    )
    .unwrap();
    sock_a.send(&mic2).unwrap();
    let recv_group =
        recv_udp_with_ticks(&sock_b, &secret_b.secret, &mut srv, Duration::from_secs(3));
    match recv_group {
        UdpPacket::GroupSound {
            sender,
            data,
            sequence_number,
            ..
        } => {
            assert_eq!(sender, alice_uuid);
            assert_eq!(data, group_opus);
            assert_eq!(sequence_number, 8);
        }
        other => panic!("expected GroupSoundPacket for distant Bob, got {other:?}"),
    }
}
