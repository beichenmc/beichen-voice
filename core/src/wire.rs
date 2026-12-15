//! Independent wire codecs for Simple Voice Chat-compatible protocol (`COMPATIBILITY_VERSION = 20`).
//!
//! Covers:
//! - Minecraft `FriendlyByteBuf` primitives (big-endian integers/floats, VarInt-prefixed
//!   UTF-8 strings and byte arrays, 16-byte UUIDs).
//! - TCP control-plane CustomPayload channels (`voicechat:*`).
//! - UDP data-plane outer framing (`MAGIC_BYTE = 0xFF` + AES-128-GCM) and all 10 inner packets.

use uuid::Uuid;

use crate::config::Codec;
use crate::crypto::{IV_LEN, SECRET_LEN, SessionCipher, TAG_LEN, decrypt_aes_gcm, encrypt_aes_gcm};
use rand::RngCore;

pub const COMPATIBILITY_VERSION: i32 = 20;
pub const MAGIC_BYTE: u8 = 0xFF;
pub const MAX_OPUS_PAYLOAD_SIZE: usize = 1400;
pub const MAX_ENCRYPTED_PAYLOAD_SIZE: usize = 2048;
pub const MAX_GROUP_NAME_LEN: usize = 24;
pub const MAX_PASSWORD_LEN: usize = 512;
pub const MAX_CATEGORY_LEN: usize = 16;

// --- TCP Channel Names ---
pub const CH_REQUEST_SECRET: &str = "voicechat:request_secret";
pub const CH_SECRET: &str = "voicechat:secret";
pub const CH_UPDATE_STATE: &str = "voicechat:update_state";
pub const CH_PLAYER_STATE: &str = "voicechat:state";
pub const CH_PLAYER_STATES: &str = "voicechat:states";
pub const CH_REMOVE_STATE: &str = "voicechat:remove_state";
pub const CH_CREATE_GROUP: &str = "voicechat:create_group";
pub const CH_SET_GROUP: &str = "voicechat:set_group";
pub const CH_LEAVE_GROUP: &str = "voicechat:leave_group";
pub const CH_JOINED_GROUP: &str = "voicechat:joined_group";
pub const CH_ADD_GROUP: &str = "voicechat:add_group";
pub const CH_REMOVE_GROUP: &str = "voicechat:remove_group";

/// All C2S channels the server listens on (also advertised via S2C `minecraft:register`).
pub const INCOMING_CHANNELS: &[&str] = &[
    CH_REQUEST_SECRET,
    CH_UPDATE_STATE,
    CH_CREATE_GROUP,
    CH_SET_GROUP,
    CH_LEAVE_GROUP,
];

/// Null-separated `minecraft:register` payload announcing our incoming voice channels.
pub fn minecraft_register_payload() -> Vec<u8> {
    INCOMING_CHANNELS.join("\0").into_bytes()
}

// --- Sound Packet Flags ---
pub const FLAG_WHISPER: u8 = 0b0000_0001;
pub const FLAG_HAS_CATEGORY: u8 = 0b0000_0010;

// --- UDP Inner Packet Type IDs ---
pub const UDP_MIC: u8 = 0x01;
pub const UDP_PLAYER_SOUND: u8 = 0x02;
pub const UDP_GROUP_SOUND: u8 = 0x03;
pub const UDP_LOCATION_SOUND: u8 = 0x04;
pub const UDP_AUTHENTICATE: u8 = 0x05;
pub const UDP_AUTHENTICATE_ACK: u8 = 0x06;
pub const UDP_PING: u8 = 0x07;
pub const UDP_KEEP_ALIVE: u8 = 0x08;
pub const UDP_CONNECTION_CHECK: u8 = 0x09;
pub const UDP_CONNECTION_CHECK_ACK: u8 = 0x0A;

// ============================================================================
// Minimal FriendlyByteBuf Reader / Writer
// ============================================================================

pub struct BufReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn read_u8(&mut self) -> Result<u8, &'static str> {
        if self.pos >= self.data.len() {
            return Err("unexpected EOF (u8)");
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    pub fn read_bool(&mut self) -> Result<bool, &'static str> {
        Ok(self.read_u8()? != 0)
    }

    pub fn read_i16(&mut self) -> Result<i16, &'static str> {
        let bytes = self.read_exact(2)?;
        Ok(i16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn read_i32(&mut self) -> Result<i32, &'static str> {
        let bytes = self.read_exact(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_i64(&mut self) -> Result<i64, &'static str> {
        let bytes = self.read_exact(8)?;
        Ok(i64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub fn read_f32(&mut self) -> Result<f32, &'static str> {
        let bytes = self.read_exact(4)?;
        Ok(f32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_f64(&mut self) -> Result<f64, &'static str> {
        let bytes = self.read_exact(8)?;
        Ok(f64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        if self.remaining() < len {
            return Err("unexpected EOF (slice)");
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_uuid(&mut self) -> Result<Uuid, &'static str> {
        let bytes = self.read_exact(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        Ok(Uuid::from_bytes(arr))
    }

    pub fn read_varint(&mut self) -> Result<i32, &'static str> {
        let mut num_read = 0u32;
        let mut result = 0i32;
        loop {
            let b = self.read_u8()?;
            let value = i32::from(b & 0x7F);
            result |= value.wrapping_shl(7 * num_read);
            num_read += 1;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            if num_read >= 5 {
                return Err("varint too big");
            }
        }
    }

    pub fn read_byte_slice(&mut self, max_len: usize) -> Result<&'a [u8], &'static str> {
        let len = self.read_varint()?;
        if len < 0 || (len as usize) > max_len {
            return Err("byte array length out of bounds");
        }
        self.read_exact(len as usize)
    }

    pub fn read_byte_array(&mut self, max_len: usize) -> Result<Vec<u8>, &'static str> {
        Ok(self.read_byte_slice(max_len)?.to_vec())
    }

    pub fn read_utf(&mut self, max_chars: usize) -> Result<String, &'static str> {
        let max_bytes = max_chars.saturating_mul(4);
        let len = self.read_varint()?;
        if len < 0 || (len as usize) > max_bytes {
            return Err("utf string byte length out of bounds");
        }
        let raw = self.read_exact(len as usize)?;
        let s = std::str::from_utf8(raw).map_err(|_| "invalid UTF-8")?;
        if s.chars().count() > max_chars {
            return Err("utf string char length out of bounds");
        }
        Ok(s.to_string())
    }
}

pub struct BufWriter {
    buf: Vec<u8>,
}

impl BufWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_f32(&mut self, v: f32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_f64(&mut self, v: f64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_uuid(&mut self, uuid: Uuid) {
        self.buf.extend_from_slice(uuid.as_bytes());
    }

    pub fn write_varint(&mut self, v: i32) {
        let mut u = v as u32;
        loop {
            let mut b = (u & 0x7F) as u8;
            u >>= 7;
            if u != 0 {
                b |= 0x80;
            }
            self.buf.push(b);
            if u == 0 {
                break;
            }
        }
    }

    pub fn write_byte_array(&mut self, bytes: &[u8]) {
        self.write_varint(bytes.len() as i32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_utf(&mut self, s: &str) {
        self.write_varint(s.len() as i32);
        self.buf.extend_from_slice(s.as_bytes());
    }
}

// ============================================================================
// Shared Domain Types (GroupType, PlayerState, ClientGroup)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i16)]
pub enum GroupType {
    Normal = 0,
    Open = 1,
    Isolated = 2,
}

impl GroupType {
    pub fn from_i16(v: i16) -> Self {
        match v {
            1 => Self::Open,
            2 => Self::Isolated,
            _ => Self::Normal,
        }
    }

    pub fn to_i16(self) -> i16 {
        self as i16
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerState {
    pub disabled: bool,
    pub disconnected: bool,
    pub uuid: Uuid,
    pub name: String,
    pub group: Option<Uuid>,
}

impl PlayerState {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_bool(self.disabled);
        w.write_bool(self.disconnected);
        w.write_uuid(self.uuid);
        w.write_utf(&self.name);
        match self.group {
            Some(gid) => {
                w.write_bool(true);
                w.write_uuid(gid);
            }
            None => w.write_bool(false),
        }
    }

    pub fn decode(r: &mut BufReader<'_>) -> Result<Self, &'static str> {
        let disabled = r.read_bool()?;
        let disconnected = r.read_bool()?;
        let uuid = r.read_uuid()?;
        let name = r.read_utf(32767)?;
        let group = if r.read_bool()? {
            Some(r.read_uuid()?)
        } else {
            None
        };
        Ok(Self {
            disabled,
            disconnected,
            uuid,
            name,
            group,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientGroup {
    pub id: Uuid,
    pub name: String,
    pub has_password: bool,
    pub persistent: bool,
    pub hidden: bool,
    pub group_type: GroupType,
}

impl ClientGroup {
    pub fn encode(&self, w: &mut BufWriter) {
        w.write_uuid(self.id);
        w.write_utf(&self.name);
        w.write_bool(self.has_password);
        w.write_bool(self.persistent);
        w.write_bool(self.hidden);
        w.write_i16(self.group_type.to_i16());
    }

    pub fn decode(r: &mut BufReader<'_>) -> Result<Self, &'static str> {
        let id = r.read_uuid()?;
        let name = r.read_utf(512)?;
        let has_password = r.read_bool()?;
        let persistent = r.read_bool()?;
        let hidden = r.read_bool()?;
        let group_type = GroupType::from_i16(r.read_i16()?);
        Ok(Self {
            id,
            name,
            has_password,
            persistent,
            hidden,
            group_type,
        })
    }
}

// ============================================================================
// TCP Control-Plane Packets
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum C2sTcpPacket {
    RequestSecret {
        compatibility_version: i32,
    },
    UpdateState {
        disabled: bool,
    },
    CreateGroup {
        name: String,
        password: Option<String>,
        group_type: GroupType,
    },
    SetGroup {
        group_id: Uuid,
        password: Option<String>,
    },
    LeaveGroup,
}

impl C2sTcpPacket {
    pub fn decode(channel: &str, data: &[u8]) -> Result<Self, &'static str> {
        let mut r = BufReader::new(data);
        match channel {
            CH_REQUEST_SECRET => Ok(Self::RequestSecret {
                compatibility_version: r.read_i32()?,
            }),
            CH_UPDATE_STATE => Ok(Self::UpdateState {
                disabled: r.read_bool()?,
            }),
            CH_CREATE_GROUP => {
                let name = r.read_utf(512)?;
                let password = if r.read_bool()? {
                    Some(r.read_utf(512)?)
                } else {
                    None
                };
                let group_type = GroupType::from_i16(r.read_i16()?);
                Ok(Self::CreateGroup {
                    name,
                    password,
                    group_type,
                })
            }
            CH_SET_GROUP => {
                let group_id = r.read_uuid()?;
                let password = if r.read_bool()? {
                    Some(r.read_utf(512)?)
                } else {
                    None
                };
                Ok(Self::SetGroup { group_id, password })
            }
            CH_LEAVE_GROUP => Ok(Self::LeaveGroup),
            _ => Err("unknown voicechat C2S channel"),
        }
    }

    pub fn encode(&self) -> (&'static str, Vec<u8>) {
        let mut w = BufWriter::with_capacity(64);
        match self {
            Self::RequestSecret {
                compatibility_version,
            } => {
                w.write_i32(*compatibility_version);
                (CH_REQUEST_SECRET, w.into_bytes())
            }
            Self::UpdateState { disabled } => {
                w.write_bool(*disabled);
                (CH_UPDATE_STATE, w.into_bytes())
            }
            Self::CreateGroup {
                name,
                password,
                group_type,
            } => {
                w.write_utf(name);
                match password {
                    Some(pw) => {
                        w.write_bool(true);
                        w.write_utf(pw);
                    }
                    None => w.write_bool(false),
                }
                w.write_i16(group_type.to_i16());
                (CH_CREATE_GROUP, w.into_bytes())
            }
            Self::SetGroup { group_id, password } => {
                w.write_uuid(*group_id);
                match password {
                    Some(pw) => {
                        w.write_bool(true);
                        w.write_utf(pw);
                    }
                    None => w.write_bool(false),
                }
                (CH_SET_GROUP, w.into_bytes())
            }
            Self::LeaveGroup => (CH_LEAVE_GROUP, w.into_bytes()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SecretPacket {
    pub secret: [u8; SECRET_LEN],
    pub server_port: i32,
    pub player_uuid: Uuid,
    pub codec: Codec,
    pub mtu_size: i32,
    pub voice_chat_distance: f64,
    pub keep_alive: i32,
    pub groups_enabled: bool,
    pub voice_host: String,
    pub allow_recording: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum S2cTcpPacket {
    Secret(SecretPacket),
    PlayerState(PlayerState),
    PlayerStates(Vec<PlayerState>),
    RemovePlayerState(Uuid),
    JoinedGroup {
        group: Option<Uuid>,
        wrong_password: bool,
    },
    AddGroup(ClientGroup),
    RemoveGroup(Uuid),
}

impl S2cTcpPacket {
    pub fn encode(&self) -> (&'static str, Vec<u8>) {
        let mut w = BufWriter::with_capacity(96);
        match self {
            Self::Secret(s) => {
                w.write_raw(&s.secret);
                w.write_i32(s.server_port);
                w.write_uuid(s.player_uuid);
                w.write_u8(s.codec as u8);
                w.write_i32(s.mtu_size);
                w.write_f64(s.voice_chat_distance);
                w.write_i32(s.keep_alive);
                w.write_bool(s.groups_enabled);
                w.write_utf(&s.voice_host);
                w.write_bool(s.allow_recording);
                (CH_SECRET, w.into_bytes())
            }
            Self::PlayerState(st) => {
                st.encode(&mut w);
                (CH_PLAYER_STATE, w.into_bytes())
            }
            Self::PlayerStates(list) => {
                w.write_i32(list.len() as i32);
                for st in list {
                    st.encode(&mut w);
                }
                (CH_PLAYER_STATES, w.into_bytes())
            }
            Self::RemovePlayerState(id) => {
                w.write_uuid(*id);
                (CH_REMOVE_STATE, w.into_bytes())
            }
            Self::JoinedGroup {
                group,
                wrong_password,
            } => {
                match group {
                    Some(gid) => {
                        w.write_bool(true);
                        w.write_uuid(*gid);
                    }
                    None => w.write_bool(false),
                }
                w.write_bool(*wrong_password);
                (CH_JOINED_GROUP, w.into_bytes())
            }
            Self::AddGroup(g) => {
                g.encode(&mut w);
                (CH_ADD_GROUP, w.into_bytes())
            }
            Self::RemoveGroup(id) => {
                w.write_uuid(*id);
                (CH_REMOVE_GROUP, w.into_bytes())
            }
        }
    }

    pub fn decode(channel: &str, data: &[u8]) -> Result<Self, &'static str> {
        let mut r = BufReader::new(data);
        match channel {
            CH_SECRET => {
                let raw_secret = r.read_exact(SECRET_LEN)?;
                let mut secret = [0u8; SECRET_LEN];
                secret.copy_from_slice(raw_secret);
                let server_port = r.read_i32()?;
                let player_uuid = r.read_uuid()?;
                let codec = Codec::from_u8(r.read_u8()?).ok_or("invalid codec ordinal")?;
                let mtu_size = r.read_i32()?;
                let voice_chat_distance = r.read_f64()?;
                let keep_alive = r.read_i32()?;
                let groups_enabled = r.read_bool()?;
                let voice_host = r.read_utf(32767)?;
                let allow_recording = r.read_bool()?;
                Ok(Self::Secret(SecretPacket {
                    secret,
                    server_port,
                    player_uuid,
                    codec,
                    mtu_size,
                    voice_chat_distance,
                    keep_alive,
                    groups_enabled,
                    voice_host,
                    allow_recording,
                }))
            }
            CH_PLAYER_STATE => Ok(Self::PlayerState(PlayerState::decode(&mut r)?)),
            CH_PLAYER_STATES => {
                let count = r.read_i32()?;
                if !(0..=10_000).contains(&count) {
                    return Err("invalid player states count");
                }
                let mut list = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    list.push(PlayerState::decode(&mut r)?);
                }
                Ok(Self::PlayerStates(list))
            }
            CH_REMOVE_STATE => Ok(Self::RemovePlayerState(r.read_uuid()?)),
            CH_JOINED_GROUP => {
                let group = if r.read_bool()? {
                    Some(r.read_uuid()?)
                } else {
                    None
                };
                let wrong_password = r.read_bool()?;
                Ok(Self::JoinedGroup {
                    group,
                    wrong_password,
                })
            }
            CH_ADD_GROUP => Ok(Self::AddGroup(ClientGroup::decode(&mut r)?)),
            CH_REMOVE_GROUP => Ok(Self::RemoveGroup(r.read_uuid()?)),
            _ => Err("unknown voicechat S2C channel"),
        }
    }
}

// ============================================================================
// UDP Data-Plane Packets
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum UdpPacket {
    Mic {
        data: Vec<u8>,
        sequence_number: i64,
        whispering: bool,
    },
    PlayerSound {
        channel_id: Uuid,
        sender: Uuid,
        data: Vec<u8>,
        sequence_number: i64,
        distance: f32,
        whispering: bool,
        category: Option<String>,
    },
    GroupSound {
        channel_id: Uuid,
        sender: Uuid,
        data: Vec<u8>,
        sequence_number: i64,
        category: Option<String>,
    },
    LocationSound {
        channel_id: Uuid,
        sender: Uuid,
        x: f64,
        y: f64,
        z: f64,
        data: Vec<u8>,
        sequence_number: i64,
        distance: f32,
        category: Option<String>,
    },
    Authenticate {
        player_uuid: Uuid,
        secret: [u8; SECRET_LEN],
    },
    AuthenticateAck,
    Ping {
        id: Uuid,
        timestamp: i64,
    },
    KeepAlive,
    ConnectionCheck,
    ConnectionCheckAck,
}

impl UdpPacket {
    pub fn encode_inner(&self) -> Vec<u8> {
        let mut w = BufWriter::with_capacity(128);
        match self {
            Self::Mic {
                data,
                sequence_number,
                whispering,
            } => {
                w.write_u8(UDP_MIC);
                w.write_byte_array(data);
                w.write_i64(*sequence_number);
                w.write_bool(*whispering);
            }
            Self::PlayerSound {
                channel_id,
                sender,
                data,
                sequence_number,
                distance,
                whispering,
                category,
            } => {
                w.write_u8(UDP_PLAYER_SOUND);
                w.write_uuid(*channel_id);
                w.write_uuid(*sender);
                w.write_byte_array(data);
                w.write_i64(*sequence_number);
                w.write_f32(*distance);
                let mut flags = 0u8;
                if *whispering {
                    flags |= FLAG_WHISPER;
                }
                if category.is_some() {
                    flags |= FLAG_HAS_CATEGORY;
                }
                w.write_u8(flags);
                if let Some(cat) = category {
                    w.write_utf(cat);
                }
            }
            Self::GroupSound {
                channel_id,
                sender,
                data,
                sequence_number,
                category,
            } => {
                w.write_u8(UDP_GROUP_SOUND);
                w.write_uuid(*channel_id);
                w.write_uuid(*sender);
                w.write_byte_array(data);
                w.write_i64(*sequence_number);
                let mut flags = 0u8;
                if category.is_some() {
                    flags |= FLAG_HAS_CATEGORY;
                }
                w.write_u8(flags);
                if let Some(cat) = category {
                    w.write_utf(cat);
                }
            }
            Self::LocationSound {
                channel_id,
                sender,
                x,
                y,
                z,
                data,
                sequence_number,
                distance,
                category,
            } => {
                w.write_u8(UDP_LOCATION_SOUND);
                w.write_uuid(*channel_id);
                w.write_uuid(*sender);
                w.write_f64(*x);
                w.write_f64(*y);
                w.write_f64(*z);
                w.write_byte_array(data);
                w.write_i64(*sequence_number);
                w.write_f32(*distance);
                let mut flags = 0u8;
                if category.is_some() {
                    flags |= FLAG_HAS_CATEGORY;
                }
                w.write_u8(flags);
                if let Some(cat) = category {
                    w.write_utf(cat);
                }
            }
            Self::Authenticate {
                player_uuid,
                secret,
            } => {
                w.write_u8(UDP_AUTHENTICATE);
                w.write_uuid(*player_uuid);
                w.write_raw(secret);
            }
            Self::AuthenticateAck => w.write_u8(UDP_AUTHENTICATE_ACK),
            Self::Ping { id, timestamp } => {
                w.write_u8(UDP_PING);
                w.write_uuid(*id);
                w.write_i64(*timestamp);
            }
            Self::KeepAlive => w.write_u8(UDP_KEEP_ALIVE),
            Self::ConnectionCheck => w.write_u8(UDP_CONNECTION_CHECK),
            Self::ConnectionCheckAck => w.write_u8(UDP_CONNECTION_CHECK_ACK),
        }
        w.into_bytes()
    }

    pub fn decode_inner(bytes: &[u8]) -> Result<Self, &'static str> {
        let mut r = BufReader::new(bytes);
        let pkt_type = r.read_u8()?;
        match pkt_type {
            UDP_MIC => Ok(Self::Mic {
                data: r.read_byte_array(MAX_OPUS_PAYLOAD_SIZE)?,
                sequence_number: r.read_i64()?,
                whispering: r.read_bool()?,
            }),
            UDP_PLAYER_SOUND => {
                let channel_id = r.read_uuid()?;
                let sender = r.read_uuid()?;
                let data = r.read_byte_array(MAX_OPUS_PAYLOAD_SIZE)?;
                let sequence_number = r.read_i64()?;
                let distance = r.read_f32()?;
                let flags = r.read_u8()?;
                let whispering = (flags & FLAG_WHISPER) != 0;
                let category = if (flags & FLAG_HAS_CATEGORY) != 0 {
                    Some(r.read_utf(MAX_CATEGORY_LEN)?)
                } else {
                    None
                };
                Ok(Self::PlayerSound {
                    channel_id,
                    sender,
                    data,
                    sequence_number,
                    distance,
                    whispering,
                    category,
                })
            }
            UDP_GROUP_SOUND => {
                let channel_id = r.read_uuid()?;
                let sender = r.read_uuid()?;
                let data = r.read_byte_array(MAX_OPUS_PAYLOAD_SIZE)?;
                let sequence_number = r.read_i64()?;
                let flags = r.read_u8()?;
                let category = if (flags & FLAG_HAS_CATEGORY) != 0 {
                    Some(r.read_utf(MAX_CATEGORY_LEN)?)
                } else {
                    None
                };
                Ok(Self::GroupSound {
                    channel_id,
                    sender,
                    data,
                    sequence_number,
                    category,
                })
            }
            UDP_LOCATION_SOUND => {
                let channel_id = r.read_uuid()?;
                let sender = r.read_uuid()?;
                let x = r.read_f64()?;
                let y = r.read_f64()?;
                let z = r.read_f64()?;
                let data = r.read_byte_array(MAX_OPUS_PAYLOAD_SIZE)?;
                let sequence_number = r.read_i64()?;
                let distance = r.read_f32()?;
                let flags = r.read_u8()?;
                let category = if (flags & FLAG_HAS_CATEGORY) != 0 {
                    Some(r.read_utf(MAX_CATEGORY_LEN)?)
                } else {
                    None
                };
                Ok(Self::LocationSound {
                    channel_id,
                    sender,
                    x,
                    y,
                    z,
                    data,
                    sequence_number,
                    distance,
                    category,
                })
            }
            UDP_AUTHENTICATE => {
                let player_uuid = r.read_uuid()?;
                let raw = r.read_exact(SECRET_LEN)?;
                let mut secret = [0u8; SECRET_LEN];
                secret.copy_from_slice(raw);
                Ok(Self::Authenticate {
                    player_uuid,
                    secret,
                })
            }
            UDP_AUTHENTICATE_ACK => Ok(Self::AuthenticateAck),
            UDP_PING => Ok(Self::Ping {
                id: r.read_uuid()?,
                timestamp: r.read_i64()?,
            }),
            UDP_KEEP_ALIVE => Ok(Self::KeepAlive),
            UDP_CONNECTION_CHECK => Ok(Self::ConnectionCheck),
            UDP_CONNECTION_CHECK_ACK => Ok(Self::ConnectionCheckAck),
            _ => Err("unknown UDP packet id"),
        }
    }
}

/// Parse an outer C2S UDP datagram header: `[MAGIC_BYTE][UUID][VarInt len][encrypted_payload]`.
pub fn parse_c2s_udp_outer(raw: &[u8]) -> Result<(Uuid, &[u8]), &'static str> {
    let mut r = BufReader::new(raw);
    if r.read_u8()? != MAGIC_BYTE {
        return Err("invalid magic byte");
    }
    let player_uuid = r.read_uuid()?;
    let encrypted = r.read_byte_slice(MAX_ENCRYPTED_PAYLOAD_SIZE)?;
    Ok((player_uuid, encrypted))
}

/// Encode a C2S UDP datagram (used by synthetic clients in tests).
pub fn encode_c2s_udp(
    player_uuid: Uuid,
    secret: &[u8; SECRET_LEN],
    packet: &UdpPacket,
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, &'static str> {
    let inner = packet.encode_inner();
    let encrypted = encrypt_aes_gcm(secret, &inner, rng)?;
    let mut w = BufWriter::with_capacity(1 + 16 + 2 + encrypted.len());
    w.write_u8(MAGIC_BYTE);
    w.write_uuid(player_uuid);
    w.write_byte_array(&encrypted);
    Ok(w.into_bytes())
}

/// Encode a pre-serialized S2C UDP inner payload using a cached [`SessionCipher`]:
/// `[MAGIC_BYTE][VarInt len][AES-128-GCM(inner)]` in a single allocation.
///
/// Rejects payloads whose encrypted size would exceed [`MAX_ENCRYPTED_PAYLOAD_SIZE`].
pub fn encode_s2c_udp_inner_with_cipher(
    cipher: &SessionCipher,
    inner: &[u8],
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, &'static str> {
    let encrypted_len = IV_LEN
        .checked_add(inner.len())
        .and_then(|n| n.checked_add(TAG_LEN))
        .ok_or("S2C UDP payload length overflow")?;
    if encrypted_len > MAX_ENCRYPTED_PAYLOAD_SIZE {
        return Err("S2C UDP payload exceeds MAX_ENCRYPTED_PAYLOAD_SIZE");
    }
    let mut w = BufWriter::with_capacity(1 + 5 + encrypted_len);
    w.write_u8(MAGIC_BYTE);
    w.write_varint(encrypted_len as i32);
    let mut out = w.into_bytes();
    cipher.encrypt_append(inner, rng, &mut out)?;
    Ok(out)
}

/// Encode an S2C UDP datagram using a cached [`SessionCipher`].
pub fn encode_s2c_udp_with_cipher(
    cipher: &SessionCipher,
    packet: &UdpPacket,
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, &'static str> {
    let inner = packet.encode_inner();
    encode_s2c_udp_inner_with_cipher(cipher, &inner, rng)
}

/// Encode an S2C UDP datagram: `[MAGIC_BYTE][VarInt len][AES-128-GCM(inner)]`.
pub fn encode_s2c_udp(
    secret: &[u8; SECRET_LEN],
    packet: &UdpPacket,
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, &'static str> {
    let cipher = SessionCipher::new(secret);
    encode_s2c_udp_with_cipher(&cipher, packet, rng)
}

/// Decode an S2C UDP datagram (used by synthetic clients in tests).
pub fn decode_s2c_udp(secret: &[u8; SECRET_LEN], raw: &[u8]) -> Result<UdpPacket, &'static str> {
    let mut r = BufReader::new(raw);
    if r.read_u8()? != MAGIC_BYTE {
        return Err("invalid magic byte");
    }
    let encrypted = r.read_byte_slice(MAX_ENCRYPTED_PAYLOAD_SIZE)?;
    let inner = decrypt_aes_gcm(secret, encrypted)?;
    UdpPacket::decode_inner(&inner)
}
