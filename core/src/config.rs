//! Configuration parser for Simple Voice Chat `voicechat-server.properties`.

/// Audio codec advertised to clients in `voicechat:secret`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    Voip = 0,
    Audio = 1,
    RestrictedLowdelay = 2,
}

impl Codec {
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "AUDIO" => Self::Audio,
            "RESTRICTED_LOWDELAY" => Self::RestrictedLowdelay,
            _ => Self::Voip,
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Voip),
            1 => Some(Self::Audio),
            2 => Some(Self::RestrictedLowdelay),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Voip => "VOIP",
            Self::Audio => "AUDIO",
            Self::RestrictedLowdelay => "RESTRICTED_LOWDELAY",
        }
    }
}

/// Server configuration matching `voicechat-server.properties` (compat v20).
#[derive(Debug, Clone)]
pub struct VoiceConfig {
    pub port: u16,
    pub bind_address: String,
    pub max_voice_distance: f64,
    pub whisper_distance: f64,
    pub codec: Codec,
    pub mtu_size: i32,
    pub keep_alive_ms: i32,
    pub enable_groups: bool,
    pub voice_host: String,
    pub allow_recording: bool,
    pub spectator_interaction: bool,
    pub force_voice_chat: bool,
    pub login_timeout_ms: i64,
    pub broadcast_range: f64,
    pub allow_pings: bool,
    pub tcp_rate_limit: u32,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            port: 24454,
            bind_address: "0.0.0.0".to_string(),
            max_voice_distance: 48.0,
            whisper_distance: 24.0,
            codec: Codec::Voip,
            mtu_size: 1024,
            keep_alive_ms: 1000,
            enable_groups: true,
            voice_host: String::new(),
            allow_recording: true,
            spectator_interaction: false,
            force_voice_chat: false,
            login_timeout_ms: 10_000,
            broadcast_range: -1.0,
            allow_pings: true,
            tcp_rate_limit: 16,
        }
    }
}

impl VoiceConfig {
    /// Parse a Java `.properties` string (ignoring `#`/`!` comments and blank lines).
    pub fn parse_properties(text: &str) -> Self {
        let mut cfg = Self::default();
        let mut explicit_whisper_distance: Option<f64> = None;
        let mut whisper_multiplier: Option<f64> = None;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let Some((k, v)) = line.split_once('=').or_else(|| line.split_once(':')) else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            match key {
                "port" => {
                    if let Ok(p) = val.parse::<u16>() {
                        cfg.port = p;
                    }
                }
                "bind_address" => {
                    if val.is_empty() || val == "*" {
                        cfg.bind_address = "0.0.0.0".to_string();
                    } else {
                        cfg.bind_address = val.to_string();
                    }
                }
                "max_voice_distance" => {
                    if let Ok(d) = val.parse::<f64>()
                        && d.is_finite()
                        && d > 0.0
                    {
                        cfg.max_voice_distance = d;
                    }
                }
                "whisper_distance" => {
                    if let Ok(d) = val.parse::<f64>()
                        && d.is_finite()
                        && d > 0.0
                    {
                        explicit_whisper_distance = Some(d);
                    }
                }
                "whisper_distance_multiplier" => {
                    if let Ok(m) = val.parse::<f64>()
                        && m.is_finite()
                        && m > 0.0
                    {
                        whisper_multiplier = Some(m);
                    }
                }
                "codec" => cfg.codec = Codec::from_str_lossy(val),
                "mtu_size" => {
                    if let Ok(m) = val.parse::<i32>() {
                        cfg.mtu_size = m.clamp(256, 1400);
                    }
                }
                "keep_alive" => {
                    if let Ok(k) = val.parse::<i32>() {
                        cfg.keep_alive_ms = k.clamp(250, 10_000);
                    }
                }
                "enable_groups" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.enable_groups = b;
                    }
                }
                "voice_host" => cfg.voice_host = val.to_string(),
                "allow_recording" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.allow_recording = b;
                    }
                }
                "spectator_interaction" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.spectator_interaction = b;
                    }
                }
                "force_voice_chat" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.force_voice_chat = b;
                    }
                }
                "login_timeout" => {
                    if let Ok(ms) = val.parse::<i64>() {
                        cfg.login_timeout_ms = ms.max(1_000);
                    }
                }
                "broadcast_range" => {
                    if let Ok(r) = val.parse::<f64>()
                        && r.is_finite()
                    {
                        cfg.broadcast_range = r;
                    }
                }
                "allow_pings" => {
                    if let Ok(b) = val.parse::<bool>() {
                        cfg.allow_pings = b;
                    }
                }
                "tcp_rate_limit" => {
                    if let Ok(n) = val.parse::<u32>() {
                        cfg.tcp_rate_limit = n.max(1);
                    }
                }
                _ => {}
            }
        }
        if let Some(d) = explicit_whisper_distance {
            cfg.whisper_distance = d;
        } else if let Some(m) = whisper_multiplier {
            cfg.whisper_distance = cfg.max_voice_distance * m;
        }
        cfg
    }

    /// Socket bind address string (`<ip>:<port>`).
    pub fn socket_bind_addr(&self) -> String {
        let host = if self.bind_address.is_empty() || self.bind_address == "*" {
            "0.0.0.0"
        } else {
            self.bind_address.as_str()
        };
        if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{}", self.port)
        } else {
            format!("{host}:{}", self.port)
        }
    }
}
