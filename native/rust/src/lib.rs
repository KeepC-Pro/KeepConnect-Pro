//! KeepConnect Pro — Native Rust Aether / WARP / MASQUE Configuration Engine.
//!
//! Provides strongly-typed validation, endpoint normalization (IPv4/IPv6),
//! obfuscation parameter bounds checking, and CLI argument construction
//! aligned with `AetherBridge.kt` and `libaether.so`.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Supported Aether transport modes exposed by KeepConnect Pro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    WarpUdp,
    MasqueHttp3,
    AmneziaObfuscated,
    PsiphonChained,
}

impl TransportMode {
    /// Returns the canonical CLI flag name expected by `libaether.so`.
    pub fn as_flag(self) -> &'static str {
        match self {
            TransportMode::WarpUdp => "warp",
            TransportMode::MasqueHttp3 => "masque",
            TransportMode::AmneziaObfuscated => "awg",
            TransportMode::PsiphonChained => "psiphon",
        }
    }

    /// Parses a case-insensitive mode token into a [`TransportMode`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "warp" | "udp" | "wireguard" => Some(Self::WarpUdp),
            "masque" | "h3" | "http3" => Some(Self::MasqueHttp3),
            "awg" | "amneziawg" | "obfs" => Some(Self::AmneziaObfuscated),
            "psiphon" | "chain" => Some(Self::PsiphonChained),
            _ => None,
        }
    }
}

/// IP stack preference for endpoint dialing and scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpPreference {
    Ipv4Only,
    Ipv6Only,
    DualStackAuto,
}

/// Obfuscation noise parameters compatible with Aether and AmneziaWG.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoiseParams {
    /// Junk packet count sent prior to handshake (`0..=128`).
    pub jc: u16,
    /// Minimum junk packet size in bytes (`0..=1280`).
    pub jmin: u16,
    /// Maximum junk packet size in bytes (`jmin..=1280`).
    pub jmax: u16,
    /// Handshake initiation padding bytes (`0..=256`).
    pub s1: u16,
    /// Handshake response padding bytes (`0..=256`).
    pub s2: u16,
    /// Custom WireGuard header overrides (H1..H4).
    pub headers: [u32; 4],
}

impl Default for NoiseParams {
    fn default() -> Self {
        Self {
            jc: 4,
            jmin: 40,
            jmax: 96,
            s1: 0,
            s2: 0,
            headers: [1, 2, 3, 4],
        }
    }
}

impl NoiseParams {
    /// Validates all noise bounds to prevent malformed UDP datagrams.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.jc > 128 {
            return Err(ConfigError::OutOfRange {
                field: "jc",
                value: self.jc as u64,
                min: 0,
                max: 128,
            });
        }
        if self.jmin > 1280 {
            return Err(ConfigError::OutOfRange {
                field: "jmin",
                value: self.jmin as u64,
                min: 0,
                max: 1280,
            });
        }
        if self.jmax > 1280 || self.jmax < self.jmin {
            return Err(ConfigError::InvalidRange {
                field: "jmin..jmax",
                detail: format!("jmin={} cannot exceed jmax={} (max 1280)", self.jmin, self.jmax),
            });
        }
        if self.s1 > 256 || self.s2 > 256 {
            return Err(ConfigError::InvalidRange {
                field: "s1/s2",
                detail: format!("padding s1={}, s2={} must be <= 256", self.s1, self.s2),
            });
        }
        // Ensure H1..H4 are distinct non-zero identifiers.
        for i in 0..4 {
            if self.headers[i] == 0 {
                return Err(ConfigError::InvalidRange {
                    field: "headers",
                    detail: "H1..H4 message type headers must be non-zero".into(),
                });
            }
            for j in (i + 1)..4 {
                if self.headers[i] == self.headers[j] {
                    return Err(ConfigError::InvalidRange {
                        field: "headers",
                        detail: format!("duplicate header identifier {}", self.headers[i]),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Complete Aether tunnel profile passed from Android UI/Storage to the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AetherProfile {
    pub name: String,
    pub endpoint: SocketAddr,
    pub bind_socks_port: u16,
    pub mtu: u16,
    pub mode: TransportMode,
    pub ip_pref: IpPreference,
    pub noise: NoiseParams,
    pub sni_override: Option<String>,
    pub enable_gool: bool,
    pub country_code: Option<String>,
}

/// Structured validation error returned by [`AetherProfile::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    EmptyField(&'static str),
    InvalidEndpoint(String),
    OutOfRange {
        field: &'static str,
        value: u64,
        min: u64,
        max: u64,
    },
    InvalidRange {
        field: &'static str,
        detail: String,
    },
    IpFamilyMismatch {
        expected: IpPreference,
        actual: IpAddr,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::EmptyField(field) => write!(f, "field '{}' cannot be empty", field),
            ConfigError::InvalidEndpoint(ep) => write!(f, "invalid endpoint '{}'", ep),
            ConfigError::OutOfRange { field, value, min, max } => {
                write!(f, "field '{}'={} out of range [{}..={}]", field, value, min, max)
            }
            ConfigError::InvalidRange { field, detail } => write!(f, "invalid {}: {}", field, detail),
            ConfigError::IpFamilyMismatch { expected, actual } => {
                write!(f, "endpoint IP {} conflicts with preference {:?}", actual, expected)
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Parses an IPv4 (`162.159.192.1:2408`) or bracketed IPv6 (`[2606:4700:d0::1]:2408`) endpoint.
pub fn parse_endpoint(raw: &str) -> Result<SocketAddr, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::EmptyField("endpoint"));
    }
    trimmed
        .parse::<SocketAddr>()
        .map_err(|_| ConfigError::InvalidEndpoint(trimmed.to_string()))
}

/// Recommends a safe TUN MTU based on transport encapsulation and IP family.
pub fn recommended_mtu(mode: TransportMode, is_ipv6: bool) -> u16 {
    match (mode, is_ipv6) {
        (TransportMode::MasqueHttp3, true) => 1240,
        (TransportMode::MasqueHttp3, false) => 1280,
        (TransportMode::AmneziaObfuscated, true) => 1260,
        (TransportMode::AmneziaObfuscated, false) => 1280,
        (TransportMode::WarpUdp, true) => 1280,
        (TransportMode::WarpUdp, false) => 1360,
        (TransportMode::PsiphonChained, _) => 1280,
    }
}

impl AetherProfile {
    /// Validates every parameter of the profile before spawning the native binary.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::EmptyField("name"));
        }
        if self.bind_socks_port < 1024 {
            return Err(ConfigError::OutOfRange {
                field: "bind_socks_port",
                value: self.bind_socks_port as u64,
                min: 1024,
                max: 65535,
            });
        }
        if self.mtu < 1200 || self.mtu > 1500 {
            return Err(ConfigError::OutOfRange {
                field: "mtu",
                value: self.mtu as u64,
                min: 1200,
                max: 1500,
            });
        }
        if self.endpoint.port() == 0 {
            return Err(ConfigError::InvalidEndpoint(self.endpoint.to_string()));
        }
        match (self.ip_pref, self.endpoint.ip()) {
            (IpPreference::Ipv4Only, IpAddr::V6(v6)) => {
                return Err(ConfigError::IpFamilyMismatch {
                    expected: self.ip_pref,
                    actual: IpAddr::V6(v6),
                });
            }
            (IpPreference::Ipv6Only, IpAddr::V4(v4)) => {
                return Err(ConfigError::IpFamilyMismatch {
                    expected: self.ip_pref,
                    actual: IpAddr::V4(v4),
                });
            }
            _ => {}
        }
        self.noise.validate()?;
        Ok(())
    }

    /// Serializes a validated profile into deterministic CLI flags for `libaether.so`.
    pub fn to_cli_args(&self) -> Result<Vec<String>, ConfigError> {
        self.validate()?;
        let mut args = Vec::with_capacity(14);
        args.push("--bind".into());
        args.push(format!("127.0.0.1:{}", self.bind_socks_port));
        args.push("--endpoint".into());
        args.push(self.endpoint.to_string());
        args.push("--mode".into());
        args.push(self.mode.as_flag().into());
        args.push("--mtu".into());
        args.push(self.mtu.to_string());

        if self.mode == TransportMode::AmneziaObfuscated || self.noise.jc > 0 {
            args.push("--noise".into());
            args.push(format!("{}:{}:{}", self.noise.jc, self.noise.jmin, self.noise.jmax));
        }
        if let Some(ref sni) = self.sni_override {
            let trimmed = sni.trim();
            if !trimmed.is_empty() {
                args.push("--sni".into());
                args.push(trimmed.to_string());
            }
        }
        if self.enable_gool {
            args.push("--gool".into());
        }
        if let Some(ref cc) = self.country_code {
            let clean = cc.trim().to_ascii_uppercase();
            if clean.len() == 2 {
                args.push("--country".into());
                args.push(clean);
            }
        }
        Ok(args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_endpoints() {
        let v4 = parse_endpoint("162.159.192.1:2408").expect("valid v4");
        assert!(v4.is_ipv4());
        assert_eq!(v4.port(), 2408);

        let v6 = parse_endpoint("[2606:4700:d0::a29f:c001]:2408").expect("valid v6");
        assert!(v6.is_ipv6());
        assert_eq!(v6.port(), 2408);
    }

    #[test]
    fn rejects_invalid_noise_range() {
        let mut n = NoiseParams::default();
        n.jmin = 200;
        n.jmax = 100;
        assert!(n.validate().is_err());
    }

    #[test]
    fn builds_cli_args_for_valid_profile() {
        let profile = AetherProfile {
            name: "Warp-DE".into(),
            endpoint: parse_endpoint("162.159.192.1:2408").unwrap(),
            bind_socks_port: 10809,
            mtu: recommended_mtu(TransportMode::WarpUdp, false),
            mode: TransportMode::WarpUdp,
            ip_pref: IpPreference::DualStackAuto,
            noise: NoiseParams::default(),
            sni_override: Some("engage.cloudflareclient.com".into()),
            enable_gool: true,
            country_code: Some("de".into()),
        };
        let args = profile.to_cli_args().expect("args");
        assert!(args.contains(&"--gool".to_string()));
        assert!(args.contains(&"DE".to_string()));
        assert!(args.contains(&"127.0.0.1:10809".to_string()));
    }
}
