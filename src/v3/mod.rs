//! `SNMPv3` security module.
//!
//! Implements the User-based Security Model (USM) as defined in RFC 3414 and
//! RFC 7860, including:
//!
//! - USM security parameters encoding/decoding
//! - Key localization (password-to-key derivation)
//! - Authentication (HMAC-MD5-96, HMAC-SHA-96, HMAC-SHA-224/256/384/512)
//! - Privacy (DES-CBC, 3DES-EDE-CBC, AES-128/192/256-CFB)
//! - Engine discovery and time synchronization
//! - Validated, increment-before-use authoritative engine startup state
//! - Additive compile-time cryptographic backends with explicit selection
//!
//! Discovery is unauthenticated and establishes only a remote identity
//! candidate and message-size limit. Boots/time becomes trusted only after
//! HMAC verification and RFC 3414 Step 7(b) processing. Local authoritative
//! roles use [`AuthoritativeEngine`] so a stable engine ID and every boots
//! increment are persisted before protocol use. Persistence callback failures
//! retain their concrete standard-error source in
//! [`AuthoritativeEnginePersistenceError`], together with the attempted boots
//! transition.
//!
//! Share one [`LocalEngine`] across roles representing that same local engine;
//! it owns the authoritative clock, persistence health, counters and privacy
//! sender state. It does not own access policy or credentials. Caller-owned
//! endpoints explicitly register their receive capacities and retain the returned
//! [`ReceiveCapacityRegistration`]; the engine MIB reports the minimum.
//!
//! [`UsmSecurityContext`] independently shares immutable credential snapshots and
//! remote-engine timeliness for enrolled senders. [`UsmUserEntry::for_engine`] selects an exact
//! authoritative-engine-ID/username binding before a [`UsmUserEntry::new`] default,
//! with no default fallback after exact-entry security failure. Atomic
//! [`UsmSecurityContext::replace_users`] validates before publication and preserves
//! timeliness. An input and its deferred Inform response retain their selected
//! snapshot; replacement affects later selections. Managed endpoints select one
//! configured context. Custom I/O can explicitly select a logical context before
//! invoking its processor; unauthenticated routing hints do not establish identity.
//!
//! Cargo features determine which crypto backends are available. Each
//! [`UsmConfig`] or [`UsmUser`] selects a backend; RustCrypto remains the
//! default when both backends are enabled. Provision [`LocalizedUsmKeys`] off-device
//! for managed command responders, notification receivers and agent sinks.

#[cfg(not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
#[doc(hidden)]
#[allow(
    dead_code,
    reason = "crypto key APIs are unavailable without a backend"
)]
pub(crate) mod auth;
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
pub mod auth;
mod authoritative;
mod config;
mod context;
pub use context::{CommandContext, ScopedContext};
#[cfg_attr(
    not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")),
    allow(
        dead_code,
        reason = "crypto provider APIs are unavailable without a backend"
    )
)]
mod crypto;
pub(crate) mod encode;
mod engine;
pub(crate) mod local;
pub use local::{LocalEngine, LocalEngineHealth, ReceiveCapacityRegistration};
pub(crate) mod prepared;
#[cfg_attr(
    not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")),
    doc(hidden)
)]
#[cfg_attr(
    not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")),
    allow(
        dead_code,
        reason = "privacy key APIs are unavailable without a backend"
    )
)]
mod privacy;
pub(crate) mod process;
pub use process::{UsmFailure, UsmStatsSnapshot};
mod recency_map;
pub(crate) mod security;
pub(crate) use security::DEFAULT_REMOTE_ENGINE_LIMIT;
pub use security::{UsmSecurityContext, UsmUserEntry};
mod report;
mod usm;
pub(crate) use usm::OutboundUsm;

#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
pub use auth::{LocalizedKey, MasterKey, MasterKeys};
#[cfg(not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
pub(crate) use auth::{LocalizedKey, MasterKey, MasterKeys};
pub use authoritative::{
    AuthoritativeEngine, AuthoritativeEnginePersistenceError,
    AuthoritativeEnginePersistenceOperation, PersistedAuthoritativeEngine,
};
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
pub use config::DerivedKeys;
#[cfg(not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
pub(crate) use config::DerivedKeys;
pub use config::{LocalizedUsmKeys, UsmConfig, UsmUser};
pub use crypto::{CryptoBackend, CryptoError, CryptoResult};
pub use engine::report_oids;
pub use engine::{
    AuthenticatedEngineTime, DiscoveredEngine, EngineCache, EngineState, LOCAL_ENGINE_ID,
    MAX_ENGINE_ID_LEN, MAX_ENGINE_TIME, MIN_ENGINE_ID_LEN, RemoteEngineId, RemoteEngineIdPolicy,
    TIME_WINDOW, compute_engine_boots_time, generate_engine_id, in_authoritative_time_window,
    validate_engine_id,
};
pub(crate) use engine::{TimelinessPublicationOutcome, TimelinessStage};
pub(crate) use privacy::PrivacyEncryptContext;
pub use privacy::{
    DesSaltPersistenceError, DesSaltPersistenceOperation, DesSaltState, DesSaltStateError,
    PersistedDesSaltState, PrivacyError, PrivacyResult,
};
#[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
pub use privacy::{DesSaltReservation, PrivKey, SaltCounter};
#[cfg(not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
pub(crate) use privacy::{DesSaltReservation, PrivKey, SaltCounter};
pub use report::{MalformedReport, ReportStatus, classify_report};
pub use usm::UsmSecurityParams;

/// Key extension strategy for privacy key derivation.
///
/// This is an internal type used to select the appropriate key extension
/// algorithm when deriving privacy keys. The correct algorithm is auto-detected
/// based on the auth/priv protocol combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum KeyExtension {
    /// No key extension. Use standard RFC 3414 key derivation.
    #[default]
    None,
    /// Blumenthal key extension (draft-blumenthal-aes-usm-04) for AES-192/256.
    Blumenthal,
    /// Reeder key extension (draft-reeder-snmpv3-usm-3desede-00) for 3DES.
    Reeder,
}

/// Error returned when parsing a protocol name fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseProtocolError {
    input: String,
    kind: ProtocolKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolKind {
    Auth,
    Priv,
}

impl std::fmt::Display for ParseProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            ProtocolKind::Auth => write!(
                f,
                "unknown authentication protocol '{}'; expected one of: MD5, SHA, SHA-224, SHA-256, SHA-384, SHA-512",
                self.input
            ),
            ProtocolKind::Priv => write!(
                f,
                "unknown privacy protocol '{}'; expected one of: DES, 3DES, 3DES-EDE, DES3, TDES, AES, AES-128, AES-192-BLUMENTHAL, AES-192-REEDER, AES-256-BLUMENTHAL, AES-256-REEDER",
                self.input
            ),
        }
    }
}

impl std::error::Error for ParseProtocolError {}

/// Authentication protocol identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthProtocol {
    /// HMAC-MD5-96 (RFC 3414)
    Md5,
    /// HMAC-SHA-96 (RFC 3414)
    Sha1,
    /// HMAC-SHA-224 (RFC 7860)
    Sha224,
    /// HMAC-SHA-256 (RFC 7860)
    Sha256,
    /// HMAC-SHA-384 (RFC 7860)
    Sha384,
    /// HMAC-SHA-512 (RFC 7860)
    Sha512,
}

impl std::fmt::Display for AuthProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Md5 => write!(f, "MD5"),
            Self::Sha1 => write!(f, "SHA"),
            Self::Sha224 => write!(f, "SHA-224"),
            Self::Sha256 => write!(f, "SHA-256"),
            Self::Sha384 => write!(f, "SHA-384"),
            Self::Sha512 => write!(f, "SHA-512"),
        }
    }
}

impl std::str::FromStr for AuthProtocol {
    type Err = ParseProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "MD5" => Ok(Self::Md5),
            "SHA" | "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA224" | "SHA-224" => Ok(Self::Sha224),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA384" | "SHA-384" => Ok(Self::Sha384),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            _ => Err(ParseProtocolError {
                input: s.to_string(),
                kind: ProtocolKind::Auth,
            }),
        }
    }
}

impl AuthProtocol {
    /// Returns the digest output length in bytes.
    ///
    /// This is also the key length produced by the key localization algorithm,
    /// which is used for privacy key derivation.
    #[must_use]
    pub fn digest_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Returns the truncated MAC length for authentication parameters.
    #[must_use]
    pub fn mac_len(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 => 12, // HMAC-96
            Self::Sha224 => 16,           // RFC 7860
            Self::Sha256 => 24,           // RFC 7860
            Self::Sha384 => 32,           // RFC 7860
            Self::Sha512 => 48,           // RFC 7860
        }
    }
}

/// Privacy protocol identifiers.
///
/// The AES-192 and AES-256 variants select how a localized key is extended
/// when the authentication digest is too short. They use the same AES cipher
/// and are equivalent when localization already supplies enough key bytes or
/// when a finalized raw key is provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrivProtocol {
    /// DES-CBC (RFC 3414).
    ///
    /// Insecure: 56-bit keys are brute-forceable. Also slower than AES, which
    /// benefits from hardware acceleration.
    Des,
    /// 3DES-EDE in "Outside" CBC mode (draft-reeder-snmpv3-usm-3desede-00).
    ///
    /// Uses three 56-bit keys for 168-bit effective security (112-bit against
    /// meet-in-the-middle). Slower than AES and lacks hardware acceleration.
    Des3,
    /// AES-128-CFB (RFC 3826)
    Aes128,
    /// AES-192-CFB using Blumenthal localized-key extension when required.
    Aes192Blumenthal,
    /// AES-192-CFB using Reeder/Cisco localized-key extension when required.
    ///
    /// Parsing accepts `CISCO` as an operator-facing synonym; display uses
    /// `REEDER` as the canonical form.
    Aes192Reeder,
    /// AES-256-CFB using Blumenthal localized-key extension when required.
    Aes256Blumenthal,
    /// AES-256-CFB using Reeder/Cisco localized-key extension when required.
    ///
    /// Parsing accepts `CISCO` as an operator-facing synonym; display uses
    /// `REEDER` as the canonical form.
    Aes256Reeder,
}

impl std::fmt::Display for PrivProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Des => write!(f, "DES"),
            Self::Des3 => write!(f, "3DES"),
            Self::Aes128 => write!(f, "AES"),
            Self::Aes192Blumenthal => write!(f, "AES-192-BLUMENTHAL"),
            Self::Aes192Reeder => write!(f, "AES-192-REEDER"),
            Self::Aes256Blumenthal => write!(f, "AES-256-BLUMENTHAL"),
            Self::Aes256Reeder => write!(f, "AES-256-REEDER"),
        }
    }
}

impl std::str::FromStr for PrivProtocol {
    type Err = ParseProtocolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_uppercase().as_str() {
            "DES" => Ok(Self::Des),
            "3DES" | "3DES-EDE" | "DES3" | "TDES" => Ok(Self::Des3),
            "AES" | "AES128" | "AES-128" => Ok(Self::Aes128),
            "AES192-BLUMENTHAL" | "AES-192-BLUMENTHAL" => Ok(Self::Aes192Blumenthal),
            "AES192-REEDER" | "AES-192-REEDER" | "AES192-CISCO" | "AES-192-CISCO" => {
                Ok(Self::Aes192Reeder)
            }
            "AES256-BLUMENTHAL" | "AES-256-BLUMENTHAL" => Ok(Self::Aes256Blumenthal),
            "AES256-REEDER" | "AES-256-REEDER" | "AES256-CISCO" | "AES-256-CISCO" => {
                Ok(Self::Aes256Reeder)
            }
            _ => Err(ParseProtocolError {
                input: s.to_string(),
                kind: ProtocolKind::Priv,
            }),
        }
    }
}

impl PrivProtocol {
    /// Returns the key length in bytes.
    #[must_use]
    pub fn key_len(self) -> usize {
        match self {
            Self::Des => 16,  // 8 key + 8 pre-IV
            Self::Des3 => 32, // 24 key + 8 pre-IV
            Self::Aes128 => 16,
            Self::Aes192Blumenthal | Self::Aes192Reeder => 24,
            Self::Aes256Blumenthal | Self::Aes256Reeder => 32,
        }
    }

    /// Returns the IV or salt length in bytes.
    #[must_use]
    pub fn salt_len(self) -> usize {
        8 // All protocols use 8-byte salt
    }

    /// Returns the key extension algorithm to use for this privacy protocol
    /// given the authentication protocol.
    ///
    /// Key extension is needed when the auth protocol's digest is shorter than
    /// the privacy protocol's key requirement. The algorithm is determined by
    /// the privacy protocol variant:
    /// - AES-192/256 Blumenthal variants: draft-blumenthal-aes-usm-04
    /// - AES-192/256 Reeder variants: Cisco/Reeder extension
    /// - 3DES: Reeder (draft-reeder-snmpv3-usm-3desede-00)
    pub(crate) fn key_extension_for(self, auth_protocol: AuthProtocol) -> KeyExtension {
        let auth_len = auth_protocol.digest_len();
        let priv_len = self.key_len();

        if auth_len >= priv_len {
            return KeyExtension::None;
        }

        match self {
            Self::Des3 => KeyExtension::Reeder,
            Self::Aes192Blumenthal | Self::Aes256Blumenthal => KeyExtension::Blumenthal,
            Self::Aes192Reeder | Self::Aes256Reeder => KeyExtension::Reeder,
            Self::Des | Self::Aes128 => KeyExtension::None, // Never need extension
        }
    }

    /// Whether outbound privacy uses the DES-family generating-engine salt.
    #[must_use]
    pub const fn is_des_family(self) -> bool {
        matches!(self, Self::Des | Self::Des3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_protocol_display() {
        assert_eq!(format!("{}", AuthProtocol::Md5), "MD5");
        assert_eq!(format!("{}", AuthProtocol::Sha1), "SHA");
        assert_eq!(format!("{}", AuthProtocol::Sha224), "SHA-224");
        assert_eq!(format!("{}", AuthProtocol::Sha256), "SHA-256");
        assert_eq!(format!("{}", AuthProtocol::Sha384), "SHA-384");
        assert_eq!(format!("{}", AuthProtocol::Sha512), "SHA-512");
    }

    #[test]
    fn test_auth_protocol_from_str() {
        assert_eq!("MD5".parse::<AuthProtocol>().unwrap(), AuthProtocol::Md5);
        assert_eq!("md5".parse::<AuthProtocol>().unwrap(), AuthProtocol::Md5);
        assert_eq!("SHA".parse::<AuthProtocol>().unwrap(), AuthProtocol::Sha1);
        assert_eq!("sha1".parse::<AuthProtocol>().unwrap(), AuthProtocol::Sha1);
        assert_eq!("SHA-1".parse::<AuthProtocol>().unwrap(), AuthProtocol::Sha1);
        assert_eq!(
            "sha-224".parse::<AuthProtocol>().unwrap(),
            AuthProtocol::Sha224
        );
        assert_eq!(
            "SHA256".parse::<AuthProtocol>().unwrap(),
            AuthProtocol::Sha256
        );
        assert_eq!(
            "SHA-256".parse::<AuthProtocol>().unwrap(),
            AuthProtocol::Sha256
        );
        assert_eq!(
            "sha384".parse::<AuthProtocol>().unwrap(),
            AuthProtocol::Sha384
        );
        assert_eq!(
            "SHA-512".parse::<AuthProtocol>().unwrap(),
            AuthProtocol::Sha512
        );

        assert!("invalid".parse::<AuthProtocol>().is_err());
    }

    #[test]
    fn test_priv_protocol_display() {
        assert_eq!(format!("{}", PrivProtocol::Des), "DES");
        assert_eq!(format!("{}", PrivProtocol::Des3), "3DES");
        assert_eq!(format!("{}", PrivProtocol::Aes128), "AES");
        assert_eq!(
            format!("{}", PrivProtocol::Aes192Blumenthal),
            "AES-192-BLUMENTHAL"
        );
        assert_eq!(format!("{}", PrivProtocol::Aes192Reeder), "AES-192-REEDER");
        assert_eq!(
            format!("{}", PrivProtocol::Aes256Blumenthal),
            "AES-256-BLUMENTHAL"
        );
        assert_eq!(format!("{}", PrivProtocol::Aes256Reeder), "AES-256-REEDER");
    }

    #[test]
    fn test_priv_protocol_from_str() {
        assert_eq!("DES".parse::<PrivProtocol>().unwrap(), PrivProtocol::Des);
        assert_eq!("des".parse::<PrivProtocol>().unwrap(), PrivProtocol::Des);
        assert_eq!("3DES".parse::<PrivProtocol>().unwrap(), PrivProtocol::Des3);
        assert_eq!("3des".parse::<PrivProtocol>().unwrap(), PrivProtocol::Des3);
        assert_eq!(
            "3DES-EDE".parse::<PrivProtocol>().unwrap(),
            PrivProtocol::Des3
        );
        assert_eq!("DES3".parse::<PrivProtocol>().unwrap(), PrivProtocol::Des3);
        assert_eq!("TDES".parse::<PrivProtocol>().unwrap(), PrivProtocol::Des3);
        assert_eq!("AES".parse::<PrivProtocol>().unwrap(), PrivProtocol::Aes128);
        assert_eq!("aes".parse::<PrivProtocol>().unwrap(), PrivProtocol::Aes128);
        assert_eq!(
            "AES128".parse::<PrivProtocol>().unwrap(),
            PrivProtocol::Aes128
        );
        assert_eq!(
            "AES-128".parse::<PrivProtocol>().unwrap(),
            PrivProtocol::Aes128
        );
        for (input, expected) in [
            ("aes192-blumenthal", PrivProtocol::Aes192Blumenthal),
            ("AES-192-BLUMENTHAL", PrivProtocol::Aes192Blumenthal),
            ("aes192-reeder", PrivProtocol::Aes192Reeder),
            ("AES-192-REEDER", PrivProtocol::Aes192Reeder),
            ("aes192-cisco", PrivProtocol::Aes192Reeder),
            ("AES-192-CISCO", PrivProtocol::Aes192Reeder),
            ("aes256-blumenthal", PrivProtocol::Aes256Blumenthal),
            ("AES-256-BLUMENTHAL", PrivProtocol::Aes256Blumenthal),
            ("aes256-reeder", PrivProtocol::Aes256Reeder),
            ("AES-256-REEDER", PrivProtocol::Aes256Reeder),
            ("aes256-cisco", PrivProtocol::Aes256Reeder),
            ("AES-256-CISCO", PrivProtocol::Aes256Reeder),
        ] {
            assert_eq!(input.parse::<PrivProtocol>().unwrap(), expected);
        }

        for ambiguous in ["AES192", "AES-192", "AES256", "AES-256"] {
            assert!(ambiguous.parse::<PrivProtocol>().is_err());
        }

        for protocol in [
            PrivProtocol::Des,
            PrivProtocol::Des3,
            PrivProtocol::Aes128,
            PrivProtocol::Aes192Blumenthal,
            PrivProtocol::Aes192Reeder,
            PrivProtocol::Aes256Blumenthal,
            PrivProtocol::Aes256Reeder,
        ] {
            assert_eq!(
                protocol.to_string().parse::<PrivProtocol>().unwrap(),
                protocol
            );
        }

        assert!("invalid".parse::<PrivProtocol>().is_err());
    }

    #[test]
    fn test_parse_protocol_error_display() {
        let err = "bogus".parse::<AuthProtocol>().unwrap_err();
        assert!(err.to_string().contains("bogus"));
        assert!(err.to_string().contains("authentication protocol"));

        let err = "bogus".parse::<PrivProtocol>().unwrap_err();
        assert_eq!(
            err.to_string(),
            "unknown privacy protocol 'bogus'; expected one of: DES, 3DES, 3DES-EDE, DES3, TDES, AES, AES-128, AES-192-BLUMENTHAL, AES-192-REEDER, AES-256-BLUMENTHAL, AES-256-REEDER"
        );
    }

    #[test]
    fn aes_extension_variant_selects_only_required_extension() {
        for auth in [AuthProtocol::Md5, AuthProtocol::Sha1] {
            assert_eq!(
                PrivProtocol::Aes192Blumenthal.key_extension_for(auth),
                KeyExtension::Blumenthal
            );
            assert_eq!(
                PrivProtocol::Aes192Reeder.key_extension_for(auth),
                KeyExtension::Reeder
            );
        }
        for auth in [AuthProtocol::Md5, AuthProtocol::Sha1, AuthProtocol::Sha224] {
            assert_eq!(
                PrivProtocol::Aes256Blumenthal.key_extension_for(auth),
                KeyExtension::Blumenthal
            );
            assert_eq!(
                PrivProtocol::Aes256Reeder.key_extension_for(auth),
                KeyExtension::Reeder
            );
        }
        for auth in [
            AuthProtocol::Sha224,
            AuthProtocol::Sha256,
            AuthProtocol::Sha384,
            AuthProtocol::Sha512,
        ] {
            assert_eq!(
                PrivProtocol::Aes192Blumenthal.key_extension_for(auth),
                KeyExtension::None
            );
            assert_eq!(
                PrivProtocol::Aes192Reeder.key_extension_for(auth),
                KeyExtension::None
            );
        }
        for auth in [
            AuthProtocol::Sha256,
            AuthProtocol::Sha384,
            AuthProtocol::Sha512,
        ] {
            assert_eq!(
                PrivProtocol::Aes256Blumenthal.key_extension_for(auth),
                KeyExtension::None
            );
            assert_eq!(
                PrivProtocol::Aes256Reeder.key_extension_for(auth),
                KeyExtension::None
            );
        }
    }
}
