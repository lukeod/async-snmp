//! USM configuration types for `SNMPv3` authentication.
//!
//! [`UsmConfig`] selects the credentials used for outbound
//! messages. [`UsmUser`] describes the mechanisms an inbound user supports.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

use bytes::Bytes;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::message::SecurityLevel;
use crate::v3::{
    AuthProtocol, CryptoBackend, CryptoError, CryptoResult, LocalizedKey, PrivKey, PrivProtocol,
};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct Password(Vec<u8>);

impl AsRef<[u8]> for Password {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone)]
enum UsmCredentials {
    NoAuthNoPriv,
    Passwords {
        auth: (AuthProtocol, Password),
        privacy: Option<(PrivProtocol, Password)>,
    },
    MasterKeys(crate::v3::MasterKeys),
    Localized(std::sync::Arc<LocalizedUsmKeys>),
}

/// Final USM keys provisioned for a declared authoritative engine.
///
/// The engine ID describes the key provenance supplied by the provisioner.
/// Raw imported bytes cannot prove that provenance. Treat all exported key
/// bytes as secrets. Deploy the final keys to a managed engine and retain
/// passwords or master keys only in the provisioning environment.
#[derive(Clone, Debug)]
pub struct LocalizedUsmKeys {
    engine_id: super::RemoteEngineId,
    auth: LocalizedKey,
    privacy: Option<PrivKey>,
}

impl LocalizedUsmKeys {
    /// Import final authentication and optional privacy key bytes.
    /// DES and 3DES privacy bytes include the corresponding eight-byte pre-IV.
    pub fn from_bytes(
        engine_id: impl Into<Bytes>,
        auth: (AuthProtocol, Vec<u8>),
        privacy: Option<(PrivProtocol, Vec<u8>)>,
        backend: CryptoBackend,
    ) -> crate::Result<Self> {
        Self::from_remote_bytes(
            super::RemoteEngineIdPolicy::Standard.admit(engine_id)?,
            auth,
            privacy,
            backend,
        )
    }

    /// Import final keys bound to an explicitly admitted remote authority.
    pub fn from_remote_bytes(
        engine_id: super::RemoteEngineId,
        auth: (AuthProtocol, Vec<u8>),
        privacy: Option<(PrivProtocol, Vec<u8>)>,
        backend: CryptoBackend,
    ) -> crate::Result<Self> {
        Ok(Self {
            engine_id,
            auth: LocalizedKey::from_bytes_with_backend(auth.0, auth.1, backend)
                .map_err(credential_error)?,
            privacy: privacy
                .map(|(protocol, key)| PrivKey::from_bytes_with_backend(protocol, key, backend))
                .transpose()
                .map_err(credential_error)?,
        })
    }

    fn set_crypto_backend(&mut self, backend: CryptoBackend) -> CryptoResult<()> {
        if self.auth.crypto_backend() != backend {
            let auth = LocalizedKey::from_bytes_with_backend(
                self.auth.protocol(),
                self.auth.as_bytes(),
                backend,
            )?;
            let privacy = self
                .privacy()
                .map(|(protocol, bytes)| PrivKey::from_bytes_with_backend(protocol, bytes, backend))
                .transpose()?;
            self.auth = auth;
            self.privacy = privacy;
        }
        Ok(())
    }

    /// Authoritative engine ID declared by the provisioner.
    pub fn engine_id(&self) -> &[u8] {
        self.engine_id.as_bytes()
    }

    /// Authentication algorithm and final key bytes.
    pub fn authentication(&self) -> (AuthProtocol, &[u8]) {
        (self.auth.protocol(), self.auth.as_bytes())
    }

    /// Privacy algorithm and effective bytes, including any DES-family pre-IV.
    pub fn privacy(&self) -> Option<(PrivProtocol, &[u8])> {
        self.privacy
            .as_ref()
            .map(|key| (key.protocol(), key.effective_key_bytes()))
    }
}

fn credential_error(error: impl std::fmt::Display) -> Box<crate::Error> {
    crate::Error::Config(error.to_string().into()).boxed()
}

/// USM user credentials for `SNMPv3` authentication.
///
/// A configuration represents exactly one valid USM security state:
/// noAuthNoPriv, password-backed authNoPriv/authPriv, or master-key-backed
/// authNoPriv/authPriv. Privacy-only and incomplete protocol/password states
/// cannot be constructed.
///
/// # Collection keys
///
/// Equality compares username, selected backend, credential form, protocols
/// and credential contents. Explicitly selecting the default backend compares
/// equal to using it implicitly. Passwords and precomputed keys are distinct
/// even if they produce the same localized keys. Comparisons perform no key
/// derivation. Ordering and hashing are process-local and have no constant-time
/// guarantee. See [`crate::Auth`] for client caching considerations.
///
/// # Password storage
///
/// Password-backed configurations zeroize the specifically owned password
/// buffers when those buffers are dropped. This guarantee does not extend to
/// caller-provided inputs, live clones, allocator or cryptographic-provider
/// internals, encoded message buffers, or kernel copies.
#[derive(Clone)]
pub struct UsmConfig {
    // Clones identify the same immutable credentials until a credential or
    // backend configurator replaces them.
    identity: std::sync::Arc<()>,
    username: Bytes,
    credentials: UsmCredentials,
    crypto_backend: CryptoBackend,
    crypto_backend_explicit: bool,
}

// Compare borrowed configuration values independently of the Arc identity
// used for prepared packets and of how the backend was selected.
#[derive(PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CredentialValue<'a> {
    NoAuthNoPriv,
    Passwords((AuthProtocol, &'a [u8]), Option<(PrivProtocol, &'a [u8])>),
    MasterKeys(&'a crate::v3::MasterKeys),
    Localized(
        &'a [u8],
        (AuthProtocol, &'a [u8]),
        Option<(PrivProtocol, &'a [u8])>,
    ),
}

impl UsmConfig {
    fn collection_value(&self) -> (&[u8], CryptoBackend, CredentialValue<'_>) {
        let credentials = match &self.credentials {
            UsmCredentials::NoAuthNoPriv => CredentialValue::NoAuthNoPriv,
            UsmCredentials::Passwords { auth, privacy } => CredentialValue::Passwords(
                (auth.0, auth.1.as_ref()),
                privacy
                    .as_ref()
                    .map(|(protocol, password)| (*protocol, password.as_ref())),
            ),
            UsmCredentials::MasterKeys(keys) => CredentialValue::MasterKeys(keys),
            UsmCredentials::Localized(keys) => {
                CredentialValue::Localized(keys.engine_id(), keys.authentication(), keys.privacy())
            }
        };
        (&self.username, self.crypto_backend, credentials)
    }
}

impl Hash for UsmConfig {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(crate::util::credential_hash(self.collection_value()));
    }
}

impl Ord for UsmConfig {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.collection_value();
        let b = other.collection_value();
        // Avoid exposing lexicographic password order through ordinary
        // comparisons. Resolve every hash tie using the exact fields.
        crate::util::credential_hash(&a)
            .cmp(&crate::util::credential_hash(&b))
            .then_with(|| a.cmp(&b))
    }
}

impl PartialOrd for UsmConfig {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for UsmConfig {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for UsmConfig {}

/// USM user accepted by an inbound `SNMPv3` application.
///
/// Authentication and privacy protocols are capabilities, not a minimum
/// accepted security level. A user with authentication and privacy keys also
/// supports `authNoPriv` and `noAuthNoPriv`; the Agent or notification receiver
/// applies its own authorization or admission policy to the packet's actual
/// security level.
#[derive(Clone)]
pub struct UsmUser {
    config: UsmConfig,
}

impl UsmUser {
    /// Create an inbound user supporting `noAuthNoPriv` only.
    pub fn new(username: impl Into<Bytes>) -> Self {
        Self {
            config: UsmConfig::new(username),
        }
    }

    /// Add password-backed authentication capability.
    pub fn auth(
        mut self,
        protocol: AuthProtocol,
        password: impl AsRef<[u8]>,
    ) -> CryptoResult<Self> {
        self.config = self.config.auth(protocol, password)?;
        Ok(self)
    }

    /// Add password-backed authentication and privacy capability.
    pub fn auth_priv(
        mut self,
        auth_protocol: AuthProtocol,
        auth_password: impl AsRef<[u8]>,
        priv_protocol: PrivProtocol,
        priv_password: impl AsRef<[u8]>,
    ) -> CryptoResult<Self> {
        self.config =
            self.config
                .auth_priv(auth_protocol, auth_password, priv_protocol, priv_password)?;
        Ok(self)
    }

    /// Select the cryptographic backend for this inbound user.
    pub fn with_crypto_backend(mut self, backend: CryptoBackend) -> CryptoResult<Self> {
        self.config = self.config.with_crypto_backend(backend)?;
        Ok(self)
    }

    /// Return the selected cryptographic backend.
    #[must_use]
    pub fn crypto_backend(&self) -> Option<CryptoBackend> {
        self.config.crypto_backend()
    }

    /// Use pre-computed master keys for this inbound user.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    pub fn with_master_keys(mut self, master_keys: crate::v3::MasterKeys) -> CryptoResult<Self> {
        self.config = self.config.with_master_keys(master_keys)?;
        Ok(self)
    }

    /// Return the configured username.
    #[must_use]
    pub fn username(&self) -> &Bytes {
        self.config.username()
    }

    /// Return the configured authentication protocol, if any.
    #[must_use]
    pub fn auth_protocol(&self) -> Option<AuthProtocol> {
        self.config.auth_protocol()
    }

    /// Return the configured privacy protocol, if any.
    #[must_use]
    pub fn priv_protocol(&self) -> Option<PrivProtocol> {
        self.config.priv_protocol()
    }

    /// Return the strongest security level supported by this user.
    ///
    /// This is a capability, not a minimum accepted level.
    #[must_use]
    pub fn maximum_security_level(&self) -> SecurityLevel {
        self.config.security_level()
    }

    /// Install final keys generated for this user's authoritative engine.
    ///
    /// An explicitly selected user backend must support both key algorithms.
    /// Users without an explicit selection adopt the backend of the supplied keys.
    pub fn with_localized_keys(mut self, mut keys: LocalizedUsmKeys) -> CryptoResult<Self> {
        if self.config.crypto_backend_explicit {
            keys.set_crypto_backend(self.config.crypto_backend)?;
        }
        self.config = self.config.install_localized_keys(keys);
        Ok(self)
    }

    pub(crate) fn localized(username: impl Into<Bytes>, keys: LocalizedUsmKeys) -> Self {
        Self {
            config: UsmConfig::localized(username, keys),
        }
    }

    /// Provision the final keys for one engine off-device.
    pub fn localize(self, engine_id: impl Into<Bytes>) -> CryptoResult<Self> {
        let keys = self.config.provision_localized_keys(engine_id)?;
        self.with_localized_keys(keys)
    }

    pub(crate) fn localized_engine_id(&self) -> Option<&[u8]> {
        self.config.localized_engine_id()
    }

    pub(crate) fn supports_outbound_credentials(
        &self,
        config: &UsmConfig,
        engine_id: &[u8],
    ) -> crate::Result<bool> {
        use subtle::ConstantTimeEq;
        if config
            .localized_engine_id()
            .is_some_and(|id| id != engine_id)
        {
            return Ok(false);
        }
        let inbound = self
            .derive_keys(engine_id)
            .map_err(|e| crate::Error::Config(e.to_string().into()).boxed())?;
        let outbound = config
            .derive_keys_inner(engine_id)
            .map_err(|e| crate::Error::Config(e.to_string().into()).boxed())?;
        if let Some(key) = &outbound.auth_key {
            let Some(other) = &inbound.auth_key else {
                return Ok(false);
            };
            if key.protocol() != other.protocol()
                || !bool::from(key.as_bytes().ct_eq(other.as_bytes()))
            {
                return Ok(false);
            }
        }
        if let Some(key) = &outbound.priv_key {
            let Some(other) = &inbound.priv_key else {
                return Ok(false);
            };
            if key.protocol() != other.protocol()
                || !bool::from(key.effective_key_bytes().ct_eq(other.effective_key_bytes()))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn validate_and_precompute(&mut self) -> CryptoResult<()> {
        self.config.validate_and_precompute()
    }

    pub(crate) fn credential_identity(&self) -> std::sync::Arc<()> {
        self.config.identity.clone()
    }

    pub(crate) fn derive_keys(&self, engine_id: &[u8]) -> CryptoResult<DerivedKeys> {
        self.config.derive_keys_inner(engine_id)
    }
}

impl std::fmt::Debug for UsmUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsmUser")
            .field("username", self.username())
            .field("auth_protocol", &self.auth_protocol())
            .field("priv_protocol", &self.priv_protocol())
            .field("maximum_security_level", &self.maximum_security_level())
            .field("crypto_backend", &self.config.crypto_backend)
            .finish()
    }
}

impl UsmConfig {
    /// Create a noAuthNoPriv USM config with the given username.
    pub fn new(username: impl Into<Bytes>) -> Self {
        Self {
            identity: std::sync::Arc::new(()),
            username: username.into(),
            credentials: UsmCredentials::NoAuthNoPriv,
            crypto_backend: CryptoBackend::default_backend().unwrap_or(CryptoBackend::RustCrypto),
            crypto_backend_explicit: false,
        }
    }

    /// Configure password-backed authentication (authNoPriv).
    ///
    /// Returns an error immediately when no backend is compiled, the selected
    /// backend does not support `protocol`, or the password is too short.
    pub fn auth(
        mut self,
        protocol: AuthProtocol,
        password: impl AsRef<[u8]>,
    ) -> CryptoResult<Self> {
        self.identity = std::sync::Arc::new(());
        self.credentials = UsmCredentials::Passwords {
            auth: (protocol, Password(password.as_ref().to_vec())),
            privacy: None,
        };
        self.validate_credential_capabilities()?;
        Ok(self)
    }

    /// Configure password-backed authentication and privacy (authPriv).
    ///
    /// Returns an error immediately when no backend is compiled, the selected
    /// backend does not support either protocol, or either password is too
    /// short.
    pub fn auth_priv(
        mut self,
        auth_protocol: AuthProtocol,
        auth_password: impl AsRef<[u8]>,
        priv_protocol: PrivProtocol,
        priv_password: impl AsRef<[u8]>,
    ) -> CryptoResult<Self> {
        self.identity = std::sync::Arc::new(());
        self.credentials = UsmCredentials::Passwords {
            auth: (auth_protocol, Password(auth_password.as_ref().to_vec())),
            privacy: Some((priv_protocol, Password(priv_password.as_ref().to_vec()))),
        };
        self.validate_credential_capabilities()?;
        Ok(self)
    }

    /// Select the cryptographic backend for this USM configuration.
    ///
    /// When both backend features are enabled the default remains RustCrypto;
    /// select `AwsLcFips` explicitly for FIPS operations.
    pub fn with_crypto_backend(mut self, backend: CryptoBackend) -> CryptoResult<Self> {
        if !backend.is_compiled() {
            return Err(CryptoError::BackendNotCompiled(backend));
        }
        self.identity = std::sync::Arc::new(());
        self.crypto_backend = backend;
        self.crypto_backend_explicit = true;
        self.validate_credential_capabilities()?;
        match &mut self.credentials {
            UsmCredentials::MasterKeys(master_keys) => master_keys.set_crypto_backend(backend),
            UsmCredentials::Localized(keys) => {
                std::sync::Arc::make_mut(keys).set_crypto_backend(backend)?;
            }
            _ => {}
        }
        Ok(self)
    }

    /// Return the selected cryptographic backend.
    #[must_use]
    pub fn crypto_backend(&self) -> Option<CryptoBackend> {
        self.crypto_backend
            .is_compiled()
            .then_some(self.crypto_backend)
    }

    /// Use pre-computed master keys.
    ///
    /// # Reusing master keys
    ///
    /// When polling many engines with shared credentials, use
    /// [`MasterKeys`](crate::MasterKeys) to avoid repeating password-to-key
    /// derivation. Calling this method replaces any password-backed credentials
    /// with the supplied master keys. Credential configurators use
    /// last-call-wins semantics.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    pub fn with_master_keys(
        mut self,
        mut master_keys: crate::v3::MasterKeys,
    ) -> CryptoResult<Self> {
        self.crypto_backend
            .validate_auth_protocol(master_keys.auth_protocol())?;
        if let Some(protocol) = master_keys.priv_protocol() {
            self.crypto_backend.validate_priv_protocol(protocol)?;
        }
        master_keys.set_crypto_backend(self.crypto_backend);
        self.identity = std::sync::Arc::new(());
        self.credentials = UsmCredentials::MasterKeys(master_keys);
        Ok(self)
    }

    /// Return the configured USM username.
    #[must_use]
    pub fn username(&self) -> &Bytes {
        &self.username
    }

    /// Provision final keys for one authoritative engine from this configuration.
    /// Perform this operation off-device when configuring a managed SNMP engine.
    pub fn provision_localized_keys(
        &self,
        engine_id: impl Into<Bytes>,
    ) -> CryptoResult<LocalizedUsmKeys> {
        let id = super::RemoteEngineIdPolicy::Standard
            .admit(engine_id)
            .map_err(|_| CryptoError::InvalidLocalizedEngineId)?;
        self.provision_remote_keys(id)
    }

    /// Provision final keys for an explicitly admitted remote authority.
    pub fn provision_remote_keys(
        &self,
        engine_id: super::RemoteEngineId,
    ) -> CryptoResult<LocalizedUsmKeys> {
        let DerivedKeys { auth_key, priv_key } = self.derive_keys_inner(engine_id.as_bytes())?;
        let auth = auth_key.ok_or(CryptoError::MissingAuthenticationKey)?;
        Ok(LocalizedUsmKeys {
            engine_id,
            auth,
            privacy: priv_key,
        })
    }

    /// Use final credentials strictly with their declared authoritative engine.
    pub(crate) fn localized(username: impl Into<Bytes>, keys: LocalizedUsmKeys) -> Self {
        Self::new(username).install_localized_keys(keys)
    }

    fn install_localized_keys(mut self, keys: LocalizedUsmKeys) -> Self {
        self.crypto_backend = keys.auth.crypto_backend();
        self.credentials = UsmCredentials::Localized(std::sync::Arc::new(keys));
        self.identity = std::sync::Arc::new(());
        self
    }

    pub(crate) fn localized_engine_id(&self) -> Option<&[u8]> {
        match &self.credentials {
            UsmCredentials::Localized(keys) => Some(keys.engine_id()),
            _ => None,
        }
    }

    /// Return the configured authentication protocol, if any.
    #[must_use]
    pub fn auth_protocol(&self) -> Option<AuthProtocol> {
        match &self.credentials {
            UsmCredentials::NoAuthNoPriv => None,
            UsmCredentials::Passwords { auth, .. } => Some(auth.0),
            UsmCredentials::MasterKeys(master_keys) => Some(master_keys.auth_protocol()),
            UsmCredentials::Localized(keys) => Some(keys.auth.protocol()),
        }
    }

    /// Return the configured privacy protocol, if any.
    #[must_use]
    pub fn priv_protocol(&self) -> Option<PrivProtocol> {
        match &self.credentials {
            UsmCredentials::NoAuthNoPriv | UsmCredentials::Passwords { privacy: None, .. } => None,
            UsmCredentials::Passwords {
                privacy: Some((protocol, _)),
                ..
            } => Some(*protocol),
            UsmCredentials::MasterKeys(master_keys) => master_keys.priv_protocol(),
            UsmCredentials::Localized(keys) => keys.privacy.as_ref().map(PrivKey::protocol),
        }
    }

    /// Returns the configured security level.
    #[must_use]
    pub fn security_level(&self) -> SecurityLevel {
        match &self.credentials {
            UsmCredentials::NoAuthNoPriv => SecurityLevel::NoAuthNoPriv,
            UsmCredentials::Passwords { privacy: None, .. } => SecurityLevel::AuthNoPriv,
            UsmCredentials::Passwords {
                privacy: Some(_), ..
            } => SecurityLevel::AuthPriv,
            UsmCredentials::MasterKeys(master_keys) if master_keys.priv_protocol().is_some() => {
                SecurityLevel::AuthPriv
            }
            UsmCredentials::Localized(keys) if keys.privacy.is_some() => SecurityLevel::AuthPriv,
            UsmCredentials::MasterKeys(_) | UsmCredentials::Localized(_) => {
                SecurityLevel::AuthNoPriv
            }
        }
    }

    fn validate_credential_capabilities(&self) -> CryptoResult<()> {
        match &self.credentials {
            UsmCredentials::NoAuthNoPriv | UsmCredentials::Localized(_) => Ok(()),
            UsmCredentials::MasterKeys(master_keys) => {
                if !self.crypto_backend_explicit && CryptoBackend::default_backend().is_none() {
                    return Err(CryptoError::BackendUnavailable);
                }
                self.crypto_backend
                    .validate_auth_protocol(master_keys.auth_protocol())?;
                if let Some(protocol) = master_keys.priv_protocol() {
                    self.crypto_backend.validate_priv_protocol(protocol)?;
                }
                Ok(())
            }
            UsmCredentials::Passwords { auth, privacy } => {
                if auth.1.as_ref().len() < crate::v3::auth::MIN_PASSWORD_LENGTH
                    || privacy.as_ref().is_some_and(|(_, password)| {
                        password.as_ref().len() < crate::v3::auth::MIN_PASSWORD_LENGTH
                    })
                {
                    return Err(CryptoError::PasswordTooShort);
                }
                if !self.crypto_backend_explicit && CryptoBackend::default_backend().is_none() {
                    return Err(CryptoError::BackendUnavailable);
                }
                self.crypto_backend.validate_auth_protocol(auth.0)?;
                if let Some((protocol, _)) = privacy {
                    self.crypto_backend.validate_priv_protocol(*protocol)?;
                }
                Ok(())
            }
        }
    }

    /// Validate credentials and precompute password-backed master keys.
    ///
    /// Validation uses raw octet lengths and the selected cryptographic backend.
    /// Password-backed credentials are replaced only after all requested key
    /// derivations succeed, so an error never leaves partially updated state.
    pub(crate) fn validate_and_precompute(&mut self) -> CryptoResult<()> {
        if !(1..=32).contains(&self.username.len()) {
            return Err(CryptoError::InvalidUsmUsernameLength {
                length: self.username.len(),
            });
        }

        self.validate_credential_capabilities()?;

        match &self.credentials {
            UsmCredentials::NoAuthNoPriv
            | UsmCredentials::MasterKeys(_)
            | UsmCredentials::Localized(_) => Ok(()),
            UsmCredentials::Passwords { auth, privacy } => {
                let (auth_protocol, auth_password) = auth;
                let master_keys = crate::v3::MasterKeys::new_with_backend(
                    *auth_protocol,
                    auth_password.as_ref(),
                    self.crypto_backend,
                )?;
                let master_keys = match privacy {
                    Some((priv_protocol, priv_password)) => {
                        master_keys.with_privacy(*priv_protocol, priv_password.as_ref())?
                    }
                    None => master_keys,
                };
                self.credentials = UsmCredentials::MasterKeys(master_keys);
                Ok(())
            }
        }
    }

    /// Derive the localized keys used for one authoritative engine.
    ///
    /// A `noAuthNoPriv` configuration returns empty key slots. Credentialed
    /// configurations return a capability error when their selected backend is
    /// unavailable.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    pub fn derive_keys(&self, engine_id: &[u8]) -> crate::v3::CryptoResult<DerivedKeys> {
        self.derive_keys_inner(engine_id)
    }

    pub(crate) fn credential_identity(&self) -> std::sync::Arc<()> {
        self.identity.clone()
    }

    pub(crate) fn derive_keys_inner(
        &self,
        engine_id: &[u8],
    ) -> crate::v3::CryptoResult<DerivedKeys> {
        match &self.credentials {
            UsmCredentials::NoAuthNoPriv => Ok(DerivedKeys {
                auth_key: None,
                priv_key: None,
            }),
            UsmCredentials::Localized(keys) => {
                if keys.engine_id() != engine_id {
                    return Err(CryptoError::LocalizedEngineMismatch);
                }
                Ok(DerivedKeys {
                    auth_key: Some(keys.auth.clone()),
                    priv_key: keys.privacy.clone(),
                })
            }
            UsmCredentials::MasterKeys(master_keys) => {
                tracing::trace!(target: "async_snmp::client", { engine_id_len = engine_id.len(), auth_protocol = ?master_keys.auth_protocol(), priv_protocol = ?master_keys.priv_protocol() }, "localizing from cached master keys");
                let (auth_key, priv_key) = master_keys.localize(engine_id)?;
                Ok(DerivedKeys {
                    auth_key: Some(auth_key),
                    priv_key,
                })
            }
            UsmCredentials::Passwords { auth, privacy } => {
                let (auth_protocol, auth_password) = auth;
                tracing::trace!(target: "async_snmp::client", { engine_id_len = engine_id.len(), auth_protocol = ?auth_protocol }, "deriving localized keys from passwords");
                let auth_key = LocalizedKey::from_password_with_backend(
                    *auth_protocol,
                    auth_password.as_ref(),
                    engine_id,
                    self.crypto_backend,
                )?;
                let priv_key = privacy
                    .as_ref()
                    .map(|(priv_protocol, priv_password)| {
                        PrivKey::from_password_with_backend(
                            *auth_protocol,
                            *priv_protocol,
                            priv_password.as_ref(),
                            engine_id,
                            self.crypto_backend,
                        )
                    })
                    .transpose()?;
                Ok(DerivedKeys {
                    auth_key: Some(auth_key),
                    priv_key,
                })
            }
        }
    }
}

impl std::fmt::Debug for UsmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (auth, auth_password, privacy, priv_password, master_keys) = match &self.credentials {
            UsmCredentials::NoAuthNoPriv => (None, None, None, None, None),
            UsmCredentials::Passwords { auth, privacy } => (
                Some(auth.0),
                Some("[REDACTED]"),
                privacy.as_ref().map(|value| value.0),
                privacy.as_ref().map(|_| "[REDACTED]"),
                None,
            ),
            UsmCredentials::Localized(keys) => (
                Some(keys.auth.protocol()),
                None,
                keys.privacy.as_ref().map(PrivKey::protocol),
                None,
                None,
            ),
            UsmCredentials::MasterKeys(master_keys) => (
                Some(master_keys.auth_protocol()),
                None,
                master_keys.priv_protocol(),
                None,
                Some("[REDACTED]"),
            ),
        };
        f.debug_struct("UsmConfig")
            .field("username", &self.username)
            .field("auth_protocol", &auth)
            .field("auth_password", &auth_password)
            .field("priv_protocol", &privacy)
            .field("priv_password", &priv_password)
            .field("crypto_backend", &self.crypto_backend)
            .field("master_keys", &master_keys)
            .finish()
    }
}

/// Derived keys for a specific engine ID.
///
/// Localized authentication and privacy keys for one authoritative engine.
///
/// Applications may derive and reuse this public value through
/// [`UsmConfig::derive_keys`]. The key wrapper types redact their material from
/// diagnostics and zeroize owned key bytes when dropped.
#[derive(Debug)]
pub struct DerivedKeys {
    /// Localized authentication key
    pub auth_key: Option<LocalizedKey>,
    /// Privacy key
    pub priv_key: Option<PrivKey>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use static_assertions::assert_not_impl_any;

    assert_not_impl_any!(Password: PartialEq, Eq, PartialOrd, Ord, std::hash::Hash);
    assert_not_impl_any!(UsmCredentials: PartialEq, Eq, PartialOrd, Ord, std::hash::Hash);

    #[test]
    fn test_usm_user_config_no_auth() {
        let config = UsmConfig::new(Bytes::from_static(b"testuser"));
        assert_eq!(config.security_level(), SecurityLevel::NoAuthNoPriv);
        assert_eq!(config.auth_protocol(), None);
        assert_eq!(config.priv_protocol(), None);
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_usm_user_config_auth_only() {
        let config = UsmConfig::new(Bytes::from_static(b"testuser"))
            .auth(AuthProtocol::Sha1, b"password123")
            .unwrap();
        assert_eq!(config.security_level(), SecurityLevel::AuthNoPriv);
        assert_eq!(config.auth_protocol(), Some(AuthProtocol::Sha1));
        assert_eq!(config.priv_protocol(), None);
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_usm_user_config_auth_priv() {
        let config = UsmConfig::new(Bytes::from_static(b"testuser"))
            .auth_priv(
                AuthProtocol::Sha256,
                b"authpass",
                PrivProtocol::Aes128,
                b"privpass",
            )
            .unwrap();
        assert_eq!(config.security_level(), SecurityLevel::AuthPriv);
        assert_eq!(config.auth_protocol(), Some(AuthProtocol::Sha256));
        assert_eq!(config.priv_protocol(), Some(PrivProtocol::Aes128));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_usm_user_config_master_key_levels() {
        let auth = crate::v3::MasterKeys::new(AuthProtocol::Sha256, b"authpass").unwrap();
        let auth_config = UsmConfig::new("user").with_master_keys(auth).unwrap();
        assert_eq!(auth_config.security_level(), SecurityLevel::AuthNoPriv);
        assert_eq!(auth_config.auth_protocol(), Some(AuthProtocol::Sha256));
        assert_eq!(auth_config.priv_protocol(), None);

        let auth_priv = crate::v3::MasterKeys::new(AuthProtocol::Sha256, b"authpass")
            .unwrap()
            .with_privacy(PrivProtocol::Aes128, b"privpass")
            .unwrap();
        let auth_priv_config = UsmConfig::new("user").with_master_keys(auth_priv).unwrap();
        assert_eq!(auth_priv_config.security_level(), SecurityLevel::AuthPriv);
        assert_eq!(auth_priv_config.auth_protocol(), Some(AuthProtocol::Sha256));
        assert_eq!(auth_priv_config.priv_protocol(), Some(PrivProtocol::Aes128));
        let keys = auth_priv_config.derive_keys(b"test-engine-id").unwrap();
        assert!(keys.auth_key.is_some());
        assert!(keys.priv_key.is_some());
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_password_configurators_replace_master_keys() {
        let master_keys = crate::v3::MasterKeys::new(AuthProtocol::Sha256, b"masterauthpass")
            .unwrap()
            .with_privacy(PrivProtocol::Aes128, b"masterprivpass")
            .unwrap();
        let auth_config = UsmConfig::new("user")
            .with_master_keys(master_keys.clone())
            .unwrap()
            .auth(AuthProtocol::Sha1, b"passwordauth")
            .unwrap();

        assert_eq!(auth_config.security_level(), SecurityLevel::AuthNoPriv);
        assert_eq!(auth_config.auth_protocol(), Some(AuthProtocol::Sha1));
        assert_eq!(auth_config.priv_protocol(), None);

        let auth_priv_config = UsmConfig::new("user")
            .with_master_keys(master_keys)
            .unwrap()
            .auth_priv(
                AuthProtocol::Sha512,
                b"otherauthpass",
                PrivProtocol::Aes256Blumenthal,
                b"otherprivpass",
            )
            .unwrap();

        assert_eq!(auth_priv_config.security_level(), SecurityLevel::AuthPriv);
        assert_eq!(auth_priv_config.auth_protocol(), Some(AuthProtocol::Sha512));
        assert_eq!(
            auth_priv_config.priv_protocol(),
            Some(PrivProtocol::Aes256Blumenthal)
        );
        assert!(
            auth_priv_config
                .derive_keys(b"test-engine-id")
                .unwrap()
                .priv_key
                .is_some()
        );
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_master_key_debug_redacts_key_material() {
        let master_keys = crate::v3::MasterKeys::new(AuthProtocol::Sha256, b"masterauthpass")
            .unwrap()
            .with_privacy(PrivProtocol::Aes128, b"masterprivpass")
            .unwrap();
        let rendered = format!(
            "{:?}",
            UsmConfig::new("user")
                .with_master_keys(master_keys)
                .unwrap()
        );

        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        assert!(rendered.contains("auth_password: None"), "{rendered}");
        assert!(rendered.contains("priv_password: None"), "{rendered}");
        assert!(rendered.contains("master_keys: Some"), "{rendered}");
        assert!(!rendered.contains("masterauthpass"), "{rendered}");
        assert!(!rendered.contains("masterprivpass"), "{rendered}");
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_usm_user_config_derive_keys() {
        let config = UsmConfig::new(Bytes::from_static(b"testuser"))
            .auth(AuthProtocol::Sha1, b"password123")
            .unwrap();

        let engine_id = b"test-engine-id";
        let keys = config.derive_keys(engine_id).unwrap();

        assert!(keys.auth_key.is_some());
        assert!(keys.priv_key.is_none());
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_usm_user_config_derive_keys_with_privacy() {
        let config = UsmConfig::new(Bytes::from_static(b"testuser"))
            .auth_priv(
                AuthProtocol::Sha256,
                b"authpass",
                PrivProtocol::Aes128,
                b"privpass",
            )
            .unwrap();

        let engine_id = b"test-engine-id";
        let keys = config.derive_keys(engine_id).unwrap();

        assert!(keys.auth_key.is_some());
        assert!(keys.priv_key.is_some());
    }

    /// Precomputing master keys populates the cache, so subsequent
    /// `derive_keys` calls take the master-key localization path instead of
    /// re-running the 1 MiB password expansion (the CPU-amplification vector).
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_precompute_master_keys_replaces_passwords() {
        let mut config = UsmConfig::new(Bytes::from_static(b"testuser"))
            .auth_priv(
                AuthProtocol::Sha256,
                b"authpass",
                PrivProtocol::Aes128,
                b"privpass",
            )
            .unwrap();

        config.validate_and_precompute().unwrap();
        assert!(matches!(config.credentials, UsmCredentials::MasterKeys(_)));

        // Idempotent: a second call is a no-op and keeps the cache.
        config.validate_and_precompute().unwrap();
        assert!(matches!(config.credentials, UsmCredentials::MasterKeys(_)));
    }

    /// The cached (master-key) path and the uncached (password) path must
    /// derive identical localized keys, for both auth-only and authPriv.
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn test_precompute_master_keys_preserves_derivation() {
        let engine_id = b"\x80\x00\x00\x00\x01test-engine";

        // authNoPriv
        let uncached = UsmConfig::new(Bytes::from_static(b"u"))
            .auth(AuthProtocol::Sha256, b"authpass")
            .unwrap();
        let mut cached = uncached.clone();
        cached.validate_and_precompute().unwrap();
        let a = uncached.derive_keys(engine_id).unwrap();
        let b = cached.derive_keys(engine_id).unwrap();
        assert_eq!(
            a.auth_key.as_ref().map(AsRef::as_ref),
            b.auth_key.as_ref().map(AsRef::as_ref),
            "auth key must match between password and master-key paths"
        );

        // authPriv, distinct auth/priv passwords
        let uncached = UsmConfig::new(Bytes::from_static(b"u"))
            .auth_priv(
                AuthProtocol::Sha1,
                b"authpassword",
                PrivProtocol::Aes128,
                b"privpassword",
            )
            .unwrap();
        let mut cached = uncached.clone();
        cached.validate_and_precompute().unwrap();
        let a = uncached.derive_keys(engine_id).unwrap();
        let b = cached.derive_keys(engine_id).unwrap();
        assert_eq!(
            a.auth_key.as_ref().map(AsRef::as_ref),
            b.auth_key.as_ref().map(AsRef::as_ref),
        );
        let a_priv = a.priv_key.as_ref().expect("password path privacy key");
        let b_priv = b.priv_key.as_ref().expect("master-key path privacy key");
        assert_eq!(a_priv.protocol(), b_priv.protocol());
        assert_eq!(a_priv.encryption_key(), b_priv.encryption_key());

        // authPriv, same auth/priv password through the general derivation path
        let uncached = UsmConfig::new(Bytes::from_static(b"u"))
            .auth_priv(
                AuthProtocol::Sha1,
                b"sharedpassword",
                PrivProtocol::Aes128,
                b"sharedpassword",
            )
            .unwrap();
        let mut cached = uncached.clone();
        cached.validate_and_precompute().unwrap();
        let a = uncached.derive_keys(engine_id).unwrap();
        let b = cached.derive_keys(engine_id).unwrap();
        assert_eq!(
            a.auth_key.as_ref().map(AsRef::as_ref),
            b.auth_key.as_ref().map(AsRef::as_ref),
        );
        let a_priv = a.priv_key.as_ref().expect("password path privacy key");
        let b_priv = b.priv_key.as_ref().expect("master-key path privacy key");
        assert_eq!(a_priv.protocol(), b_priv.protocol());
        assert_eq!(a_priv.encryption_key(), b_priv.encryption_key());
    }

    #[test]
    fn validate_username_octet_boundaries() {
        for username in [vec![0xff], vec![b'u'; 32]] {
            let mut config = UsmConfig::new(Bytes::from(username));
            assert!(config.validate_and_precompute().is_ok());
        }

        for username in [Vec::new(), vec![b'u'; 33]] {
            let expected = username.len();
            let mut config = UsmConfig::new(Bytes::from(username));
            assert_eq!(
                config.validate_and_precompute(),
                Err(CryptoError::InvalidUsmUsernameLength { length: expected })
            );
        }
    }

    #[test]
    fn credential_configuration_rejects_each_short_password() {
        assert!(matches!(
            UsmConfig::new("user").auth(AuthProtocol::Sha256, b"1234567"),
            Err(CryptoError::PasswordTooShort)
        ));
        assert!(matches!(
            UsmConfig::new("user").auth_priv(
                AuthProtocol::Sha256,
                b"12345678",
                PrivProtocol::Aes128,
                b"1234567",
            ),
            Err(CryptoError::PasswordTooShort)
        ));
    }

    #[cfg(not(any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
    #[test]
    fn password_credentials_are_rejected_without_crypto_backend() {
        assert!(matches!(
            UsmConfig::new("user").auth(AuthProtocol::Sha256, b"authpassword"),
            Err(CryptoError::BackendUnavailable)
        ));
        assert!(matches!(
            UsmUser::new("user").auth(AuthProtocol::Sha256, b"authpassword"),
            Err(CryptoError::BackendUnavailable)
        ));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn validate_accepts_eight_octet_passwords() {
        let mut config = UsmConfig::new("user")
            .auth_priv(
                AuthProtocol::Sha256,
                b"12345678",
                PrivProtocol::Aes128,
                b"abcdefgh",
            )
            .unwrap();
        config.validate_and_precompute().unwrap();
        assert!(matches!(config.credentials, UsmCredentials::MasterKeys(_)));
    }

    #[cfg(feature = "crypto-fips")]
    #[test]
    fn selected_fips_backend_rejects_unsupported_password_protocols() {
        assert!(matches!(
            UsmConfig::new("user")
                .with_crypto_backend(CryptoBackend::AwsLcFips)
                .unwrap()
                .auth(AuthProtocol::Md5, b"password"),
            Err(CryptoError::UnsupportedAlgorithm("MD5"))
        ));
        assert!(matches!(
            UsmConfig::new("user")
                .with_crypto_backend(CryptoBackend::AwsLcFips)
                .unwrap()
                .auth_priv(
                    AuthProtocol::Sha256,
                    b"password",
                    PrivProtocol::Des,
                    b"password",
                ),
            Err(CryptoError::UnsupportedAlgorithm("DES"))
        ));
    }

    #[cfg(all(feature = "crypto-fips", not(feature = "crypto-rustcrypto")))]
    #[test]
    fn fips_only_build_exposes_stable_backend_identities_and_capabilities() {
        assert_eq!(
            CryptoBackend::default_backend(),
            Some(CryptoBackend::AwsLcFips)
        );
        assert!(CryptoBackend::AwsLcFips.is_compiled());
        assert!(!CryptoBackend::RustCrypto.is_compiled());
        assert_eq!(
            UsmConfig::new("user")
                .with_crypto_backend(CryptoBackend::RustCrypto)
                .unwrap_err(),
            CryptoError::BackendNotCompiled(CryptoBackend::RustCrypto)
        );
    }

    #[cfg(feature = "crypto-fips")]
    #[test]
    fn selected_fips_backend_rejects_unsupported_master_key_privacy() {
        assert!(matches!(
            crate::v3::MasterKeys::new_with_backend(
                AuthProtocol::Sha256,
                b"password",
                CryptoBackend::AwsLcFips,
            )
            .unwrap()
            .with_privacy_same_password(PrivProtocol::Des),
            Err(CryptoError::UnsupportedAlgorithm("DES"))
        ));
    }

    #[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn selected_fips_backend_rejects_unsupported_master_key_auth() {
        let master_keys = crate::v3::MasterKeys::new_with_backend(
            AuthProtocol::Md5,
            b"password",
            CryptoBackend::RustCrypto,
        )
        .unwrap();
        let config = UsmConfig::new("user")
            .with_master_keys(master_keys)
            .unwrap()
            .with_crypto_backend(CryptoBackend::AwsLcFips);

        assert!(matches!(
            config,
            Err(CryptoError::UnsupportedAlgorithm("MD5"))
        ));
    }

    #[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn localized_keys_use_the_explicit_user_backend_in_either_order() {
        let engine_id = "backend-test-engine";
        let imported = |backend| {
            LocalizedUsmKeys::from_bytes(
                engine_id,
                (AuthProtocol::Sha256, vec![1; 32]),
                Some((PrivProtocol::Aes128, vec![2; 16])),
                backend,
            )
            .unwrap()
        };
        let rust = CryptoBackend::RustCrypto;
        let fips = CryptoBackend::AwsLcFips;
        let user = UsmUser::new("user");
        for configured in [
            user.clone()
                .with_crypto_backend(fips)
                .unwrap()
                .with_localized_keys(imported(rust))
                .unwrap(),
            user.clone()
                .with_localized_keys(imported(rust))
                .unwrap()
                .with_crypto_backend(fips)
                .unwrap(),
            user.with_localized_keys(imported(rust))
                .unwrap()
                .with_localized_keys(imported(fips))
                .unwrap(),
        ] {
            assert_eq!(configured.crypto_backend(), Some(fips));
            let derived = configured.derive_keys(engine_id.as_bytes()).unwrap();
            let auth = derived.auth_key.unwrap();
            let privacy = derived.priv_key.unwrap();
            assert_eq!(auth.crypto_backend(), fips);
            assert_eq!(auth.as_bytes(), &[1; 32]);
            assert_eq!(privacy.crypto_backend(), fips);
            assert_eq!(privacy.effective_key_bytes(), &[2; 16]);
        }
    }

    #[cfg(all(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn explicit_fips_backend_rejects_unsupported_localized_algorithms() {
        let user = UsmUser::new("user")
            .with_crypto_backend(CryptoBackend::AwsLcFips)
            .unwrap();
        for (auth, privacy, algorithm) in [
            (AuthProtocol::Md5, None, "MD5"),
            (AuthProtocol::Sha256, Some(PrivProtocol::Des), "DES"),
        ] {
            let keys = LocalizedUsmKeys::from_bytes(
                "backend-test-engine",
                (auth, vec![1; auth.digest_len()]),
                privacy.map(|protocol| (protocol, vec![2; protocol.key_len()])),
                CryptoBackend::RustCrypto,
            )
            .unwrap();
            assert!(matches!(user.clone().with_localized_keys(keys),
                Err(CryptoError::UnsupportedAlgorithm(name)) if name == algorithm
            ));
        }
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn localized_configuration_compares_engine_and_effective_keys() {
        let config = |engine: &'static str, auth, privacy| {
            let keys = LocalizedUsmKeys::from_bytes(
                engine,
                (AuthProtocol::Sha256, vec![auth; 32]),
                Some((PrivProtocol::Aes128, vec![privacy; 16])),
                CryptoBackend::default_backend().unwrap(),
            )
            .unwrap();
            UsmConfig::localized("user", keys)
        };
        let original = config("engine-a", 1, 2);
        assert_eq!(original, config("engine-a", 1, 2));
        assert_ne!(original, config("engine-b", 1, 2));
        assert_ne!(original, config("engine-a", 3, 2));
        assert_ne!(original, config("engine-a", 1, 3));
    }

    #[cfg(feature = "crypto-rustcrypto")]
    #[test]
    fn imported_localized_keys_round_trip_effective_privacy_material() {
        let id = "provisioning-engine";
        for protocol in [
            PrivProtocol::Des,
            PrivProtocol::Des3,
            PrivProtocol::Aes256Reeder,
        ] {
            let config = UsmConfig::new("user")
                .auth_priv(
                    AuthProtocol::Sha1,
                    b"auth-password",
                    protocol,
                    b"privacy-password",
                )
                .unwrap();
            let keys = config.provision_localized_keys(id).unwrap();
            let (auth_protocol, auth) = keys.authentication();
            let (privacy_protocol, privacy) = keys.privacy().unwrap();
            assert_eq!(privacy.len(), protocol.key_len());
            let mut padded = privacy.to_vec();
            padded.extend([9; 4]);
            let imported = LocalizedUsmKeys::from_bytes(
                Bytes::copy_from_slice(keys.engine_id()),
                (auth_protocol, auth.to_vec()),
                Some((privacy_protocol, padded)),
                CryptoBackend::RustCrypto,
            )
            .unwrap();
            assert_eq!(imported.authentication(), keys.authentication());
            assert_eq!(imported.privacy(), keys.privacy());
            let user = UsmUser::new("user").with_localized_keys(imported).unwrap();
            assert!(
                user.supports_outbound_credentials(&config, id.as_bytes())
                    .unwrap()
            );
            assert!(matches!(
                user.derive_keys(b"other-engine"),
                Err(CryptoError::LocalizedEngineMismatch)
            ));
        }
    }
}
