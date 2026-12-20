//! Selectable inbound USM credentials and remote-engine timeliness.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, RwLock, Weak};

use bytes::Bytes;

use super::recency_map::RecencyMap;
use super::{EngineState, UsmUser, validate_engine_id};
use crate::{Error, Result};

pub(crate) const DEFAULT_REMOTE_ENGINE_LIMIT: usize = 8192;

/// A USM user bound to one authoritative engine, or an explicit discovery default.
#[derive(Clone, Debug)]
pub struct UsmUserEntry {
    engine_id: Option<Bytes>,
    user: UsmUser,
}

impl UsmUserEntry {
    /// Use these credentials when no exact engine-ID/username entry exists.
    /// Managed tables permit only unauthenticated defaults.
    pub fn new(user: UsmUser) -> Self {
        Self {
            engine_id: None,
            user,
        }
    }

    /// Bind these credentials to one authoritative engine ID.
    /// Exact bindings take precedence over defaults, including when their
    /// authentication or requested security-level checks fail.
    pub fn for_engine(engine_id: impl Into<Bytes>, user: UsmUser) -> Result<Self> {
        let engine_id = engine_id.into();
        validate_engine_id(&engine_id)
            .map_err(|error| Error::Config(error.to_string().into()).boxed())?;
        if user.auth_protocol().is_some() && user.localized_engine_id() != Some(engine_id.as_ref())
        {
            return Err(Error::Config(
                "authenticated USM entry must use final keys declared for its engine".into(),
            )
            .boxed());
        }
        Ok(Self {
            engine_id: Some(engine_id),
            user,
        })
    }

    /// Create an exact authenticated entry from final engine-bound keys.
    pub fn localized(username: impl Into<Bytes>, keys: super::LocalizedUsmKeys) -> Self {
        Self {
            engine_id: Some(Bytes::copy_from_slice(keys.engine_id())),
            user: UsmUser::localized(username, keys),
        }
    }

    /// Authoritative engine binding; `None` means an explicit default.
    pub fn engine_id(&self) -> Option<&[u8]> {
        self.engine_id.as_deref()
    }

    /// The configured USM username.
    pub fn username(&self) -> &[u8] {
        self.user.username()
    }
}

/// A selectable USM security context independent of local engine and transport.
///
/// Clones share credentials and remote-authoritative timeliness records.
/// Local identity, authoritative clock, privacy-sender state and counters
/// belong to [`super::LocalEngine`]. Separate contexts isolate credentials and
/// remote timeliness even when local engine state or sockets are shared.
///
/// One immutable credential snapshot is selected for each input. Replacement
/// affects later selections; in-flight processing and its response retain the
/// selected credentials. An authenticated Trap engine keeps its clock across
/// transitions between discovery and exact enrollment. Exact enrollment pins
/// the clock. Discovery-only clocks are subject to cache eviction. Restart or
/// complete withdrawal of authenticated access gives enrollment a fresh baseline.
/// Exact engine-ID/username bindings precede defaults.
///
/// Managed builders require persisted local engine state and applicable
/// application authorization or admission policy even for an initially empty
/// explicit context. User replacement cannot supply those prerequisites.
///
/// ```rust
/// use async_snmp::{UsmSecurityContext, UsmUser, UsmUserEntry};
/// # fn example() -> async_snmp::Result<()> {
/// let context = UsmSecurityContext::new([
///     UsmUserEntry::new(UsmUser::new("user")),
///     UsmUserEntry::for_engine("remote-engine", UsmUser::new("user"))?,
/// ])?;
/// context.replace_users([UsmUserEntry::new(UsmUser::new("replacement"))])?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct UsmSecurityContext {
    inner: Arc<SecurityContextInner>,
    attachment: Option<Arc<Attachment>>,
}

struct Attachment {
    engine: crate::LocalEngine,
    defer_des_sender_check: bool,
}

struct ContextState {
    users: Arc<UsmUsers>,
    attachments: Vec<Weak<Attachment>>,
}

struct SecurityContextInner {
    identity: Arc<()>,
    state: RwLock<ContextState>,
    discovery: bool,
    remote_engines: Arc<Mutex<RemoteEngineTable>>,
}

/// One immutable table, including its originating security-context identity.
pub(crate) struct UsmUsers {
    identity: Arc<()>,
    defaults: HashMap<Bytes, UsmUser>,
    exact: HashMap<Bytes, HashMap<Bytes, UsmUser>>,
    enrolled_engines: HashMap<Bytes, Clock>,
}

type Clock = Arc<Mutex<Option<EngineState>>>;

// A classified input keeps its engine clock alongside its credential snapshot.
// Pending selections cannot populate the authenticated discovery cache.
pub(crate) struct InputClock {
    id: crate::RemoteEngineId,
    clock: Clock,
    table: Arc<Mutex<RemoteEngineTable>>,
}

struct PendingClock {
    input: Weak<InputClock>,
    clock: Clock,
    enrolled: bool,
}

pub(crate) struct RemoteEngineTable {
    pending: HashMap<Bytes, PendingClock>,
    pub(crate) discovered: RecencyMap<Bytes, Clock>,
}

impl RemoteEngineTable {
    fn new(limit: usize) -> Self {
        Self {
            pending: HashMap::new(),
            discovered: RecencyMap::new(limit),
        }
    }

    fn replace(&mut self, old: &UsmUsers, new: &mut UsmUsers) {
        self.pending.retain(|id, pending| {
            pending.enrolled = new.enrolled_engines.contains_key(id);
            new.authenticates_engine(id)
        });
        self.discovered.retain(|id| new.authenticates_engine(id));

        // Promote first so demotions cannot evict a clock about to be pinned.
        for (id, clock) in &mut new.enrolled_engines {
            if let Some(previous) = old
                .enrolled_engines
                .get(id)
                .cloned()
                .or_else(|| self.discovered.remove(id))
                .or_else(|| self.pending.get(id).map(|p| p.clock.clone()))
            {
                *clock = previous;
            }
        }
        for (id, clock) in &old.enrolled_engines {
            if !new.enrolled_engines.contains_key(id)
                && new.authenticates_engine(id)
                && let Some(updated) = clock
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(EngineState::last_authenticated_update_at)
            {
                self.discovered
                    .insert_if_recent(id.clone(), clock.clone(), updated);
            }
        }
    }
}

impl InputClock {
    pub(crate) fn check(&self, boots: u32, time: u32) -> (bool, Option<(u32, u32)>) {
        let mut table = self.table.lock().unwrap();
        let mut clock = self.clock.lock().unwrap();
        let state = clock.get_or_insert_with(|| {
            EngineState::authenticated(
                super::DiscoveredEngine::from_engine_id(
                    self.id.clone(),
                    crate::UDP_RECEIVE_LIMITS.advertised(),
                ),
                boots,
                time,
            )
        });
        let timely = state.check_and_update_timeliness(boots, time);
        if table
            .pending
            .get(self.id.as_bytes())
            .is_some_and(|p| !p.enrolled && std::ptr::eq(p.input.as_ptr(), self))
        {
            let updated = state
                .last_authenticated_update_at()
                .expect("remote engine retains authenticated time");
            if table
                .discovered
                .update(self.id.as_bytes(), |_| ((), updated))
                .is_none()
            {
                table.discovered.insert_if_recent(
                    self.id.as_bytes().clone(),
                    self.clock.clone(),
                    updated,
                );
            }
        }
        (timely, (!timely).then(|| state.estimated_boots_time()))
    }
}

impl Drop for InputClock {
    fn drop(&mut self) {
        let mut table = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if table
            .pending
            .get(self.id.as_bytes())
            .is_some_and(|p| std::ptr::eq(p.input.as_ptr(), self))
        {
            table.pending.remove(self.id.as_bytes());
        }
    }
}

impl std::fmt::Debug for UsmSecurityContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let users = self.snapshot();
        f.debug_struct("UsmSecurityContext")
            .field(
                "users",
                &(users.defaults.len() + users.exact.values().map(HashMap::len).sum::<usize>()),
            )
            .finish_non_exhaustive()
    }
}

impl Default for UsmSecurityContext {
    fn default() -> Self {
        Self::new([]).expect("empty managed USM context is valid")
    }
}

impl UsmSecurityContext {
    /// Create a managed table. Authenticated users require exact bindings with
    /// final keys. Duplicate exact bindings or defaults are configuration errors.
    pub fn new(users: impl IntoIterator<Item = UsmUserEntry>) -> Result<Self> {
        Self::new_inner(users, DEFAULT_REMOTE_ENGINE_LIMIT, false)
    }

    /// Create a notification receiver context with Trap engine discovery and
    /// a nonzero limit on learned engines.
    ///
    /// Default users may use passwords or master keys to authenticate Traps
    /// from previously unknown remote engines. Authenticated local Informs
    /// require an exact entry. When the discovery cache is full, the
    /// least-recently-updated discovered engine is evicted. Exact authenticated
    /// enrollments pin their clocks outside the cache. Managed commands use [`Self::new`].
    pub fn with_trap_engine_discovery(
        users: impl IntoIterator<Item = UsmUserEntry>,
        limit: usize,
    ) -> Result<Self> {
        Self::new_inner(users, limit, true)
    }

    fn new_inner(
        users: impl IntoIterator<Item = UsmUserEntry>,
        limit: usize,
        discovery: bool,
    ) -> Result<Self> {
        if limit == 0 {
            return Err(Error::Config("remote engine limit must be nonzero".into()).boxed());
        }
        let identity = Arc::new(());
        let users = Arc::new(UsmUsers::validate(users, identity.clone(), discovery)?);
        Ok(Self {
            inner: Arc::new(SecurityContextInner {
                identity,
                state: RwLock::new(ContextState {
                    users,
                    attachments: Vec::new(),
                }),
                discovery,
                remote_engines: Arc::new(Mutex::new(RemoteEngineTable::new(limit))),
            }),
            attachment: None,
        })
    }

    /// Atomically replace the credential table after validation/precomputation.
    /// Errors leave the previous snapshot intact. Existing inputs retain their
    /// snapshot. Retained clocks for continuously authorized engines survive
    /// replacement. Each attachment enforces the same sender prerequisites as
    /// at construction. Socketless notification processors check durable DES
    /// and 3DES sender state when encoding replies. Managed receivers and command
    /// responders require it before installing local DES or 3DES credentials.
    ///
    /// On a shared endpoint, replacement can introduce an application/client
    /// credential conflict after a client exchange registered. Such inputs are
    /// rejected without trying the old exchange credentials when they are
    /// Responses/Reports or cannot be classified. Valid application PDUs retain
    /// their application ownership even when transaction IDs collide. The
    /// pending exchange may time out. Registration-time conflict checks are
    /// not a lifetime guarantee.
    pub fn replace_users(&self, users: impl IntoIterator<Item = UsmUserEntry>) -> Result<()> {
        let mut users =
            UsmUsers::validate(users, self.inner.identity.clone(), self.inner.discovery)?;
        let mut state = self.inner.state.write().unwrap();
        state
            .attachments
            .retain(|attachment| attachment.strong_count() != 0);
        for attachment in state.attachments.iter().filter_map(Weak::upgrade) {
            attachment.validate(&users)?;
        }
        let mut clocks = self.inner.remote_engines.lock().unwrap();
        clocks.replace(&state.users, &mut users);
        state.users = Arc::new(users);
        Ok(())
    }

    pub(crate) fn trap_engine_discovery_enabled(&self) -> bool {
        self.inner.discovery
    }

    /// USM Step 3 considers the engine before Step 4 looks up the username.
    /// A wildcard credential covers every engine for that first check.
    pub(crate) fn accepts_remote_engine(&self, users: &UsmUsers, id: &[u8]) -> bool {
        self.inner.discovery || !users.defaults.is_empty() || users.exact.contains_key(id)
    }

    pub(crate) fn validate_for_command(&self) -> Result<()> {
        if self.trap_engine_discovery_enabled() {
            return Err(Error::Config(
                "managed command applications require a managed USM context".into(),
            )
            .boxed());
        }
        Ok(())
    }

    pub(crate) fn attach(
        &self,
        engine: &crate::LocalEngine,
        defer_des_sender_check: bool,
        allow_discovery: bool,
    ) -> Result<Self> {
        if !allow_discovery {
            self.validate_for_command()?;
        }
        let attachment = Arc::new(Attachment {
            engine: engine.clone(),
            defer_des_sender_check,
        });
        let mut state = self.inner.state.write().unwrap();
        attachment.validate(&state.users)?;
        state
            .attachments
            .retain(|attachment| attachment.strong_count() != 0);
        state.attachments.push(Arc::downgrade(&attachment));
        Ok(Self {
            inner: self.inner.clone(),
            attachment: Some(attachment),
        })
    }

    pub(crate) fn is_local_engine(&self, engine: &[u8]) -> bool {
        self.attachment
            .as_ref()
            .is_some_and(|attachment| attachment.engine.engine_id() == engine)
    }

    pub(crate) fn lookup<'a>(
        &self,
        users: &'a UsmUsers,
        engine: &[u8],
        username: &[u8],
    ) -> Option<&'a UsmUser> {
        if self.is_local_engine(engine) {
            users.lookup_local(engine, username)
        } else {
            users.lookup(engine, username)
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<UsmUsers> {
        self.inner.state.read().unwrap().users.clone()
    }

    pub(crate) fn users_for_input(
        &self,
        bytes: &Bytes,
        prepared: Option<&super::prepared::PreparedV3>,
    ) -> Result<Arc<UsmUsers>> {
        if let Some(selected) = prepared
            .filter(|p| p.matches(bytes))
            .and_then(|p| p.selected_users.as_ref())
        {
            if !Arc::ptr_eq(&selected.identity, &self.inner.identity) {
                return Err(
                    Error::Config("input belongs to another USM security context".into()).boxed(),
                );
            }
            return Ok(selected.clone());
        }
        Ok(self.snapshot())
    }

    pub(crate) fn select_input(
        &self,
        id: &Bytes,
        username: &[u8],
        needs_remote_clock: impl FnOnce(&UsmUsers) -> bool,
    ) -> (Arc<UsmUsers>, Option<Arc<InputClock>>) {
        let state = self.inner.state.read().unwrap();
        let users = state.users.clone();
        if !needs_remote_clock(&users) {
            return (users, None);
        }
        let Ok(authority) = crate::RemoteEngineIdPolicy::Standard.admit(id.clone()) else {
            return (users, None);
        };
        if users
            .lookup(id, username)
            .is_none_or(|user| user.auth_protocol().is_none())
        {
            return (users, None);
        }
        let mut table = self.inner.remote_engines.lock().unwrap();
        if let Some(input) = table.pending.get(id).and_then(|p| p.input.upgrade()) {
            return (users, Some(input));
        }
        let authority = authority.compact();
        let id = authority.as_bytes().clone();
        let enrolled = users.enrolled_engines.get(&id);
        let clock = enrolled
            .or_else(|| table.discovered.get(&id))
            .cloned()
            .unwrap_or_default();
        let input = Arc::new(InputClock {
            id: authority,
            clock: clock.clone(),
            table: self.inner.remote_engines.clone(),
        });
        table.pending.insert(
            id,
            PendingClock {
                input: Arc::downgrade(&input),
                clock,
                enrolled: enrolled.is_some(),
            },
        );
        (users, Some(input))
    }

    #[cfg(test)]
    pub(crate) fn remote_engines(&self) -> &Mutex<RemoteEngineTable> {
        &self.inner.remote_engines
    }
}

impl Attachment {
    fn validate(&self, users: &UsmUsers) -> Result<()> {
        for user in users.local_values(self.engine.engine_id()) {
            if let Some(protocol) = user.priv_protocol() {
                if protocol.is_des_family() {
                    if self.defer_des_sender_check {
                        continue;
                    }
                    // Do not invoke the application's persistence callback while
                    // publishing a table. Reply encoding samples the current clock
                    // and rechecks the sender epoch after any subsequent rollover.
                    let boots = self
                        .engine
                        .authoritative_engine()
                        .ok_or_else(|| {
                            Error::Config(
                                "USM privacy users require a persisted local engine".into(),
                            )
                            .boxed()
                        })?
                        .engine_boots();
                    if self
                        .engine
                        .des_salt_state()
                        .is_none_or(|state| state.engine_boots() != boots)
                    {
                        return Err(Error::Config(
                            "durable DES sender state must match the local engine boots".into(),
                        )
                        .boxed());
                    }
                } else {
                    self.engine.ensure_salt_counter(super::SaltCounter::new)?;
                }
            }
        }
        Ok(())
    }
}

impl UsmUsers {
    fn validate(
        users: impl IntoIterator<Item = UsmUserEntry>,
        identity: Arc<()>,
        discovery: bool,
    ) -> Result<Self> {
        // Deterministic validation and duplicate detection before publication.
        let mut ordered = BTreeMap::new();
        for entry in users {
            if let Some(id) = &entry.engine_id {
                validate_engine_id(id)?;
            }
            let key = (entry.engine_id, entry.user.username().clone());
            if ordered.insert(key, entry.user).is_some() {
                return Err(Error::Config("duplicate USM engine/user binding".into()).boxed());
            }
        }
        let mut table = Self {
            identity,
            defaults: HashMap::new(),
            exact: HashMap::new(),
            enrolled_engines: HashMap::new(),
        };
        for ((engine, name), mut user) in ordered {
            if user.auth_protocol().is_some() {
                match engine.as_ref() {
                    Some(id) if user.localized_engine_id() == Some(id.as_ref()) => {
                        table.enrolled_engines.entry(id.clone()).or_default();
                    }
                    None if discovery && user.localized_engine_id().is_none() => {}
                    _ => return Err(Error::Config(
                        "authenticated managed USM users require exact engine-bound localized keys"
                            .into(),
                    )
                    .boxed()),
                }
            }
            user.validate_and_precompute().map_err(|error| {
                Error::Config(format!("invalid USM user configuration: {error}").into()).boxed()
            })?;
            match engine {
                Some(engine) => {
                    table.exact.entry(engine).or_default().insert(name, user);
                }
                None => {
                    table.defaults.insert(name, user);
                }
            }
        }
        Ok(table)
    }

    pub(crate) fn lookup(&self, engine: &[u8], username: &[u8]) -> Option<&UsmUser> {
        self.exact
            .get(engine)
            .and_then(|users| users.get(username))
            .or_else(|| self.defaults.get(username))
    }

    pub(crate) fn lookup_local(&self, engine: &[u8], username: &[u8]) -> Option<&UsmUser> {
        self.exact
            .get(engine)
            .and_then(|users| users.get(username))
            .or_else(|| {
                self.defaults
                    .get(username)
                    .filter(|user| user.auth_protocol().is_none())
            })
    }

    pub(crate) fn local_values(&self, engine: &[u8]) -> impl Iterator<Item = &UsmUser> {
        let local = self.exact.get(engine);
        self.defaults
            .iter()
            .filter(move |(name, user)| {
                user.auth_protocol().is_none()
                    && local.is_none_or(|local| !local.contains_key(*name))
            })
            .map(|(_, user)| user)
            .chain(local.into_iter().flat_map(HashMap::values))
    }

    fn authenticates_engine(&self, id: &Bytes) -> bool {
        self.enrolled_engines.contains_key(id)
            || self.defaults.iter().any(|(name, user)| {
                user.auth_protocol().is_some()
                    && self
                        .exact
                        .get(id)
                        .is_none_or(|exact| !exact.contains_key(name))
            })
    }

    #[cfg(all(test, any(feature = "crypto-rustcrypto", feature = "crypto-fips")))]
    pub(crate) fn enrolled_engine(&self, engine: &[u8]) -> Option<&Mutex<Option<EngineState>>> {
        self.enrolled_engines.get(engine).map(Arc::as_ref)
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.defaults.is_empty() && self.exact.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_engine_bindings_precede_defaults_without_merging_contexts() {
        let default = UsmUser::new("same");
        let exact = UsmUser::new("same");
        let context = UsmSecurityContext::new([
            UsmUserEntry::new(default.clone()),
            UsmUserEntry::for_engine("engine-one", exact.clone()).unwrap(),
        ])
        .unwrap();
        let users = context.snapshot();
        assert!(Arc::ptr_eq(
            &users
                .lookup(b"engine-one", b"same")
                .unwrap()
                .credential_identity(),
            &exact.credential_identity()
        ));
        assert!(Arc::ptr_eq(
            &users
                .lookup(b"engine-two", b"same")
                .unwrap()
                .credential_identity(),
            &default.credential_identity()
        ));
        let isolated = UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("other"))]).unwrap();
        assert!(isolated.snapshot().lookup(b"engine-one", b"same").is_none());
        assert!(UsmUserEntry::for_engine("bad", UsmUser::new("same")).is_err());
    }

    #[test]
    fn replacement_validates_before_publication_and_preserves_inflight_snapshot() {
        let context = UsmSecurityContext::new([UsmUserEntry::new(UsmUser::new("old"))]).unwrap();
        let old = context.snapshot();
        assert!(
            context
                .replace_users([UsmUserEntry::new(UsmUser::new(""))])
                .is_err()
        );
        assert!(Arc::ptr_eq(&old, &context.snapshot()));
        assert!(
            context
                .replace_users([
                    UsmUserEntry::new(UsmUser::new("duplicate")),
                    UsmUserEntry::new(UsmUser::new("duplicate")),
                ])
                .is_err()
        );
        assert!(Arc::ptr_eq(&old, &context.snapshot()));
        context
            .replace_users([UsmUserEntry::new(UsmUser::new("new"))])
            .unwrap();
        assert!(old.lookup(b"engine-one", b"old").is_some());
        assert!(context.snapshot().lookup(b"engine-one", b"old").is_none());
        assert!(context.snapshot().lookup(b"engine-one", b"new").is_some());
        assert!(UsmSecurityContext::with_trap_engine_discovery([], 0).is_err());
    }

    #[test]
    fn default_users_are_validated_in_username_octet_order() {
        for (first, second) in [
            (Bytes::from(vec![1; 34]), Bytes::from(vec![2; 33])),
            (Bytes::new(), Bytes::from(vec![b'z'; 33])),
        ] {
            let expected = format!("got {}", first.len());
            for names in [[first.clone(), second.clone()], [second, first]] {
                let entries = names.map(|name| UsmUserEntry::new(UsmUser::new(name)));
                let error = UsmSecurityContext::new(entries).unwrap_err();
                assert!(error.to_string().contains(&expected), "{error}");
            }
        }
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn user(password: &[u8]) -> UsmUser {
        UsmUser::new("shared-user")
            .auth(crate::AuthProtocol::Sha256, password)
            .unwrap()
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn wire(engine: &[u8], time: u32) -> Bytes {
        let config = super::super::UsmConfig::new("shared-user")
            .auth(crate::AuthProtocol::Sha256, b"authentication-password")
            .unwrap();
        let keys = config.derive_keys(engine).unwrap();
        crate::v3::encode::encode_v3_message(
            &crate::pdu::NotificationPdu::trap_v2(
                crate::Version::V3,
                11,
                0,
                &crate::notification::oids::snmp_trap_oid(),
                vec![],
            )
            .unwrap()
            .into_raw(),
            11,
            engine,
            7,
            time,
            &config,
            Some(&keys),
            None,
            None,
            None,
            false,
            crate::MessageSize::new(8192).unwrap(),
        )
        .unwrap()
        .into()
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    fn process(
        context: &UsmSecurityContext,
        engine: &crate::LocalEngine,
        data: Bytes,
    ) -> super::super::process::V3Inbound {
        use super::super::process::{V3LocalContext, V3Role, process_prepared_v3_inbound};
        let ctx = V3LocalContext {
            engine_id: &engine.inner.engine_id,
            engine_boots: 1,
            engine_time: 0,
            authoritative_time: None,
            local_receive_capacity: crate::MessageSize::new(8192).unwrap(),
            accepted_receive_size: 8192,
            decode_config: crate::DecodeConfig::DEFAULT,
            outbound_limit: 8192,
            usm_users: Some(context.snapshot()),
            stats: &engine.inner.usm_stats,
            mpd: None,
            source: "127.0.0.1:9999".parse().unwrap(),
        };
        process_prepared_v3_inbound(data, &ctx, &V3Role::Receiver(context), None).unwrap()
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn authentication_failure_for_exact_entry_does_not_try_valid_default() {
        use super::super::process::{UsmFailure, V3Inbound};
        let context = UsmSecurityContext::with_trap_engine_discovery(
            [
                UsmUserEntry::new(user(b"authentication-password")),
                UsmUserEntry::for_engine(
                    "remote-one",
                    user(b"different-password").localize("remote-one").unwrap(),
                )
                .unwrap(),
            ],
            DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let engine = crate::LocalEngine::new(super::super::AuthoritativeEngine::for_test(
            b"local-engine".as_slice(),
            1,
        ))
        .unwrap();
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 1000)),
            V3Inbound::Failed {
                failure: UsmFailure::WrongDigests,
                ..
            }
        ));
        assert!(matches!(
            process(&context, &engine, wire(b"remote-two", 1000)),
            V3Inbound::Message(_)
        ));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn remote_timeliness_survives_user_replacement_and_is_isolated_per_context() {
        use super::super::process::V3Inbound;
        let context = UsmSecurityContext::with_trap_engine_discovery(
            [UsmUserEntry::new(user(b"authentication-password"))],
            DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let independent = UsmSecurityContext::with_trap_engine_discovery(
            [UsmUserEntry::new(user(b"authentication-password"))],
            DEFAULT_REMOTE_ENGINE_LIMIT,
        )
        .unwrap();
        let engine = crate::LocalEngine::new(super::super::AuthoritativeEngine::for_test(
            b"local-engine".as_slice(),
            1,
        ))
        .unwrap();
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 1000)),
            V3Inbound::Message(_)
        ));
        context
            .replace_users([UsmUserEntry::new(user(b"authentication-password"))])
            .unwrap();
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 800)),
            V3Inbound::RemoteNotInTimeWindow { .. }
        ));
        assert!(matches!(
            process(&independent, &engine, wire(b"remote-one", 800)),
            V3Inbound::Message(_)
        ));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn configured_remote_engine_bound_eviction_is_shared_by_context_clones() {
        use super::super::process::V3Inbound;
        let context = UsmSecurityContext::with_trap_engine_discovery(
            [UsmUserEntry::new(user(b"authentication-password"))],
            1,
        )
        .unwrap();
        let clone = context.clone();
        let engine = crate::LocalEngine::new(super::super::AuthoritativeEngine::for_test(
            b"local-engine".as_slice(),
            1,
        ))
        .unwrap();
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 1000)),
            V3Inbound::Message(_)
        ));
        assert!(matches!(
            process(&clone, &engine, wire(b"remote-two", 1000)),
            V3Inbound::Message(_)
        ));
        let remotes = context.remote_engines().lock().unwrap();
        assert_eq!(remotes.discovered.len(), 1);
        assert!(
            remotes
                .discovered
                .contains_key(&Bytes::from_static(b"remote-two"))
        );
        assert!(
            !remotes
                .discovered
                .contains_key(&Bytes::from_static(b"remote-one"))
        );
    }
    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn enrolled_remote_clock_survives_other_engines_and_ordered_rotation() {
        use super::super::process::V3Inbound;
        let entry = |id: &'static str, password: &[u8]| {
            UsmUserEntry::for_engine(id, user(password).localize(id).unwrap()).unwrap()
        };
        let first = || entry("remote-one", b"authentication-password");
        let other = || entry("remote-two", b"authentication-password");
        let context =
            UsmSecurityContext::with_trap_engine_discovery([first(), other()], 1).unwrap();
        let engine = crate::LocalEngine::new(super::super::AuthoritativeEngine::for_test(
            b"local-engine".as_slice(),
            1,
        ))
        .unwrap();
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 1000)),
            V3Inbound::Message(_)
        ));
        assert!(matches!(
            process(&context, &engine, wire(b"remote-two", 1000)),
            V3Inbound::Message(_)
        ));
        assert_eq!(context.remote_engines().lock().unwrap().discovered.len(), 0);
        let old_snapshot = context.snapshot();
        context.replace_users([first(), other()]).unwrap();
        assert!(std::ptr::eq(
            old_snapshot.enrolled_engine(b"remote-one").unwrap(),
            context.snapshot().enrolled_engine(b"remote-one").unwrap()
        ));
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 800)),
            V3Inbound::RemoteNotInTimeWindow { .. }
        ));
        context.replace_users([other()]).unwrap();
        context.replace_users([first(), other()]).unwrap();
        assert!(!std::ptr::eq(
            old_snapshot.enrolled_engine(b"remote-one").unwrap(),
            context.snapshot().enrolled_engine(b"remote-one").unwrap()
        ));
        assert!(matches!(
            process(&context, &engine, wire(b"remote-one", 800)),
            V3Inbound::Message(_)
        ));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn retained_trap_clock_follows_enrollment_and_selected_snapshots() {
        let id = Bytes::from_static(b"remote-one");
        let default = || UsmUserEntry::new(user(b"authentication-password"));
        let exact = || {
            UsmUserEntry::for_engine(
                id.clone(),
                user(b"authentication-password")
                    .localize(id.clone())
                    .unwrap(),
            )
            .unwrap()
        };
        let context = UsmSecurityContext::with_trap_engine_discovery([default()], 1).unwrap();
        let select = || {
            context
                .select_input(&id, b"shared-user", |_| true)
                .1
                .unwrap()
        };
        let discovery = select();
        assert!(discovery.check(1, 1000).0);
        context.replace_users([exact()]).unwrap();
        let pinned = select();
        assert!(Arc::ptr_eq(
            &discovery.clock,
            &context.snapshot().enrolled_engines[&id]
        ));
        assert!(
            context
                .remote_engines()
                .lock()
                .unwrap()
                .discovered
                .is_empty()
        );
        assert!(discovery.check(1, 2000).0);
        assert!(!pinned.check(1, 1000).0);

        context.replace_users([default()]).unwrap();
        let demoted = select();
        assert!(pinned.check(1, 3000).0);
        assert!(!demoted.check(1, 2000).0);
        assert!(!discovery.check(1, 2000).0);

        // The sole authenticated default is shadowed for this engine.
        let masked = UsmUserEntry::for_engine(id.clone(), UsmUser::new("shared-user")).unwrap();
        context.replace_users([default(), masked]).unwrap();
        assert!(
            context
                .remote_engines()
                .lock()
                .unwrap()
                .discovered
                .is_empty()
        );
        context.replace_users([exact()]).unwrap();
        let fresh = select();
        assert!(!Arc::ptr_eq(&discovery.clock, &fresh.clock));
        assert!(discovery.check(1, 4000).0);
        assert!(fresh.check(1, 1000).0);
        assert!(
            context
                .remote_engines()
                .lock()
                .unwrap()
                .discovered
                .is_empty()
        );
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn first_authenticated_update_after_promotion_uses_the_pinned_clock() {
        let id = Bytes::from_static(b"remote-one");
        let context = UsmSecurityContext::with_trap_engine_discovery(
            [UsmUserEntry::new(user(b"authentication-password"))],
            1,
        )
        .unwrap();
        let (_, discovery) = context.select_input(&id, b"shared-user", |_| true);
        let discovery = discovery.unwrap();
        let localized = user(b"authentication-password")
            .localize(id.clone())
            .unwrap();
        context
            .replace_users([UsmUserEntry::for_engine(id.clone(), localized).unwrap()])
            .unwrap();
        assert!(discovery.check(2, 1000).0);
        assert!(
            context
                .snapshot()
                .enrolled_engine(&id)
                .unwrap()
                .lock()
                .unwrap()
                .is_some()
        );
        drop(discovery);
        let table = context.remote_engines().lock().unwrap();
        assert!(table.pending.is_empty());
        assert!(table.discovered.is_empty());
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn selection_preserves_discovery_capacity_and_replacement_promotes_before_demoting() {
        let default = || UsmUserEntry::new(user(b"authentication-password"));
        let exact = |id: &Bytes| {
            UsmUserEntry::for_engine(
                id.clone(),
                user(b"authentication-password")
                    .localize(id.clone())
                    .unwrap(),
            )
            .unwrap()
        };
        let first = Bytes::from_static(b"remote-one");
        let second = Bytes::from_static(b"remote-two");
        let context =
            UsmSecurityContext::with_trap_engine_discovery([default(), exact(&first)], 1).unwrap();
        let select = |id: &Bytes| {
            context
                .select_input(id, b"shared-user", |_| true)
                .1
                .unwrap()
        };
        assert!(select(&second).check(1, 1000).0);
        assert!(select(&first).check(2, 2000).0);
        drop(select(&Bytes::from_static(b"remote-three")));
        {
            let table = context.remote_engines().lock().unwrap();
            assert!(table.pending.is_empty());
            assert_eq!(table.discovered.len(), 1);
            assert!(table.discovered.contains_key(&second));
        }
        context.replace_users([default(), exact(&second)]).unwrap();
        assert!(!select(&second).check(1, 700).0);
        assert!(!select(&first).check(1, 2000).0);
        let table = context.remote_engines().lock().unwrap();
        assert_eq!(table.discovered.len(), 1);
        assert!(table.discovered.contains_key(&first));
    }

    #[cfg(any(feature = "crypto-rustcrypto", feature = "crypto-fips"))]
    #[test]
    fn managed_table_rejects_unbound_and_mismatched_authentication_credentials() {
        let original = user(b"authentication-password");
        assert!(UsmSecurityContext::new([UsmUserEntry::new(original.clone())]).is_err());
        assert!(UsmUserEntry::for_engine("remote-one", original.clone()).is_err());
        let provisioned = original.localize("remote-one").unwrap();
        assert!(UsmUserEntry::for_engine("remote-two", provisioned).is_err());
    }
}
