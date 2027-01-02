//! Built-in MIB handlers for SNMP engine, USM, and MPD statistics.
//!
//! These handlers provide read-only access to agent engine state and
//! RFC-defined statistics counters. They are registered automatically
//! during agent construction.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::handler::{
    BoxFuture, GetNextResult, GetResult, HandlerResult, MibHandler, RequestContext,
};
use crate::oid::Oid;
use crate::value::Value;
use crate::varbind::VarBind;

use super::{AgentState, BuiltinMib};

impl BuiltinMib {
    pub(super) const fn prefix(self) -> &'static [u32] {
        match self {
            Self::SnmpEngine => &[1, 3, 6, 1, 6, 3, 10, 2, 1],
            Self::UsmStats => &[1, 3, 6, 1, 6, 3, 15, 1, 1],
            Self::MpdStats => &[1, 3, 6, 1, 6, 3, 11, 2, 1],
        }
    }

    pub(super) const fn scalar_count(self) -> u32 {
        match self {
            Self::SnmpEngine => 4,
            Self::UsmStats => 6,
            Self::MpdStats => 3,
        }
    }

    fn scalar(self, oid: &Oid) -> Option<(u32, &[u32])> {
        let (&column, instance) = oid.arcs().strip_prefix(self.prefix())?.split_first()?;
        (1..=self.scalar_count())
            .contains(&column)
            .then_some((column, instance))
    }
}

/// Scalar groups share the instance rules and ordered traversal. Read the
/// current clock or counter only once its instance has been selected.
pub(super) struct BuiltinHandler {
    pub(super) mib: BuiltinMib,
    pub(super) state: Arc<AgentState>,
}

impl BuiltinHandler {
    fn value(&self, column: u32) -> HandlerResult<Value> {
        match self.mib {
            BuiltinMib::SnmpEngine => self.engine_value(column),
            BuiltinMib::UsmStats => Ok(self.usm_value(column)),
            BuiltinMib::MpdStats => Ok(self.mpd_value(column)),
        }
    }

    fn engine_value(&self, column: u32) -> HandlerResult<Value> {
        Ok(match column {
            1 => Value::OctetString(self.state.local_engine.inner.engine_id.clone()),
            2 => Value::Integer(self.state.authoritative_boots_time()?.0 as i32),
            3 => Value::Integer(self.state.authoritative_boots_time()?.1 as i32),
            4 => Value::Integer(
                self.state
                    .local_engine
                    .receive_capacity()
                    .ok_or_else(|| {
                        crate::HandlerError::new("no registered local receive capacity")
                    })?
                    .as_i32(),
            ),
            _ => unreachable!("unknown snmpEngine scalar"),
        })
    }

    fn usm_value(&self, column: u32) -> Value {
        let stats = &self.state.local_engine.inner.usm_stats;
        let counter = match column {
            1 => &stats.unsupported_sec_levels,
            2 => &stats.not_in_time_windows,
            3 => &stats.unknown_usernames,
            4 => &stats.unknown_engine_ids,
            5 => &stats.wrong_digests,
            6 => &stats.decryption_errors,
            _ => unreachable!("unknown usmStats scalar"),
        };
        Value::Counter32(counter.load(Ordering::Relaxed))
    }

    fn mpd_value(&self, column: u32) -> Value {
        let engine = &self.state.local_engine.inner;
        Value::Counter32(match column {
            1 => engine.snmp_unknown_security_models.load(Ordering::Relaxed),
            2 => engine.snmp_invalid_msgs.load(Ordering::Relaxed),
            3 => self.state.local_engine.snmp_unknown_pdu_handlers(),
            _ => unreachable!("unknown snmpMPDStats scalar"),
        })
    }
}

impl MibHandler for BuiltinHandler {
    fn get<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        oid: &'a Oid,
    ) -> BoxFuture<'a, HandlerResult<GetResult>> {
        Box::pin(async move {
            Ok(match self.mib.scalar(oid) {
                Some((column, [0])) => GetResult::Value(self.value(column)?),
                Some(_) => GetResult::NoSuchInstance,
                None => GetResult::NoSuchObject,
            })
        })
    }

    fn get_next<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        prefix: &'a Oid,
        after: &'a Oid,
        before: Option<&'a Oid>,
    ) -> BoxFuture<'a, HandlerResult<GetNextResult>> {
        Box::pin(async move {
            for column in 1..=self.mib.scalar_count() {
                let oid = prefix.child(column).child(0);
                if after < &oid && before.is_none_or(|bound| &oid < bound) {
                    return Ok(GetNextResult::Value(VarBind::new(oid, self.value(column)?)));
                }
            }
            Ok(GetNextResult::EndOfMibView)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bytes::Bytes;

    use crate::handler::RequestContext;
    use crate::oid;
    use crate::pdu::PduType;

    fn test_state() -> Arc<AgentState> {
        let engine = crate::LocalEngine::from_prepared(
            None,
            Bytes::from_static(&[0x80, 0x00, 0x01, 0x02, 0x03]),
            5,
            None,
            None,
        );
        engine
            .inner
            .authoritative_elapsed_override
            .store(12345, Ordering::Relaxed);
        engine.inner.snmp_invalid_msgs.store(10, Ordering::Relaxed);
        engine
            .inner
            .snmp_unknown_pdu_handlers
            .store(31, Ordering::Relaxed);
        engine
            .inner
            .snmp_unknown_security_models
            .store(20, Ordering::Relaxed);
        engine.inner.snmp_silent_drops.store(30, Ordering::Relaxed);
        let stats = &engine.inner.usm_stats;
        stats.unknown_engine_ids.store(40, Ordering::Relaxed);
        stats.unknown_usernames.store(50, Ordering::Relaxed);
        stats.wrong_digests.store(60, Ordering::Relaxed);
        stats.not_in_time_windows.store(70, Ordering::Relaxed);
        stats.unsupported_sec_levels.store(80, Ordering::Relaxed);
        stats.decryption_errors.store(90, Ordering::Relaxed);
        Arc::new(AgentState {
            local_engine: engine,
            max_message_size: 1472,
            decode_config: crate::DecodeConfig::default(),
        })
    }

    fn test_ctx() -> RequestContext {
        crate::test_support::request_context(PduType::GetRequest)
    }

    // -----------------------------------------------------------------------
    // SnmpEngine tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_snmp_engine_get_engine_id() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0))
            .await
            .unwrap();
        match result {
            GetResult::Value(Value::OctetString(v)) => {
                assert_eq!(v.as_ref(), &[0x80, 0x00, 0x01, 0x02, 0x03]);
            }
            other => panic!("expected OctetString, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_snmp_engine_get_boots() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 2, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::Value(Value::Integer(5))));
    }

    #[tokio::test]
    async fn test_snmp_engine_get_time() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 3, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::Value(Value::Integer(12345))));
    }

    #[tokio::test]
    async fn snmp_engine_clock_failure_is_a_handler_error() {
        let mut state = test_state();
        let state_mut = Arc::get_mut(&mut state).unwrap();
        let authoritative =
            crate::v3::AuthoritativeEngine::with_rollover_persistence_failure_for_test(
                b"test-agent-engine".to_vec(),
            );
        let engine = crate::LocalEngine::from_prepared(
            Some(authoritative),
            Bytes::from_static(b"test-agent-engine"),
            1,
            None,
            None,
        );
        state_mut.local_engine = engine;
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state,
        };

        let prefix = Oid::from_slice(handler.mib.prefix());
        let after = prefix.child(1).child(0);
        let before = prefix.child(2).child(0);
        assert!(matches!(
            handler
                .get_next(&test_ctx(), &prefix, &after, Some(&before))
                .await
                .unwrap(),
            GetNextResult::EndOfMibView
        ));
        let error = handler
            .get(&test_ctx(), &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 2, 0))
            .await
            .unwrap_err();

        assert!(error.message().contains("storage unavailable"));
        assert!(error.source().is_some());
    }

    #[tokio::test]
    async fn test_snmp_engine_get_max_msg_size() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let _capacity = handler
            .state
            .local_engine
            .register_receive_capacity(crate::UDP_RECEIVE_LIMITS.advertised());
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 4, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::Value(Value::Integer(65507))));
    }

    #[tokio::test]
    async fn test_snmp_engine_get_unknown_column() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 5, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::NoSuchObject));
    }

    #[tokio::test]
    async fn test_snmp_engine_get_non_zero_instance() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 1))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::NoSuchInstance));
    }

    #[tokio::test]
    async fn test_snmp_engine_get_next_walks_all() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::SnmpEngine,
            state: test_state(),
        };
        let _capacity = handler
            .state
            .local_engine
            .register_receive_capacity(crate::UDP_RECEIVE_LIMITS.advertised());
        let ctx = test_ctx();
        let prefix = oid!(1, 3, 6, 1, 6, 3, 10, 2, 1);

        let mut current = prefix.clone();
        let mut count = 0;
        while let GetNextResult::Value(vb) = handler
            .get_next(&ctx, &prefix, &current, None)
            .await
            .unwrap()
        {
            count += 1;
            current = vb.oid;
        }
        assert_eq!(count, 4, "should walk through all 4 snmpEngine scalars");
    }

    // -----------------------------------------------------------------------
    // UsmStats tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_usm_stats_get_all_counters() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::UsmStats,
            state: test_state(),
        };
        let ctx = test_ctx();
        let prefix = oid!(1, 3, 6, 1, 6, 3, 15, 1, 1);

        let expected: [(u32, u32); 6] = [
            (1, 80), // unsupportedSecLevels
            (2, 70), // notInTimeWindows
            (3, 50), // unknownUserNames
            (4, 40), // unknownEngineIDs
            (5, 60), // wrongDigests
            (6, 90), // decryptionErrors
        ];

        for (col, expected_val) in &expected {
            let oid = prefix.child(*col).child(0);
            let result = handler.get(&ctx, &oid).await.unwrap();
            match result {
                GetResult::Value(Value::Counter32(v)) => {
                    assert_eq!(
                        v, *expected_val,
                        "column {col} expected {expected_val}, got {v}"
                    );
                }
                other => panic!("column {col}: expected Counter32, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn test_usm_stats_get_next_walks_all_six() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::UsmStats,
            state: test_state(),
        };
        let ctx = test_ctx();
        let prefix = oid!(1, 3, 6, 1, 6, 3, 15, 1, 1);

        let mut current = prefix.clone();
        let mut count = 0;
        while let GetNextResult::Value(vb) = handler
            .get_next(&ctx, &prefix, &current, None)
            .await
            .unwrap()
        {
            count += 1;
            current = vb.oid;
        }
        assert_eq!(count, 6, "should walk through all 6 usmStats counters");
    }

    // -----------------------------------------------------------------------
    // MpdStats tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_mpd_stats_get_all_counters() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::MpdStats,
            state: test_state(),
        };
        let ctx = test_ctx();
        let prefix = oid!(1, 3, 6, 1, 6, 3, 11, 2, 1);

        let expected = [
            (1, 20), // unknownSecurityModels
            (2, 10), // invalidMsgs
            (3, 31), // unknownPDUHandlers
        ];

        for (col, expected_val) in &expected {
            let oid = prefix.child(*col).child(0);
            let result = handler.get(&ctx, &oid).await.unwrap();
            match result {
                GetResult::Value(Value::Counter32(v)) => {
                    assert_eq!(
                        v, *expected_val,
                        "column {col} expected {expected_val}, got {v}"
                    );
                }
                other => panic!("column {col}: expected Counter32, got {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn test_mpd_stats_get_unknown_column() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::MpdStats,
            state: test_state(),
        };
        let ctx = test_ctx();
        let result = handler
            .get(&ctx, &oid!(1, 3, 6, 1, 6, 3, 11, 2, 1, 4, 0))
            .await
            .unwrap();
        assert!(matches!(result, GetResult::NoSuchObject));
    }

    #[tokio::test]
    async fn test_mpd_stats_get_next_walks_all() {
        let handler = BuiltinHandler {
            mib: BuiltinMib::MpdStats,
            state: test_state(),
        };
        let ctx = test_ctx();
        let prefix = oid!(1, 3, 6, 1, 6, 3, 11, 2, 1);

        let mut current = prefix.clone();
        let mut count = 0;
        while let GetNextResult::Value(vb) = handler
            .get_next(&ctx, &prefix, &current, None)
            .await
            .unwrap()
        {
            count += 1;
            current = vb.oid;
        }
        assert_eq!(count, 3);
    }
}
