# Decision register

Use this register with the [design principles](ARCHITECTURE.md) when a review
raises a familiar issue. Check the direction of the exchange, role, version
and configuration before applying a decision. A similar symptom can have a
different cause.

- [Polling and decoding](#polling-and-decoding) · D01–D05
- [Transport and notifications](#transport-and-notifications) · D06–D09
- [Agent behavior](#agent-behavior) · D10–D15
- [Formatting](#formatting) · D16–D17
- [SNMPv3 authority](#snmpv3-authority) · D18
- [Client configuration](#client-configuration) · D19

Keep IDs stable. When a recurring question is settled, record the decision,
scope, rationale, supporting specification and code or test, and a reason to
revisit it. Cite applicable verified errata. Mark replaced entries **Superseded**
and link their successors. Keep open findings in the review that raised them.
Tests document current behavior. An **Implementation choice** can change
without establishing a public guarantee.

## Polling and decoding

### D01 · UDP reply source matching

**Intentional limitation.** Multihomed agents may reply from another address.
Polling accepts source mismatches by default, including a different UDP port.
Use [`strict_source(true)`](src/client/builder.rs) for endpoint equality.
Strict rejection leaves the request pending. Strict v3 clients also skip
discovery identities learned off target.

Inform originators always require the target IP and port for the Inform
exchange (RFC 3413 §§2, 3.3(6)(c), RFC 3417 §2). A matching request ID
and echoed bindings alone cannot establish which endpoint acknowledged
the notification. See
[`udp_inform_waits_for_the_target_even_on_a_permissive_polling_client`](tests/response_histories.rs)
and [the authenticated Inform test](src/client/v3_peer_tests.rs).

Revisit if a strict client uses an off-target identity or a deployment
needs to accept other source IPs while enforcing the target port.
See [`v3_strict_discovery_skips_off_target_reports_in_flight_and_in_cache`](src/client/v3_peer_tests.rs).

### D02 · SNMPv3 timeout retransmissions

**Accepted deviation.** Keep the PDU request-id and allocate a fresh msgID
on each timeout retry. This matches deployed stacks and allows late replies
from the same exchange. RFC 3416 §4.1 describes reuse. RFC 3414 §11.1
requires distinct request-ids within 150 seconds to guard against duplicates.
Time correction starts a new window with both IDs fresh. Timeout retries
can repeat a SET. Use `Retry::none()` to disable them.

Under RFC 3412 §7.2 step 12(b), a Response that passes security checks
at the requested model and level but differs in contextEngineID or
contextName retires only that msgID. A Response that matches all message
fields consumes the msgID under step 12(c), before the request-id check
in RFC 3413 §3.1 step 2. After either a context or request-id mismatch,
later Responses and Reports for that msgID are unmatched.

Keep the ID reserved until window cleanup so sibling transmissions can
use the shared queue. Wait through the current deadline even if no
eligible IDs remain. This preserves rejection evidence and the configured
timeout retry policy. A security-level mismatch leaves the msgID eligible.

Revisit on evidence of duplicate handling or correlation failures. See
[retry policy](src/client/retry.rs) and
[`v3_scripted_udp_timeout_retry_count`](src/client/v3_peer_tests.rs).

### D03 · Short remote authoritative engine IDs

**Accepted deviation.** RFC 3411 §5 specifies 5–32 octets. For devices with
1–4 octet IDs, allow [`RemoteEngineIdPolicy::AllowShort`](src/v3/engine.rs)
per command or Inform target. Preserve the exact bytes. All-zero and all-ones
IDs remain invalid. This exception covers length only. It leaves local engines,
explicit proxy contexts and inbound agent and receiver checks unchanged.

Revisit if a target needs another exception or the policy crosses target
boundaries. See [credential configuration](docs/migrations/0.20.md#configure-snmpv3-credentials)
and [`short_authority_supports_authenticated_commands_proxy_contexts_and_informs`](src/client/v3_peer_tests.rs).

### D04 · Malformed Response error-index

**Accepted deviation.** Preserve negative and beyond-list error-index values
when decoding Responses for Net-SNMP interoperability and peer diagnostics.
RFC 3416 §§3–4.1 define the range and binding positions. [Erratum 2757](https://www.rfc-editor.org/errata/eid2757)
corrects request-id only. Never infer a binding from an invalid index.
Command validation and structured output remain separate.

Revisit if a caller can misattribute a failure or loses the raw value. See
[`test_decode_accepts_negative_error_index`](src/pdu/mod.rs) and
[client error handling](src/client/mod.rs).

### D05 · Walk results after failure

**Intentional limitation.** Collectors discard accumulated bindings on error
so callers cannot mistake partial data for a complete walk. Stream to keep
partial results. The metadata path preserves exchange history. A malformed
reply that silently ends a walk successfully is still a validation issue.

Revisit if another consumer needs bounded partial collection beyond streaming.
See [`collect_rejects_truncation_while_manual_streaming_retains_yielded_values`](src/client/walk.rs).

## Transport and notifications

### D06 · Wildcard UDP reply addresses

**Accepted deviation.** Managed replies use the receiving socket and port.
The kernel chooses the source IP on wildcard binds. On multihomed hosts this
can violate the SNMPv1 address match in RFC 1157 §4.1(4). Concrete unicast
binds or caller-owned I/O provide exact selection without platform-specific
packet handling on the ordinary path. See D01 for the manager side.

Revisit for a deployment requiring one wildcard socket where neither
alternative works. See [listener configuration](docs/migrations/0.20.md#configure-managed-listeners)
and [`wildcard_agent_reply_uses_kernel_selected_source`](src/agent/mod.rs).

### D07 · Managed TCP listener sessions

**Intentional limitation.** Managed listener sessions serve inbound
transactions and reply on the same stream, including supplied streams.
Use a separate `TcpTransport` to originate transactions. Keeping manager
exchanges off these sessions allows a full delivery queue to pause admission
without blocking replies to locally initiated requests. See RFC 3430 §2.3.

Revisit when a deployment requires reverse polling on the same connection.
See [managed sessions](examples/shared_tcp_roles.rs) and
[`udp_manager_sharing_allows_tcp_informs_to_wait_for_capacity`](src/transport/shared_tcp_tests.rs).

### D08 · Inform acknowledgement and persistence

**Intentional limitation.** For an admitted Inform with an ordinary reply,
managed receivers reserve delivery capacity and attempt the ACK before
delivering the event. An ACK gives no persistence guarantee. Collectors
requiring storage first own the socket, deadlines and deferred response via
[`NotificationProcessor`](examples/notification_socketless.rs). This avoids
retaining pending credentials and supervising deferred sends in the service.
RFC 3416 §4.2.7 size checks still apply.

Revisit if durable collectors also need managed framing or connection
supervision. See [acknowledgement handling](docs/migrations/0.20.md#control-inform-acknowledgements)
and [`deferred_response_uses_current_clock_and_retains_selected_credentials`](src/notification/processor_tests.rs).

### D09 · Transport observation counts complete messages

**Intentional limitation.** Count complete messages and their bytes across
UDP and TCP. Counting partial reads and writes would require tracking every
socket operation. Instrument caller-owned I/O for those totals. Engine and
MIB counters have independent protocol requirements.

Revisit if complete-message observations cannot diagnose a reported transport
failure. See [observation semantics](README.md#transport-observation) and
[`incomplete_and_oversized_tcp_frames_contribute_no_messages_or_bytes`](tests/transport_observation.rs).

## Agent behavior

### D10 · Unknown SET failure attribution

**Intentional limitation.** One writer owns the transaction. For a confirmed
rollback, report the failed assignment when the writer identifies it.
Otherwise send commitFailed/0 in v2c/v3 or genErr/0 in v1, even for one
binding. A transaction-wide failure can leave attribution unknown.
RFC 3416 §4.2.5 specifies the failed index and gives no unknown-index fallback.
See RFC 3584 §§4.2.2.5 and 4.4 for v1 translation.
Incomplete rollback uses undoFailed/0 in v2c/v3. Unknown commit outcome
suppresses the reply.

Revisit if a known index is lost or managers cannot handle zero. See
[SET outcomes](docs/migrations/0.20.md#handle-set-as-one-transaction) and
[`socketless_set_outcomes_keep_backend_cause_and_version_mapping`](tests/command_processor.rs).

### D11 · Response limit across UDP and TCP

**Intentional limitation.** The managed command agent defaults to 1,472
octets across routes to fit a typical UDP path. Raise
[`AgentBuilder::max_response_size`](src/agent/mod.rs) for larger replies.
RFC 3430 §2.2 requires TCP capability of at least 8,192 octets. The agent
limit can constrain even a larger TCP transport. Route send limits and
peer msgMaxSize still apply. This policy is independent of D12.

Revisit if mixed listeners need separate limits beyond route capacities.
See [listener sizing](docs/migrations/0.20.md#configure-managed-listeners)
and [`test_subminimum_response_cap_is_not_an_advertised_capacity`](src/agent/mod.rs).

### D12 · Engine and endpoint size advertisements

**Implementation choice.** Report the minimum registered receive advertisement
in snmpEngineMaxMessageSize.0 (RFC 3411 §5). Use the receiving endpoint's
capacity for v3 msgMaxSize (RFC 3412 §6.3). This preserves an engine-wide
value while allowing larger exchanges on capable endpoints.

Revisit if asymmetric send and receive capacities make the engine value
misleading. See [endpoint registration](src/v3/local.rs) and
[`engine_mib_reports_minimum_while_v3_advertises_receiving_endpoint_capacity`](tests/command_processor.rs).

### D13 · Conservative GETBULK sizing

**Implementation choice.** Bound work with an estimated envelope size.
Keep the first candidate for exact sizing and check the final encoding.
Later bindings can be trimmed even when the full message would fit.
RFC 3416 §4.2.3 lists size, exhaustion and processing time as grounds for
shortening a result. The estimate can underfill a reply without actual
size pressure. Preserve the ordered prefix and progress when a binding fits.

Revisit for material extra round trips or a cheap exact check of an already
generated candidate. See [`AgentProcessor::response_overhead`](src/agent/mod.rs),
[`test_getbulk_first_repeater_survives_conservative_budget`](src/agent/mod.rs)
and the [response finalizer](src/response_finalizer.rs).

### D14 · GETNEXT candidate skip limit

**Implementation choice.** Bound repeated skips of VACM-excluded names
and SNMPv1-incompatible Counter64 values. Hitting the bound is a processing
failure (indexed genErr). Reporting exhaustion would silently truncate a
walk. RFC 3584 §4.2.2.4 requires continued search past Counter64 values.
The current 1,000-iteration limit can stop before a usable successor.

Revisit if real tables hit the bound or whole excluded ranges can be skipped
safely. See [`test_v1_counter64_skip_cap_is_gen_err`](src/agent/mod.rs).

### D15 · Pruning GETNEXT and GETBULK handler calls

**Deferred.** Probing eligible subtrees can call unrelated handlers and delay
a queued SET. Keep callback order and count unspecified so a simpler search
can replace the scan. Successor ordering, subtree ownership, access checks
and handling of encountered failures still apply.

Revisit when a backend demonstrates the cost or a simpler traversal is
available. See [handler expectations](README.md#serve-getnext-and-getbulk)
and [`get_next_finds_a_successor_beyond_many_empty_subtrees`](src/agent/mod.rs).

## Formatting

### D16 · DISPLAY-HINT compatibility

**Superseded** by [D17](#d17--display-hint-punctuation). The Net-SNMP rule
emitted a separator for each zero-width repeat. The fixtures in
[snmp_exporter PR #1730](https://github.com/prometheus/snmp_exporter/pull/1730)
showed extra separators before a terminator and after the last displayed value.

### D17 · DISPLAY-HINT punctuation

**Implementation choice.** Apply RFC 2579 §3.1 to all octet specifications.
A zero-width field contributes no digits. Suppress the separator immediately
before its repeat terminator and all generated punctuation after the last
rendered field. Preserve punctuation in the data and between fields, including
the brackets and port separator in RFC 3419 TransportAddressIPv6. Stop at a
final zero-width specification because it cannot produce further content.

Revisit if a device hint requires a different rendering. See
[`zero_width_repeats_follow_the_same_punctuation_rules`](src/format/display_hint.rs)
and [MIB formatting](src/mib_support.rs).

## SNMPv3 authority

### D18 · Discovery Reports require persisted engine state

**Implementation choice.** RFC 3414 §2.2 requires persistent engine ID and
boots for an authoritative engine. A community-only service may generate an
ID for its built-in engine objects. Without persisted state, count USM
failures under §3.2, including §4 discovery probes, and suppress Reports.
Apply this rule to command and notification processing and to unclaimed
packets. A configured `AuthoritativeEngine` permits Reports even without users.

Revisit if another source can guarantee durable identity and boots across
restarts. See [discovery configuration](docs/migrations/0.20.md#configure-snmpv3-credentials)
and [selected and unclaimed discovery](tests/notification_processor.rs).

## Client configuration

### D19 · Credential values as client cache keys

**API decision.** [PR #25](https://github.com/lukeod/async-snmp/pull/25)
describes reusing clients by target and authentication parameters. Support
independently built configurations as keys in `HashMap` and `BTreeMap`.
This narrows the trait restrictions introduced in `643cf79` for `Auth`,
`Community`, `UsmConfig`, `MasterKey` and `MasterKeys`. Keep `UsmUser` and
`SecurityName` outside this contract.

Compare configuration values, including credential form and selected backend.
Passwords and precomputed keys remain distinct. [Process-local hashing](src/util.rs)
keeps raw secrets out of caller-supplied hashers. [USM ordering](src/v3/config.rs)
compares hashes first and resolves ties using the full values.

Owned cache keys can retain plaintext passwords. Comparisons can depend on
secret contents. Keep authentication on explicit checks such as
[`Community::matches`](src/community.rs). Revisit if untrusted input can
drive observable credential comparisons or a new credential form makes
value equality ambiguous. See [client cache keys](docs/migrations/0.20.md#client-cache-keys)
and [trait and lookup tests](tests/secret_traits.rs).
