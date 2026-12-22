# async-snmp

[![CI](https://github.com/lukeod/async-snmp/actions/workflows/ci.yml/badge.svg)](https://github.com/lukeod/async-snmp/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/async-snmp.svg)](https://crates.io/crates/async-snmp)
[![Documentation](https://docs.rs/async-snmp/badge.svg)](https://docs.rs/async-snmp)
[![MSRV](https://img.shields.io/badge/MSRV-1.88-blue.svg)](https://blog.rust-lang.org/)
[![License](https://img.shields.io/crates/l/async-snmp.svg)](#license)

An asynchronous SNMP library for Rust that uses Tokio.

## Status

This crate is pre-1.0, so its API can change between releases. This README
describes the `main` branch, which can differ from published crate versions.
For version-specific API documentation, see
[async-snmp on docs.rs](https://docs.rs/async-snmp/latest/async_snmp/).
For changes since v0.19.1, see the [0.20 migration guide](docs/migrations/0.20.md)
and the [changelog](CHANGELOG.md#unreleased).
Earlier changes are in the
[0.19 migration guide](docs/migrations/0.19.md).

## Supported operations

- SNMPv1, SNMPv2c, and SNMPv3 USM clients
- GET, GETNEXT, GETBULK, SET, WALK, and BULKWALK
- Trap and inform sending and receiving
- UDP, shared UDP, and TCP transports
- An optional SNMP agent with UDP/TCP listener sets, explicit runners, asynchronous
  handlers, whole-request SET transactions, and View-based Access Control Model (VACM) support
- Optional MIB parsing, OID resolution, and value formatting through
  [mib-rs](https://github.com/lukeod/mib-rs)
- Automatic `tooBig` recovery for GET and GETNEXT batches

GETBULK, BULKWALK, and informs require SNMPv2c or SNMPv3. SNMPv3 supports
MD5, SHA-1, SHA-224, SHA-256, SHA-384, and SHA-512 authentication. It supports
DES, 3DES, and AES-128/192/256 privacy. The available algorithms depend on the
enabled cryptographic backend.

## Installation

Install the published release:

```bash
cargo add async-snmp
cargo add tokio --features macros,rt
```

To use the API documented in this README, install the main branch:

```bash
cargo add async-snmp --git https://github.com/lukeod/async-snmp
cargo add tokio --features macros,rt
```

## Example

```rust
use async_snmp::{Auth, Client, ResponseShapePolicy, oid};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder(("192.168.1.1", 161), Auth::v2c("public"))
        .response_shape_policy(ResponseShapePolicy::Strict)
        .connect()
        .await?;

    let response = client
        .get(&oid!(1, 3, 6, 1, 2, 1, 1, 1, 0))
        .await?;

    println!("{}", response.single().expect("strict singleton GET"));

    Ok(())
}
```

By default, `get`, `get_next`, and `set` preserve received bindings in
`varbinds` and report response-shape issues in `anomalies`. Strict mode
returns an error for those issues. For a single GET this ensures the
response contains exactly one binding for the requested OID.

## Run the examples

For the polling examples that target `127.0.0.1:11161`, start the bundled
Net-SNMP agent from the repository root. The fixture includes a writable
`sysContact.0` for the SET example and the users for the SNMPv3 examples.

```bash
docker build -t async-snmp-test:latest tests/containers/snmpd/
docker run --rm -p 127.0.0.1:11161:161/udp -p 127.0.0.1:11161:161/tcp async-snmp-test:latest
```

Leave the container running and use another terminal to run
`cargo run --example basic_client`. Each example lists its own command
and required features.

- [a minimal GET](examples/minimal_get.rs) and [basic client operations](examples/basic_client.rs)
- [one supervised polling socket per address family](examples/dual_family_poller.rs)
- [walking a subtree and reporting partial progress](examples/walk_subtree.rs)
- [SNMPv3](examples/snmpv3_client.rs)
- [shared UDP transport and request attempt tracking](examples/shared_transport.rs)
- [a manager with caller-owned UDP I/O](examples/message_io.rs)
- [TCP](examples/tcp_client.rs)
- [runtime transport selection](examples/runtime_transport.rs)
- [transport observation and response history](examples/transport_observation.rs)
- [sending Informs from an agent's UDP port](examples/shared_udp_roles.rs)
- [serving commands and receiving notifications on one TCP connection](examples/shared_tcp_roles.rs)
- [a lightweight single-threaded runtime](examples/lightweight_runtime.rs)
- [value extraction](examples/value_extraction.rs)
- [trap and inform sending](examples/notification_sender.rs) and
  [receiving](examples/notification_receiver.rs)
- [a writable agent with VACM read and write views](examples/agent_with_set.rs)
- [selecting a USM context and persisting Informs before acknowledgement on a caller-owned socket](examples/notification_socketless.rs)
- [caller-owned command I/O and bounded shutdown](examples/command_socketless.rs)
- [calling the library from synchronous code](examples/sync_wrapper.rs)
- [streaming batched GETs with MIB names](examples/mib_get.rs),
  [walks](examples/mib_walk.rs), and
  [table index decoding](examples/mib_table.rs)

## Choose the application and I/O layer

| Use case | API | Execution ownership |
| --- | --- | --- |
| Poll a target | `Client::builder(target, auth).connect()` | Client owns peer-only UDP I/O |
| Poll many targets | `Client` with a shared `UdpEndpoint` | One supervised reader per socket |
| Poll over caller-owned I/O | `MessageManager` with a `MessageIo` adapter | Application moves complete messages and drives the reader. Library registers, validates and completes exchanges |
| Send Traps and Informs | `Client` or `NotificationSender` (`agent` feature) | Each sender uses one prepared peer. The application schedules sends across destinations |
| Managed command listeners | `Agent` (`agent` feature) | Owned runner supervises listeners, requests and attached roles |
| Managed notification listeners | `NotificationReceiver` | Owned runner supervises reception, delivery and acknowledgements |
| Caller-owned notification I/O | `NotificationProcessor` | Synchronous complete-message processing; caller owns I/O, concurrency and retained-response bounds |
| Caller-owned command I/O | `CommandProcessor` (`agent` feature) | Caller owns I/O; processor retains bounded Tokio request tasks and SET cleanup |

Both processors build without sockets, tasks or a Tokio runtime. Supply the
original complete message and `ReceivedMessageInfo` in a `ReceivedPacket`.
Receive metadata does not authenticate the sender.

- For commands, call `processor.endpoint(id, limits)` once per transport.
  Pass each packet with that ID to `endpoint.process(packet).await` on Tokio.
  The endpoint registers its receive capacity and applies fixed `ProcessingLimits`.
  Close it before replacing it if the limits change. Admitted work retains
  the registration through cleanup.
- For notifications, wrap the packet and limits in `ProcessingInput` and call
  `NotificationProcessor::process` synchronously. For a notification-only
  endpoint, retain a `LocalEngine::register_receive_capacity` registration
  while it serves the engine.

The engine MIB reports the minimum registered capacity. Each SNMPv3 response
advertises the receiving endpoint's own capacity.

SNMPv3 commands use the target's authoritative engine and an empty context name
by default. Use `.command_context(CommandContext::authoritative("vlan100"))`
for a named context. To poll through a proxy, select
`CommandContext::Explicit(ScopedContext::new(downstream_engine_id, name)?)`.
The client authenticates with the gateway and matches the response against the
downstream context. CLI equivalents are `-E/--context-engine-id` (hex octets)
and `-n/--context-name`.

For standalone SNMPv3 Informs, configure a local engine for `send_inform` or
pass a `ScopedContext` to `send_inform_with_scope`. The scope identifies the
source of the notification data. USM uses the receiver's authoritative engine.
Use `notification_context_name` to select a local name for Traps and implicit
Informs. DES and 3DES privacy still require durable sender salt state.
SNMPv2c clients use `send_inform` without an explicit wire scope.
Pass `NotificationRequest::new(oid, uptime, varbinds)` to a
`NotificationSender` for one destination. The sender uses its local engine and the default
context unless the request selects a name with `with_context_name`. The
selected name applies to notify VACM and the SNMPv3 scoped PDU.

`LocalEngine` shares persisted authoritative identity/boots/time, counters,
persistence health and privacy sender state across roles. Prepare persisted
engine state once and pass clones to builders. `UsmSecurityContext` independently
shares inbound credentials and timeliness for enrolled Trap engines. Managed
roles use final keys provisioned for each authoritative engine ID. The
`UsmSecurityContext` selects exact engine-ID and username bindings before
unauthenticated defaults. Managing receivers can explicitly enable discovery
for arbitrary remote senders and retain their timeliness in a bounded cache.
`replace_users` validates all attached sender prerequisites before publication.
An authenticated Trap sender keeps its retained clock when switching between
discovery and exact enrollment. Each input keeps one selected credential snapshot, including its
deferred Inform response. Managed attached roles share their configured context.
Caller-owned I/O may select a logical processor explicitly, using untrusted routing
hints before security processing. Pass each message once to the selected
`NotificationProcessor::process`, including SNMPv3 discovery probes. If the
endpoint selects no listener, use
`LocalEngine::report_unknown_engine(input, decode_config)`. Sending a Report
requires persisted `AuthoritativeEngine` state, even for discovery.

`LocalEngine::snmp_in_pkts()` counts messages entering a command or notification
processor, the discovery helper, or a client validator configured with that
engine. Transport-only drops and speculative classification are excluded.
`snmp_in_bad_versions()` counts unsupported version numbers.
`snmp_in_bad_community_names()` counts failed community lookups on the receiving
role. A manager's response correlation mismatch leaves both counters unchanged.
`snmp_in_bad_community_uses()` counts whole-request SNMPv1 VACM denials
translated to indexed `noSuchName` errors.

Receivers use the SNMPv3 PDU type to distinguish an Inform naming a stale
receiver engine ID from a Trap using the sender's engine ID. If the type is
unreadable, a foreign engine ID selects remote authority only when
`reportableFlag` is clear and the receiver accepts that engine ID through
exact enrollment, a wildcard user or Trap engine discovery. Otherwise the
receiver treats the foreign ID as an unknown engine.
Once the receiver selects remote authority and verifies the HMAC, it checks
timeliness and can advance the remote clock even if decryption or scoped-PDU
decoding fails. Speculative checks during routing leave the clock unchanged.

Send Report bytes on the original UDP route or exact TCP session.
`NotificationProcessor::process` returns Reports in a `NotificationReply`,
alongside the original message and request IDs when available. A missing
request ID appears as `None` even if the Report encodes zero. The originator
decides whether to rediscover after a stale-engine Report. An established
async-snmp `Client` can explicitly call `rediscover_engine()`.

Managed and socketless events expose the incoming SNMPv3 USM parameters
through `wire_identity.v3`. For a Trap, `authoritative_engine_id`,
`authoritative_engine_boots` and `authoritative_engine_time` describe the
sender. For an Inform they describe the receiver as seen by the sender.
Collectors can track boots changes across authenticated Traps from the same
engine. Values in `noAuthNoPriv` messages are unverified.

`NotificationProcessor` returns a Trap event or an Inform event with an owned
`InformResponse`. Encode the response after successful persistence to use the current engine
time and sender state with the original validated credentials. The result is an
`EncodedInformResponse`. If updated SNMPv3 boots or time push the ordinary response
over the limit, encoding returns a fitting empty-varbind `tooBig` reply or counts a
silent drop. Use `into_bytes()` to get the reply if one fit.
Send the reply on the original route and set any deadline for deferred responses.

Use `admission_policy` on `NotificationProcessorBuilder` or `NotificationRoleConfig` to restrict validated
notifications by source, identity, security level, context, class, or OID.
Admission runs before Inform sizing, delivery, and any Inform Response.
Use `NotificationProcessor` when you need to inspect the application payload
before sending the ordinary Response.

For admitted Informs, the processor checks the ordinary Response size before
delivery. An oversized response yields
`NotificationProcessResult::InformTooBig`. When it contains a
`NotificationReply`, send its empty-varbind `tooBig` bytes on the incoming route.
`response: None` indicates a counted silent drop.
[RFC 3416 §4.2.7](https://www.rfc-editor.org/rfc/rfc3416.html#section-4.2.7)

## Transport and service lifecycle

### Choose a transport

Use a dedicated UDP endpoint for a simple client, or share an endpoint across
many clients to use one source port and receive loop. Use TCP when the peer
supports it and you need to carry messages larger than the UDP path can handle
without fragmentation. To select UDP or TCP from application configuration,
wrap the configured transport in `BuiltinTransport`.
[Runtime transport example](examples/runtime_transport.rs)

To use a prebound socket from socket activation or to configure socket options
before handoff, use `UdpEndpointBuilder::from_socket(socket, receive_capacity, send_capacity)` for polling or
`ListenerSource::udp_socket(socket, receive_capacity, send_capacity)` for a managed listener.
Use `ListenerSource::tcp_listener` to accept TCP connections on an existing
listener. Use `TcpTransportBuilder::from_socket` to connect a configured TCP
socket or `from_stream` to drive a connected stream.
The runner takes over reads. Keep the runtime that registered the supplied
Tokio I/O resource alive and running, including when you start the runner on a
different runtime. Use `CommandProcessor` or `NotificationProcessor` when your
application needs to keep reading and writing on its own endpoints.

### Run a managed service

Call `prepare().await?` to validate configuration and set up connections or
listeners without starting tasks. Call `into_parts()` to get the public handles
and drive `runner.run()` from your supervisor. When you use `spawn()` or
`spawn_on()`, retain the running owner to observe shutdown and failures. Control
handles keep the service alive.
Dropping the last public handle requests shutdown.
Dropping an unpolled runner closes its endpoints. A client built on a prepared
UDP handle can call `Client::send_trap` before the reader starts. The client's
send timeout applies. Start the reader to receive GET responses and Inform
acknowledgements. Sends and exchanges fail after termination.

Configure a standalone receiver with
`NotificationReceiver::builder().listener(source).role(role)`, where
`NotificationRoleConfig` sets filters, admission policy, queue capacity
and response limits. Managed UDP listeners advertise 1,472 bytes by default and can send
65,507. Set `UdpListenerSource::receive_capacity` to advertise a larger
single-datagram capacity. Managed UDP reports the peer and the socket's bound
address. Replies use the receiving socket and port. On a wildcard bind, the
kernel chooses the source IP, which can differ from the IP the peer contacted.
For SNMPv1 or managers that check the reply source, configure one listener per
local unicast IP. On a multihomed host a wildcard listener cannot guarantee
the matching source IP required by [RFC 1157 §4.1](https://www.rfc-editor.org/rfc/rfc1157#section-4.1).
For a single wildcard socket that needs the destination or ingress interface of
each datagram, keep ownership of I/O and use `CommandProcessor` or
`NotificationProcessor`. If that socket also originates requests, the application
must dispatch incoming messages between its manager and responder roles.

### Originate notifications

Call `agent.notification_sender().build(peer, credentials)` with a prepared
UDP peer or TCP session and `NotificationCredentials`. The sender shares the
agent's engine, notify views and shutdown token. For an independent lifetime,
use `NotificationSender::builder(engine).build(peer, credentials)`. The
application owns the transport and supervises its reader. An SNMPv3
`NotificationSender` requires persisted local engine state even for
Inform-only destinations. The Trap sender and the Inform receiver are
the respective USM authorities.

For multiple destinations, build one sender per destination and schedule
their sends together. Keep labels alongside the senders and associate them
with results or tracing spans in your application. Each `SinkOutcome` contains
the delivery status and exchange metadata. Use `sender.notification_sink()`
for the destination and protocol settings without credentials.

To poll or send Informs from the command UDP port, call
`Agent::builder().udp_manager()`, obtain the bound UDP endpoint, and pass a
handle for the destination to the client or sender. A standalone receiver
can do the same with `NotificationReceiver::builder().udp_manager()`.
[Shared UDP example](examples/shared_udp_roles.rs)

To receive notifications alongside commands on every UDP and TCP source,
call `AgentBuilder::notifications(role)` with a `NotificationRoleConfig`.
An agent with USM needs an explicit notification admission policy. After
`spawn()`, call `RunningAgent::take_notifications()` and retain the consumer.
This works independently of `udp_manager()`.

Managed TCP sessions serve inbound transactions and send replies on the same
connection, including when the service connects through `ListenerSource::Session`.
A full queue pauses admission until capacity returns or the overload deadline
closes that session. Use `tcp_sessions()` to inspect or close connections.
For outbound commands, Traps or Informs, use a separate `TcpTransport` with
`connect` or supply a stream with `TcpTransport::builder().from_stream(stream)`.
[Combined TCP listener example](examples/shared_tcp_roles.rs)

### Acknowledge Informs

Standalone and agent-attached receivers reserve delivery capacity, attempt
the Inform response on the receiving UDP socket or TCP session, then deliver
the event. A full UDP queue drops the Inform before an ordinary response.
TCP waits for capacity up to the admission deadline. `receiver.close()` stops
admission and graceful shutdown drains admitted attempts.

`ReceivedNotification::inform_ack` reports `NotificationAcknowledgement::NotRequired`
for traps and `Completed(InformAckOutcome)` for Informs. `Sent` records a successful
local send. The receiver handles oversized responses before delivery. If the
response grows beyond the limit during encoding, `SentTooBig` records transmission
of the alternate and `SuppressedBySize` records a counted silent drop. `Failed`
carries the local error. An ACK gives no persistence guarantee. Retransmissions
are independent events.

If you used application-controlled acknowledgements in 0.19, switch to
[`NotificationProcessor` with caller-owned I/O](examples/notification_socketless.rs).
Persist the event before calling `inform.response.encode()`, then send any
resulting bytes on the original route. Drop the response to withhold the ACK.
Your application bounds outstanding work, sets deadlines and handles shutdown.
For TCP it also manages connections, frames incoming BER messages and writes
complete replies.

### Serve GETNEXT and GETBULK

Register each subtree with `read_handler(prefix, handler)`. In `get_next`,
find the smallest OID under that prefix strictly after the cursor and below
the optional upper bound. Check both bounds before reading the value.
The agent handles nested registrations and VACM filtering.
[Writable agent example](examples/agent_with_set.rs)

Calls can overlap, and the agent can skip subtrees once it knows the successor.
Keep handlers independent of call count and order. To simulate packet loss,
return `HandlerError::drop_request` from a handler serving the request.
If another handler fails during the same successor search, the agent may
return `genErr`. Suppression discards the entire response, including earlier
GETBULK repetitions.

### Drain command processing

Command cancellation, deadline or shutdown can return before SET undo/free
finishes. Keep the Tokio runtime driven and close admission with
`CommandControl::request_shutdown()` before a bounded drain. `drain_mutations`
waits for SET and unclassified work; `drain_requests` also waits for retrievals.
A drain timeout reports incomplete work without aborting retained cleanup.
`shutdown(timeout)` combines closing admission and full request drain. A drain
returns an error if a classified SET task panics or runtime teardown interrupts
it before completion.

Each `CommandEndpoint` keeps the application alive. Dropping the last handle
across `CommandProcessor`, `CommandControl` and `CommandEndpoint` requests
shutdown. Use `CommandEndpoint::close()` to stop admission on one endpoint
without cancelling admitted requests.

The caller sends each encoded command response and sets its send deadline.

Response histories contain each accepted message's PDU kind, decode anomalies and
`ReceivedMessageInfo`. Each Response retains its `error_status`, including
`Some(ErrorStatus::TooBig)` when a smaller request later succeeds. Discovery
and correction Reports have `None` in this field.
`received_len()` counts the original UDP payload or TCP BER frame before USM
decryption, including ciphertext, padding and accepted UDP suffixes. Batched
operations retain individual records. Shared discovery retains the same
`reception_id()` in every operation using it; histories describe provenance rather
than unique endpoint traffic. Rejected candidates do not create history records.

### Transport observation

`TransportObserver::channel` creates a bounded metadata channel. The runnable
example queries `sysDescr.0` over SNMPv2c and prints send and receive events,
processing dispositions, and counters. Run it against an agent that accepts the
`public` community. [Transport observation example](examples/transport_observation.rs)

```bash
cargo run --locked --example transport_observation -- 127.0.0.1:161
```

Configure the same observer on selected UDP/TCP builders or a `TcpListenerSource`
to aggregate their counters. Agent and notification listeners accept those sources.
`Received` events retain the same reception identity as response histories and
notification metadata. Shared discovery can appear in several operation histories,
while observation records the physical input once. `Sent` records a completed local
socket write. Events contain metadata only.

`received_message_bytes` includes malformed UDP datagrams and complete TCP frames
before security processing. `sent_message_bytes` counts each message once the
socket accepts it in full. Incomplete or oversized TCP frames and unfinished
writes contribute no bytes. Measure partial I/O at the socket if you own it.
Full queues and dropped consumers increase `dropped_events` while protocol work
and counters continue.

Dispositions describe stages of one reception. On a shared UDP listener, an
incoming command can reuse a pending request ID. A `CorrelationRejected(reason)`
event can therefore be followed by `ApplicationQueued` for the same reception.
If dispatch identifies the input as a response, it records `Unmatched`.
If capacity runs out before classification, it records `Overloaded`.
Join these events by `info.reception_id()`. Its `Display` output matches the
`reception_id` field in transport DEBUG logs. Compare these opaque strings
within one process only.
Only candidates rejected by the client validator contribute to
`Timeout::rejections()`. For custom I/O, instrument the adapter directly.
`MessageManager` has no observer registration.

## Command-line tools

The `cli` feature provides the `asnmp-get`, `asnmp-walk`, and `asnmp-set`
commands:

```bash
cargo install --locked --git https://github.com/lukeod/async-snmp --features cli
asnmp-get -v 2c -c public 192.0.2.10 sysDescr.0
asnmp-walk -v 2c -c public 192.0.2.10 1.3.6.1.2.1.1
asnmp-set -v 2c -c private 192.0.2.10 sysLocation.0 s rack-7
```

Run each command with `--help` for its options.

## Feature flags

| Feature | Default | Description |
|---------|:-------:|-------------|
| `agent` | No | SNMP agent support |
| `crypto-rustcrypto` | Yes | RustCrypto authentication and privacy backend |
| `crypto-fips` | No | AWS-LC FIPS backend; excludes MD5, DES, and 3DES |
| `rt-multi-thread` | No | Tokio multithreaded runtime support |
| `cli` | No | `asnmp-get`, `asnmp-walk`, and `asnmp-set` commands |
| `mib` | No | MIB parsing, OID resolution, and value formatting through mib-rs |

SNMPv1, SNMPv2c, and SNMPv3 `noAuthNoPriv` work without a cryptographic
backend. Cargo features are additive. When you enable both backends,
RustCrypto is the default unless you select AWS-LC FIPS in the USM
configuration.

## Documentation

[Docs.rs](https://docs.rs/async-snmp/latest/async_snmp/) hosts API
documentation for published versions. To build and open documentation for the
`main` branch, run:

```bash
cargo doc --all-features --open
```

## Minimum supported Rust version

Rust 1.88 or later is required.

## License

You can use async-snmp under either the
[Apache License 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT).

## Contributing

The [design principles](ARCHITECTURE.md) explain which responsibilities
belong to the library and which belong to applications. See the
[contribution guide](CONTRIBUTING.md) for development and testing.
