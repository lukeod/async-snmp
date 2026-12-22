# Design principles

**async-snmp owns the rules of an SNMP operation. The application decides
when to perform it and what to do with the result.**

Design first for a manager polling one device or many devices concurrently.
Keep that path simple and portable. A poller should pay for the capabilities
it uses. Apply the same principles to agents and notification processing.

## Where responsibilities belong

| Area | Library | Application |
| --- | --- | --- |
| Polling | Match and validate replies, manage retries and deadlines within an exchange, detect stalled walks | Choose targets, polling intervals, concurrency across devices and recovery after failure |
| Transport | Provide ordinary network I/O, frame messages and manage the lifetime of library-owned resources | Choose network topology, routing policy, runtime and service supervision |
| Security | Implement protocol security, validate messages and enforce configured access rules | Provision identities and credentials, decide whom to trust and define access rules |
| Agent | Interpret requests, enforce access and represent outcomes on the wire | Supply managed data and implement the storage and transaction semantics behind writes |
| Notifications | Process messages, validate their contents and implement protocol acknowledgements | Choose recipients, schedule delivery, persist events and decide what constitutes a duplicate |

When a decision depends on information only the application has, expose
the facts and control it needs. If exercising that control requires a
second implementation of SNMP state or validation, the library interface
is incomplete. An application should be able to take ownership of I/O
while retaining the same protocol semantics.

## What a guarantee means

Distinguish protocol requirements, promises we choose to make and details
of the current implementation. For each promise, describe the conditions
under which it holds, who owns the work and what a caller can conclude
after failure, cancellation or shutdown.

A successful local write establishes that the transport accepted the
message. A validated reply establishes what the peer reported. A timeout
can leave the outcome of a remote operation unknown. Preserve those
distinctions in results and diagnostics so callers can make safe decisions
about retrying a write or reconciling state.

Stopping a wait and stopping the underlying work are separate decisions.
Work that outlives its caller needs an owner, a bound on retained resources
and a way to finish. When operations share resources, consider whether a
slow peer, a full queue or an abandoned request can delay unrelated work.

## Interoperability and trust

Use the specifications and their errata to establish protocol requirements.
Use deployed devices and independent implementations to understand where
interoperability needs additional care.

Emit standards-conforming messages. Accommodate a receive-side deviation
when its interpretation is clear, its cost is bounded and the caller can
observe it. Reject ambiguous input that could change the meaning of an
operation. Keep exceptions narrow and make security trade-offs explicit.
Preserve the distinction between where a message arrived, what it claims
and what the library verified.

## Deciding what to support

Apply the same questions to proposed features and existing behavior.

1. **Who needs this?** Identify a protocol obligation, a project goal or a
   concrete deployment. Describe what fails for that caller.
2. **Who can implement it correctly?** Check whether an application can
   express its policy through the existing public interfaces while leaving
   protocol work in the library.
3. **What would we be promising?** Include failure behavior, resource
   ownership, platform dependencies and costs paid by callers who never
   use the feature.
4. **How will we verify it?** Test the observable contract and the limits
   of that contract. Leave internal choices free to evolve.

An interoperability experiment can show that a feature works. A regression
test can show how the library behaves today. Look for a reason callers
need to rely on that behavior before making it a public guarantee.

Defer costly features with speculative demand. Prefer a smaller contract
when it removes ongoing complexity and callers have a practical alternative.
Explain how callers can adapt and which capabilities they lose.

The [decision register](DECISIONS.md) records how these principles apply to
recurring review questions, including deliberate RFC deviations, their limits
and the evidence that would justify revisiting them.
