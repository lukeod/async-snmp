# async-snmp

[![CI](https://github.com/lukeod/async-snmp/actions/workflows/ci.yml/badge.svg)](https://github.com/lukeod/async-snmp/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/async-snmp.svg)](https://crates.io/crates/async-snmp)
[![Documentation](https://docs.rs/async-snmp/badge.svg)](https://docs.rs/async-snmp)
[![MSRV](https://img.shields.io/badge/MSRV-1.96-blue.svg)](https://blog.rust-lang.org/)
[![License](https://img.shields.io/crates/l/async-snmp.svg)](#license)

A Rust library for SNMPv1, v2c, and v3 (USM) over UDP or TCP, built on Tokio.

Use it to poll devices, walk tables, set values, and send or receive traps and
informs. Enable `agent` to [serve SNMP requests](examples/agent_with_set.rs)
or `mib` to [look up OIDs by name](examples/mib_get.rs).

## Getting started

```sh
cargo add async-snmp
cargo add tokio --features macros,rt
```

Start with a [single GET](examples/minimal_get.rs), a [subtree walk](examples/walk_subtree.rs),
or an [SNMPv3 client](examples/snmpv3_client.rs). See the [API documentation](https://docs.rs/async-snmp/latest/async_snmp/)
for configuration and [Cargo features](https://docs.rs/async-snmp/latest/async_snmp/#cargo-features).

The API can change before 1.0. Check the [changelog](CHANGELOG.md) when upgrading.

## Run the examples

From the repository root, start a local Net-SNMP agent with Docker.

```sh
docker build -t async-snmp-test:latest tests/containers/snmpd/
docker run --rm -p 127.0.0.1:11161:161/udp -p 127.0.0.1:11161:161/tcp async-snmp-test:latest
```

In another terminal, read `sysUpTime.0` using SNMPv2c.

```sh
cargo run --example minimal_get -- 127.0.0.1:11161
```

Browse [all examples](examples/) for more use cases and run instructions.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
