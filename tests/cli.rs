#![cfg(all(feature = "agent", feature = "cli"))]

mod common;

use async_snmp::Value;
use common::{TestAgent, sys_descr, sys_object_id};
use std::process::Command;

#[tokio::test]
async fn verbose_get_respects_no_hints_on_both_output_streams() {
    let agent = TestAgent::new().await;
    agent.set(sys_object_id(), Value::ObjectIdentifier(sys_descr()));

    for no_hints in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_asnmp-get"));
        command.arg("--verbose");
        if no_hints {
            command.arg("--no-hints");
        }
        command
            .arg(agent.addr().to_string())
            .arg(sys_object_id().to_string());
        let output = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();

        let name_hint = if no_hints { "" } else { " (sysObjectID.0)" };
        let value_hint = if no_hints { "" } else { " (sysDescr.0)" };
        let name = format!("{}{name_hint}", sys_object_id());
        assert_eq!(stdout, format!("{name} = OID: \"{}\"\n", sys_descr()));
        let (request, response) = stderr.split_once("--- Response ---").unwrap();
        assert!(request.contains(&format!("  {name}\n")), "{request}");
        assert!(response.contains(&format!("  {name}\n")), "{response}");
        assert!(
            response.contains(&format!("Value:   {}{value_hint}\n", sys_descr())),
            "{response}"
        );
    }
}
