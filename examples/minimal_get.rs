//! Read sysUpTime.0 from a target supplied on the command line.
//! Run `cargo run --example minimal_get -- 127.0.0.1:11161` against the README fixture.

use async_snmp::{Auth, Client, ResponseShapePolicy, oid};

#[tokio::main(flavor = "current_thread")]
async fn main() -> async_snmp::Result<()> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:161".into());
    let client = Client::builder(target, Auth::v2c("public"))
        .response_shape_policy(ResponseShapePolicy::Strict)
        .connect()
        .await?;
    let response = client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?;
    println!("{}", response.single().expect("strict singleton GET"));
    Ok(())
}
