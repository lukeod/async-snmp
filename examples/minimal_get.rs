//! Read sysUpTime.0 from a target supplied on the command line.
use async_snmp::{Auth, Client, oid};

#[tokio::main(flavor = "current_thread")]
async fn main() -> async_snmp::Result<()> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:161".into());
    let client = Client::builder(target, Auth::v2c("public"))
        .connect()
        .await?;
    for binding in client.get(&oid!(1, 3, 6, 1, 2, 1, 1, 3, 0)).await?.varbinds {
        println!("{binding}");
    }
    Ok(())
}
