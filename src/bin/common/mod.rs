//! Argument handling and output shared by the three command-line tools.

use async_snmp::cli::args::{CommonArgs, OutputArgs, V3Args};
use async_snmp::cli::output::{
    OperationType, OutputContext, RequestInfo, build_security_info, write_error,
    write_verbose_request, write_verbose_response,
};
use async_snmp::{Auth, Client, Error, Oid, TargetClientBuilder, VarBind, Version};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct CommandArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[command(flatten)]
    v3: V3Args,
    #[command(flatten)]
    output: OutputArgs,
    #[cfg(feature = "mib")]
    #[command(flatten)]
    mib: async_snmp::cli::mib_cli::MibArgs,
}

impl CommandArgs {
    pub async fn prepare(&self) -> Result<(Auth, Command<'_>), String> {
        self.output.init_tracing();
        let auth = self.v3.auth(&self.common)?;
        let command = Command {
            args: self,
            version: auth.version(),
            #[cfg(feature = "mib")]
            mib: self.mib.load().await?,
        };
        Ok((auth, command))
    }
}

pub struct Command<'a> {
    args: &'a CommandArgs,
    version: Version,
    #[cfg(feature = "mib")]
    mib: Option<async_snmp::mib_support::Mib>,
}

impl Command<'_> {
    pub fn resolve_oid(&self, value: &str) -> Result<Oid, String> {
        #[cfg(feature = "mib")]
        return async_snmp::cli::mib_cli::resolve_oid_arg(self.mib.as_ref(), value);
        #[cfg(not(feature = "mib"))]
        async_snmp::cli::hints::parse_oid(value)
    }

    pub fn write_request<'a>(
        &self,
        auth: &Auth,
        operation: OperationType,
        oids: impl Iterator<Item = &'a Oid>,
    ) {
        let output = &self.args.output;
        if output.verbose {
            write_verbose_request(
                &RequestInfo {
                    target: &self.args.common.target,
                    version: self.version,
                    security: build_security_info(auth),
                    operation,
                    oids: oids.cloned().collect(),
                },
                !output.no_hints,
            );
        }
    }

    pub fn client_builder(&self, auth: Auth) -> async_snmp::Result<TargetClientBuilder> {
        let common = &self.args.common;
        let timeout = common
            .timeout_duration()
            .map_err(|error| Error::Config(error.into()))?;
        let retry = common
            .retry_config()
            .map_err(|error| Error::Config(error.to_string().into()))?;
        Ok(Client::builder(common.target.as_str(), auth)
            .command_context(self.args.v3.command_context()?)
            .remote_engine_id_policy(self.args.v3.remote_engine_id_policy())
            .request_timeout(timeout)
            .retry(retry))
    }

    pub fn finish(&self, result: async_snmp::Result<Vec<VarBind>>, elapsed: Duration) -> ExitCode {
        let varbinds = match result {
            Ok(varbinds) => varbinds,
            Err(error) => {
                write_error(&error);
                return ExitCode::FAILURE;
            }
        };
        let output = &self.args.output;
        if output.verbose {
            write_verbose_response(&varbinds, elapsed, !output.no_hints, output.hex);
        }
        let context = OutputContext::from_args(output);
        #[cfg(feature = "mib")]
        let context = OutputContext {
            formatter: self
                .mib
                .as_ref()
                .map(|mib| mib as &dyn async_snmp::cli::output::VarBindFormatter),
            ..context
        };
        if let Err(error) = context.write_results(
            &self.args.common.target,
            self.version,
            &varbinds,
            output.elapsed(elapsed),
            None,
        ) {
            eprintln!("Error writing output: {error}");
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }
}

pub fn argument_error(error: String) -> ExitCode {
    eprintln!("Error: {error}");
    ExitCode::FAILURE
}
