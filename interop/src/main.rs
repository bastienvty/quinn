//! Multipath QUIC Interoperability Testing Client
//!
//! Tests Quinn's multipath QUIC implementation against other QUIC libraries.

mod reporter;
mod servers;
mod tests;

use std::net::SocketAddr;

use anyhow::Result;
use clap::Parser;
use servers::Server;
use tests::{FeatureTest, TestSuite};

/// Multipath QUIC Interoperability Testing Client
#[derive(Parser, Debug)]
#[clap(name = "interop-client", version)]
struct Opt {
    /// Server to test against (e.g., 'quiche', 'aioquic')
    #[clap(short, long, required_unless_present = "list_servers")]
    server: Option<Server>,

    /// Specific features to test (comma-separated: H,V,D,C,I,S,U,A,R,M,P,B,L)
    /// If not specified, runs all tests
    #[clap(short, long)]
    features: Option<String>,

    /// Custom server address (overrides predefined server)
    #[clap(long)]
    addr: Option<String>,

    /// Custom server port (overrides predefined server)
    #[clap(long)]
    port: Option<u16>,

    /// Address to bind on
    #[clap(long = "bind", default_value = "[::]:0")]
    bind: SocketAddr,

    /// Maximum number of paths to use
    #[clap(short = 'm', long = "max-paths", default_value = "2")]
    max_paths: u32,

    /// Accept invalid certificates (for testing only)
    #[clap(long = "insecure")]
    insecure: bool,

    /// Perform NSS-compatible TLS key logging
    #[clap(long = "keylog")]
    keylog: bool,

    /// Verbose output level (0=warn, 1=info, 2=debug, 3=trace)
    /// Can be specified multiple times: -v, -vv, -vvv
    #[clap(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// List available servers
    #[clap(long = "list-servers")]
    list_servers: bool,

    /// Output results as JSON
    #[clap(long = "json")]
    json_output: bool,
}

fn main() {
    let opt = Opt::parse();

    // Setup logging based on verbosity level
    let log_level = match opt.verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        3 => "trace",
        _ => "trace",
    };
    tracing::subscriber::set_global_default(
        tracing_subscriber::FmtSubscriber::builder()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(log_level)),
            )
            .finish(),
    )
    .unwrap();

    if opt.list_servers {
        servers::list_servers();
        return;
    }

    let code = match run(opt) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ERROR: {e}");
            1
        }
    };
    ::std::process::exit(code);
}

#[tokio::main]
async fn run(options: Opt) -> Result<()> {
    // Get server and create config
    let server = options.server.expect("server is required");

    // Check if server is disabled
    if server.is_disabled() {
        anyhow::bail!(
            "Server '{}' is currently disabled/unavailable.",
            server.config().name()
        );
    }

    let mut config = server.config();

    // Override endpoint if specified
    if options.addr.is_some() || options.port.is_some() {
        config = config.with_endpoint(options.addr, options.port);
    }

    // Parse features to test
    let features = if let Some(feature_str) = options.features {
        FeatureTest::parse_list(&feature_str)?
    } else {
        FeatureTest::all()
    };

    // Create and run test suite
    let mut suite = TestSuite::new(
        config,
        options.bind,
        options.insecure,
        options.keylog,
        options.max_paths,
    );

    let results = suite.run_tests(features).await?;

    // Report results
    if options.json_output {
        reporter::report_json(&results)?;
    } else {
        reporter::report_console(&results);
    }

    // Return error code if any tests failed
    if results.iter().any(|r| !r.passed) {
        anyhow::bail!("Some tests failed");
    }

    Ok(())
}
