//! Server configuration for different QUIC implementations

use clap::ValueEnum;
use colored::Colorize;

/// Known QUIC interop servers supporting multipath
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Server {
    Quiche,
    Aioquic,
    Xquic,
    Picoquic,
    Rask,
}

impl Server {
    /// Check if this server is currently disabled/unavailable
    pub fn is_disabled(self) -> bool {
        match self {
            Server::Quiche => true,
            Server::Aioquic => true,
            Server::Xquic => true,
            Server::Picoquic => false,
            Server::Rask => false,
        }
    }

    /// Get the full configuration for this server
    pub fn config(self) -> ServerConfig {
        match self {
            Server::Quiche => ServerConfig {
                server: self,
                host: "interop.multipath-quic.org".to_string(),
                port: 8530,
                alpn_protocols: vec!["h3".to_string(), "hq-interop".to_string()],
                description: "Rust - quiche implementation (draft-12)".to_string(),
                contact: "Quentin De Coninck <quentin.deconinck@umons.ac.be>".to_string(),
                transport_parameter: Some("0x0f739bbc1b666d0c (draft-12)".to_string()),
                supported_features: "HVDCISRA".to_string(),
            },
            Server::Aioquic => ServerConfig {
                server: self,
                host: "129.192.71.103".to_string(),
                port: 4433,
                alpn_protocols: vec!["hq-interop".to_string()],
                description: "Python - Ericsson extension to aioquic".to_string(),
                contact: "".to_string(),
                transport_parameter: Some("0x0f739bbc1b666d0c".to_string()),
                supported_features: "HVDCISUAR".to_string(),
            },
            Server::Xquic => ServerConfig {
                server: self,
                host: "59.82.120.200".to_string(),
                port: 18001,
                alpn_protocols: vec!["h3".to_string(), "hq-interop".to_string()],
                description: "C - Alibaba XQUIC (draft-09/10)".to_string(),
                contact: "".to_string(),
                transport_parameter: Some("0x0f739bbc1b666d09 (draft-09/10)".to_string()),
                supported_features: "HDVACS".to_string(),
            },
            Server::Picoquic => ServerConfig {
                server: self,
                host: "test.privateoctopus.com".to_string(),
                port: 4433,
                alpn_protocols: vec!["hq-interop".to_string()],
                description: "C - picoquic by private-octopus".to_string(),
                contact: "".to_string(),
                transport_parameter: None,
                supported_features: "".to_string(),
            },
            Server::Rask => ServerConfig {
                server: self,
                host: "tnm002.verkstad.net".to_string(),
                port: 30000,
                alpn_protocols: vec!["hq-interop".to_string()],
                description: "Rust - Ericsson Rask (draft-11)".to_string(),
                contact: "Michael Eriksson <michael.eriksson@ericsson.com>, Marcus Ihlar <marcus.ihlar@ericsson.com>".to_string(),
                transport_parameter: Some("0x0f739bbc1b666d11 (draft-11)".to_string()),
                supported_features: "".to_string(),
            },
        }
    }

    /// List all available servers
    pub fn all() -> Vec<Self> {
        vec![
            Server::Quiche,
            Server::Aioquic,
            Server::Xquic,
            Server::Picoquic,
            Server::Rask,
        ]
    }
}

/// Server configuration with all details
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub server: Server,
    pub host: String,
    pub port: u16,
    pub alpn_protocols: Vec<String>,
    pub description: String,
    pub contact: String,
    pub transport_parameter: Option<String>,
    pub supported_features: String,
}

impl ServerConfig {
    /// Get endpoint as "host:port"
    pub fn endpoint(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Override host and/or port
    pub fn with_endpoint(mut self, host: Option<String>, port: Option<u16>) -> Self {
        if let Some(h) = host {
            self.host = h;
        }
        if let Some(p) = port {
            self.port = p;
        }
        self
    }

    /// Get server name
    pub fn name(&self) -> &str {
        match self.server {
            Server::Quiche => "quiche",
            Server::Aioquic => "aioquic",
            Server::Xquic => "xquic",
            Server::Picoquic => "picoquic",
            Server::Rask => "rask",
        }
    }

    /// Get the appropriate GET request path for downloading bytes
    /// Different servers use different patterns
    pub fn get_request_path(&self, bytes: usize) -> String {
        match self.server {
            // Quiche uses file names: CODEOWNERS, 20MB, 100MB, 400MB, 800MB
            Server::Quiche => {
                match bytes {
                    156 => "/CODEOWNERS".to_string(),
                    20_971_520 => "/20MB".to_string(),
                    104_857_600 => "/100MB".to_string(),
                    419_430_400 => "/400MB".to_string(),
                    838_860_800 => "/800MB".to_string(),
                    // Default to CODEOWNERS for small requests
                    _ if bytes < 1_000_000 => "/CODEOWNERS".to_string(),
                    _ if bytes < 50_000_000 => "/20MB".to_string(),
                    _ if bytes < 200_000_000 => "/100MB".to_string(),
                    _ if bytes < 600_000_000 => "/400MB".to_string(),
                    _ => "/800MB".to_string(),
                }
            }
            // Aioquic, Xquic: GET /{n} returns n bytes
            Server::Aioquic | Server::Xquic => format!("/{}", bytes),
            // Picoquic: Standard HTTP/0.9 - try root or byte count
            Server::Picoquic => format!("/{}", bytes),
            // Rask: GET /{n} or GET /hex/{n} returns n bytes
            Server::Rask => format!("/{}", bytes),
        }
    }

    /// Get a simple test request path (for handshake, validation, etc.)
    pub fn simple_request_path(&self) -> String {
        match self.server {
            Server::Quiche => "/CODEOWNERS".to_string(),
            Server::Aioquic => "/156".to_string(),
            Server::Xquic => "/156".to_string(),
            Server::Picoquic => "/".to_string(),
            Server::Rask => "/".to_string(),
        }
    }

    /// Print detailed information
    pub fn print_info(&self) {
        let status = if self.server.is_disabled() {
            format!("  {} {} [DISABLED]", "●".red(), self.name().bold())
        } else {
            format!("  {} {}", "●".bright_green(), self.name().bold())
        };

        println!("{}", status);
        println!("    {}: {}", "Endpoint".cyan(), self.endpoint());
        println!("    {}: {}", "Description".cyan(), self.description);

        if !self.contact.is_empty() {
            println!("    {}: {}", "Contact".cyan(), self.contact);
        }

        println!("    {}: {}", "ALPN".cyan(), self.alpn_protocols.join(", "));

        if let Some(ref tp) = self.transport_parameter {
            println!("    {}: {}", "Transport Parameter".cyan(), tp);
        }

        if !self.supported_features.is_empty() {
            println!(
                "    {}: {}",
                "Supported Features".cyan(),
                self.supported_features
            );
        }

        println!();
    }
}

/// List all available servers
pub fn list_servers() {
    println!(
        "{}",
        "Available QUIC Multipath Interop Servers:".bold().green()
    );
    println!();

    for server in Server::all() {
        server.config().print_info();
    }
}
