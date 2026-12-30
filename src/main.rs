use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "switchgate",
    version,
    about = "Lightweight local API key router and switchboard for Claude Code and OpenCode"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the SwitchGate local proxy daemon
    Serve,
    /// Check local environment, permissions, and config health
    Doctor,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve => {
            println!("switchgate: daemon not yet wired (scaffold ok)");
        }
        Commands::Doctor => {
            println!("switchgate: doctor ready (scaffold ok)");
        }
    }
}
