use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use serde_json::json;
use threat_intel::engine::{
    load_feed_registry, load_manifest, load_safelist, run_threat_intel_sync, write_sync_outputs,
    HybridFeedFetcher,
};

#[derive(Parser)]
#[command(
    name = "threat-intel",
    version,
    about = "Automated Threat-Intelligence Blocklist Aggregator, Safelist Guard, & Circuit Breaker"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Fetch configured threat feeds, apply anti-lockout safelist & circuit breaker, and emit firewall bundles
    Sync {
        #[arg(long, default_value = "rules/threat-intel/feeds.yaml")]
        feeds: PathBuf,
        #[arg(long, default_value = "rules/threat-intel/safelist.yaml")]
        safelist: PathBuf,
        #[arg(long, default_value = "dist/threat-intel")]
        out_dir: PathBuf,
        #[arg(long)]
        previous_manifest: Option<PathBuf>,
        #[arg(long, default_value = "prod")]
        environment: String,
        #[arg(long, default_value_t = false)]
        force_bypass_breaker: bool,
        #[arg(long, default_value_t = false)]
        json_output: bool,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Sync {
            feeds,
            safelist,
            out_dir,
            previous_manifest,
            environment,
            force_bypass_breaker,
            json_output,
        } => {
            let registry = match load_feed_registry(&feeds) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("ERROR loading feed registry: {e}");
                    process::exit(1);
                }
            };
            let safelist_cfg = match load_safelist(&safelist) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("ERROR loading safelist: {e}");
                    process::exit(1);
                }
            };
            let prev = match previous_manifest {
                Some(ref p) if p.exists() => match load_manifest(p) {
                    Ok(m) => Some(m),
                    Err(e) => {
                        eprintln!("ERROR loading previous manifest: {e}");
                        process::exit(1);
                    }
                },
                _ => None,
            };

            let fetcher = HybridFeedFetcher;
            match run_threat_intel_sync(
                &registry,
                &safelist_cfg,
                &fetcher,
                &environment,
                prev.as_ref(),
                force_bypass_breaker,
            ) {
                Ok(output) => {
                    if let Err(e) = write_sync_outputs(&output, &out_dir) {
                        eprintln!("ERROR writing threat-intel artifacts: {e}");
                        process::exit(1);
                    }
                    if json_output {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "status": "SUCCESS",
                                "environment": output.manifest.environment,
                                "bundle_sha256": output.manifest.bundle_sha256,
                                "collapsed_cidrs": output.manifest.collapsed_cidr_count,
                                "blocked_domains": output.manifest.domain_count,
                                "emitted_rules": output.manifest.emitted_suricata_rules,
                                "safelist_suppressions": output.manifest.suppressed_by_safelist.len()
                            }))
                            .unwrap()
                        );
                    } else {
                        println!(
                            "Threat-Intel sync PASSED (env='{}'): {} collapsed CIDRs, {} domains -> {} Suricata rules (safelist blocked {} poisoned/protected IOCs, sha256={}).",
                            output.manifest.environment,
                            output.manifest.collapsed_cidr_count,
                            output.manifest.domain_count,
                            output.manifest.emitted_suricata_rules,
                            output.manifest.suppressed_by_safelist.len(),
                            &output.manifest.bundle_sha256[..16]
                        );
                    }
                }
                Err(e) => {
                    eprintln!("Threat-Intel sync HALTED: {e}");
                    process::exit(2);
                }
            }
        }
    }
}
