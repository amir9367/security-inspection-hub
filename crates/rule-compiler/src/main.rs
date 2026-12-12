use std::path::PathBuf;
use std::process;

use chrono::Utc;
use clap::{Parser, Subcommand};
use rule_compiler::compiler::{
    compile_policies, discover_policy_files, load_environment, load_policy_file,
    write_compile_outputs,
};
use rule_compiler::model::DiagnosticLevel;
use rule_compiler::validator::validate_policy;

#[derive(Parser)]
#[command(
    name = "rule-compiler",
    version,
    about = "GitOps Firewall Rule Compiler & Policy Guardrail Validator for Centralized Security Inspection Hub"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Validate declarative YAML firewall policies against schema and regulated guardrails
    Validate {
        #[arg(long, default_value = "rules")]
        rules_dir: PathBuf,
        #[arg(long, default_value = "rules/environments/prod.yaml")]
        env_file: PathBuf,
        #[arg(long, default_value_t = false)]
        strict_warnings: bool,
    },
    /// Compile declarative YAML rules into Suricata .rules, AWS Network Firewall JSON, and PR summary
    Compile {
        #[arg(long, default_value = "rules")]
        rules_dir: PathBuf,
        #[arg(long, default_value = "rules/environments/prod.yaml")]
        env_file: PathBuf,
        #[arg(long, default_value = "dist/rules")]
        out_dir: PathBuf,
        #[arg(long, default_value_t = false)]
        strict_warnings: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let today = Utc::now().date_naive();

    match cli.command {
        Commands::Validate {
            rules_dir,
            env_file,
            strict_warnings,
        } => {
            let env = match load_environment(&env_file) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    process::exit(1);
                }
            };
            let files = match discover_policy_files(&rules_dir) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    process::exit(1);
                }
            };

            let mut error_count = 0usize;
            let mut warn_count = 0usize;
            for file in &files {
                let policy = match load_policy_file(file) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        process::exit(1);
                    }
                };
                for diag in validate_policy(&policy, &env, today) {
                    match diag.level {
                        DiagnosticLevel::Error => {
                            error_count += 1;
                            eprintln!(
                                "[ERROR] [{}] ({} / {}): {}",
                                diag.code,
                                diag.policy_set,
                                diag.rule_id.as_deref().unwrap_or("policy"),
                                diag.message
                            );
                        }
                        DiagnosticLevel::Warning => {
                            warn_count += 1;
                            eprintln!(
                                "[WARN]  [{}] ({} / {}): {}",
                                diag.code,
                                diag.policy_set,
                                diag.rule_id.as_deref().unwrap_or("policy"),
                                diag.message
                            );
                        }
                    }
                }
            }

            if error_count > 0 || (strict_warnings && warn_count > 0) {
                eprintln!(
                    "Validation FAILED for {} policy file(s): {} error(s), {} warning(s).",
                    files.len(),
                    error_count,
                    warn_count
                );
                process::exit(1);
            }
            println!(
                "Validation PASSED for {} policy file(s) in env '{}' ({} warnings).",
                files.len(),
                env.environment,
                warn_count
            );
        }
        Commands::Compile {
            rules_dir,
            env_file,
            out_dir,
            strict_warnings,
        } => {
            let env = match load_environment(&env_file) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    process::exit(1);
                }
            };
            let files = match discover_policy_files(&rules_dir) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    process::exit(1);
                }
            };
            let mut policies = Vec::with_capacity(files.len());
            for f in &files {
                match load_policy_file(f) {
                    Ok(p) => policies.push(p),
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        process::exit(1);
                    }
                }
            }

            match compile_policies(&policies, &env, today, strict_warnings) {
                Ok(result) => {
                    if let Err(e) = write_compile_outputs(&result, &out_dir) {
                        eprintln!("ERROR writing outputs: {e}");
                        process::exit(1);
                    }
                    let total_rules: usize =
                        result.policies.iter().map(|p| p.emitted_rule_count).sum();
                    println!(
                        "Compiled {} policy set(s) ({} Suricata rules) for env '{}' into '{}'.",
                        result.policies.len(),
                        total_rules,
                        result.environment,
                        out_dir.display()
                    );
                }
                Err(e) => {
                    eprintln!("Compilation FAILED: {e}");
                    for p in &policies {
                        for d in validate_policy(p, &env, today) {
                            eprintln!(
                                "[{:?}] [{}] ({} / {}): {}",
                                d.level,
                                d.code,
                                d.policy_set,
                                d.rule_id.as_deref().unwrap_or("policy"),
                                d.message
                            );
                        }
                    }
                    process::exit(1);
                }
            }
        }
    }
}
