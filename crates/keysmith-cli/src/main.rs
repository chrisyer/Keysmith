use std::io::Read as _;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use keysmith_cli::inject::{
    extract_ks_references, render_template, resolve_all_references_with_client,
    resolve_reference_string_with_client, run_with_secret_env_with_client, write_restricted_file,
};
use keysmith_cli::nmh::{install_nmh_manifests, run_nmh, BrowserTarget, DEFAULT_EXTENSION_ID};
use keysmith_cli::ssh_agent::run_ssh_agent_with_client;
use keysmith_cli::standalone::{CliClient, StandaloneClient, StandaloneOptions};

#[derive(Parser)]
#[command(
    name = "ks",
    version,
    about = "Keysmith CLI, OpenSSH agent, and Chrome Native Messaging host"
)]
struct Cli {
    /// Emit raw JSON output instead of formatted text
    #[arg(long, global = true)]
    json: bool,

    /// Run directly against Keysmith database / vault without the desktop daemon
    #[arg(long, global = true)]
    standalone: bool,

    /// Custom Keysmith application data directory (or KS_DATA_DIR env var)
    #[arg(long = "data-dir", global = true)]
    data_dir: Option<PathBuf>,

    /// Standalone CLI session token (or KS_SESSION env var)
    #[arg(long, global = true)]
    session: Option<String>,

    /// Path to a `.keysmith` local vault file for standalone unlock
    #[arg(long, global = true)]
    vault: Option<PathBuf>,

    /// Optional keyfile path for opening a `.keysmith` local vault
    #[arg(long = "key-file", global = true)]
    key_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Sign in to a Bitwarden / Vaultwarden server in headless standalone mode
    Login {
        /// Server base URL
        #[arg(long, default_value = "https://vault.bitwarden.com")]
        server: String,
        /// Account email address
        #[arg(long)]
        email: String,
        /// Read master password from stdin instead of interactive prompt
        #[arg(long = "password-stdin")]
        password_stdin: bool,
        /// Two-factor authentication code
        #[arg(long = "two-factor-code")]
        two_factor_code: Option<String>,
        /// Two-factor provider numeric ID (0=Authenticator, 1=Email, 3=YubiKey)
        #[arg(long = "two-factor-provider")]
        two_factor_provider: Option<u8>,
        /// Remember two-factor device token
        #[arg(long = "two-factor-remember")]
        two_factor_remember: bool,
        /// Allow plain HTTP server URLs for self-hosted testing
        #[arg(long = "allow-insecure-http")]
        allow_insecure_http: bool,
        /// Print only the raw KS_SESSION token
        #[arg(long)]
        raw: bool,
    },
    /// Unlock the active account or `--vault` local vault in headless standalone mode
    Unlock {
        /// Read master password from stdin instead of interactive prompt
        #[arg(long = "password-stdin")]
        password_stdin: bool,
        /// Cloud account ID or local vault ID to switch to before unlocking
        #[arg(long)]
        account: Option<String>,
        /// Print only the raw KS_SESSION token
        #[arg(long)]
        raw: bool,
    },
    /// Lock the standalone CLI session by deleting the encrypted session file
    Lock,
    /// Clear the CLI session and sign out the active cloud account in standalone mode
    Logout {
        /// Also purge cached local items for the logged-out cloud account
        #[arg(long = "clear-cache")]
        clear_cache: bool,
    },
    /// Sync the active cloud or local vault in standalone mode
    Sync,
    /// List locally saved cloud accounts and local vault profiles
    Accounts,
    /// Check Keysmith daemon / standalone vault lock status
    Status,
    /// List vault items (optionally filtered by search query)
    List {
        #[arg(long)]
        query: Option<String>,
    },
    /// Get an item or specific field by ID or exact/partial title
    Get {
        id_or_title: String,
        #[arg(long)]
        field: Option<String>,
        /// Reveal sensitive fields instead of redacting them
        #[arg(long)]
        reveal: bool,
    },
    /// Compute current TOTP code for an item
    Totp { id_or_title: String },
    /// Generate a random password or passphrase
    Generate {
        #[arg(long)]
        length: Option<u32>,
        #[arg(long)]
        passphrase: bool,
    },
    /// Read a secret directly by `ks://<vault>/<item>/<field>` reference
    Read {
        reference: String,
        /// Do not print a trailing newline
        #[arg(short = 'n', long)]
        no_newline: bool,
    },
    /// Inject `ks://...` secrets into a template file or stdin
    Inject {
        /// Input template file (defaults to stdin)
        #[arg(short = 'i', long = "in-file")]
        in_file: Option<PathBuf>,
        /// Output file path written with 0600 permissions (defaults to stdout)
        #[arg(short = 'o', long = "out-file")]
        out_file: Option<PathBuf>,
    },
    /// Run a subprocess with `ks://...` environment variables resolved in memory
    Run {
        /// Optional .env file containing `KEY=ks://...` definitions
        #[arg(long = "env-file")]
        env_file: Option<PathBuf>,
        /// Disable automatic secret masking in stdout/stderr
        #[arg(long = "no-masking")]
        no_masking: bool,
        /// Command and arguments to execute (after `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Run OpenSSH-compatible SSH agent over Unix domain socket
    SshAgent {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Run Chrome Native Messaging Host stdio bridge
    Nmh,
    /// Install Chrome/Edge/Arc/Brave/Firefox Native Messaging Host manifest
    InstallNmh {
        #[arg(long)]
        chrome: bool,
        #[arg(long)]
        edge: bool,
        #[arg(long)]
        arc: bool,
        #[arg(long)]
        brave: bool,
        #[arg(long)]
        firefox: bool,
        extension_id: Option<String>,
    },
}

fn print_json(val: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn read_password_input(password_stdin: bool, prompt: &str) -> Result<Zeroizing<String>> {
    if password_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("Failed to read master password from stdin")?;
        Ok(Zeroizing::new(
            buf.trim_end_matches(['\r', '\n']).to_string(),
        ))
    } else {
        let pw = rpassword::prompt_password(prompt).context("Failed to prompt master password")?;
        Ok(Zeroizing::new(pw))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // When Chrome/Edge/Arc/Firefox launches `ks` via the Native Messaging Host manifest,
    // Chromium passes `chrome-extension://<id>/` (sometimes after `--parent-window=...`)
    // and Firefox passes `<manifest.json> <extension-id>`.
    if keysmith_cli::nmh::is_nmh_invocation_args(std::env::args().skip(1)) {
        return run_nmh().await;
    }

    let cli = Cli::parse();
    let opts = StandaloneOptions {
        standalone: cli.standalone,
        data_dir: cli.data_dir,
        session_token: cli.session.map(Zeroizing::new),
        vault_path: cli.vault,
        key_file: cli.key_file,
        socket_path: None,
    };

    match cli.command {
        Commands::Login {
            server,
            email,
            password_stdin,
            two_factor_code,
            two_factor_provider,
            two_factor_remember,
            allow_insecure_http,
            raw,
        } => {
            let password = read_password_input(password_stdin, "Master Password: ")?;
            let standalone = StandaloneClient::from_options(&opts)?;
            let (state, token) = standalone
                .login(
                    &server,
                    &email,
                    &password,
                    two_factor_code.as_deref(),
                    two_factor_provider,
                    two_factor_remember,
                    allow_insecure_http,
                )
                .await?;
            if raw {
                println!("{}", &*token);
            } else if cli.json {
                print_json(&json!({
                    "session": state,
                    "sessionToken": &*token,
                }))?;
            } else {
                println!(
                    "Signed in and unlocked ({}).\nTo unlock CLI commands in this shell, run:\n  export KS_SESSION=\"{}\"",
                    state.email,
                    &*token
                );
            }
        }
        Commands::Unlock {
            password_stdin,
            account,
            raw,
        } => {
            let password = read_password_input(password_stdin, "Master Password: ")?;
            let standalone = StandaloneClient::from_options(&opts)?;
            let (state, token) = standalone.unlock(&password, account.as_deref()).await?;
            if raw {
                println!("{}", &*token);
            } else if cli.json {
                print_json(&json!({
                    "session": state,
                    "sessionToken": &*token,
                }))?;
            } else {
                let label = state
                    .local
                    .as_ref()
                    .map(|l| l.display_name.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(state.email.as_str());
                println!(
                    "Vault unlocked ({label}).\nTo use standalone commands in this shell, run:\n  export KS_SESSION=\"{}\"",
                    &*token
                );
            }
        }
        Commands::Lock => {
            let standalone = StandaloneClient::from_options(&opts)?;
            standalone.lock()?;
            if cli.json {
                print_json(&json!({ "locked": true }))?;
            } else {
                println!("Standalone CLI session locked.");
            }
        }
        Commands::Logout { clear_cache } => {
            let standalone = StandaloneClient::from_options(&opts)?;
            standalone.logout(clear_cache).await?;
            if cli.json {
                print_json(&json!({ "loggedOut": true }))?;
            } else {
                println!("Signed out and cleared standalone CLI session.");
            }
        }
        Commands::Sync => {
            let standalone = StandaloneClient::from_options(&opts)?;
            let res = standalone.sync().await?;
            if cli.json {
                print_json(&res)?;
            } else {
                println!("Sync completed.");
            }
        }
        Commands::Accounts => {
            let standalone = StandaloneClient::from_options(&opts)?;
            let res = standalone.accounts()?;
            if cli.json {
                print_json(&res)?;
            } else {
                if let Some(arr) = res.get("cloudAccounts").and_then(|v| v.as_array()) {
                    for acc in arr {
                        let id = acc.get("id").and_then(|v| v.as_str()).unwrap_or("-");
                        let email = acc.get("email").and_then(|v| v.as_str()).unwrap_or("-");
                        let server = acc.get("serverUrl").and_then(|v| v.as_str()).unwrap_or("-");
                        let active = acc
                            .get("isActive")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        println!(
                            "cloud\t{id}\t{email}\t{server}{}",
                            if active { "\t[active]" } else { "" }
                        );
                    }
                }
                if let Some(arr) = res.get("localVaults").and_then(|v| v.as_array()) {
                    for lv in arr {
                        let id = lv.get("vaultId").and_then(|v| v.as_str()).unwrap_or("-");
                        let name = lv.get("vaultName").and_then(|v| v.as_str()).unwrap_or("-");
                        let path = lv.get("lastKnownPath").and_then(|v| v.as_str()).unwrap_or("-");
                        println!("local\t{id}\t{name}\t{path}");
                    }
                }
            }
        }
        Commands::Status => {
            let client = CliClient::resolve(&opts).await?;
            let res = client.status().await?;
            if cli.json {
                print_json(&res)?;
            } else {
                let status = res
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown");
                let email = res.get("email").and_then(|v| v.as_str()).unwrap_or("");
                let mode_tag = if res.get("standalone").and_then(|v| v.as_bool()) == Some(true) {
                    " [standalone]"
                } else {
                    ""
                };
                if email.is_empty() {
                    println!("Status: {status}{mode_tag}");
                } else {
                    println!("Status: {status} ({email}){mode_tag}");
                }
            }
        }
        Commands::List { query } => {
            let client = CliClient::resolve(&opts).await?;
            let res = client.list(query.as_deref()).await?;
            if cli.json {
                print_json(&res)?;
            } else if let Some(items) = res.as_array() {
                for item in items {
                    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("-");
                    let title = item.get("title").and_then(|v| v.as_str()).unwrap_or("-");
                    let category = item.get("category").and_then(|v| v.as_str()).unwrap_or("-");
                    let username = item.get("username").and_then(|v| v.as_str()).unwrap_or("");
                    if username.is_empty() {
                        println!("{id}\t{title}\t[{category}]");
                    } else {
                        println!("{id}\t{title}\t({username})\t[{category}]");
                    }
                }
            } else {
                print_json(&res)?;
            }
        }
        Commands::Get {
            id_or_title,
            field,
            reveal,
        } => {
            let client = CliClient::resolve(&opts).await?;
            let res = client
                .get_with_reveal(&id_or_title, field.as_deref(), reveal)
                .await?;
            if cli.json {
                print_json(&res)?;
            } else if field.is_some() {
                if let Some(val) = res.get("value").and_then(|v| v.as_str()) {
                    let secret = Zeroizing::new(val.to_string());
                    println!("{}", *secret);
                } else if let Some(val) = res.as_str() {
                    let secret = Zeroizing::new(val.to_string());
                    println!("{}", *secret);
                } else {
                    print_json(&res)?;
                }
            } else {
                print_json(&res)?;
            }
        }
        Commands::Totp { id_or_title } => {
            let client = CliClient::resolve(&opts).await?;
            let res = client.totp(&id_or_title).await?;
            if cli.json {
                print_json(&res)?;
            } else {
                let code = res.get("code").and_then(|v| v.as_str()).unwrap_or("");
                let remaining = res
                    .get("remainingSeconds")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                println!("{code} ({remaining}s remaining)");
            }
        }
        Commands::Generate { length, passphrase } => {
            let client = CliClient::resolve(&opts).await?;
            let res = client.generate(length, passphrase).await?;
            if cli.json {
                print_json(&res)?;
            } else if let Some(val) = res.get("value").and_then(|v| v.as_str()) {
                let secret = Zeroizing::new(val.to_string());
                println!("{}", *secret);
            } else {
                print_json(&res)?;
            }
        }
        Commands::Read {
            reference,
            no_newline,
        } => {
            let client = CliClient::resolve(&opts).await?;
            let secret =
                Zeroizing::new(resolve_reference_string_with_client(&client, &reference).await?);
            if cli.json {
                print_json(&json!({ "reference": reference, "value": &*secret }))?;
            } else if no_newline {
                print!("{}", *secret);
            } else {
                println!("{}", *secret);
            }
        }
        Commands::Inject { in_file, out_file } => {
            let template = match &in_file {
                Some(path) => std::fs::read_to_string(path)
                    .with_context(|| format!("Failed to read template file {}", path.display()))?,
                None => {
                    let mut buf = String::new();
                    std::io::stdin()
                        .read_to_string(&mut buf)
                        .context("Failed to read template from stdin")?;
                    buf
                }
            };
            let refs = extract_ks_references(&template);
            let resolved = if refs.is_empty() {
                std::collections::HashMap::new()
            } else {
                let client = CliClient::resolve(&opts).await?;
                resolve_all_references_with_client(&client, &refs).await?
            };
            let rendered = Zeroizing::new(render_template(&template, &resolved)?);
            if let Some(out_path) = out_file {
                write_restricted_file(&out_path, &rendered)?;
            } else {
                print!("{}", *rendered);
            }
        }
        Commands::Run {
            env_file,
            no_masking,
            command,
        } => {
            if command.iter().any(|arg| arg.contains("ks://")) {
                eprintln!(
                    "[keysmith] warning: detected 'ks://' reference in command-line arguments. Arguments are visible via process listings (ps); prefer --env-file or environment variables instead."
                );
            }
            let client = CliClient::resolve(&opts).await?;
            let code =
                run_with_secret_env_with_client(&client, env_file.as_deref(), no_masking, &command)
                    .await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::SshAgent { socket } => {
            let client = Arc::new(CliClient::resolve(&opts).await?);
            run_ssh_agent_with_client(socket, client).await?;
        }
        Commands::Nmh => {
            run_nmh().await?;
        }
        Commands::InstallNmh {
            chrome,
            edge,
            arc,
            brave,
            firefox,
            extension_id,
        } => {
            #[cfg(target_os = "windows")]
            let home_env = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
            #[cfg(not(target_os = "windows"))]
            let home_env = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            let home = PathBuf::from(
                home_env.context("HOME/USERPROFILE environment variable is not set")?,
            );
            let exe = std::env::current_exe()
                .and_then(|p| p.canonicalize())
                .context("Failed to resolve current ks executable path")?;
            let mut targets = Vec::new();
            if chrome {
                targets.push(BrowserTarget::Chrome);
            }
            if edge {
                targets.push(BrowserTarget::Edge);
            }
            if arc {
                targets.push(BrowserTarget::Arc);
            }
            if brave {
                targets.push(BrowserTarget::Brave);
            }
            if firefox {
                targets.push(BrowserTarget::Firefox);
            }
            let target_ext_id = extension_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_EXTENSION_ID);
            let written = install_nmh_manifests(&home, &exe, target_ext_id, &targets)?;
            for path in written {
                println!("Installed Native Messaging manifest: {}", path.display());
            }
        }
    }

    Ok(())
}
