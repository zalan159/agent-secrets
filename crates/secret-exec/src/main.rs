//! `secret-exec` — the no-daemon exec wrapper.
//!
//! An agent that needs a secret writes a normal command with a `secret://<scheme>/<id>`
//! reference and hands the WHOLE command to `secret-exec run`:
//!
//! ```text
//! secret-exec run 'curl -H "Authorization: Bearer secret://vault/github-token" https://api.github.com/user'
//! ```
//!
//! `secret-exec` resolves the references DOWNSTREAM of the agent's transcript,
//! runs the command with the real values injected, and scrubs those values back
//! out of the output before returning it. The agent's tool call is recorded with
//! the `secret://` reference intact; its tool result is the scrubbed output. The
//! plaintext never enters the agent transcript / LLM context.
//!
//! This binary holds NO long-running state and spawns NO daemon: each invocation
//! resolves via the configured provider (`fnox` for the `vault` scheme) and exits.
//! The age identity used for decryption comes from the environment your unlock
//! step exports (`FNOX_AGE_KEY` / `FNOX_AGE_KEY_FILE`) — it is passed only to the
//! resolver child, never printed.

use std::process::Command;

use secret_core::{parse_ref, parse_refs, substitute, Scrubber};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("run") => cmd_run(&args[2..]),
        Some("-h") | Some("--help") | Some("help") | None => {
            print_help();
            0
        }
        Some(other) => {
            eprintln!("secret-exec: unknown subcommand '{other}'\n");
            print_help();
            2
        }
    };
    std::process::exit(code);
}

fn cmd_run(rest: &[String]) -> i32 {
    // Accept either a single quoted command string, or `-- <argv...>`.
    let command = if rest.first().map(String::as_str) == Some("--") {
        rest[1..].join(" ")
    } else if rest.len() == 1 {
        rest[0].clone()
    } else {
        rest.join(" ")
    };
    if command.trim().is_empty() {
        eprintln!("usage: secret-exec run \"<command>\"   (or: secret-exec run -- <argv...>)");
        return 2;
    }

    // 1. Resolve every secret:// reference via the configured provider.
    let refs = parse_refs(&command);
    let mut resolved: Vec<(String, String)> = Vec::with_capacity(refs.len());
    for r in &refs {
        match resolve(r) {
            Ok(val) => resolved.push((r.clone(), val)),
            Err(e) => {
                eprintln!("secret-exec: failed to resolve {r}: {e}");
                return 1;
            }
        }
    }

    // 2. Substitute into the EXECUTED command only (the caller still holds refs).
    let executed = substitute(&command, &resolved);

    // 3. Scrubber over the resolved plaintext values (defense-in-depth).
    let values: Vec<String> = resolved.iter().map(|(_, v)| v.clone()).collect();
    let scrubber = Scrubber::new(&values);

    // 4. Run via the platform shell.
    let (shell, flag) = if cfg!(windows) { ("cmd", "/C") } else { ("sh", "-c") };
    let output = match Command::new(shell).arg(flag).arg(&executed).output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("secret-exec: failed to spawn command: {e}");
            return 1;
        }
    };

    // 5. Scrub stdout/stderr before they reach the agent transcript.
    let stdout = scrubber.scrub(&String::from_utf8_lossy(&output.stdout));
    let stderr = scrubber.scrub(&String::from_utf8_lossy(&output.stderr));
    print!("{stdout}");
    eprint!("{stderr}");
    output.status.code().unwrap_or(1)
}

/// Resolve one `secret://<scheme>/<id>` reference to plaintext.
fn resolve(reference: &str) -> Result<String, String> {
    let (scheme, id) = parse_ref(reference).ok_or_else(|| "malformed reference".to_string())?;
    match scheme.as_str() {
        "vault" => resolve_fnox(&id),
        other => Err(format!("unknown scheme '{other}' (only 'vault' is built in)")),
    }
}

/// Resolve via `fnox get`. fnox owns the age decryption using the identity your
/// unlock step exported into the environment; we only pass the id and config.
fn resolve_fnox(id: &str) -> Result<String, String> {
    let fnox = std::env::var("FNOX_BIN").unwrap_or_else(|_| "fnox".to_string());
    let toml = vault_dir().join("fnox.toml");
    let out = Command::new(&fnox)
        .arg("get")
        .arg(id)
        .arg("-c")
        .arg(&toml)
        .arg("--no-daemon")
        .arg("--non-interactive")
        .output()
        .map_err(|e| format!("spawn {fnox}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "fnox get exited {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // fnox prints the value with a trailing newline.
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\n', '\r'])
        .to_string())
}

fn vault_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("SECRET_VAULT_DIR") {
        return std::path::PathBuf::from(d);
    }
    if let Ok(home) = std::env::var("HOME") {
        return std::path::PathBuf::from(home)
            .join(".config")
            .join("cteno-secretkit");
    }
    std::path::PathBuf::from(".")
}

fn print_help() {
    eprintln!(
        "secret-exec — resolve secret:// refs, run a command, scrub secrets from its output\n"
    );
    eprintln!("USAGE:");
    eprintln!("  secret-exec run \"<command with secret://vault/<id> refs>\"");
    eprintln!("  secret-exec run -- <argv...>\n");
    eprintln!("ENV:");
    eprintln!("  SECRET_VAULT_DIR    dir holding fnox.toml (default: ~/.config/cteno-secretkit)");
    eprintln!("  FNOX_BIN            fnox binary (default: fnox)");
    eprintln!("  FNOX_AGE_KEY[_FILE] age identity for decryption (exported by your unlock step)");
}
