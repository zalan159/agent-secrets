//! `secret-exec` — the no-daemon exec wrapper + vault unlock.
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
//! ## Unlock model (standalone, no daemon)
//!
//! The vault ciphertext (`fnox.toml`) is decrypted with an age identity. At rest
//! that identity lives ONLY as a passphrase-wrapped `identity.age` (what you back
//! up / sync). `secret-exec unlock` reads your passphrase from stdin, decrypts
//! `identity.age`, and materializes the identity into `.identity.session`
//! (mode 0600) in the vault dir for the session; `secret-exec lock` shreds it.
//! This is the SSH-private-key model: a mode-600 key on the active device, an
//! encrypted backup you sync. (In Cteno the daemon holds the identity in memory
//! instead — strictly stronger; the standalone tool trades that for zero daemon.)

use std::io::Read;
use std::process::Command;

use secret_core::{parse_ref, parse_refs, substitute, Scrubber};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("run") => cmd_run(&args[2..]),
        Some("unlock") => cmd_unlock(),
        Some("lock") => cmd_lock(),
        Some("status") => cmd_status(),
        Some("list") => cmd_list(),
        Some("import") => cmd_import(&args[2..]),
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

// ---------------------------------------------------------------------------
// run — the exec wrapper
// ---------------------------------------------------------------------------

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

/// Resolve via `fnox get`. fnox owns the age decryption using the identity from
/// the session unlock (`.identity.session`) or a caller-provided env var; we only
/// pass the id and config, and inject the identity into the fnox child alone.
fn resolve_fnox(id: &str) -> Result<String, String> {
    let fnox = std::env::var("FNOX_BIN").unwrap_or_else(|_| "fnox".to_string());
    let toml = vault_dir().join("fnox.toml");
    let mut cmd = Command::new(&fnox);
    cmd.arg("get")
        .arg(id)
        .arg("-c")
        .arg(&toml)
        .arg("--no-daemon")
        .arg("--non-interactive");
    inject_identity(&mut cmd);
    let out = cmd.output().map_err(|e| format!("spawn {fnox}: {e}"))?;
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

/// Point the resolver child at the age identity. A caller-provided
/// `FNOX_AGE_KEY` / `FNOX_AGE_KEY_FILE` wins (it is already in our env and thus
/// inherited); otherwise fall back to the session identity from `unlock`. The
/// identity is set only on the child — never process-wide.
fn inject_identity(cmd: &mut Command) {
    let has_env =
        std::env::var_os("FNOX_AGE_KEY").is_some() || std::env::var_os("FNOX_AGE_KEY_FILE").is_some();
    if has_env {
        return; // inherited from our env, scoped to this child already
    }
    let sess = session_identity_path();
    if sess.exists() {
        cmd.env("FNOX_AGE_KEY_FILE", &sess);
    }
}

// ---------------------------------------------------------------------------
// unlock / lock / status — session identity management (no daemon)
// ---------------------------------------------------------------------------

fn cmd_unlock() -> i32 {
    let mut pass = String::new();
    if std::io::stdin().read_line(&mut pass).is_err() {
        eprintln!("secret-exec: failed to read passphrase from stdin");
        return 1;
    }
    let pass = pass.trim_end_matches(['\n', '\r']).to_string();
    if pass.is_empty() {
        eprintln!("secret-exec: empty passphrase (pipe it on stdin: `printf '%s' \"$PASS\" | secret-exec unlock`)");
        return 2;
    }
    let id_age = vault_dir().join("identity.age");
    let identity = match decrypt_identity(&id_age, &pass) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("secret-exec: {e}");
            return 1;
        }
    };
    let recipient = identity
        .lines()
        .find_map(|l| l.trim().parse::<age::x25519::Identity>().ok())
        .map(|id| id.to_public().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let sess = session_identity_path();
    if let Err(e) = write_private(&sess, identity.as_bytes()) {
        eprintln!("secret-exec: cannot write session identity: {e}");
        return 1;
    }
    println!("unlocked: {recipient}");
    0
}

fn cmd_lock() -> i32 {
    let sess = session_identity_path();
    if sess.exists() {
        // best-effort shred: overwrite then remove
        if let Ok(meta) = std::fs::metadata(&sess) {
            let _ = std::fs::write(&sess, vec![0u8; meta.len() as usize]);
        }
        if let Err(e) = std::fs::remove_file(&sess) {
            eprintln!("secret-exec: cannot remove session identity: {e}");
            return 1;
        }
    }
    println!("locked");
    0
}

fn cmd_status() -> i32 {
    let unlocked = session_identity_path().exists()
        || std::env::var_os("FNOX_AGE_KEY").is_some()
        || std::env::var_os("FNOX_AGE_KEY_FILE").is_some();
    println!("{}", if unlocked { "unlocked" } else { "locked" });
    0
}

/// List available secret ids (names only, never values) via `fnox list`.
fn cmd_list() -> i32 {
    let fnox = std::env::var("FNOX_BIN").unwrap_or_else(|_| "fnox".to_string());
    let toml = vault_dir().join("fnox.toml");
    let mut cmd = Command::new(&fnox);
    cmd.arg("list").arg("-c").arg(&toml).arg("--no-daemon").arg("--non-interactive");
    inject_identity(&mut cmd);
    match cmd.status() {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("secret-exec: spawn {fnox}: {e}");
            1
        }
    }
}

/// Import existing secrets into the vault from a file (onboarding). Encryption
/// only needs the recipient in `fnox.toml`, so this works while locked. The
/// plaintext file is read by fnox directly and never printed.
fn cmd_import(rest: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut provider = std::env::var("SECRET_VAULT_PROVIDER").unwrap_or_else(|_| "local".to_string());
    let mut format = "env".to_string();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--provider" => {
                if let Some(v) = it.next() {
                    provider = v.clone();
                }
            }
            "--format" => {
                if let Some(v) = it.next() {
                    format = v.clone();
                }
            }
            other => {
                if file.is_none() {
                    file = Some(other.to_string());
                }
            }
        }
    }
    let Some(file) = file else {
        eprintln!("usage: secret-exec import <file> [--provider <p>] [--format env|json|yaml|toml]");
        return 2;
    };
    let f = match std::fs::File::open(&file) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("secret-exec: cannot open {file}: {e}");
            return 1;
        }
    };
    let fnox = std::env::var("FNOX_BIN").unwrap_or_else(|_| "fnox".to_string());
    let toml = vault_dir().join("fnox.toml");
    match Command::new(&fnox)
        .arg("import")
        .arg("--provider")
        .arg(&provider)
        .arg(&format)
        .arg("-c")
        .arg(&toml)
        .arg("--no-daemon")
        .arg("--force")
        .stdin(std::process::Stdio::from(f))
        .status()
    {
        Ok(s) => s.code().unwrap_or(1),
        Err(e) => {
            eprintln!("secret-exec: spawn {fnox}: {e}");
            1
        }
    }
}

/// Decrypt the passphrase-wrapped (age scrypt) identity file to its plaintext.
fn decrypt_identity(identity_age_path: &std::path::Path, passphrase: &str) -> Result<String, String> {
    let encrypted = std::fs::read(identity_age_path)
        .map_err(|e| format!("cannot read identity ({}): {e}", identity_age_path.display()))?;
    let passphrase = age::secrecy::SecretString::from(passphrase.to_owned());
    let decryptor =
        age::Decryptor::new(&encrypted[..]).map_err(|e| format!("not an age file: {e}"))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&age::scrypt::Identity::new(passphrase) as _))
        .map_err(|_| "wrong passphrase or corrupt identity".to_string())?;
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|e| format!("decrypt read failed: {e}"))?;
    String::from_utf8(bytes).map_err(|_| "decrypted identity is not valid UTF-8".to_string())
}

fn session_identity_path() -> std::path::PathBuf {
    vault_dir().join(".identity.session")
}

/// Write bytes to `path` with owner-only permissions (0600 on unix).
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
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
    eprintln!("  secret-exec run -- <argv...>");
    eprintln!("  secret-exec unlock          decrypt identity.age (passphrase on stdin) for the session");
    eprintln!("  secret-exec lock            shred the session identity");
    eprintln!("  secret-exec status          locked / unlocked");
    eprintln!("  secret-exec list            list secret ids (names only)");
    eprintln!("  secret-exec import <file>   import KEY=value / json / yaml into the vault\n");
    eprintln!("ENV:");
    eprintln!("  SECRET_VAULT_DIR    dir holding fnox.toml + identity.age (default: ~/.config/cteno-secretkit)");
    eprintln!("  FNOX_BIN            fnox binary (default: fnox)");
    eprintln!("  FNOX_AGE_KEY[_FILE] age identity override (else the session unlock is used)");
}
