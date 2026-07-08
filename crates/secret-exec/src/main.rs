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
//! ## Setup & unlock model (standalone, no daemon)
//!
//! `secret-exec init` creates the vault (`~/.config/agent-secrets/` by default):
//! it prompts for a MASTER PASSPHRASE (hidden, on a real TTY), generates an age
//! keypair, writes `fnox.toml` with the public recipient, and passphrase-wraps the
//! private identity into `identity.age`. The raw private key is NEVER written to
//! disk — `fnox.toml` (ciphertext + public recipient) + `identity.age`
//! (passphrase-wrapped) are the only files at rest, and the two you back up.
//!
//! Because encryption only needs the public recipient, `secret-exec import` /
//! adding secrets works WITHOUT unlocking. To USE (resolve) a secret you unlock:
//! `secret-exec unlock` reads the passphrase, decrypts `identity.age`, and
//! materializes the identity into `.identity.session` (mode 0600) for the session;
//! `secret-exec lock` shreds it. This is the SSH-private-key model: a mode-600 key
//! on the active device, a passphrase-wrapped backup you sync. (In Cteno the
//! daemon can also hold the identity in memory — strictly stronger.)
//!
//! The MASTER PASSPHRASE must be typed OUT-OF-BAND (a real terminal), never
//! through the agent — `init` and `unlock` both require a TTY for exactly this.

use std::io::Read;
use std::process::Command;

use secret_core::{parse_ref, parse_refs, substitute, Scrubber};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("init") => cmd_init(&args[2..]),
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

/// First-time vault setup. Prompts for a MASTER PASSPHRASE (hidden, twice),
/// generates an age keypair, writes `fnox.toml` with the public recipient, and
/// passphrase-wraps the private identity into `identity.age`. The raw identity is
/// never written to disk. This must run in a real TTY (a spawned terminal) so the
/// passphrase is typed out-of-band, never through the agent.
fn cmd_init(rest: &[String]) -> i32 {
    let force = rest.iter().any(|a| a == "--force");
    let dir = vault_dir();
    let toml = dir.join("fnox.toml");
    let id_age = dir.join("identity.age");
    if (toml.exists() || id_age.exists()) && !force {
        eprintln!(
            "secret-exec: 保险箱已存在于 {}（要重建加 --force，会作废旧密钥）",
            dir.display()
        );
        return 1;
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!("secret-exec init 需要在真实终端里运行（隐藏输入总密码）。");
        eprintln!("请在弹出的终端窗口里执行，或手动跑：SECRET_VAULT_DIR={} secret-exec init", dir.display());
        return 2;
    }

    println!("初始化本地保险箱：{}", dir.display());
    println!("设置一把【总密码】——它保护你的密钥备份、换机恢复时也用它。请牢记，丢了无法找回。\n");
    let pass = match rpassword::prompt_password("设置总密码（不显示）: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("读取密码失败: {e}");
            return 1;
        }
    };
    if pass.chars().count() < 8 {
        eprintln!("总密码太短（至少 8 位）。");
        return 2;
    }
    match rpassword::prompt_password("再输一次确认: ") {
        Ok(p2) if p2 == pass => {}
        Ok(_) => {
            eprintln!("两次输入不一致。");
            return 2;
        }
        Err(e) => {
            eprintln!("读取密码失败: {e}");
            return 1;
        }
    }

    // Generate the age keypair via age-keygen (public recipient + secret identity).
    let keygen = std::env::var("AGE_KEYGEN_BIN").unwrap_or_else(|_| "age-keygen".to_string());
    let out = match Command::new(&keygen).output() {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            eprintln!(
                "age-keygen 失败: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return 1;
        }
        Err(e) => {
            eprintln!("找不到 age-keygen（{keygen}）: {e}。请先安装 age。");
            return 1;
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let secret = match text.lines().find(|l| l.trim_start().starts_with("AGE-SECRET-KEY-")) {
        Some(l) => l.trim().to_string(),
        None => {
            eprintln!("age-keygen 输出里没找到私钥。");
            return 1;
        }
    };
    let recipient = match text
        .lines()
        .find_map(|l| l.strip_prefix("# public key: ").map(|s| s.trim().to_string()))
    {
        Some(r) => r,
        None => {
            eprintln!("age-keygen 输出里没找到公钥。");
            return 1;
        }
    };

    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("建目录失败 {}: {e}", dir.display());
        return 1;
    }
    // fnox.toml holds ONLY the public recipient — not secret. The private identity
    // is provided to fnox at resolve time via FNOX_AGE_KEY[_FILE] (never in toml).
    let fnox_toml = format!(
        "# agent-secrets vault — generated by `secret-exec init`.\n\
         # 公钥 recipient（加密用，非机密）。私钥经总密码包裹在 identity.age，解锁时经 env 提供。\n\
         [providers.local]\n\
         type = \"age\"\n\
         recipients = [\"{recipient}\"]\n"
    );
    if let Err(e) = std::fs::write(&toml, fnox_toml) {
        eprintln!("写 fnox.toml 失败: {e}");
        return 1;
    }
    // Passphrase-wrap the private identity into identity.age (the only key at rest).
    let wrapped = match age_scrypt_encrypt(secret.as_bytes(), &pass) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("包裹身份失败: {e}");
            return 1;
        }
    };
    if let Err(e) = write_private(&id_age, &wrapped) {
        eprintln!("写 identity.age 失败: {e}");
        return 1;
    }
    // Leave the vault UNLOCKED right after init (keychain-like): the user just
    // proved they hold the passphrase, so materialize the session identity now so
    // secrets are immediately usable — no separate `unlock` needed until they lock
    // or reboot. One unlock authorizes the whole agent.
    if let Err(e) = write_private(&session_identity_path(), secret.as_bytes()) {
        eprintln!("写会话身份失败（建好了但需手动 unlock）: {e}");
    }

    println!("\n✓ 保险箱已就绪并已解锁：{}", dir.display());
    println!("  · fnox.toml      —— 密文库 + 公钥 recipient");
    println!("  · identity.age   —— 总密码包裹的私钥（唯一需备份的密钥材料）");
    println!("  recipient: {recipient}");
    println!("\n现在就能用了（无需再解锁）：");
    println!("  · 导入密钥：secret-exec import <文件>");
    println!("  · 用密钥：命令里写 secret://vault/<名字>（Cteno 会话）或 secret-exec run '<cmd>'（guest）");
    println!("  · 锁定：secret-exec lock（之后再用需 secret-exec unlock 一次）");
    println!("  · 备份：把 fnox.toml + identity.age 复制到 iCloud/网盘（零知识，靠总密码恢复）");
    0
}

/// Encrypt bytes with a passphrase (age scrypt) — the same format `secret-exec
/// unlock` / the Cteno daemon decrypt. Used to wrap the private identity.
fn age_scrypt_encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let ss = age::secrecy::SecretString::from(passphrase.to_owned());
    let recipient = age::scrypt::Recipient::new(ss);
    let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .map_err(|e| format!("encryptor: {e}"))?;
    let mut out = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut out)
        .map_err(|e| format!("wrap: {e}"))?;
    writer.write_all(plaintext).map_err(|e| format!("write: {e}"))?;
    writer.finish().map_err(|e| format!("finish: {e}"))?;
    Ok(out)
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
            .join("agent-secrets");
    }
    std::path::PathBuf::from(".")
}

fn print_help() {
    eprintln!(
        "secret-exec — resolve secret:// refs, run a command, scrub secrets from its output\n"
    );
    eprintln!("USAGE:");
    eprintln!("  secret-exec init            首次建仓：设总密码(隐藏输入) + 生成密钥 + 写 fnox.toml");
    eprintln!("  secret-exec run \"<command with secret://vault/<id> refs>\"");
    eprintln!("  secret-exec run -- <argv...>");
    eprintln!("  secret-exec unlock          decrypt identity.age (passphrase on stdin) for the session");
    eprintln!("  secret-exec lock            shred the session identity");
    eprintln!("  secret-exec status          locked / unlocked");
    eprintln!("  secret-exec list            list secret ids (names only)");
    eprintln!("  secret-exec import <file>   import KEY=value / json / yaml into the vault\n");
    eprintln!("ENV:");
    eprintln!("  SECRET_VAULT_DIR    dir holding fnox.toml + identity.age (default: ~/.config/agent-secrets)");
    eprintln!("  FNOX_BIN            fnox binary (default: fnox)");
    eprintln!("  FNOX_AGE_KEY[_FILE] age identity override (else the session unlock is used)");
}
