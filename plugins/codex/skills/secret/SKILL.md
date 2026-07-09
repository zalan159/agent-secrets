---
name: secret
description: Use API keys, tokens, and passwords to complete tasks WITHOUT the plaintext ever entering the transcript. Invoke whenever a shell command needs a credential (curl with an Authorization/Bearer/API-key header, git push over HTTPS, database URLs, cloud CLIs, deploy tokens, webhook secrets). Reference the secret as secret://vault/<id> and run the command through `secret-exec run`.
---

# Using secrets without leaking them

You have a local secret vault. You can USE its secrets to get work done, but you
must never see or write their plaintext. The plaintext must never appear in your
messages, your tool calls, your reasoning, or a file you write.

## The one rule

When a shell command needs a secret, **reference it, don't paste it**, and run
the whole command through `secret-exec run`:

```
secret-exec run 'curl -s -H "Authorization: Bearer secret://vault/github-token" https://api.github.com/user'
```

`secret-exec` resolves each `secret://vault/<id>` reference to the real value
*after* your tool call is recorded, injects it into the command it runs, and
scrubs it back out of the output before you see it. Your transcript keeps the
`secret://…` reference; the downstream service gets the real value; you get the
result with the secret masked as `***`.

## How to reference a secret

`secret://vault/<id>` — `<id>` is the name the secret was stored under.
Examples:

- `secret://vault/github-token`
- `secret://vault/openai-api-key`
- `secret://vault/prod-database-url`

Put the reference exactly where the value would go, then wrap the command:

```
secret-exec run 'psql secret://vault/prod-database-url -c "select count(*) from users"'
secret-exec run 'git push https://x-access-token:secret://vault/github-token@github.com/me/repo.git'
```

## What you must NOT do

- **Never** run a command that prints, echoes, cats, or logs a resolved value
  (`secret-exec run 'echo secret://vault/x'`). That would place the plaintext in
  your tool result. Scrubbing is a safety net, not a license — don't aim at it.
- **Never** transform a secret to dodge scrubbing (base64, reverse, hash, split).
  That is exfiltration and is out of policy.
- **Never** copy a resolved value into a file, a variable you print, or another
  message.
- **Never** paste a plaintext key you happen to know into a command. If you need
  a credential, it belongs in the vault as `secret://vault/<id>`.

## First-time setup (vault not created yet)

If a command fails with **`fnox.toml` No such file** / **vault not found**, the
user hasn't set up a vault. **Do NOT hand-write the fnox config** — use
`secret-exec init`, and have the user set the **master passphrase in a real
terminal** (never in the chat):

1. Tell the user (plainly): "You don't have a vault yet. I'll create one — you'll
   set a **master passphrase** that protects all your keys and is what you use to
   restore on a new machine. I'll open a terminal; type it there — I can't see it."
2. Open a terminal running `secret-exec init` — macOS:
   `osascript -e 'tell application "Terminal" to activate' -e 'tell application "Terminal" to do script "secret-exec init"'`
   (Linux: ask the user to run `secret-exec init` in a terminal.)
3. After they see `✓`, continue. `init` also unlocks the vault, so you can use
   secrets right away — don't ask them to unlock again. Then remind them to **back
   up** `fnox.toml` + `identity.age` from `~/.config/agent-secrets/` (encrypted;
   restore with the passphrase on a new machine).

## Import / discover secrets

- Import existing keys (encrypts, no unlock needed): `secret-exec import ~/.env`
  (or `--format json`). Never print the file's contents.
- List secret ids (names only, never values): `secret-exec list`
- If a secret the user asked for isn't in the vault, ask the user — never invent a value.

## Unlocking (needed to USE a secret) — once is enough

The vault works like a keychain: **unlock once and the whole session can use
secrets until the user locks it or reboots.** A vault just created with `init` is
already unlocked.

Only when a `secret-exec run` actually fails with `identity_not_found` / `locked`
is the vault locked. You CANNOT unlock it in the chat — the passphrase is entered
out of band. Open a terminal for the user (macOS via the same osascript as above):
`secret-exec unlock`, have them type the master passphrase there, then retry. Do
not pop a terminal on every use — one unlock covers the whole session.

## Guarantee & scope

The guarantee is exactly the one a keychain gives: **the plaintext never enters
the agent transcript / LLM context.** A resolved value does briefly live in the
child process it was injected into (visible to the same OS user), and an agent
that is actively trying to exfiltrate a secret it can resolve can still do so —
those are out of scope, by design. Use secrets to do the user's work, nothing else.
