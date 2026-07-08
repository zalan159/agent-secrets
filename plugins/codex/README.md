# Codex integration

Codex has no plugin/skill loader like Claude Code, so wire the same behavior in
through the two seams Codex does have: its project instructions file and its
sandbox/exec configuration.

## 1. Teach the agent the rule (AGENTS.md)

Append the block below to your repo's `AGENTS.md` (or `~/.codex/AGENTS.md` for a
global rule). It is the Codex-shaped version of the Claude Code skill.

```markdown
## Secrets

There is a local secret vault. Use its secrets to get work done, but never see or
write their plaintext — it must never appear in a message, a command you show, a
file, or your reasoning.

When a shell command needs a credential, reference it as `secret://vault/<id>`
and run the whole command through `secret-exec run`:

    secret-exec run 'curl -s -H "Authorization: Bearer secret://vault/github-token" https://api.github.com/user'

`secret-exec` resolves the reference after your command is recorded, injects the
real value into the command it runs, and scrubs it out of the output before you
see it. Never echo/print/cat a resolved value; never transform one (base64, hash,
reverse) to dodge scrubbing; never copy one into a file or another message.
```

## 2. Make `secret-exec` reachable

`secret-exec` must be on `PATH` inside Codex's exec sandbox. Point at the vault
and unlock it for the session before starting Codex:

```bash
export SECRET_VAULT_DIR="$HOME/.config/agent-secrets"
export FNOX_BIN="$(command -v fnox)"
printf '%s' "$YOUR_PASSPHRASE" | secret-exec unlock   # opens the vault for the session
codex
# secret-exec lock   # when done
```

`secret-exec unlock` decrypts `identity.age` into a mode-0600 session file that
`secret-exec` passes to the `fnox` child alone — never into anything Codex
records. (If you'd rather manage the identity yourself, exporting `FNOX_AGE_KEY`
/ `FNOX_AGE_KEY_FILE` overrides the session file.)

## Notes

- This uses only Codex's normal shell tool; there is no long-running MCP server
  or daemon to keep alive. Each `secret-exec run` resolves and exits.
- The guarantee and its scope are identical to the Claude Code skill: plaintext
  never enters the transcript; a resolved value does live briefly in the injected
  child process (same-user visible) and can be exfiltrated by an agent that is
  actively trying to — both out of scope, by design.
