# Codex integration

Codex (0.142+) has a plugin marketplace, so agent-secrets installs as a real
Codex plugin — the same shape as the Claude Code plugin. For older Codex without
a plugin loader, fall back to the `AGENTS.md` snippet at the bottom.

## Install as a plugin (Codex 0.142+)

The marketplace lives at the repo root (`.agents/plugins/marketplace.json`) and
this dir (`plugins/codex/`) is the plugin. From a local checkout:

```bash
codex plugin marketplace add /path/to/agent-secrets   # repo root
codex plugin add agent-secrets@agent-secrets
```

Or from the published repo:

```bash
codex plugin marketplace add zalan159/agent-secrets
codex plugin add agent-secrets@agent-secrets
```

`codex plugin list` should then show `agent-secrets@agent-secrets  installed, enabled`.
The bundled skill (`skills/secret/SKILL.md`) teaches the agent to reference
`secret://vault/<id>` and wrap commands in `secret-exec run`.

`secret-exec` (and `fnox`) must be on `PATH` inside Codex's exec environment.
Unlock the vault once for the session (keychain model):

```bash
printf '%s' "$YOUR_PASSPHRASE" | secret-exec unlock
# … run Codex; the agent uses secrets via secret-exec run …
secret-exec lock   # when done
```

## Fallback: AGENTS.md snippet (older Codex, no plugin loader)

Append the block below to your repo's `AGENTS.md` (or `~/.codex/AGENTS.md` for a
global rule). It is the Codex-shaped version of the skill.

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

## Notes

- This uses only Codex's normal shell tool; there is no long-running MCP server
  or daemon to keep alive. Each `secret-exec run` resolves and exits.
- The guarantee and its scope are identical to the Claude Code skill: plaintext
  never enters the transcript; a resolved value does live briefly in the injected
  child process (same-user visible) and can be exfiltrated by an agent that is
  actively trying to — both out of scope, by design.
