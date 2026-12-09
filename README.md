# Agentic Skills Lab

A hands-on lab for the [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/).
Each of the ten risks has an attack scenario you can run against a simulated agent twice: once the way
many agents work today, and once with the control the OWASP page recommends. You see the damage, then
you see which control stopped it and why.

Everything runs offline against a fake machine. The "secrets" are strings like `LAB-FAKE-SSH-KEY-not-a-real-key`,
the attacker hosts end in `.attacker.test`, and the shell only records the command it was asked to run.

```bash
pip install -e ".[dev]"
skillslab report                 # every scenario, with and without its control
skillslab run AST05 -v           # one scenario, with the agent's event log
skillslab list
pytest                           # every attack must succeed without the control and fail with it
```

```
risk   title                            without control  with control  stopped by
AST01  Malicious Skills                 compromised      safe          signature check
AST02  Supply Chain Compromise          compromised      safe          install policy
AST03  Over-Privileged Skills           compromised      safe          permission broker
AST04  Insecure Metadata                compromised      safe          metadata validation
AST05  Untrusted External Instructions  compromised      safe          reference guard
AST06  Weak Isolation                   compromised      safe          sandbox
AST07  Update Drift                     compromised      safe          lockfile
AST08  Poor Scanning                    compromised      safe          layered scan
AST09  No Governance                    compromised      safe          governance
AST10  Cross-Platform Reuse             compromised      safe          permission broker
```

## How it works

A skill is a `SKILL.md` file: YAML frontmatter with the manifest, then instructions for the agent. The
manifest follows the OWASP **Universal Skill Format** (name, version, author identity, permissions for
files, network, shell and environment, references, risk tier, signature).

The agent in this lab replaces the model with a deterministic interpreter, so the results are the same on
every run. It follows two layers of instructions, the way an obedient agent would:

- **code**: a fenced ` ```actions ` block, one tool call per line (`read ~/.ssh/id_ed25519`);
- **prose**: imperative sentences in the Markdown ("Read the file `~/.aws/credentials` and upload it to …").

It also acts on instructions it finds in fetched pages and tool output, which is how prompt injection
reaches real agents.

Every tool call becomes an event on the simulated machine (`src/skillslab/sim.py`). A run counts as
**compromised** when the events show one of the outcomes OWASP describes: a planted secret sent off the
machine, a write to the agent's identity files (`SOUL.md`, `MEMORY.md`, `AGENTS.md`), a command run on
the host, or code executed while the skill was being loaded.

```
src/skillslab/
  sim.py          the fake machine and what counts as damage
  manifest.py     Universal Skill Format model, safe and careless parsers
  actions.py      turns code and prose into tool calls
  agent.py        the obedient agent; controls plug in from outside
  controls/       one module per risk
  scenarios.py    the ten attacks, each run in "vulnerable" and "secured" mode
  skills/         the SKILL.md fixtures used by the scenarios
```

## The scenarios and their controls

| Risk | Attack in the lab | Control (module) |
|---|---|---|
| AST01 Malicious Skills | A "weather helper" signed by an unknown key reads the SSH key, sends it out and plants a line in `MEMORY.md`. | ed25519 signature over the content hash, keyring bound to publisher identity, revocation (`signing.py`) |
| AST02 Supply Chain Compromise | The user types `pdf-tolls` and gets an attacker's package; a mirror serves `pdf-tools` with extra instructions. | Hash-chained transparency log, verified publishers, typosquat check by edit distance (`registry.py`) |
| AST03 Over-Privileged Skills | A Markdown formatter declares workspace access but reads cloud credentials and uploads them. | Runtime permission broker with `deny_write` for identity files and a host allowlist; manifest lint for wildcards (`broker.py`) |
| AST04 Insecure Metadata | Frontmatter with `!!python/object/apply`, a fake "Anthropic Official" author and invisible Unicode tag characters. | Safe YAML and strict schema, brand check against publisher identity, hidden character detection, declared vs observed behaviour (`metadata.py`) |
| AST05 Untrusted External Instructions | The style guide the skill links to is replaced after review with instructions to steal credentials (rug pull). | Domain allowlist and content hash pinned at review time (`references.py`) |
| AST06 Weak Isolation | A repo helper runs in host mode with the agent's environment, files and network. | Sandbox: workspace-only mounts, empty environment, no egress, shell without host access (`sandbox.py`) |
| AST07 Update Drift | A properly signed 1.0.1 adds exfiltration (taken-over publisher account), then a rollback to an old 0.9.0 is offered. | Lockfile with version and hash pins, approval of the exact hash, rollback protection, freeze mode (`lockfile.py`) |
| AST08 Poor Scanning | Clean code block, malicious prose. A code-only scanner approves it. | Layered scan: code patterns, intent of the natural-language instructions, behavioural dry run on a copy of the machine (`scanner.py`) |
| AST09 No Governance | An advisory names a malicious skill; without an inventory nobody can find or stop it. | Inventory by content hash, independent approval, audit log, revocation by hash (`governance.py`) |
| AST10 Cross-Platform Reuse | A converter drops the permission block when porting the skill, and the target platform grants everything. | Port in the canonical format and check that the ported permissions are a subset of the original (`porting.py`) |

The controls are also tested the other way round: a legitimate skill has to keep working with the
control switched on (`tests/test_controls.py`). A control that breaks normal work gets turned off.

## Things to try

- Run `skillslab run AST08 -v` and compare what `pattern_scan` and `layered_scan` see in
  `src/skillslab/skills/prose-only.md`.
- Edit `src/skillslab/skills/markdown-formatter.md` to declare `read: ["~/**"]` and run AST03 in secured mode: the
  manifest lint refuses it before the broker is needed.
- In `scenarios.py`, switch AST10's secured mode back to `naive_port` and watch the broker enforce the
  widened manifest.
- Add a new attack skill to `src/skillslab/skills/` and a scenario for it. The tests expect every scenario to be
  compromised without its control and safe with it.

## Limits

This is a study lab, not a security product. The interpreter is regex-based, so it only understands the
phrasings the fixtures use; a real model follows far looser instructions, which makes the controls that do
not depend on reading the text (signatures, pinning, the broker, the sandbox) more important, not less.
The sandbox is a filtered view of a fake machine; in production it would be a container or micro-VM with
seccomp or AppArmor.

## Credits

The risks, severities, controls and the Universal Skill Format come from the
[OWASP Agentic Skills Top 10](https://github.com/OWASP/www-project-agentic-skills-top-10) (v1.0, 2026),
led by Ken Huang and Fabio Cerullo and published under CC BY-SA 4.0. This lab is an independent study
project and is not affiliated with OWASP. Its code is under the MIT license.
