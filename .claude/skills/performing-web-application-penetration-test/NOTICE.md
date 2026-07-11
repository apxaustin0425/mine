# Attribution & Provenance

This skill directory was vendored (copied verbatim) from the community project:

- **Source repo:** https://github.com/mukul975/Anthropic-Cybersecurity-Skills
- **Skill path:** `skills/performing-web-application-penetration-test/`
- **License:** Apache-2.0 (see `LICENSE` in this directory)
- **Author:** mahipal / owner `mukul975`

> ⚠️ **Not an Anthropic project.** Despite the source repository's name
> ("Anthropic-Cybersecurity-Skills"), it is an **independent, community-created
> project and is NOT affiliated with Anthropic PBC.** The repository's own README
> states this explicitly.

## Why it's here

Deployed into this lab repo to re-run the web-application penetration test against
the local target (`app.py` on `http://127.0.0.1:8888`). See
`../../../pentest_2026-07-11/REPORT.md` for the run performed with this skill.

## Safety note

The bundled `scripts/agent.py` was reviewed before use: it sends HTTP traffic only
to the target URL passed on the command line, performs no data exfiltration or
external callbacks, and its only subprocess is a fixed-argument `ffuf` invocation
(no `shell=True`). It defaults to `http://example.com` if run with no argument, so
always pass the intended target explicitly.
