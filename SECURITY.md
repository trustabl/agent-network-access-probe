# Security Policy

## Reporting a vulnerability

Report privately through GitHub, not in a public issue:

**[Open a private security advisory](https://github.com/trustabl/agent-network-access-probe/security/advisories/new)**

That route is private between you and the maintainers until a fix ships. Please
do not open a public issue, a pull request, or a discussion for a suspected
vulnerability.

Useful things to include: the version, the platform, the sandbox runner
(`openshell` or `docker`), the smallest tool that reproduces it, and what you
expected instead. A proof of concept is welcome but not required.

We aim to acknowledge a report within three working days, and to tell you
whether it is in scope within a week. If we accept it, we will keep you updated
through the advisory and credit you in the release notes unless you would rather
we did not.

## Supported versions

Fixes land on the latest release. There are no long-term support branches.

| Version | Supported |
|---|---|
| Latest release | Yes |
| Anything older | No, upgrade first |

## Scope

Probe runs your agent tool in an isolated sandbox (OpenShell or Docker),
observes the network destinations it reaches, and drafts a least-privilege
network policy. It also runs static analysis on the tool's source.

**In scope**

- A tool escaping the sandbox, or reaching the host, during a Probe run
- A tool with a real-world side effect (network write, subprocess, filesystem
  delete, destructive SQL) being executed by default when it should have been
  skipped without `--allow-write-tools`
- A generated network policy that allows a destination the tool did not reach,
  or that includes cloud metadata or link-local addresses
- Attestation flaws: a tampered session manifest that still verifies
- Credential handling: leaking an API key or `--env-fixtures` value into logs,
  process arguments, reports or the result cache

**Out of scope**

- **A missed finding or a false positive is a bug, not a vulnerability.** Open a
  normal issue
- Vulnerabilities in the tool you probed. Those belong to that tool
- Findings that require an attacker to already control the machine running Probe
- Reports produced only by an automated scanner, with no demonstrated impact

## Fix generation uses your own key

Fix generation is opt-in (`--model`) and sends the flagged code to the LLM
provider whose key you supply, or to a local model. That is a deliberate
boundary rather than a defect, but if Probe transmits more than the flagged code,
that is in scope.
