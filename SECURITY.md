# Security

Thank you for keeping households safe. If you have found a security problem in Amberwall,
please tell us privately: use GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-reviewing/privately-reporting-a-security-vulnerability)
on this repository. We aim to acknowledge every report within 7 days.

## What is in scope

- Amberwall itself: the web interface and the API behind it.
- The Docker image this repository publishes.
- The compose file this repository ships.

Bugs in RouterOS itself belong to MikroTik, not here.

## What to include

- The Amberwall version, from the footer at the bottom of every screen.
- The router model and the RouterOS version it runs.
- What you did, what you expected, and what happened.
- Logs, if you have them.

**Never attach router exports, passwords, setup codes, or your master key.** If a report
needs a secret to reproduce, say so in the report and we will arrange a way.

## What to expect

- We acknowledge reports within 7 days.
- We fix what we can, as fast as we can, and coordinate the disclosure with you: you get
  the credit unless you prefer not to.
- Fixes are released for the latest release only.
