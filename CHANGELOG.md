# Changelog

All notable changes to Amberwall are written here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Before 1.0, any 0.x release may change anything — the HTTP API, the settings and the data on
disk. This file says what changed in each release, so read it before upgrading.

## [0.1.0] - Unreleased

The first release: a household installs Amberwall with Docker, takes over a supported MikroTik
router with it, and runs their network from its screens — devices and groups, DNS protection
and threat feeds, rules and pauses, remote access, alarms and notifications.

### Added

- A Docker image with a hardened compose file, a version on every screen, and a guide to
  installing, backing up and restoring.
- The take-over: Amberwall resets a supported MikroTik router to a known-good state and takes
  responsibility for its firewall, networks, DNS and remote access, keeping a copy of what was
  there before.
- Devices, groups, and per-device rules: block, allow, pause and bedtime.
- DNS protection with blocklists and threat feeds, a lookup log, and per-client controls.
- Remote access over WireGuard, with a QR code to join a phone.
- Alarms and notifications, and a history of changes that you can undo.
- Backups of Amberwall's own data, and a way to restore them.
- Routers other than the hAP ax3, the one model Amberwall has been tested on: the
  wizard reads which model the router is, and a household that understands the risk
  can set one up anyway.

### Warning

- On its first run, this version deletes events and acknowledged alarms older than 90 days, and
  audit rows older than 365 days, to keep the database bounded. Back up before upgrading to it.
