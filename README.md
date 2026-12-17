# Amberwall

Amberwall is a home network manager. It runs in Docker on an always-on computer in your home,
takes over your MikroTik router, and runs your network from its own web screens.

- A wizard that takes over the router: its firewall, networks, Wi-Fi, DNS and remote access.
- Devices and groups: pause a device, give it a bedtime, block sites and addresses, or allow an
  address. A site allow covers every device.
- Blocklists for ads and trackers, threat feeds of known bad addresses, and a log of lookups.
- Remote access over WireGuard, with a QR code to add a phone.
- Alerts, notifications to your phone, and a history of changes that you can undo.
- Backups of Amberwall's own data, and a way to restore them.

> [!WARNING]
> Taking over a router factory-resets it, and its old settings stop working: Amberwall replaces
> them with its own. It first keeps a copy of what was there: a password-locked backup, on the
> router and in Amberwall, and a text export, in Amberwall. If the set-up fails part-way, the
> wizard may offer **Put back what you had**. Afterwards the router answers only to Amberwall,
> because its admin account is switched off. If you lose Amberwall's data with no backup, and no
> copy of the router's sign-in details (see [Recovery](docs/guide.md#recovery)), the only way
> back in is to clear the router with its reset button.

## What you need

- A MikroTik router running RouterOS 7.24.1 or newer, and its admin password. Amberwall is
  tested on the hAP ax3. Other models can be set up in an experimental mode, once you tick
  **I understand. Set this router up anyway.** Amberwall refuses a router with less than 1 GB
  of memory, or with MikroTik's older Wi-Fi software: see
  [Routers and versions](docs/guide.md#routers-and-versions).
- Your internet coming in on one of the router's Ethernet ports, not over a VLAN, mobile data,
  Wi-Fi or a tunnel.
- A computer that is always on and on your home network, with Docker and Docker Compose, and a
  64-bit Intel or AMD (amd64) or 64-bit Arm (arm64) processor.

> [!IMPORTANT]
> There is no release yet. The first, 0.1.0, follows one more round of tests on real routers,
> so the releases page is still empty and the quick start below can't be followed. Until then,
> Amberwall is for developers with a spare router: [CONTRIBUTING.md](CONTRIBUTING.md) says how
> to build and test it.

## Quick start

1. From the [releases page](https://github.com/ATGPlatforms/amberwall/releases), download
   `docker-compose.yml` and `env.example` into a new folder, and copy the example to `.env`:
   ```sh
   cp env.example .env
   ```
2. In `.env`, set [`AW_BIND_ADDR`](docs/configuration.md#aw_bind_addr) to this computer's
   address on your home network, and [`TZ`](docs/configuration.md#tz) to your time zone, such
   as `Europe/London`. Then start Amberwall. ([Install](docs/guide.md#install))
   ```sh
   docker compose up -d
   ```
3. Open `https://<AW_BIND_ADDR>:8443`, such as `https://192.168.88.20:8443`. Your browser warns
   about the certificate, because Amberwall makes its own. Create your account with the setup
   code from Amberwall's log. ([First sign-in](docs/guide.md#first-sign-in))
   ```sh
   docker logs amberwall
   ```
4. Open **Set up a router** and follow the wizard.
   ([Taking over your router](docs/guide.md#taking-over-your-router))
5. Back up Amberwall's data. Keep the file somewhere only you can read, away from this
   computer. ([Backing up and restoring](docs/guide.md#backing-up-and-restoring))
   ```sh
   docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar
   ```

See the [guide](docs/guide.md) for each step in full, [Configuration](docs/configuration.md)
for every setting, and [CHANGELOG.md](CHANGELOG.md) for what changed in each release.

## What leaves your network

Nothing about your network is sent to the Amberwall project: there is no telemetry, no usage
reporting, and no check for Amberwall updates. Apart from your devices' own traffic, Amberwall
and the router it sets up connect only to the places below. Amberwall itself connects to:

- Threat feeds: Feodo Tracker from abuse.ch, Spamhaus DROP and FireHOL level 1, on by default;
  DShield and CINS Army, off by default.
- Blocklists, all off by default: HaGeZi Light, OISD Small, StevenBlack Unified and any you add.
- Two lists of known encrypted-DNS servers, from dibdot's DoH-IP-blocklists on GitHub, always.
- Notification services you add in **Settings**, to send alert text, such as a device's name.

Once it manages a router, it downloads the lists straight away, then every six hours. It also
downloads a list when you first turn it on, and when you press **Fetch all lists now** on
**Protect**. Each download shows the publisher your internet address, that the request comes
from Amberwall, and which copy of the list it already has, and nothing else.

The router, as Amberwall sets it up, connects to:

- Quad9 (`9.9.9.9`, `149.112.112.112`) for your devices' DNS lookups, unencrypted, unless you
  choose encrypted DNS or other servers in **Where lookups go** on **Protect**.
- Cloudflare's time servers (`162.159.200.123`, `162.159.200.1` and `time.cloudflare.com`) and
  `pool.ntp.org`, for the time.
- The blocklists you turn on, which the router downloads too, to do the blocking.
- MikroTik's address service, only if you pick **Use MikroTik's free address service**.
- MikroTik's update server, daily, only if you tick **Check for RouterOS updates daily**.

## Support

Amberwall is a personal project. Issues are answered when time allows, and there is no warranty.
To help, read [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as
[SECURITY.md](SECURITY.md) explains, not in a public issue.

Built with heavy AI assistance; every change is reviewed and tested before it lands.

## Licence

Amberwall is free software under the GNU Affero General Public License, version 3 or later
(AGPL-3.0-or-later): see [LICENSE](LICENSE) and [NOTICE](NOTICE). The third-party material it
ships with is listed, with its licences, in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
