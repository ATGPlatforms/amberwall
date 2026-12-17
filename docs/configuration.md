# Configuration

This page describes every setting Amberwall reads. Most households set only what goes in `.env`, which the guide's [Install](guide.md#install) section explains, with help on [choosing the address](guide.md#choosing-the-address); the rest are for unusual set-ups and for developing Amberwall. For everyday use, see the [guide](guide.md), and for what Amberwall is, the [README](../README.md).

## Settings in .env

Docker Compose reads a file named `.env` from the folder that holds `docker-compose.yml`, and puts its values into the compose file. Two values are required: without `AW_BIND_ADDR` or `TZ`, Docker Compose refuses to start Amberwall and says which one is missing. The other two are optional. To set one, remove the `#` at the start of its line in `.env` and put the value after the `=`.

After you change `.env`, run this in the same folder, so that the container starts again with the new values:

```sh
docker compose up -d
```

`.env` reaches Amberwall only through the compose file, and the compose file passes on only the names it lists. A line in `.env` for any other setting does nothing. [Advanced](#advanced) says where those go.

### AW_BIND_ADDR

This computer's address on your household network: the address your browsers and the router reach Amberwall on. Docker publishes Amberwall's two ports on this address only, the web interface on 8443/tcp and the syslog listener on 5514/udp (see [Ports](#ports)). You open Amberwall at this address on port 8443, such as `https://192.168.88.20:8443`.

- Default: none, and it is required. Without it, Docker Compose refuses to start, with a message that includes "Set AW_BIND_ADDR in .env to this computer's address on the household network".
- Format: one address, with no port. `AW_BIND_ADDR=192.168.88.20`
- Read by: Docker Compose, which also passes it into the container. There, Amberwall's security check reads it to know that Docker publishes Amberwall on this one address (see [AW_LISTEN](#aw_listen)). When it is one IPv4 address other than `0.0.0.0`, such as `192.168.88.20`, and [AW_HOST_IP](#aw_host_ip) is unset, Amberwall also tells the router to send its log lines to it, because they can't arrive anywhere else. There is no flag and no config.yaml key for it.

[Choosing the address](guide.md#choosing-the-address) in the guide shows how to find it. If this computer's address changes, put the new one here and run `docker compose up -d` again. Amberwall works out for itself which address to give the router, and gives it the new one with the next change you review and apply: that review says "Amberwall's own address changed". Until then, the router keeps sending its log lines to the old address, and the **Is my router secure?** card says so. [AW_HOST_IP](#aw_host_ip) covers the rare case where Amberwall gets the address wrong.

### TZ

The household's time zone. Amberwall uses it to decide when "today" starts on its screens and in the daily usage table, when a pause set **Until tomorrow** ends (at 06:00), and when the daily check runs ([AW_DRIFT_DAILY_AT](#aw_drift_daily_at)).

- Default: none, and it is required. Without it, Docker Compose refuses to start, with a message that includes "Set TZ in .env to the household's time zone, like Europe/London". Outside Docker, leaving it unset means the computer's own time zone, and the start-up line below then ends with `local=Local`. Set but empty, it means UTC.
- Format: a name from the IANA time zone database. `TZ=Europe/London`
- Read by: `amberwalld serve`. `TZ` is a standard variable rather than an Amberwall one, so there is no flag and no config.yaml key for it.

If Amberwall doesn't recognise the name, it uses UTC, and doesn't treat that as an error. To see which zone it got, look for its start-up line:

```sh
docker logs amberwall 2>&1 | grep msg=timezone
```

The line ends with `local=Europe/London` when the name worked, and with `local=UTC` when it didn't. The line is hidden when [AW_LOG_LEVEL](#aw_log_level) is `warn` or `error`.

`TZ` doesn't set the router's clock. The router's time zone is the **Time zone** you choose in the take-over's **Your network** step. Choose the same zone in both places, so that Amberwall's "today" starts when the router's does. [Time zone](guide.md#time-zone) in the guide says more.

### AW_MASTER_KEY

Amberwall encrypts the secrets it stores, such as the router's passwords and key, with a master key. Unless you set this, Amberwall makes the key the first time it starts and keeps it in the data volume, in a file named `master.key`, beside the database it unlocks. Set `AW_MASTER_KEY` to keep the key apart from the data instead, for example in a password manager: a copy of the volume then can't unlock the router's credentials on its own.

- Default: unset. Amberwall uses `master.key` in the data volume, and makes one when there is no database yet.
- Format: 64 hexadecimal characters (32 bytes). This prints a new key:

  ```sh
  openssl rand -hex 32
  ```

  Put it after `AW_MASTER_KEY=` in `.env`, and remove the `#` at the start of that line.
- Read by: `amberwalld serve`, `amberwalld backup`, `amberwalld restore` and `amberwalld router credentials`. There is no flag and no config.yaml key.

Decide before the first start. A value that isn't 64 hexadecimal characters stops Amberwall at start-up with "AW_MASTER_KEY must be 64 hex characters (32 bytes)". If you set the variable on an Amberwall that already has data, the value must be the key that data was made with, the one in `master.key`. Amberwall refuses any other key with "This master key doesn't match the database. Nothing was changed." Amberwall doesn't delete `master.key`, so if you set the variable later, the volume still holds a copy of the key.

Backups made while the variable is set leave the key out, and `amberwalld backup` says so: "This Amberwall uses AW_MASTER_KEY, so the backup holds no key. Keep that value with the backup: without it, the backup can't be read." To restore such a backup, set `AW_MASTER_KEY` to the same value first; `restore` refuses without it. Without the key, Amberwall won't open its data or the backups made with it, so keep it somewhere you will still have if this computer fails. The guide's [The master key](guide.md#the-master-key) and [Backing up and restoring](guide.md#backing-up-and-restoring) say more.

### AW_TRUSTED_PROXIES

Set this only if a reverse proxy, a web server that passes requests on to Amberwall, stands in front of it. It lists the proxies Amberwall trusts to say who the real client is.

Amberwall uses each client's address to limit repeated sign-in and setup attempts, in its log lines about sign-ins, and in the record it keeps of actions taken in the web interface. Behind a proxy, every request seems to come from the proxy. When a request comes from an address on this list, Amberwall takes the client's address from the X-Forwarded-For header the proxy adds. It reads no other header for this.

- Default: unset. Amberwall ignores X-Forwarded-For and uses the address each connection comes from.
- Format: addresses or ranges (CIDR), separated by commas. `AW_TRUSTED_PROXIES=192.168.88.30` or `AW_TRUSTED_PROXIES=192.168.88.30,203.0.113.0/24`
- Read by: `amberwalld serve`. The flag `--trusted-proxies` and the config.yaml key `trustedProxies` set it too; [config.yaml](#configyaml) says which wins.

Names such as `proxy.lan` aren't accepted. An entry that isn't an address or a range stops Amberwall at start-up, with a line such as `AW_TRUSTED_PROXIES: "proxy.lan" is not an address or CIDR`.

Don't list a range that covers every address, such as `0.0.0.0/0`: every client could then choose its own address. Amberwall starts, but warns: "AW_TRUSTED_PROXIES trusts every address: every client can then choose its own address".

To find the address to list, look in the log. When a request with X-Forwarded-For comes from an address that isn't on the list, Amberwall says so, at most once an hour: "a request came through a proxy that is not trusted (from 192.168.88.30); if that is your reverse proxy, add it to AW_TRUSTED_PROXIES". [Behind a reverse proxy](guide.md#behind-a-reverse-proxy) in the guide covers the rest of the set-up.

## Set by the compose file

`docker-compose.yml` sets these two itself, under `environment:`. Leave them as they are: the port mappings in the same file depend on them, and `AW_SYSLOG_LISTEN` also decides which port Amberwall tells the router to send its log lines to.

### AW_LISTEN

The address and port the web interface listens on. The compose file sets `:8443`, which means port 8443 on every address inside the container. Docker then publishes that port on [AW_BIND_ADDR](#aw_bind_addr) only.

- Default: `:8443`.
- Format: `address:port`, or `:port` for every address. `AW_LISTEN=:8443`
- Read by: `amberwalld serve`, and `amberwalld healthcheck`, the check Docker runs every 30 seconds to see that Amberwall answers. The flag `--listen` and the config.yaml key `listen` set it too. The compose file always sets the variable, so under Docker the key has no effect.

Under Docker, don't change it. Another port no longer matches the compose file's `8443:8443` mapping, and an address the container doesn't have stops Amberwall at start-up. Outside Docker, you can name one of the computer's own addresses, such as `AW_LISTEN=192.168.88.20:8443`.

The setup banner, which Amberwall prints until the first account exists, names this port: "Open https://<this computer's address>:8443 in a browser and enter this setup code".

The **Is my router secure?** card, on the **Manage configuration** screen, includes a check of Amberwall's own set-up. It reports "Amberwall is listening on any network it can reach, not just yours" unless Amberwall is reached on one address: either `AW_LISTEN` names one, or, as under the compose file, `AW_LISTEN` names only a port and [AW_BIND_ADDR](#aw_bind_addr) names an address. The card shows its last check: if it still shows the old warning after a change, press **Check now** on it.

### AW_SYSLOG_LISTEN

Where Amberwall listens for the log lines the router sends it (syslog). They tell Amberwall about sign-ins to the router, the names your devices look up, and the connections the firewall blocks. The compose file sets `:5514`, and publishes this computer's port 5514 onto it.

- Default: `:1514`.
- Format: `address:port`, `:port`, or `off`. `AW_SYSLOG_LISTEN=:5514`
- Read by: `amberwalld serve`. There is no flag. The config.yaml key `syslogListen` sets it too, but the compose file always sets the variable, so under Docker the key has no effect.

Amberwall also works out from this setting which port to tell the router. Port 1514 becomes 514, for a set-up that publishes this computer's port 514 onto 1514; any other port goes to the router as it is, so under the compose file the router sends to 5514. When the port is 1514, the start-up log says: "the router will be told to log to port 514, which reaches Amberwall only if this computer's port 514 is forwarded to port 1514".

`off`, in capitals or not, turns the listener off. The router is still told to send to port 514. Amberwall then gets none of what the log lines carry: sign-ins to the router, the names your devices look up, and the connections the firewall blocks. The take-over then warns that no log lines have arrived, and the **Is my router secure?** card warns about it too.

If Amberwall can't listen on the address, for example because another program uses the port, it logs an error and carries on without log lines.

Outside Docker there is no port mapping, so the default doesn't work: Amberwall listens on 1514 while the router sends to 514. Choose a port the router can reach directly, other than 1514, such as `AW_SYSLOG_LISTEN=:5514`. Amberwall then sets the router up to send to 5514. If the router is still sending to another port, the **Is my router secure?** card says so.

## Advanced

Most households don't need these. They aren't in `.env`, and a line for one there does nothing, because the compose file passes Amberwall only the names it lists. To set one under Docker, add it at the end of the `environment:` list in `docker-compose.yml`, indented like the lines above it:

```yaml
      AW_LOG_LEVEL: "debug"
```

Then run `docker compose up -d`. If you replace `docker-compose.yml` with a new release's copy when you [upgrade](guide.md#upgrading), add your lines again. Several of these settings can go in [config.yaml](#configyaml) instead.

When a setting is given in more than one place, Amberwall uses the first of these that is set: the command-line flag, the environment variable, the config.yaml key, the built-in default. An empty value counts as unset.

### AW_HOST_IP

The address the router should use to reach Amberwall. Amberwall gives the router this address in two places: the list of addresses allowed to manage the router, and the destination for the router's log lines. Normally you leave it unset: Amberwall asks the router which address Amberwall's own connection comes from, and that works under Docker too. While it is unset, the router's log lines go to [AW_BIND_ADDR](#aw_bind_addr) instead when that is one IPv4 address other than `0.0.0.0`, because Docker publishes the syslog port only there.

- Default: unset. Amberwall asks the router during the take-over, and again when it prepares a change, reusing an answer for up to ten minutes.
- Format: one address. `AW_HOST_IP=192.168.88.20`
- Read by: `amberwalld serve`. There is no flag and no config.yaml key.

If the router doesn't answer that question during the take-over, Amberwall falls back to the address its own outgoing connections use, and logs "falling back to this host's outbound address — set AW_HOST_IP if that is wrong". Under Docker, that is the container's address on Docker's internal network, not one the router knows, so set `AW_HOST_IP` when you see that line. If Amberwall can't find any address, the take-over stops before changing anything, and its **Technical details** say to set `AW_HOST_IP`. When the router doesn't answer while Amberwall prepares a change, Amberwall uses the address it gave the router before.

With `AW_HOST_IP` set, Amberwall uses it as it is and doesn't ask the router, so change it if this computer's address changes. Under Docker it should normally match [AW_BIND_ADDR](#aw_bind_addr), because the syslog port is published only there. A wrong address sends the router's log lines elsewhere, and puts the wrong computer on the router's management list.

### AW_BASE_URL

The address you open Amberwall at, such as `https://192.168.88.20:8443`. With it set, the notifications Amberwall sends about alerts end with a link to its **Alerts** screen: this address followed by `/alerts`. Amberwall uses it for nothing else.

- Default: unset. Notifications carry no link.
- Format: a full URL. A `/` at the end is fine. `AW_BASE_URL=https://192.168.88.20:8443`
- Read by: `amberwalld serve`. The flag `--base-url` and the config.yaml key `baseURL` set it too.

### AW_TLS_CERT

A certificate for the web interface to use instead of the one Amberwall makes for itself. Set it together with [AW_TLS_KEY](#aw_tls_key).

- Default: unset. Amberwall then uses the certificate it made for itself the first time it started, which is valid for ten years and kept in the data folder as `tls/cert.pem` and `tls/key.pem`. Your browser warns about that certificate.
- Format: the path to a PEM file, as Amberwall sees it (inside the container, under Docker). `AW_TLS_CERT=/data/certs/amberwall.pem`
- Read by: `amberwalld serve`. The flag `--tls-cert` and the config.yaml key `tlsCert` set it too.

Amberwall uses your certificate only when both `AW_TLS_CERT` and `AW_TLS_KEY` are set; with only one of them, it uses its own. The files must be readable by the user Amberwall runs as, 65532 in the image. If Amberwall can't read them, it stops at start-up and prints why.

Once both are set:

- the setup banner's "Certificate SHA-256" line shows your certificate's fingerprint;
- Amberwall tells browsers to use only HTTPS with it for the next year (HSTS). A browser remembers this only if it opened Amberwall by a name, such as the one your certificate is for, with no certificate warning. A browser that opened Amberwall by an address, such as `https://192.168.88.20:8443`, remembers nothing. If you go back to Amberwall's own certificate later, a browser that remembered may not let you past the certificate warning until the year is up;
- the **Is my router secure?** card stops warning that Amberwall uses a certificate it made for itself, from its next check (**Check now** runs one).

Backups include only the files in the data folder's `tls` folder, so a certificate kept anywhere else isn't in them. With [AW_INSECURE_HTTP](#aw_insecure_http) on, neither file is read, but while both are set, the last two points above still apply.

### AW_TLS_KEY

The private key for [AW_TLS_CERT](#aw_tls_cert). Everything said there applies here too.

- Default: unset (see AW_TLS_CERT).
- Format: the path to a PEM file holding the key, not protected by a password. `AW_TLS_KEY=/data/certs/amberwall-key.pem`
- Read by: `amberwalld serve`. The flag `--tls-key` and the config.yaml key `tlsKey` set it too.

### AW_INSECURE_HTTP

Serves the web interface over plain HTTP instead of HTTPS. It is meant only for a reverse proxy that takes the browsers' HTTPS and passes their requests on to Amberwall, and even then the proxy can usually use HTTPS instead, by trusting Amberwall's certificate (see [Behind a reverse proxy](guide.md#behind-a-reverse-proxy)). This turns off the encryption between the browser, or a reverse proxy, and Amberwall: your password, the setup code and the session cookie cross the network where anyone who can see the traffic can read them. Amberwall also stops marking its session cookies as secure, so browsers send them over plain HTTP.

- Default: off.
- Format: `1` turns it on; any other value leaves it off. `AW_INSECURE_HTTP=1`
- Read by: `amberwalld serve`, and `amberwalld healthcheck`, which then checks over HTTP. The flag `--insecure-http` and the config.yaml key `insecureHTTP: true` turn it on too. Any one of the three turns it on, and none of them can turn it off again.

Amberwall warns at start-up: "serving plain HTTP (AW_INSECURE_HTTP=1) — only do this behind a TLS reverse proxy". With it on, [AW_TLS_CERT](#aw_tls_cert) and [AW_TLS_KEY](#aw_tls_key) aren't read, and the setup banner shows no address and no certificate fingerprint.

### AW_LOG_LEVEL

How much Amberwall writes to its log, which `docker logs amberwall` shows.

- Default: `info`.
- Format: `debug`, `info`, `warn` or `error`, in capitals or not. Anything else counts as `info`. `AW_LOG_LEVEL=debug`
- Read by: `amberwalld serve`. The flag `--log-level` and the config.yaml key `logLevel` set it too.

The setup banner, with the setup code, is printed whatever the level. At `warn`, Amberwall hides its information lines, among them the start-up lines that name the time zone, the certificate's fingerprint and the syslog port. At `error`, it hides its warnings too, including every warning this page quotes.

### AW_DRIFT_DAILY_AT

The time of day of Amberwall's daily check. The check compares the router with what Amberwall set up, as the **Changes made outside Amberwall** card shows, then runs the security check behind the **Is my router secure?** card.

- Default: `04:00`.
- Format: hours and minutes on the 24-hour clock, in the household's time zone ([TZ](#tz)). `AW_DRIFT_DAILY_AT=03:30`
- Read by: `amberwalld serve`. There is no flag and no config.yaml key.

A value Amberwall can't read, such as `4am` or `24:00`, turns the daily check off, without a message. When Amberwall starts after that time of day, it runs the check shortly after starting, then daily.

### AW_DATA_DIR

The folder Amberwall keeps its data in, including the database, `master.key`, its own certificate and `config.yaml`. The image sets it to `/data`, the volume the compose file mounts, so leave it alone under Docker.

- Default: `/data` in the image. Outside Docker, a folder named `data` in the folder Amberwall starts in.
- Format: a path. `AW_DATA_DIR=/data`
- Read by: `amberwalld serve`, `amberwalld healthcheck`, `amberwalld backup`, `amberwalld restore` and `amberwalld router credentials`. Each of them also takes `--data-dir`, which wins over the variable. The config.yaml key `dataDir` sets it too, for `amberwalld serve`.

Under Docker the variable is always set, so the `dataDir` key has no effect. Outside Docker the key changes where `amberwalld serve` keeps its data, but `config.yaml` itself is still read from the folder named by `--data-dir`, `AW_DATA_DIR` or the default, and `backup`, `restore` and `router credentials` don't follow the key.

Only one Amberwall can use a data folder at a time. A second one stops with "Another Amberwall is already using /data. Stop it first."

## For developers

These settings are for developing and testing Amberwall, mostly against a test router. Several of them turn off a protection, as each entry says.

The router settings point Amberwall at a router without its screens, and feed the `amberwalld spike` experiments. `amberwalld router bootstrap` prepares a router for Amberwall over SSH, then prints lines for `AW_ROUTER_HOST`, `AW_ROUTER_USER`, `AW_ROUTER_PASSWORD`, `AW_ROUTER_FINGERPRINT` and `AW_ROUTER_SSH_FINGERPRINT`. `amberwalld router credentials` prints the same five lines for the router a data folder holds. It may print a sixth, `AW_ROUTER_BACKUP_PASSWORD`: the password of the backup of your router's old settings, which the take-over saved on the router. Amberwall doesn't read that one as a setting.

### AW_DEV_FAST_POLL

Makes Amberwall read the router every 50 milliseconds (its interfaces, DHCP leases, resources, ARP table and Wi-Fi), and run its timed checks, such as noticing that the router has stopped answering, every 100 milliseconds instead of every 15 seconds. It exists to make tests quick. Amberwall warns at start-up: "polling every 50ms (AW_DEV_FAST_POLL=1) — development and tests only; never point this at a production router".

- Default: off.
- Format: `1` turns it on. `AW_DEV_FAST_POLL=1`
- Read by: `amberwalld serve`. There is no flag and no config.yaml key.

### AW_PROBE_DNS

After each change you apply, Amberwall checks that the router still answers a name lookup (for example.com), and undoes the change if it doesn't, unless you applied it with **Apply it anyway, without protection**. Amberwall asks only when this computer is on one of the router's own networks. From the router's internet side, or from a network beyond the router, the router's firewall doesn't answer, so the check is marked "skipped" there. The take-over runs the same check before it finishes, under the same rule. `off` turns this check off in both places: it then counts as passed, marked "skipped", so a change that breaks name lookups is kept. It is for test set-ups where this computer can't send lookups to the router.

While encrypted lookups are failing, the **Is my router secure?** card and **Protect** also send the router a lookup, to tell whether lookups still work. They ask only from the router's own networks, as above; when they don't ask, or `off` is set, they say they could not tell.

- Default: on.
- Format: exactly `off`, in lower case. `AW_PROBE_DNS=off`
- Read by: `amberwalld serve`. There is no flag and no config.yaml key.

### AW_ROUTER_HOST

Points Amberwall at a router without its screens, for a test router. `amberwalld serve` uses it only while it has no router stored. Once you connect or take over a router from Amberwall's screens, Amberwall stores that router, and ignores this setting and the four that go with it.

- Default: unset.
- Format: the router's address, with `:port` added if its web API isn't on port 443. `AW_ROUTER_HOST=192.168.88.1`
- Read by: `amberwalld serve`, and `amberwalld spike conntrack` and `amberwalld spike safemode`, where it is the default for `--host` (and, for safemode, `--ssh-host`). `amberwalld router facts`, `amberwalld router bootstrap` and `amberwalld router upload` take `--host` instead.

With it set, `amberwalld serve` also reads [AW_ROUTER_USER](#aw_router_user), [AW_ROUTER_PASSWORD](#aw_router_password), [AW_ROUTER_FINGERPRINT](#aw_router_fingerprint) and [AW_ROUTER_INSECURE](#aw_router_insecure). A router set this way can't be forgotten from the screens: Amberwall says "This router was set by AW_ROUTER_HOST, so Amberwall cannot forget it here. Remove that setting and restart Amberwall."

### AW_ROUTER_USER

The user Amberwall signs in to the router's web API as.

- Default: `amberwall`.
- Format: a RouterOS user name. `AW_ROUTER_USER=amberwall`
- Read by: `amberwalld serve`, only with [AW_ROUTER_HOST](#aw_router_host) set, and `amberwalld spike conntrack` and `amberwalld spike safemode`, where it is the default for `--user`.

### AW_ROUTER_PASSWORD

A router password, for commands that don't have one stored. Which password it is depends on the command.

- Default: unset.
- Format: the password itself, as on the `AW_ROUTER_PASSWORD=` line that `amberwalld router bootstrap` prints.
- Read by:
  - `amberwalld serve`, as the web API password for a router set by [AW_ROUTER_HOST](#aw_router_host);
  - `amberwalld spike conntrack` and `amberwalld spike safemode`, as the default for `--password`, the web API password;
  - `amberwalld router facts`, as the web API password when `--password` is empty;
  - `amberwalld router bootstrap` and `amberwalld router upload`, as the SSH password when `--password` is empty. Their user is `--user`, which is `admin` unless you give another.

### AW_ROUTER_FINGERPRINT

The fingerprint of the certificate on the router's web API. Amberwall talks to the router only if the certificate it presents matches; this is called pinning.

- Default: unset. With no fingerprint, and [AW_ROUTER_INSECURE](#aw_router_insecure) not set, every request to the router fails.
- Format: the certificate's SHA-256, as 64 hexadecimal characters with no colons, in capitals or not, as `amberwalld router bootstrap` prints it. `AW_ROUTER_FINGERPRINT=50d858e0985ecc7f60418aaf0cc5ab587f42c2570a884095a9e8ccacd0f6545c`
- Read by: `amberwalld serve`, only with [AW_ROUTER_HOST](#aw_router_host) set, and `amberwalld spike conntrack` and `amberwalld spike safemode`, where it is the default for `--fingerprint`. `amberwalld router facts` takes `--fingerprint` instead.

If Amberwall has a different fingerprint stored from before, that one wins, and Amberwall logs once: "a previously re-pinned REST fingerprint overrides AW_ROUTER_FINGERPRINT". If the router's certificate changes, Amberwall can't confirm the new one for a router set this way. Its screens then say "This router's connection is set in the server's environment, so Amberwall can't check it. Update AW_ROUTER_FINGERPRINT."

### AW_ROUTER_INSECURE

Turns off certificate pinning for a router set by [AW_ROUTER_HOST](#aw_router_host). Amberwall then accepts any certificate on the router's web API and checks nothing. Anything that answers at that address, including a machine pretending to be the router, receives the user name and password Amberwall sends with every request.

- Default: off.
- Format: `1` turns it on. `AW_ROUTER_INSECURE=1`
- Read by: `amberwalld serve`, only with `AW_ROUTER_HOST` set. `amberwalld spike conntrack`, `amberwalld spike safemode` and `amberwalld router facts` have an `--insecure` flag of their own, and don't read this variable.

### AW_ROUTER_SSH_ADDR

Sends Amberwall's SSH connections to the router to another address and port, for a test router whose SSH isn't on port 22. It covers the connections Amberwall makes with its own key once it manages the router, such as while it applies a change. The take-over, and connecting a router from the screens, don't use it. Amberwall warns at start-up: "reaching the router's SSH at AW_ROUTER_SSH_ADDR instead of port 22 — development and tests only; never set this for a production router".

- Default: unset. Amberwall uses port 22 on the router's address.
- Format: `address:port`. `AW_ROUTER_SSH_ADDR=192.168.88.1:2222`
- Read by: `amberwalld serve`. There is no flag and no config.yaml key.

### AW_ROUTER_SSH_USER

The SSH user for `amberwalld spike safemode`. That experiment takes the router's safe mode over SSH, adds test entries to an address list over the web API, and reports whether they survive. It writes to the router, so use a test router.

- Default: `admin`.
- Format: a RouterOS user name. `AW_ROUTER_SSH_USER=admin`
- Read by: `amberwalld spike safemode` only, as the default for `--ssh-user`.

### AW_ROUTER_SSH_PASSWORD

The SSH password for `amberwalld spike safemode`. The experiment needs this or [AW_ROUTER_SSH_KEY](#aw_router_ssh_key): with neither, signing in fails with "routeros: no SSH credentials".

- Default: unset.
- Format: the password itself.
- Read by: `amberwalld spike safemode` only, as the default for `--ssh-password`.

### AW_ROUTER_SSH_KEY

A private key file for SSH, for `amberwalld spike safemode`. When both a key and a password are given, the key is tried first.

- Default: unset.
- Format: the path to the key file, in PEM or OpenSSH format (an ed25519 key, for example), with no passphrase. `AW_ROUTER_SSH_KEY=./id_ed25519`
- Read by: `amberwalld spike safemode` only, as the default for `--ssh-key`.

### AW_ROUTER_SSH_FINGERPRINT

The fingerprint of the router's SSH host key, for `amberwalld spike safemode`.

- Default: unset. The host key isn't checked, and any machine answering at that address is accepted.
- Format: the host key's SHA-256, as 64 hexadecimal characters with no colons, as `amberwalld router bootstrap` prints it. `AW_ROUTER_SSH_FINGERPRINT=ff2e4939d64693cd335634debfd803ea15d2df5b89f17fef0a9b675d15f6e040`
- Read by: `amberwalld spike safemode` only, as the default for `--ssh-fingerprint`.

`amberwalld router bootstrap` and `amberwalld router credentials` print a line for it, but `amberwalld serve` doesn't read it: it checks the router against the host key it stored when it connected.

## config.yaml

Amberwall also reads some settings from a file named `config.yaml` in its data folder: `/data/config.yaml` under Docker. The file is optional, and Amberwall doesn't create it. With the named volume, adding a line to the compose file is simpler (see [Advanced](#advanced)). If you [keep the data in a folder](guide.md#keeping-the-data-in-a-folder), the file goes in that folder.

| Key | Same as | Note |
|---|---|---|
| `listen` | [AW_LISTEN](#aw_listen) | no effect under the compose file |
| `syslogListen` | [AW_SYSLOG_LISTEN](#aw_syslog_listen) | no effect under the compose file |
| `dataDir` | [AW_DATA_DIR](#aw_data_dir) | no effect under Docker |
| `tlsCert` | [AW_TLS_CERT](#aw_tls_cert) | |
| `tlsKey` | [AW_TLS_KEY](#aw_tls_key) | |
| `logLevel` | [AW_LOG_LEVEL](#aw_log_level) | |
| `baseURL` | [AW_BASE_URL](#aw_base_url) | |
| `trustedProxies` | [AW_TRUSTED_PROXIES](#aw_trusted_proxies) | one text value, with commas between the entries; a YAML list is refused |
| `insecureHTTP` | [AW_INSECURE_HTTP](#aw_insecure_http) | `true` or `false` |

For example:

```yaml
logLevel: debug
baseURL: https://192.168.88.20:8443
trustedProxies: "192.168.88.30, 203.0.113.0/24"
```

When a setting is given in more than one place, Amberwall uses the first of these that is set: the command-line flag, the environment variable, the config.yaml key, the built-in default. An empty value counts as unset. That is why `trustedProxies` works under the compose file when `.env` leaves `AW_TRUSTED_PROXIES` out. `insecureHTTP` is the one exception: it is on if the flag, the variable or the key turns it on.

Only the keys in the table exist. Amberwall ignores any other key without a message, so check the spelling. There are no keys for `AW_MASTER_KEY`, `AW_HOST_IP`, `AW_DRIFT_DAILY_AT`, `AW_PROBE_DNS`, `AW_DEV_FAST_POLL` or the `AW_ROUTER_*` settings.

Amberwall reads the file only when it starts, so after you change it, run `docker compose restart`. If the file is missing, Amberwall carries on without it. If the file can't be used, Amberwall doesn't start. That covers a file that isn't valid YAML, a value of the wrong type (such as a list for `trustedProxies`), and a file Amberwall can't read (such as one owned by root with mode 0600, since Amberwall runs as user 65532). Amberwall prints one line that names `config.yaml` and says what is wrong, then stops. Under Docker the container keeps restarting until you fix the file, and `docker logs amberwall` shows the line. The health check reads the file too, each time it runs, and fails in the same way. So a mistake you make while Amberwall runs changes nothing until it next starts, but `docker ps` shows the container as `unhealthy`.

Backups include `config.yaml`, and `amberwalld restore` puts it back.

## Ports

| On this computer | In the container | What for |
|---|---|---|
| `AW_BIND_ADDR`, port 8443/tcp | 8443/tcp | the web interface, over HTTPS |
| `AW_BIND_ADDR`, port 5514/udp | 5514/udp | syslog: the log lines the router sends |

Docker publishes both on [AW_BIND_ADDR](#aw_bind_addr) only, not on this computer's other addresses.

Keep the syslog port on this computer at 5514: that is the port Amberwall tells the router to send to (see [AW_SYSLOG_LISTEN](#aw_syslog_listen)). You can move the web interface to another port on this computer by changing the first `8443` in the `…:8443:8443` line under `ports:` in the compose file. The setup banner still says 8443, because it names the port inside the container.

Amberwall itself connects to the router: by default to its web API on port 443, and to SSH on port 22. After each change you apply, and while the router's encrypted lookups are failing, it also sends a name lookup to the router's port 53/udp when this computer is on one of the router's own networks (see [AW_PROBE_DNS](#aw_probe_dns)).
