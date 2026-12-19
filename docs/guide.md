# The Amberwall guide

This guide takes you from an empty folder to a router Amberwall looks after, then covers backups, upgrades and what to do when something goes wrong. Every setting is described in [the configuration reference](configuration.md).

## Before you start

You need:

- A MikroTik router running RouterOS 7.24.1 or newer. The hAP ax3 is tested; other models run in experimental mode (see [Routers and versions](#routers-and-versions)).
- The router's admin password. Most MikroTik routers have it printed on a label. If yours has none, give it one first.
- A computer that stays on, on your household network, with Docker and its Compose plugin (the `docker compose` command). Amberwall's image runs on amd64 and arm64 computers.
- If you can, a network cable from that computer to one of the router's network ports (see [Set up over a cable](#set-up-over-a-cable)).

What taking over your router does:

1. Amberwall keeps a copy of everything on the router. A backup file, locked with a password Amberwall makes, stays on the router, and Amberwall keeps its own copy of that file and of the router's settings as text.
2. It resets the router to a blank configuration, without MikroTik's own default settings, and loads its own configuration in their place. The router's old settings are gone from it.
3. It switches off the router's built-in admin account. From then on, Amberwall signs in with its own account, `amberwall`, whose password Amberwall makes and keeps with its data.
4. Your network is offline for about two minutes while the router restarts. Afterwards, every device needs the new Wi-Fi name and password to reconnect. On a router with no Wi-Fi, devices on cables reconnect by themselves once the router is back.

If the set-up fails part-way, the wizard offers ways back, including putting that copy back (see [If the wizard stops](#if-the-wizard-stops)). Once it has worked, Amberwall's data is your way in to the router, so keep a backup of it (see [Backing up and restoring](#backing-up-and-restoring)). Without Amberwall's data, the way back is the router's reset button, which returns it to MikroTik's own settings, and then a fresh take-over (see [Recovery](#recovery)).

## Install

Amberwall runs as one Docker container, from two files you download from its release.

There is no release yet, so these steps can't be followed until 0.1.0 is out (see the README).

1. Make a folder for Amberwall, and go into it:

   ```sh
   mkdir amberwall
   cd amberwall
   ```

2. On the [releases page](https://github.com/ATGPlatforms/amberwall/releases), open the release you want, and download its `docker-compose.yml` and `env.example` into that folder.
3. Make your settings file from the example:

   ```sh
   cp env.example .env
   ```

   Open `.env` in a text editor and fill in `AW_BIND_ADDR` and `TZ`, as the next two sections explain. Docker Compose won't start Amberwall until both are set.
4. Start Amberwall:

   ```sh
   docker compose up -d
   ```

5. Check on it until the `amberwall` container's status says `healthy`:

   ```sh
   docker ps
   ```

On a Mac, the first time Amberwall connects to your router, macOS asks whether Docker may find devices on your local network. Choose **Allow**, then press **Look at my router** or **Connect** again: the try that made macOS ask doesn't get through. If you chose Don't Allow, allow Docker in System Settings, then Privacy & Security, then Local Network.

On a Mac, if no browser can open Amberwall, not even one on the Mac itself, the macOS firewall may be blocking it. In System Settings, then Network, then Firewall, then Options, turn off "Block all incoming connections", and set Docker to allow incoming connections.

Then go on to [First sign-in](#first-sign-in).

### Choosing the address

`AW_BIND_ADDR` is this computer's address on your household network, such as `192.168.88.20`: the address your browsers and the router reach Amberwall on. Docker publishes Amberwall's web interface (port 8443) and its listener for the router's log (port 5514, UDP) on this address only. To find it, run `ip address` on Linux, or look in System Settings, then Network, on a Mac. There is more in [AW_BIND_ADDR](configuration.md#aw_bind_addr).

Choose an address that won't change. If this computer is on the router's own network, the set-up keeps its current address and reserves it for this computer when it can, and the wizard warns when it can't. If the address changes, put the new one in `.env`, then run `docker compose up -d` again. Until you next apply a change in **Manage configuration**, the router keeps sending its log to the old address, and Amberwall doesn't get it.

On Wi-Fi, the router knows this computer by its hardware address. Many computers use a private Wi-Fi address in its place, which works as long as it stays the same. On a Mac, open System Settings, then Wi-Fi, press **Details** next to your network, and look at **Private Wi-Fi address**. **Fixed** and **Off** keep the same address. **Rotating** changes it about every two weeks, and the router may then give the Mac a new address, which cuts Amberwall off until you put that address in `.env`. If it says **Rotating**, choose **Fixed**, then check the Mac's address again, because the switch changes its hardware address once. A cable avoids all of this (see [Set up over a cable](#set-up-over-a-cable)).

### Time zone

`TZ` is your household's time zone, as a name from the standard list of time zones (the IANA database), such as `Europe/London`. Amberwall uses it for "today" on its screens and in the daily usage table. Each time it starts, Amberwall logs a `timezone` line with the zone it got, unless [AW_LOG_LEVEL](configuration.md#aw_log_level) is `warn` or `error`. If that line says `UTC` and you set something else, check the name you set. The wizard asks for the router's own time zone separately. There is more in [TZ](configuration.md#tz).

### The master key

Amberwall encrypts the router's passwords and keys with a master key. Unless you set one, it makes the key when it first starts, and keeps it with its data, as `master.key`. You then back up the key and the data together: each backup holds both.

You can keep the key apart from the data instead. In `.env`, remove the `#` in front of `AW_MASTER_KEY=`, set it to 64 hex characters, and keep the value in a password manager or another secret store. One way to make a key:

```sh
openssl rand -hex 32
```

With the key set this way, a copy of Amberwall's data alone, or a backup alone, can't open the router's passwords. Keep a copy of the value somewhere other than this computer: without it, neither the data nor a backup can be read.

Decide before the first start. Once Amberwall has made its database, it refuses any other key: "This master key doesn't match the database. Nothing was changed." If `master.key` goes missing while the database is still there, Amberwall stops rather than make a new key. There is more in [AW_MASTER_KEY](configuration.md#aw_master_key).

### Keeping the data in a folder

Amberwall keeps its data in a Docker volume named `amberwall-data`. The name is fixed, so a `docker-compose.yml` in another folder, such as a later release's, finds the same data.

To keep the data in a folder of your choosing instead, change the volume line in `docker-compose.yml` from `- amberwall-data:/data` to the folder, such as `- ./data:/data`. Amberwall runs as user and group 65532, so give the folder to them before you start Amberwall:

```sh
mkdir data
sudo chown 65532:65532 data
```

## First sign-in

1. In a browser, open `https://` followed by your `AW_BIND_ADDR` and `:8443`, such as `https://192.168.88.20:8443`. On a Mac, if the page doesn't open, see the firewall note in [Install](#install).
2. The browser warns about the certificate. Amberwall made its own certificate when it first started, and no browser knows it, so every browser warns. Check that the certificate is Amberwall's before you go on:
   - On the computer running Amberwall, run:

     ```sh
     docker logs amberwall
     ```

     Find the block that begins "Amberwall is ready to be set up". Its "Certificate SHA-256:" line is the certificate's fingerprint: 32 pairs of capital letters and digits, separated by colons. Every start also logs it, on the `serving HTTPS` line, after `certificate-sha256=`, unless `AW_LOG_LEVEL` is `warn` or `error`.
   - In the browser, open the certificate's details from the warning, and find its SHA-256 fingerprint.
   - If the two match, go on to the page. If they don't, something else answered: don't sign in.
3. The page says **Welcome to Amberwall**. There are no default logins: you make the first account. Fill in **Username** and **Password (8+ characters)**. For **Setup code**, type the code from the same block in the log, such as `K7QM-4X2D-9HTR`.
4. Press **Create account**. Amberwall signs you in.

The setup code works once, and changes when Amberwall restarts. While no account exists, opening the setup page prints the code again, at most once a minute, so the newest one in the log is the one to use. Capitals, spaces and hyphens don't matter, and I, L and O count as 1, 1 and 0. After 5 tries in a minute from one address, Amberwall says "Too many setup attempts. Wait a minute, then try again."

## Taking over your router

The wizard signs in to your router, shows what it found and asks you a few questions. Then it resets the router and sets it up. Read [Before you start](#before-you-start) first.

To open the wizard, choose **Set up a router** in the menu. When no router is connected, the **Home** screen says **No router connected** and leads to the **Router** screen, whose **Set up a router from scratch** card opens the wizard too. While a set-up is under way, or one did not finish, the **Home** and **Router** screens say so instead, with a link back to it.

The wizard follows the set-up as Amberwall has it, not as your browser left it: if you reload the page, or open the wizard on another device, it shows the step the set-up has reached.

From **What we found** to **Ready to set up your router**, each step ends with **Stop this set-up**. It asks "Stop this set-up? Nothing has been changed on the router yet." **Confirm** ends the set-up and takes you back to the start, and **Keep going** carries on.

After **Try again** on a set-up that had already cleared the router (see [If the wizard stops](#if-the-wizard-stops)), these steps don't offer **Stop this set-up**, because stopping then would make Amberwall forget the passwords it needs to reach the router and to put your old settings back. In its place they say "The last attempt already cleared the router, so this set-up can't be stopped now." Press **Set up my router** to carry on.

If Amberwall has restarted since it last signed in to the router, **Your network** and **Ready to set up your router** may ask for the router's admin password under **Router admin password**. Type it there before you press **Continue** or **Set up my router**.

### Sign in to the router

![The first step of the wizard, headed Set up a router from scratch, with boxes for the router's address, admin user and admin password](images/takeover-1-sign-in.png)

The step is headed **Set up a router from scratch**. Amberwall signs in to your router once with its admin password, then makes its own account on it. It never stores the admin password you type here. Fill in:

- **Router address**: the router's address. A MikroTik router on its factory settings is at `192.168.88.1`.
- **Router admin user**: `admin`, unless you changed it.
- **Router admin password**: the password on the router's label, or the one you gave it.

Press **Look at my router**. If the router has no admin password, Amberwall asks you to give it one first, in WinBox (MikroTik's management app) or in WebFig (the router's own web pages, at its address).

If the step says the router answered, then stopped answering, its internet cable probably goes to another router that uses the same addresses. Unplug the router's internet cable and press **Look at my router** again. On **Your network**, open **More settings**, and in the card marked Main network set Subnet to `192.168.89.0/24`, Gateway to `192.168.89.1`, and the first and last addresses to hand out to `192.168.89.100` and `192.168.89.254`. If **Your network** says it when you press **Continue**, unplug the cable, set those four boxes, and press **Continue** again. If **Ready to set up your router** says it when you press **Check it again**, unplug the cable and reload the page, then on **Your network** set those four boxes under **More settings** and press **Continue**. Plug the cable back in when the router restarts during the set-up.

### What we found

![The What we found step for a hAP ax3 on RouterOS 7.24.1, listing its model, software, internet and Wi-Fi](images/takeover-2-found.png)

Amberwall reads the router and lists its **Model**, its **Software** (the RouterOS version), its **Internet** (the port the internet comes in on) and its **Wi-Fi**. Notes and warnings follow, such as where the computer running Amberwall sits, or that it reaches the router over Wi-Fi (see [Set up over a cable](#set-up-over-a-cable)).

- If something stops the set-up, such as a RouterOS older than 7.24.1, the step says what and how to fix it. Fix it, then press **Check again**. [Routers and versions](#routers-and-versions) lists what stops a set-up.
- On a model Amberwall hasn't been tested on, the step says so, and you tick **I understand. Set this router up anyway.** before you go on.
- If Amberwall kept your settings when it last disconnected from a router, it offers them. **Restore your saved settings** brings them back, Wi-Fi passwords included, and **Start with new settings** starts afresh.

Otherwise, press **Continue**.

### Your network

![The Your network step, with the internet port, the Wi-Fi names and passwords, the country and the time zone](images/takeover-3-network.png)

This step holds the settings most homes care about. Amberwall fills them in, and you change what you like:

- **Internet port**: the port your internet comes in on. Amberwall starts with the one it found. If you choose another and press **Continue**, the reason it can't be used shows underneath, and any warning shows on the next step. If you choose another, the one it found joins no network during the set-up, so the router can't hand out addresses on your internet side. When the set-up is done, a change that adds it to your home network waits for you to review and apply.
- **Wi-Fi name** and **Wi-Fi password**: your new Wi-Fi network. The password is shown, so you can write it down. After a reload, or with restored settings, the box shows dots: leave them to keep that password, or type a new one.
- **Turn on guest Wi-Fi**, with **Guest Wi-Fi name** and **Guest Wi-Fi password**: a separate Wi-Fi network for visitors. It starts ticked: untick it if you don't want one.
- **Country**: the country the router is in, which sets the Wi-Fi channels and power it may use. Amberwall doesn't choose it for you: it starts at **Not chosen yet**, with a button offering the country your browser's language names, if it names one.
- **Time zone**: the router's time zone. It starts at **Not chosen yet** too, with a button offering your browser's.
- **More settings**: everything else, which is "already set up for a normal home network". Change it only if you need to. If Continue can't use a network's range, More settings opens and the reason shows under that network's Subnet box.

On a router with no Wi-Fi, the step lists the network ports your devices connect to in place of the Wi-Fi boxes. Amberwall won't go on without a time zone, or without a country on a router with Wi-Fi.

If you chose **Restore your saved settings**, the step starts with your saved settings in place of Amberwall's.

If the computer running Amberwall is on the router's own network and that network gets a new address range, Amberwall warns that the computer will need a new address. That happens when you give the network a new range under **More settings**, and when Amberwall can't keep the range the router has now. After the set-up, put the computer's new address in `.env` as `AW_BIND_ADDR`, and run `docker compose up -d` (see [Choosing the address](#choosing-the-address)). If the wizard shows "The router has not come back", the step says what to do.

Press **Continue**. Amberwall checks your settings, keeps the copy of what the router has now, and has the router check that it can read the new configuration.

### Check and confirm

![The Ready to set up your router step, listing what happens next, with a box for the confirmation phrase](images/takeover-4-review.png)

The step is headed **Ready to set up your router**, and lists what happens next:

1. Amberwall keeps a copy of what your router has now.
2. It clears the router and loads the new configuration.
3. Your network will be offline for about two minutes while it restarts.
4. It checks that everything works, then tidies up.

Once it's done, every device will need the new Wi-Fi name and password to reconnect. On a router with no Wi-Fi, the step says instead that devices on cables reconnect by themselves once the router is back.

The copy is already made, and the step gives its name: `aw-before-`, then the date and time. It stays on the router, and Amberwall keeps its own copies. The router has also checked that it can read the new configuration, but it finds some mistakes only when it runs it: if that happens, the wizard tells you, and you can put the router back. Until you reload the page, **What Amberwall will send to your router** shows the configuration itself.

To start the set-up:

1. If the computer running Amberwall reaches the router over Wi-Fi, tick **I'll reconnect the computer running Amberwall to the new Wi-Fi myself, then press Check again.**
2. Type `take over` in the box that asks for it. Capitals don't matter.
3. Press **Set up my router**.

If the router had no internet address when you signed in, **Set up my router** looks at its internet side again first. If another router on its internet cable now uses the same addresses as one of your networks, nothing on your router changes: the wizard goes back to **Your network** and says which range to change. Choose another under **More settings**, as [Sign in to the router](#sign-in-to-the-router) describes, then press **Continue** again.

If more than half an hour has passed since Amberwall prepared the set-up, it won't start, and says "This review has expired. Check it again." Press **Check it again**, then **Set up my router**. If you reload the page instead, the wizard is back at **Your network**: press **Continue** again.

### While it sets up

![The Setting up your router step, listing the stages of the set-up and how far each has got](images/takeover-5-running.png)

The step is headed **Setting up your router**. It lists the stages: "Looking at your router", "Keeping a copy of what you have now", "Preparing the new configuration", "Clearing the router", "Waiting for the router to come back", "Checking everything works", "Tidying up", "Saving this as change 1" and "Checking the router is secure". Each says **Working** while it runs and **Done** once it has finished.

The router resets, then restarts with its new configuration, and your network is offline for about two minutes. Amberwall waits up to five minutes for the router to come back before it reports a problem. While it waits, the step says: "Heads up: your phone will drop off the old Wi-Fi while this happens. That is expected — rejoin it with the new name and password when the router is back." On a router with no Wi-Fi, the step doesn't show that line.

Don't unplug the router or the computer running Amberwall, or switch either off, until every stage is done. If your browser loses Amberwall while the router restarts, reload the page once your network is back.

### When it is done

![The Your router is ready step, with the new Wi-Fi's details and a QR code for each network](images/takeover-6-done.png)

The step is headed **Your router is ready**. It shows:

- The new **Wi-Fi name** and **Wi-Fi password**, and the guest ones if guest Wi-Fi is on. Write the passwords down now: after a reload, the step shows "Hidden after a reload — see Manage configuration." in their place. A password kept from your saved settings shows as "Kept from your saved settings — see Manage configuration."
- A QR code for each Wi-Fi network, which a phone can scan to join. After a reload, and for a password kept from your saved settings, the step shows **Show password** in place of the code. That button asks first, because the code it shows could be photographed by anyone nearby, and Amberwall records that you showed it. **Show the code** then shows the QR code, and **Not now** shows nothing.
- **Go to Manage configuration**: the screen with your router's settings and their history.
- If you chose another internet port: a note that the old one isn't on any network yet, and the change that adds it, waiting for **Review & apply**.
- If the router now sees the computer running Amberwall at another address, or with another hardware address: the change that updates the router's records of it, waiting for **Review & apply**.
- **Is my router secure?**: Amberwall's security check of the router.
- **If you ever lose Amberwall**: the router's built-in admin account is now switched off, so there is no router password to write down, and a copy of Amberwall's data is your way back in. The card gives the backup command.
- **What your router had before**: **Download the settings as text** and **Download the full backup** save the copy Amberwall kept. Each asks "Save a copy of the old settings?" first, with **Download it** and **Not now**. The files hold your old passwords, Wi-Fi ones included, so keep them somewhere safe, or delete them once you are happy. If the card says the backup file is locked with a password Amberwall made, the command in [Recovery](#recovery) prints that password.

Now back up Amberwall, as [Backing up and restoring](#backing-up-and-restoring) shows. Amberwall's data holds the only copy of the router's new password.

### Set up over a cable

The set-up restarts the router and replaces its Wi-Fi, so a computer that reaches the router over that Wi-Fi loses its connection part-way through. When the computer running Amberwall is on the router's Wi-Fi, **What we found** warns: "The computer running Amberwall is connected to this router over Wi-Fi". If the computer uses a private Wi-Fi address, the warning says that too: a private address changes on a new Wi-Fi network, so the set-up can't keep the computer's address.

The fix is a cable. Plug the computer into one of the router's network ports before you start, and best of all before you install Amberwall. A wired connection usually has an address of its own, so check `AW_BIND_ADDR` again (see [Choosing the address](#choosing-the-address)). If it changed, update `.env` and run `docker compose up -d` before you sign in to the router.

If you can't use a cable, tick the box about reconnecting on **Ready to set up your router**. When the router is back, join the computer to the new Wi-Fi network, with the name and password you chose. If the warning said the computer uses a private Wi-Fi address, it has probably got a new address there: put it in `.env` as `AW_BIND_ADDR`, run `docker compose up -d`, and open Amberwall at the new address. On a Mac, leave that network's private Wi-Fi address set to Fixed, as [Choosing the address](#choosing-the-address) explains. If the wizard has shown "The router has not come back" by then, with the words "Connect the computer running Amberwall to your new Wi-Fi network", press **Check again** once the computer has joined.

### If the wizard stops

If a stage fails, the wizard says what happened under one of these titles, with the buttons that fit:

- "Nothing on your router has changed": Amberwall stopped before it changed anything. **Try again**.
- "The set-up did not finish": the router was cleared, and only part of the new configuration took. **Put back what you had**, then **Start again** to change the setting the step names. **Try again** runs the same settings again.
- "Your router is set up, but Amberwall has not checked it yet": **Finish setting up** runs the checks again and saves the settings, without resetting anything. **Put back what you had** and **Try again** are there too.
- "The router was cleared but not set up": the router is back on its factory settings, and the copy of your old settings is still on it. Type its admin password if the step asks for it, and **Try again**.
- "The router has not come back": give it another minute, then press **Check again**. If it stays silent, see [Recovery](#recovery). If the step says the computer running Amberwall still has its old address, don't reset the router: it is probably fine. Unplug the computer's network cable for ten seconds, put its new address in `.env` as `AW_BIND_ADDR` (see [Choosing the address](#choosing-the-address)), run `docker compose up -d`, open Amberwall at the new address, and press **Check again**. If the step says the router's internet cable may go to another router that uses the same addresses, don't reset the router. Unplug its internet cable, wait ten seconds, and press **Check again**. When Amberwall reaches the router, press **Put back what you had** if the step offers it, then **Start again**; otherwise press **Close this set-up**. Then sign in again with the cable still out, choose another range under **More settings**, as [Sign in to the router](#sign-in-to-the-router) describes, and plug the cable back in when the router restarts during the set-up.
- "Amberwall stopped the set-up": the step says why. **Try again**.
- "Your router is back the way it was": **Put back what you had** has worked. **Start again** begins a new set-up.

**Put back what you had** loads the copy Amberwall kept before it started, and the router restarts with the settings it had. It needs the router's old admin password: if the step asks for it, type it under **Router admin password**. The restart can take several minutes. Amberwall waits up to ten minutes for the router to accept that password and answer to the name it had, then says the copy took. If it hears something else, the step says what: nothing at all, the password refused, or another name.

**Try again** prepares the new configuration again, and takes you back to **Ready to set up your router** to confirm. It never replaces the copy of your old settings, which stays the way back. If the router had already been cleared, that step has no **Stop this set-up** (see [Taking over your router](#taking-over-your-router)): press **Set up my router**.

**Close this set-up** is on every one of these steps except "Your router is back the way it was". It changes nothing on your router: Amberwall stops showing the set-up, and the wizard opens on its first step again. If the step offers **Download the settings as text**, save the copy of your router's old settings first if you might want it. It holds your old Wi-Fi passwords, so keep it somewhere safe. On "Your router is back the way it was", **Start again** closes the set-up for you.

If Amberwall has restarted since it last signed in to the router, the step that stopped may ask for the router's admin password, and so may **Ready to set up your router** after **Try again**. Type it under **Router admin password**.

For anything else, see [Recovery](#recovery).

## Backing up and restoring

Amberwall's data holds your settings and history, and the passwords and key Amberwall signs in to your router with. After a take-over the router's built-in admin account is switched off, so this data is your way back in to the router. Keep a backup of it away from the computer running Amberwall.

To back up, run this in the folder with `docker-compose.yml`, while Amberwall is running:

```sh
docker compose exec -T amberwall /amberwalld backup > amberwall-backup-$(date +%F-%H%M%S).tar
```

It writes a file named for the date and time, such as `amberwall-backup-2026-10-01-092000.tar`, so a new backup never replaces an older one. If the command fails, it says why, and the file it leaves is no backup: delete it.

Back up again after every take-over, and after every **Connect** (the **Router** screen's way to sign in to a router Amberwall set up before): each gives the router a new password for Amberwall, which older backups don't have.

A backup holds Amberwall's database, its master key (`master.key`), its certificate (the `tls` folder), `config.yaml` if you have one, and a `MANIFEST.json` describing the backup. It leaves out the `backups` folder of database copies and the `feeds` folder of downloaded lists. If you set `AW_MASTER_KEY`, the backup holds no key, and says so: keep that value with the backup, because without it the backup can't be read.

The file isn't encrypted. Every backup ends with this reminder: "This backup is not encrypted. It holds the passwords and key Amberwall uses to sign in to your router. Keep it somewhere only you can read, away from this computer, and treat it like a password."

Amberwall also copies its database once a day, and keeps the newest 14 copies. They sit with its data on the same disk, so they don't replace a backup.

To restore, use a folder with the `docker-compose.yml` and a filled-in `.env`. Use the same release you backed up, or a newer one: an older release may refuse a database a newer one has used. Restore writes only into empty data, so get that ready first:

- On a new computer: install as in [Install](#install), with the same `AW_MASTER_KEY` if you set one, but don't start Amberwall. In place of `docker compose up -d`, run:

  ```sh
  docker compose up --no-start
  ```

- On the computer that runs Amberwall now: its data has to go first, and the restore replaces all of it. If you might want the current data again, back it up before you go on. Then remove the container and the volume, and make them again, empty:

  ```sh
  docker compose down
  docker volume rm amberwall-data
  docker compose up --no-start
  ```

  If you keep the data in a folder instead (see [Keeping the data in a folder](#keeping-the-data-in-a-folder)), stop Amberwall, and move everything in the folder somewhere safe.

Then restore, with your backup's file name in the second command:

```sh
docker compose stop amberwall
docker compose run --rm -T amberwall restore < amberwall-backup-2026-10-01-092000.tar
docker compose start amberwall
```

The restore ends with "Restored the backup from", the backup's date, and "Start Amberwall." If it refuses, it says why, for example "Amberwall is running. Stop it first." The restored Amberwall has your account, so it asks for no setup code, and its certificate, so your browser sees the same fingerprint as before.

Restore on a computer with the old one's address, or give the new computer that address. When Amberwall sits on the router's internet side, the router may let in only that address (see [A computer on the internet side](#a-computer-on-the-internet-side)). On the router's own network, the router keeps that address for the old computer, so it won't hand it to the new one: set the address on the new computer itself, with the old one switched off. A new address works there too: the next change you review and apply gives it to the router, and until then the router sends its log to the old address.

## Upgrading

1. Read the new release's notes on the [releases page](https://github.com/ATGPlatforms/amberwall/releases). They begin with its entry from the [changelog](../CHANGELOG.md), which says what changed.
2. Back up, as [Backing up and restoring](#backing-up-and-restoring) shows.
3. Open the new release's `docker-compose.yml` and copy its `image:` line, which names the release's version and its digest: `ghcr.io/atgplatforms/amberwall:`, the version, `@sha256:`, then the digest. Put it in place of the `image:` line in your own `docker-compose.yml`, and leave the rest of your file as it is.
4. Fetch the new image, and start it:

   ```sh
   docker compose pull
   docker compose up -d
   ```

If the new release changes how the database is laid out, Amberwall saves a copy of the database first. If it can't save the copy, for example because the disk is full, it stops without changing anything, and says so: free some space, then start it again. To go back to the release you had, see [Going back to an older version](#going-back-to-an-older-version).

## Going back to an older version

If you go back to an older release after an upgrade, the older Amberwall may stop each time it starts, and `docker logs amberwall` shows a message that begins "This database was last used by a newer Amberwall". The newer release changed how the database is laid out, the older one can't read the new layout, and so it has stopped without changing anything.

There are two ways on:

- Run the newer Amberwall again: put the newer release's `image:` line back in `docker-compose.yml`, and run `docker compose up -d`.
- Go back to your data as it was before the upgrade: keep the older release's `image:` line, and restore the backup you made before upgrading, as [Backing up and restoring](#backing-up-and-restoring) shows for the computer that runs Amberwall now. Anything that changed since that backup is lost. The older release can't back up the newer data, so to keep a copy of it first, put the newer release's `image:` line back, run `docker compose up -d`, back up, then put the older line back.

Before a release changes the layout, Amberwall also saves a copy of the database in the `backups` folder of its data, and keeps the newest three. No Amberwall command puts such a copy back, and a backup leaves the `backups` folder out, so the backup you made before upgrading is the way back.

## Recovery

After a take-over, the router's built-in admin account is switched off, and Amberwall's own account, `amberwall`, is the way in. With a backup of Amberwall's data, a new Amberwall picks up where the old one left off (see [Backing up and restoring](#backing-up-and-restoring)).

Without a backup, reset the router with its reset button, which returns it to MikroTik's own settings: hold the reset button while you power the router on, until its user light blinks. Then take the router over again:

- If Amberwall's wizard is still part-way through a set-up, carry on there. Where it asks for the router's admin password, type the one on the router's label.
- Otherwise, start a new Amberwall. On a new computer, install it as in [Install](#install). On the computer that runs Amberwall now, its data has to go first. If you might want the current data again, back it up before you go on. Then, in the folder with `docker-compose.yml`, remove the container and the volume, and start Amberwall again, empty:

  ```sh
  docker compose down
  docker volume rm amberwall-data
  docker compose up -d
  ```

  If you keep the data in a folder instead (see [Keeping the data in a folder](#keeping-the-data-in-a-folder)), stop Amberwall, move everything in the folder somewhere safe, and start it again.

  Then sign in as in [First sign-in](#first-sign-in), and take the router over with the password on its label. Your settings are lost, but the router is not.

If the reset button doesn't bring it back, MikroTik's Netinstall is the last resort.

If the router was reset while Amberwall still has your settings, the **Router** screen says at first that the router is unreachable. A few minutes after the router is back, Amberwall sees that its identity changed: the screen says "Amberwall couldn't confirm your router's identity" and offers **Set up again**. Choose it, then **Disconnect**. Amberwall can't always tell a reset router from one that is switched off, for example when the reset router answers at another address. So if the screen still says only that the router is unreachable ten minutes after the reset, choose **Disconnect this router**, then **Disconnect**. Either way, Amberwall keeps your settings. Then start the wizard from **Set up a router from scratch**: on **What we found**, **Restore your saved settings** puts your settings back on the router.

If a set-up ended with "The router was cleared but not set up" and you won't try again, delete the file `aw-takeover.rsc` from the router, in WinBox under Files. It holds the router's new passwords and every Wi-Fi password in plain text, and Amberwall can't sign in to that router to remove it. The copy of your old settings, a file whose name starts `aw-before-` and ends `.backup`, stays on the router.

To sign in to the router yourself, ask Amberwall for the sign-in details, on the computer running it:

```sh
docker exec amberwall /amberwalld router credentials
```

If Amberwall isn't running, run this instead, in the folder with `docker-compose.yml`:

```sh
docker compose run --rm amberwall router credentials
```

It prints:

- `AW_ROUTER_HOST`: the router's address;
- `AW_ROUTER_USER` and `AW_ROUTER_PASSWORD`: the `amberwall` account and its password;
- `AW_ROUTER_FINGERPRINT` and `AW_ROUTER_SSH_FINGERPRINT`: the fingerprints of the router's web certificate and of its SSH key;
- `AW_ROUTER_BACKUP_PASSWORD`, when there is one: the password of the copy of your old settings.

Sign in with WinBox as `amberwall`, with that password, from a computer on your main network (called Home unless you renamed it). Keep these details as safe as a backup: they open your router.

To connect Amberwall to this router again after a Disconnect, or from a new Amberwall without a backup, use **Connect to a router Amberwall already set up** on the **Router** screen. The address is `AW_ROUTER_HOST`, the user `amberwall`, the password `AW_ROUTER_PASSWORD` and the web certificate fingerprint `AW_ROUTER_FINGERPRINT`. Amberwall gives its account a new password and key when it connects, so the details you saved stop working: run the command again, keep the new ones, and back up.

## Routers and versions

Amberwall is tested on the MikroTik hAP ax3, which RouterOS calls `hAP ax^3`.

It needs RouterOS 7.24.1 or newer: 7.24.1 is the oldest version Amberwall runs on, and 7.24.5 is the newest it has been tested with. On an older version, the wizard and **Connect** stop, and say how to update the router:

- If the router has internet: in WinBox, System, then Packages, then Check For Updates; set Channel to stable, then Download&Install.
- If it hasn't: on your computer, download RouterOS for the router's architecture from MikroTik's [download page](https://mikrotik.com/download), with the extra packages. WinBox shows the architecture under System, then Resources. Drag every package listed under System, then Packages, all at the new version, into WinBox's Files (or first uninstall the packages you don't use, and restart once), and restart with System, then Reboot. RouterOS updates every installed package together, so a package left at the old version stops the update.

Then press **Check again** in the wizard, or **Connect** again. On a newer version, the wizard only warns: newer versions usually work, and if the set-up fails, Amberwall can put your old settings back.

Other MikroTik models run in experimental mode. **What we found** says "Amberwall hasn't been tested on the", then the model, then "If setting it up fails, Amberwall offers to put back the settings the router has now. If that fails too, the router's reset button returns it to MikroTik's own settings." Amberwall won't set the router up until you tick **I understand. Set this router up anyway.**

On any model, the hAP ax3 included, the set-up stops when the router:

- runs RouterOS older than 7.24.1;
- is locked in device mode "home", its most restricted mode (the step says how to unlock it);
- has less than 1 GB of memory;
- has Wi-Fi run by MikroTik's older `wireless` package. Install the newer Wi-Fi package (wifi-qcom or wifi-qcom-ac) in its place if it supports the model, or uninstall `wireless` if you don't use the router's Wi-Fi;
- has no Ethernet port, or gets its internet over a VLAN, mobile data, Wi-Fi or a tunnel: the internet has to come in on an Ethernet port;
- has one Ethernet port and no Wi-Fi Amberwall can set up, which leaves nothing for your home once the internet has that port.

The router also needs an admin password: the wizard won't use a router that has none.

## A computer on the internet side

The computer running Amberwall usually sits on the router's own network. It can also sit on the router's internet side, for example on the network of your internet provider's router. The router then has to let Amberwall in on its internet port, and the set-up opens as little as it can: there, the router lets in SSH and HTTPS (TCP ports 22 and 443) from Amberwall's addresses only, and WinBox not at all.

Which addresses it lets in:

- When the network on the internet side is private, which means all of it is inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, and it holds both the router's internet address and the computer running Amberwall, the router lets in that whole network. Amberwall can then still reach the router if its computer's address changes, and anyone on that network can try to sign in to the router's SSH and web service, though they still need a password.
- Otherwise, the router lets in only the address of the computer running Amberwall.

**What we found** says which. Either way, give the computer running Amberwall and this router's internet port fixed addresses on the router upstream: Amberwall reaches the router at the address you signed in with, and the router knows Amberwall by its address.

## Behind a reverse proxy

A reverse proxy is a web server that takes requests and passes them on to Amberwall. Amberwall then sees every request come from the proxy, unless you tell it to trust the proxy. In `.env`, remove the `#` in front of `AW_TRUSTED_PROXIES=` and set it to the proxy's address, or to several addresses and ranges separated by commas, then run `docker compose up -d`. Amberwall then reads each browser's own address from the `X-Forwarded-For` header the proxy adds. An entry that isn't an address or a range stops Amberwall from starting, and the log says which. There is more in [AW_TRUSTED_PROXIES](configuration.md#aw_trusted_proxies).

This matters because sign-in attempts are limited to 5 a minute from one address, and without it everyone behind the proxy shares that limit. Until you set it, Amberwall logs "a request came through a proxy that is not trusted (from …)" at most once an hour. The address in brackets is the one to trust.

- Point the proxy at `https://` followed by your `AW_BIND_ADDR` and `:8443`: Docker publishes Amberwall on that address only. Amberwall's certificate is its own, so have the proxy trust it.
- Amberwall reads only `X-Forwarded-For`, not `Forwarded` or `X-Real-IP`.
- Don't trust every address (`0.0.0.0/0`): any client could then choose its own address. Amberwall logs a warning if you do.

Docker Desktop, and rootless Docker as it is set up by default, replace each browser's address with a gateway address before it reaches Amberwall, and no header carries the original. Then every browser shares one sign-in limit, and `AW_TRUSTED_PROXIES` can't help. Rootless Docker can keep each browser's address with the slirp4netns port driver, with pasta and the implicit port driver, or with RootlessKit 3.0 or later and `"userland-proxy": false`. Docker's [rootless troubleshooting page](https://docs.docker.com/engine/security/rootless/troubleshoot/) shows how.

## Verifying an image

Every release image is signed when GitHub builds it. To check one, you need [cosign](https://docs.sigstore.dev/), the Sigstore project's tool.

The release notes, under "The image", give the image's digest (a fingerprint of the image, starting `sha256:`) and the `cosign verify` command for that release. Copy the command from the notes and run it. It passes only when the image with that digest was signed by Amberwall's release workflow on GitHub, run for that release's tag. The digest is the one the `image:` line of the release's `docker-compose.yml` names, so a pass covers the image your compose file pulls.

## Where to find the version

- At the foot of every screen: "Amberwall", then the version, "Free software under the AGPL" and "Source code".
- At `/healthz`, which answers without a sign-in: open `https://` followed by your `AW_BIND_ADDR` and `:8443/healthz`. It gives the version, and the commit it was built from.
- From the program itself:

  ```sh
  docker exec amberwall /amberwalld version
  ```

  It prints its own name, the version and, in brackets, the commit.

## Limitations

- After the take-over, Amberwall refuses a change that would leave its own computer's address outside every network the router serves, such as a new address range for the network that computer is on.
- IPv6 is off unless you turn it on (**Use IPv6**). With it on, some of Amberwall's controls work on IPv4 only: pausing a device, device and group rules, keeping lookups on the router, and the threat lists. Over IPv6, a device can get around them.
- A website allow applies to every device, at all times: it can't have times, or be limited to some devices.
- The router sends its log to Amberwall over UDP, which doesn't resend a lost message, so a log line can go missing.
- On Docker Desktop, and on rootless Docker as it is set up by default, the router's log reaches Amberwall from Docker's own address instead of the router's. Amberwall can't tell those lines from another device pretending to be the router, so it drops them. The **Router** screen's **Health** card says so, and so does the **Is my router secure?** card when it next checks. Without the log, Amberwall goes without:
  - the alert about repeated failed sign-ins to the router, and the check for changes made outside Amberwall that a sign-in to the router starts: the daily check still runs;
  - the names your devices look up, under **Lookups** on **Protect** and on each device's page, and the blocked lookups that **Home** counts;
  - the connections the firewall blocks: the **Threats** cards on **Protect** and on each device's page, the threat connections that **Home** counts, and the alerts when a device tries to reach a dangerous address or scans other devices;
  - the **Lookups leave the router encrypted** check: without the log, it has nothing to go on.

## Questions

### Does the internet keep working when Amberwall's computer is off?

Yes. The router runs your network itself, with the settings Amberwall gave it: it routes your traffic, hands out addresses, runs the Wi-Fi and answers lookups. Rules with times follow the router's own clock. While Amberwall is off:

- a pause with an end time doesn't end on time: it ends when Amberwall is back;
- the threat lists and the lists of encrypted-DNS servers live only in the router's memory, so a router restart empties them until Amberwall loads them again, and they lapse after a week without Amberwall.

### Can I still use WinBox or the router's own pages?

Yes, from a computer on your main network: WinBox, SSH and the router's web pages over HTTPS answer there. Telnet, FTP, the plain-HTTP pages and the API services are switched off. The built-in admin account is switched off too, so sign in as `amberwall`, with the password the command in [Recovery](#recovery) prints. Don't change that account's password: Amberwall signs in with it. If someone does, the **Router** screen says Amberwall can't sign in to your router, and how to connect it again.

Amberwall checks the router once a day for changes made outside it, and again when you press **Check now** on **Manage configuration**. It lists them there, under **Changes made outside Amberwall**. **Ignore this** tells Amberwall to leave a change alone. **Put the router back** prepares a change that puts Amberwall's settings back, for you to review; tick **Also remove anything that was added** first to remove what was added by hand as well. If someone added by hand exactly what Amberwall would add, such as a network port put back on its own network, Amberwall takes it over instead, ticked or not.

### What does Amberwall send off my network?

The README's [What leaves your network](../README.md#what-leaves-your-network) lists every connection Amberwall makes.

### Can I move Amberwall to another computer?

Yes. Back up on the old computer, stop Amberwall there with `docker compose down`, and restore on the new one, as [Backing up and restoring](#backing-up-and-restoring) shows. Give the new computer the old one's address, as that section's last paragraph explains, and use it for `AW_BIND_ADDR`. If you set `AW_MASTER_KEY`, use the same value on the new computer.

### How do I stop using Amberwall?

1. Run the command in [Recovery](#recovery) that prints the router's sign-in details, and keep what it prints. The router's admin account is switched off, so the `amberwall` account is the way in, and once Amberwall has forgotten the router, it can't print them again.
2. On the **Router** screen, choose **Disconnect this router**, then **Disconnect**. Amberwall forgets the router. Nothing on the router changes, and it carries on with the settings it has.
3. If you want the router's old settings back, the copy Amberwall kept is on the router, in a file whose name starts `aw-before-` and ends `.backup`, locked with the password printed as `AW_ROUTER_BACKUP_PASSWORD`. Or reset the router with its reset button, to MikroTik's own settings.
4. Stop Amberwall and delete its data, which holds the router's sign-in details:

   ```sh
   docker compose down
   docker volume rm amberwall-data
   ```
