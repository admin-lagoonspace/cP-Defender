# Installing ServerScrub

Security suite for cPanel/WHM servers and standalone Linux servers.
Malware scanning, firewall management, WAF, rootkit detection and real-time
file monitoring.

---

## Requirements

| | |
|---|---|
| Access | **root** (SSH). The WHM plugin registers system-wide. |
| OS | AlmaLinux 8/9, Rocky Linux 8/9, Debian 12/13, Ubuntu 22.04/24.04 (what the installer is tested on; others ask before installing). cPanel hosts are RHEL-family (AlmaLinux, CloudLinux, CentOS, RHEL). |
| PHP | 7.4 or newer, with `sqlite3` and `pdo` |
| Tools | `curl` or `wget`, and `unzip` — the installer fetches these if missing |
| Disk | ~50 MB, plus room for quarantine and logs |

You do **not** need to install ClamAV first. If it is present the scanner uses
it; if not, pattern-based scanning is used until you install it.

---

## Install

SSH in **as root** and run one line:

```bash
bash <(curl -fsSL https://serverscrub.com/serverscrub/code/get.sh)
```

If the box has `wget` but not `curl`:

```bash
bash <(wget -qO- https://serverscrub.com/serverscrub/code/get.sh)
```

That is the whole install. It detects whether this is a cPanel server or a
plain Linux server and configures itself accordingly.

### What it does

1. Fetches the release manifest and verifies the download's SHA-256
2. Installs to `/usr/local/serverscrub/`
3. **cPanel host** — registers the WHM plugin, adds the Apache alias, installs
   the per-account plugin for both themes
   **Plain Linux** — starts a self-contained dashboard on port `31150`
4. Installs cron jobs (hourly quick scan, nightly full scan, weekly signature
   update) and the real-time monitor service
5. Runs a self-test and reports the result

Takes 1–3 minutes.

---

## After installing

**cPanel / WHM**

> WHM → Plugins → **ServerScrub Security**

or directly: `https://your-server-hostname/serverscrub/`
Sign in with your existing WHM credentials — no separate account.

**Standalone Linux**

> From your computer: `ssh -N -L 31150:127.0.0.1:31150 root@your-server`, then open `http://localhost:31150/`. Since 4.41.1 a new install answers on 127.0.0.1 only; `serverscrub panel` shows the address.

The installer prints the admin username and password when it finishes. If you
did not choose a password it generates one and shows it in a box at the end —
**save it before closing the terminal**, it is not stored in plain text
anywhere.

---

## Unattended / scripted installs

Piping to `bash` makes the installer fully non-interactive — it detects the
mode and never prompts:

```bash
curl -fsSL https://serverscrub.com/serverscrub/code/get.sh | bash
```

Force a mode instead of auto-detecting:

```bash
curl -fsSL .../get.sh | bash -s -- --mode cpanel
curl -fsSL .../get.sh | bash -s -- --mode standalone
```

Set the standalone admin password yourself. Use the environment variable, not
the flag — command-line arguments are visible to any user via `ps`:

```bash
curl -fsSL .../get.sh | SG_ADMIN_PASS='your-password' bash -s -- --mode standalone
```

Other options, passed straight through to the installer:

| Option | Effect |
|---|---|
| `--mode cpanel\|standalone` | Skip auto-detection |
| `--admin-user NAME` | Standalone admin username (default `admin`) |
| `--no-deps` | Do not install OS packages |
| `SG_VERSION=3.7.1` | Install a specific version instead of latest |

---

## Verify the install

```bash
serverscrub status
serverscrub version
```

Or re-run the self-test:

```bash
bash /usr/local/serverscrub/test.sh
```

---

## Updating

```bash
bash /usr/local/serverscrub/update.sh
```

Your database, settings, quarantine and logs are preserved, and a backup is
written to `/var/backups/serverscrub/` before anything changes.

Non-interactive, or pinned to a version:

```bash
bash /usr/local/serverscrub/update.sh --yes
bash /usr/local/serverscrub/update.sh --version 3.7.1
```

---

## Uninstalling

```bash
bash /usr/local/serverscrub/uninstall.sh
```

Removes services, cron jobs, firewall rules, Apache config, WHM registration,
the database and the install directory. Packages (PHP, ClamAV, EPEL) stay.

- **The quarantine is kept** unless you type `delete` at the prompt or pass
  `--delete-quarantine`. Either way, the original path of every quarantined
  file is written to `/root/serverscrub-quarantine-originals-<date>.tsv` first.
- Before it finishes it checks that firewalld (if used) is running, that the
  server can make outgoing connections and that the SSH port is open. If a
  check fails, keep your SSH session open until it is fixed.
- **Last step: reboot the server when convenient** (`reboot`). The uninstaller
  never reboots by itself; a reboot confirms the server starts cleanly without
  ServerScrub.

---

## If something goes wrong

**"Run as root"** — you are not root. Use `sudo -i` first.

**Install command returns 404 or cannot connect** — the installer falls back to
GitHub automatically, so try it explicitly:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/admin-lagoonspace/cP-Defender/main/get.sh)
```

**Plugin missing from the WHM menu** — cPanel caches its navigation. Log out of
WHM and back in. If it is still absent:

```bash
/usr/local/cpanel/scripts/restartsrv_cpsrvd
```

**Checksum mismatch** — the download was corrupted or tampered with. The
installer aborts rather than proceeding. Re-run it; if it persists, report it.

**Logs**

```
/usr/local/serverscrub/logs/
```

---

## Where things are installed

| Path | |
|---|---|
| `/usr/local/serverscrub/` | Application, database, quarantine, logs |
| `/etc/cron.d/serverscrub` | Scheduled scans |
| `/etc/systemd/system/serverscrub-monitor.service` | Real-time monitor |
| `/usr/bin/serverscrub` | Command-line interface |
| `/var/backups/serverscrub/` | Pre-update backups |

On cPanel hosts the plugin also registers under `/var/cpanel/apps/` and
`/usr/local/cpanel/`. Nothing but registration stubs live there, so a cPanel
update cannot remove the application. The uninstaller reads
`/usr/local/serverscrub/install-manifest.env`, which records every path
touched, so it removes exactly what was added.
