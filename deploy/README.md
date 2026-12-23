# Lynceus systemd deployment

> **Most operators want [install.sh](../install.sh)**. See the [README install section](../README.md#installation). It sets up the venv, lays the units down, and creates the system user with the right perms in one step. The manual pip path below is here for operators who explicitly want to do the steps themselves (e.g., custom prefix, packaging into a container, debugging install.sh's logic against the canonical recipe).

Terse install steps for the manual wheel-install path. The full guide lives in the project README.

## Prerequisites

A Linux host (Raspberry Pi OS or any systemd-based distro), Python 3.11+, and a built `lynceus-*.whl`. Kismet is optional. Lynceus can run against a fixture for testing.

## Install steps

1. `sudo useradd --system --user-group --home /var/lib/lynceus --shell /usr/sbin/nologin lynceus`
2. Create the data and config folders:
   - `sudo install -d -o lynceus -g lynceus -m 0750 /var/lib/lynceus`
   - `sudo install -d -o root -g lynceus -m 0750 /etc/lynceus`

   For an existing manual install, stop Lynceus before changing its files:

   ```sh
   sudo systemctl stop lynceus lynceus-ui
   pgrep -u lynceus
   ```

   The second command must print nothing. Then:

   ```sh
   sudo chown -R root:lynceus /etc/lynceus
   sudo chmod 0750 /etc/lynceus
   sudo find /etc/lynceus -type d -exec chmod 0750 {} +
   sudo find /etc/lynceus -type f -exec chmod 0640 {} +
   ```

   Then check that the settings in it are the ones you want.

   Then start it again: `sudo systemctl start lynceus lynceus-ui`
3. `sudo pip install /path/to/lynceus-*.whl` (installs `/usr/local/bin/lynceus`)
4. `sudo install -m 0640 -o root -g lynceus config/lynceus.example.yaml /etc/lynceus/lynceus.yaml` and edit it
5. `sudo install -m 0644 deploy/lynceus.env.example /etc/lynceus/lynceus.env` (optional; uncomment as needed)
6. `sudo install -m 0644 deploy/lynceus.service /etc/systemd/system/lynceus.service`
7. `sudo systemctl daemon-reload && sudo systemctl enable --now lynceus.service`

## How these files differ from `systemd/`

`install.sh --system` installs the units in `systemd/`, never the ones here. Both sets run the same programs with the same sandbox settings. The differences are:

| | `systemd/` (install.sh) | `deploy/` (these steps) |
| --- | --- | --- |
| Program location | `/opt/lynceus/.venv/bin/` | `/usr/local/bin/` |
| Logs | files in `/var/log/lynceus/` | the journal (`journalctl`) |
| `/etc/lynceus/lynceus.env` | not read | read if it exists |
| Data and log directories | created by install.sh | created by systemd |
| Starting the UI | also starts the daemon | starts only the UI |
| Memory and CPU limits | none | daemon 256M and 50%, UI 128M and 25% |

`tests/test_service_files_match.py` fails on any other difference. To change a setting, change it in both sets, or add the difference to the list in that test and to this table.

## Bluetooth

The optional BLE bridge talks to BlueZ over the system D-Bus. BlueZ's own policy lets any local user do that, so the `lynceus` user does not need the `bluetooth` group, and the units don't ask for it: systemd refuses to start a unit that names a group the machine doesn't have.

If the log shows `org.freedesktop.DBus.Error.AccessDenied` for `org.bluez`, this machine has a stricter policy. If that policy allows the `bluetooth` group, run `sudo usermod -aG bluetooth lynceus` and restart the service.

## Verify

- `journalctl -u lynceus.service -f`. Should show steady poll activity.
- Trigger an ntfy test: `sudo -u lynceus lynceus-seed-watchlist --db /var/lib/lynceus/lynceus.db --threat-ouis` and confirm an alert lands on your configured topic.

## Web UI (optional)

There is a separate `lynceus-ui` process that serves a web page where you can see what Lynceus recorded, save settings and allowlist entries, and acknowledge alerts. Install it with `deploy/lynceus-ui.service` (it uses the same systemd hardening as the main `lynceus` service) and visit `http://127.0.0.1:8765` from the Pi itself. By default it only listens on localhost, on purpose. If you want to reach it from another machine, first set a password with `sudo -u lynceus lynceus-ui-passwd --config /etc/lynceus/lynceus.yaml`. Then set both `ui_bind_host` and `ui_allow_remote: true` in `lynceus.yaml` and restart `lynceus-ui`. Without a password it refuses to start on any address but localhost. The password does not encrypt anything: the UI is plain HTTP, so anyone who can listen on the network can read the password and everything the pages show. Don't expose it to a network you don't trust.
