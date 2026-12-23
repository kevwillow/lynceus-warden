# LoRa alert link

Send alerts from one Lynceus box to another over a Meshtastic LoRa radio, with no internet at
either end. Optional, and off until you set it up.

⚠️ **This is the only part of Lynceus that transmits.** Read "What it gives away" before you turn
it on.

Tested on 2026-12-21 between two Heltec V3 radios (firmware 2.7.26) at one site, one on a PC
and one on a Raspberry Pi. An alert took about 6 seconds to arrive and be confirmed, and six at once
took 36. Killing the collector, or cutting its radio off for 100 seconds, delayed an alert and did not
lose or repeat it. Not tested: range, several outposts, and the systemd services.

## What you need

- Two Meshtastic radios, each on USB. Firmware 2.7.15 or newer (older versions have a known
  encryption flaw, CVE-2025-53627). Below 2.5 it cannot work.
- Two boxes with Lynceus installed. The **outpost** detects and sends. The **collector** receives,
  stores each alert once, and pushes it to ntfy if ntfy is configured there. A push that fails is
  tried again every minute until the alert is a day old. After a crash the same push can arrive twice.
  If an outpost comes back before the notice that it was unreachable got through, neither is sent.

## Set it up

On each box, install with the extra (an existing install is updated and keeps its config), then
answer the questions. Do the collector first:

```sh
sudo ./install.sh --system --with-mesh
```

```sh
sudo lynceus-mesh-setup
```

It finds the radio, shows each change before making it, and can be run again. In order:

1. **Collector:** let it make a new private channel. It writes the channel to
   `/etc/lynceus/mesh-channel.url`.
2. **Outpost:** copy that file over and run `sudo lynceus-mesh-setup --channel FILE`. It prints the
   commands that copy the outpost's signing key back to the collector.
3. **Collector:** run those commands, then run setup again and pick the outpost as the other end.
4. Delete both copies of the channel file. It holds the key.

The radios have to hear each other before you can pick one from the list. If a radio is not listed
yet, setup stops there: turn both on, wait a few minutes, and run it again.

For a script or an AI assistant, every question has an option (`lynceus-mesh-setup --help`), `--yes`
agrees to every change, and `--dry-run` shows the changes without making them:

```sh
sudo lynceus-mesh-setup --role outpost --port auto --channel FILE --node-id o1 --peer 123456789 --dry-run
```

## Set it up by hand

The same thing without the setup command. Paths are for a system install. Do steps 1 to 3 on both
boxes.

1. Install with the extra. On an existing install this updates it and keeps your config:

   ```sh
   sudo ./install.sh --system --with-mesh
   ```

2. Find the radio, and use the long path it prints. It stays the same when you replug the radio:

   ```sh
   ls /dev/serial/by-id/
   ```

3. Set the radio up. Only one program can use the port at a time, so stop the phone app or the
   Lynceus mesh service first. Replace `PORT` with the path from step 2:

   ```sh
   m() { sudo /opt/lynceus/.venv/bin/meshtastic --port PORT "$@"; }
   m --set lora.region US        # your region; the radio stays silent without one
   m --ch-index 0 --ch-set module_settings.position_precision 0
   m --set position.position_broadcast_secs 86400
   m --set position.position_broadcast_smart_enabled false
   ```

   Then give both radios the same private channel. On the first radio make a new key, and print the
   link that carries it:

   ```sh
   m --ch-index 0 --ch-set psk random
   m --qr
   ```

   On the second radio, use that link. It also copies the first radio's LoRa settings:

   ```sh
   m --seturl 'https://meshtastic.org/e/#...'
   ```

   ⚠️ That link **is** the key. `--qr` and `--info` both print it, so don't paste their output into a
   chat, an issue or an AI assistant. Leave ham mode (`--set-ham`) off: it turns encryption off.

4. Get each radio's node number. Wait until each one lists the other, because the encryption needs
   the other radio's public key:

   ```sh
   m --nodes
   ```

   The node ID looks like `!1a2b3c4d`. The number Lynceus wants is that value in decimal:

   ```sh
   printf '%d\n' 0x1a2b3c4d
   ```

5. On the outpost, make its signing key. Pick a short name that does not name the place, because it
   goes on air. The command prints how to copy the key to the collector; do those steps:

   ```sh
   sudo lynceus-mesh-keygen o1
   ```

6. On the outpost, add this to `/etc/lynceus/lynceus.yaml`:

   ```yaml
   mesh:
     enabled: true
     node_id: o1
     port: /dev/serial/by-id/...
     dest_node: 123456789        # the collector radio's number
   ```

   ```sh
   sudo systemctl restart lynceus.service
   sudo systemctl enable --now lynceus-mesh-bridge.service
   ```

7. On the collector, add this instead. Leave `mesh.enabled` out:

   ```yaml
   mesh:
     port: /dev/serial/by-id/...
     collector:
       allowed_nodes: [987654321]   # the outpost radio's number
   ```

   ```sh
   sudo systemctl enable --now lynceus-mesh-collector.service
   ```

8. Check it. This names anything that is wrong, with the fix. Run it on both boxes:

   ```sh
   sudo lynceus-mesh-doctor
   ```

   On the collector, this lists what has arrived. The outpost should show up within a minute or two
   of its bridge starting:

   ```sh
   sudo -u lynceus lynceus-mesh-collector --config /etc/lynceus/lynceus.yaml --list
   ```

   To send a test alert from the outpost, stop its bridge first, because only one program can use
   the radio. The collector stores the test and does not push it to ntfy:

   ```sh
   sudo systemctl stop lynceus-mesh-bridge
   sudo lynceus-mesh-doctor --send-test
   sudo systemctl start lynceus-mesh-bridge
   ```

The doctor's exit code is 0 for healthy, 1 for degraded and 2 for broken. `--json` prints the same
results for a script or an AI assistant; they hold no key.

Every setting is in [`CONFIGURATION.md`](CONFIGURATION.md) under `mesh`.

## When it doesn't work

Run `sudo lynceus-mesh-doctor`, then read the log (`lynceus-mesh-collector` on the other end):

```sh
sudo journalctl -u lynceus-mesh-bridge -n 50
```

| What you see | What to do |
|---|---|
| `the mesh extra is not installed` | Run step 1 again with `--with-mesh`. |
| `radio unavailable` | Check the port path, the cable (some only charge) and that no phone app or `meshtastic` command holds the port. It keeps trying every 30 seconds, and alerts wait. |
| `the radio did not answer within …` | The radio hung while the service was opening, using or closing it. The service exits and systemd starts it again after 30 seconds; alerts wait. If it keeps happening, unplug the radio and plug it back in. |
| `used alert number … again` | The outpost's database was restored from a backup, so its numbering started again from there. The collector keeps both alerts. |
| The unit fails with status `216/GROUP` | Your system has no `dialout` group. Run `sudo systemctl edit lynceus-mesh-bridge` and set `SupplementaryGroups=` to the group that owns the port. |
| `cannot use the key` | The message says which file and why. The service reads it as the `lynceus` user. |
| The service stopped and did not restart | It exited with status 2: something in the setup needs fixing. The last log line says what. |
| The collector lists an outpost as unknown / unreachable | Its heartbeats stopped: none for 3.5 intervals of listening, which is 1 h 45 min unless you changed `hb_interval_s`. If the collector's radio comes and goes, the report takes longer, and it cannot come at all while the radio never stays for one interval and a sixth. It does not mean nothing was detected there. An outpost that has a key file and has never been heard is reported once, after the collector has listened that long, and `--list` shows it as never heard. If every outpost goes quiet at once, suspect the collector's own radio: a radio that hangs while idle looks the same. Unplug it and plug it back in. |
| `time unverified` beside an alert | The outpost's clock was not synchronised when it sent the alert. |

If the collector is off or out of range, the outpost keeps trying for 24 hours, counted
again from each restart of its bridge; `mesh.max_attempts` tries end it in any case. The alert always
stays in the outpost's own database.

## What it gives away

- **Where the box is.** Each alert is a few seconds of radio, plus a heartbeat every half hour.
  Someone with a direction finder can locate it. Keep the antenna away from what it protects. A
  longer `hb_interval_s` (the same on both ends) means fewer transmissions and slower notice that a
  box has gone quiet.
- **When alerts happen.** The messages are encrypted, but their timing is visible.
- **What is in a message:** the rule type, the severity, the time, the outpost's name, two counters
  and, for a match from the Argus list, that record's id. Never a MAC, a network name or the alert
  text.
- **The Argus id can be reversed** by anyone who can read the message, because it is a hash of the
  identifier with no secret in it. For the public list that gives away little. Don't import a private
  list of identifiers that uses Argus-style ids on a box with this link.

## Licence

The extra installs `meshtastic`, which is GPL-3.0-only. See
[`COMMERCIAL-LICENSE.md`](../COMMERCIAL-LICENSE.md).
