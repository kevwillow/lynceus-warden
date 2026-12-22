# Review: several processes sharing one database

Review only. No product code was changed. Base: `main` at `3e4bd2a`.
Scope: the poller, the BLE bridge and the web UI, all writing one SQLite file in WAL mode through `src/lynceus/db.py`.

**Overall risk: medium.** No database corruption was seen, and ordinary duplicate-alert races are already closed. The main theme here is lost alerts: a one-time detection can be dropped for good when a write times out, or when the process stops at the wrong moment.

One correction to the brief: the BLE bridge is not a separate process in production. It is a thread inside the poller, with its own `Database` and its own connection (`poller.py:3914`). To SQLite it is still a separate writer. It dies when the poller dies.

## Findings

| # | Severity | Finding | Verified how |
|---|---|---|---|
| 1 | Medium | A first-seen alert is lost for good if the poller fails or dies between storing the device and storing the alert | 5 of 16 lock trials, 8 of 40 kills |
| 2 | Medium | The BLE bridge throws away its whole window when the database is locked | Reproduced, with control |
| 3 | Medium | An alert saved just before the process dies is never pushed | 3 of 25 kills |
| 4 | Medium | Stopping the service while ntfy hangs drops BLE devices already heard | Reproduced, with control |
| 5 | Low (severe result, old versions only) | Two services migrating at once can leave the database missing schema for good | 10 of 50 and 7 of 20 starts |
| 6 | Low | Evidence for an alert is silently missing after a lock | 1 of 12 trials |
| 7 | Low | Shadow-rule counts lose updates | 1000 of 2000 counted |
| 8 | Low | The same watchlist entry can be stored twice with different severities | 2 of 300 |

"Lock trial" means a second process held the write lock for 5.5 s, longer than the 5 s `busy_timeout` (`db.py:665`).
**I did not find a normal product action that holds the lock that long on this machine.** A slow SD card, a paused process or someone's own SQLite shell could; that part is assumed. The kill results need no lock, only a power cut or a hard kill.

### 1. A first-seen alert can be lost for good (medium)

`poller.py:709-714`, `poller.py:1344`, `poller.py:1407`

`process_observation` reads whether the device is new, saves the device in one transaction, and saves the alert in a later one. If anything fails between them, the watermark is held and the device is fetched again, as designed. But by then the device row exists, so it is no longer "new" and `new_non_randomized_device` does not fire. That rule is on in the shipped `config/rules.yaml`.

Scenario: a car passes once, the scanner loses power just after storing the device. After restart Kismet still reports it, but no alert is ever raised. The device shows on `/devices` and nothing says an alert was missed.

Evidence (`r1.py`, `r1b.py`). 300 new devices, six ticks, a second process taking the lock once at a random moment:

```
seed=0 hold=0.0s devices=300 alerted=300 pushes=300 never_alerted=[] alerts_without_evidence=0 sightings=300
seed=9 hold=5.5s devices=300 alerted=299 pushes=299 never_alerted=['aa:bb:cc:00:00:9e'] alerts_without_evidence=0 sightings=600
seed=16 hold=5.5s devices=300 alerted=299 pushes=299 never_alerted=['aa:bb:cc:00:00:28'] alerts_without_evidence=0 sightings=600
```

Seeds 9, 10, 11, 12 and 16 each lost one alert; the other 11 lost none. Killing the poller mid-tick instead, with no lock involved:

```
8/40 random kills left a device stored but never alerted on; watermark at restart was unset, all 300 re-fetched
```

Tried to disprove it: the same trials with a watchlist rule lost 0 of 12, because that rule matches again on the retry. So the hold-and-retry works, and the loss is limited to rules that fire once.

Side effect, already accepted in the code comments: the retry stores every device in that window again, which is why sightings doubled to 600.

Possible fix: save the device and its first-seen alert in one transaction, or record "first-seen alert still owed" with the device. Risk of that change: medium, it is the main alert path.

### 2. The BLE bridge drops its window when the database is locked (medium)

`bridges/ble.py:453`, `bridges/ble.py:486`

`_flush` empties the buffer first, then processes each device. A failure is logged and skipped. The poller has a watermark to retry from; the bridge has nothing.

Scenario: a watchlisted tracker is heard in one window while the database is locked. No device row, no alert, one WARNING line. If the device stays nearby, a later window catches it.

Evidence (`r2.py`), one watchlisted device heard once, then two more windows and two poll ticks with the lock free:

```
hold=0s devices=1 alerts=1 pushes=1
hold=6s devices=0 alerts=0 pushes=0
```

Possible fix: put failed entries back in the buffer for a small number of windows. Risk: low, about 10 lines, but keep the address cap and a retry limit.

### 3. An alert saved just before the process dies is never pushed (medium)

`db.py:2772`, `poller.py:1344` to `poller.py:1472`

The alert row is saved first. The send attempt is counted in a second transaction. The retry sweep only picks up rows with `notify_attempts >= 1`, on the reasoning that a row at 0 belongs to a writer still working on it. If that writer is dead, nobody owns the row.

Only a repeat of the same hit within the dedup window rescues it. A BLE device heard once, or a first-seen rule, has no repeat.

Evidence (`r3.py`), the process killed at a random moment, then restarted and run for an hour of ticks:

```
trial 3: undelivered (id, attempts) at kill=[(32, 1)]  still undelivered after 1 h of ticks=[]
trial 6: undelivered (id, attempts) at kill=[(117, 0)]  still undelivered after 1 h of ticks=[(117, 0)]
trial 12: undelivered (id, attempts) at kill=[(110, 0)]  still undelivered after 1 h of ticks=[(110, 0)]
trial 22: undelivered (id, attempts) at kill=[(46, 0)]  still undelivered after 1 h of ticks=[(46, 0)]
3/25 random kills left an alert that is never pushed; integrity=[('ok',)]
```

Every row at 1 attempt was delivered and every row at 0 was not, which isolates the cause. The row does stay in the undelivered count on `/settings`, so it is not fully silent.

Possible fix: let the sweep also take rows at 0 attempts once they are clearly too old to be in progress. The 30 s minimum age already used may be too short: a writer can spend 5 s or more on each of several locked writes first. Risk: low, one query. The claim step already stops two writers from both claiming attempt 0.

### 4. Stopping the service while ntfy hangs drops BLE devices already heard (medium)

`poller.py:220`, `poller.py:3951`, `bridges/ble.py:675`

On stop, the poller waits 10 s for the bridge thread, then exits. Each push to a hanging ntfy server takes up to 10 s, and the bridge cannot see the stop request until its current flush ends. Whatever is left in that flush dies with the thread.

Evidence (`r12.py`): the real `Poller.run_forever` and bridge thread, a fake scanner, a local server standing in for ntfy, six watchlisted devices:

```
ntfy hangs=False: exit=0 0.5s after SIGTERM; 6 devices heard, stored=6 alerts=6 status=[('stopped',)]
ntfy hangs=True: exit=0 10.6s after SIGTERM; 6 devices heard, stored=2 alerts=2 status=[('stopped',)]
```

Four of six were never stored, and the status reads as a clean stop. The only trace is one "did not stop within 10.0s" warning.

Possible fix: when stopping, store the remaining devices and alerts without sending, and let the retry sweep push them after restart. That needs finding 3 fixed first. Risk: medium.

### 5. Two services migrating at once can damage the schema (low for current users)

`db.py:1267-1280`

BACKLOG already lists "the two daemons can migrate concurrently on upgrade". What was not recorded is the result. Each process reads the list of applied migrations once, then runs the missing ones. A slow process can re-run an old table rebuild after the fast one has finished everything. The rebuild uses the old column list, commits, and only then fails. The database is now stamped as current but is missing newer parts, and no restart repairs it.

| Starting schema | Released as | Result of simultaneous starts |
|---|---|---|
| 28 | v1.0.0 to v1.6.0 | 20 of 20 correct in the end. One service can crash once and restart |
| 20 | v0.6.1 | 11 of 20 lost index `idx_watchlist_pattern_type_pattern` (slower only) |
| 19 | v0.5.0, v0.6.0 | 7 of 20 refuse `imei_tac` watchlist rows from then on |
| 13 | never released | 10 of 50 lost `devices.ble_device_class` |
| 10 | v0.4.0-rc2, rc4 | 11 of 20 refuse three to five newer watchlist types |
| 0 | new install | 12 of 12 had every column and index afterwards |

Other starting versions were not tested. The worst case, from schema 13 (`r7.py`, `r7b.py`):

```
the two processes said: ['IntegrityError: UNIQUE constraint failed: schema_migrations.version', 'ok']
schema version 29 - missing {('devices', 'ble_device_class')}
storing any device: OperationalError table devices has no column named ble_device_class
after 6 ticks: devices 0 alerts 0
```

The scanner then runs and stores nothing. `_assert_no_columns_lost` did not catch it here. It is rated low because no release shipped schema 13. The same trap waits for the next table rebuild.

Possible fix: take the write lock (or a lock file) before reading the applied list, and hold it until the end. Risk: medium. `executescript` commits any open transaction, so a plain `BEGIN IMMEDIATE` around it does not work.

Until then: after upgrading, start `lynceus` first, wait for it to settle, then start `lynceus-ui`.

### 6. Evidence can be silently missing after a lock (low)

`evidence.py:300`, `poller.py:1303`, `poller.py:1415`

Evidence is saved after the alert, and a failure is logged and ignored, which is right for the alert. But the retry path then says evidence is "already stored" and never tries again. In the 12 watchlist lock trials, one alert ended with no evidence row (`alerts_without_evidence=1`, seed 7). A kill between the two writes has the same effect by reading the code; I did not measure that separately.

### 7. Shadow-rule counts lose updates (low)

`poller.py:2204-2207`, same pattern at `poller.py:2122-2125`

The count is read, increased in Python and written back. The poll loop and the bridge can both do this at once. `increment_state` exists for exactly this and is used elsewhere. BACKLOG lists it as not checked.

Two processes, 1000 hits each (`r6.py`): `shadow hits recorded: 2000 expected, 1000 stored`. This is a worst case with both writing non-stop. These numbers help decide whether to turn a rule on, so a low count understates how noisy it will be. No alert is affected.

### 8. The same watchlist entry can be stored twice (low)

`db.py:4166-4174`

`add_watchlist` checks for an existing row, then inserts in a separate transaction, and the table has no unique constraint. Two processes adding the same 300 addresses (`r8.py`):

```
300 patterns added by both; 302 rows, 2 patterns stored twice with different severities
rows for one of them: [(1, 'high'), (40, 'low')] -> rule uses ResolvedWatchlistMatch(watchlist_id=1, severity='high', device_category=None, manufacturer=None, argus_record_id=None)
```

The older row wins here. If that is the lower severity, the operator's higher choice is ignored. It needs two adds within a moment of each other, so it is unlikely in normal use.

## Already known, confirmed here

- **A second writer can push an alert that is still being sent** (BACKLOG, needs a claim lease). Two processes, a 3 s send: second writer 1 s later gave 2 pushes; 6 s later gave 1.
- **Web UI reads take no lock on the shared connection** (BACKLOG). One thread's list showed an alert another thread had not committed and then rolled back. Another connection correctly saw none.
- **A push delivered during a lock can be sent twice.** Seen in some lock trials (`pushes=301` for 300 alerts). The code accepts this on purpose.

## Checked, no problem found

- **Two writers creating one alert.** Code reading plus the existing two-writer tests. The check is inside the insert.
- **Watchful counting, escalation and snooze repairs.** Code reading only. Each write re-checks the value it was based on.
- **Database damage from hard kills.** 65 kills across `r1b.py` and `r3.py`: every database reopened and worked. `PRAGMA integrity_check` was run only on the last `r3.py` one, and was `ok`.
- **"Delete stored positions" holding the lock too long.** It is one large update, so I expected a problem. It took 1.14 s for 3,000,000 rows, the longest wait for another process was 0.83 s, and no write was lost. Not measured on a Pi or SD card.
- **Retention deletes.** They run in small batches, already measured by `tests/test_prune_lock_holding.py`. Not re-measured.
- **Full export mixing two states.** It reads inside one read transaction. Code reading only.

## Open questions

1. How long do write locks last on a real Pi with an SD card? Findings 1, 2 and 6 become more or less likely with that number.
2. Is losing a first-seen alert acceptable, given that rule ships at low severity? If yes, `docs/RULES.md` should say so.
3. Should upgrades from before v0.6.2 be supported directly? If not, refusing them would close finding 5 for old installs.

## Checks run

Python 3.11.18, SQLite 3.45.1, Linux x86-64, 4 cores, in a clean venv installed from the hashed lock file.

| Check | Result |
|---|---|
| `pytest -q`, all 269 test files, as root | **2 failed**, 5752 passed, 6 skipped, 64 deselected |
| `pytest -q` on the two files below, as an ordinary user | 291 passed, 0 failed, 0 skipped, exit 0 |
| `ruff check .` | All checks passed, exit 0 |
| `python scripts/check_identifier_hygiene.py` | OK, exit 0 (needed the full git history; it refuses a shallow clone) |

The suite was run as four parallel groups of files, not one command, to save time. Each group's own exit code was read: 0, 1, 0, 0. The total, 5760, matches the owner's 5755 + 4 + 1.

**The 2 failures come from this container running as root**, not from the code:
`test_main_refuses_existing_config_without_reconfigure` and `test_main_returns_zero_on_full_skip_probes_run` in `tests/test_setup_wizard.py`. The wizard refuses to run as root without `--system`. Both pass as an ordinary user.
`test_install_sh_system_dry_run_mentions_venv_path`, which fails on the owner's machine, passes here.

Skips: two pages with no select box to probe; no system dictionary; no live Argus CSV; two `tests/test_install_sh.py` tests that cannot run as root (they pass as an ordinary user).

The suite ran before this table was filled in. After that, only this report changed, and the last two checks were run again.

## Scripts

Run each from one folder with the venv's Python. They use a temporary database, made-up addresses and no radio. The results depend on timing, so the counts change from run to run.

`common.py`

```python
import os, sys, time, json, random, logging, subprocess, sqlite3
from lynceus.db import Database
from lynceus.config import Config
from lynceus.kismet import DeviceObservation
from lynceus.notify import Notifier
from lynceus.rules import Rule, Ruleset
from lynceus.allowlist import Allowlist
from lynceus.poller import poll_once, process_observation
T0 = int(time.time()); logging.disable(logging.CRITICAL)
class FileNotifier(Notifier):
    def __init__(s, path, ok=True, delay=0): s.path, s.ok, s.delay = path, ok, delay
    def send(s, severity, title, message, priority_override=None):
        time.sleep(s.delay)
        with open(s.path, "a") as f: f.write(("OK " if s.ok else "FAIL ") + message + "\n")
        return s.ok
def mac(i): return f"aa:bb:cc:00:{i>>8:02x}:{i&255:02x}"
def obs(i, ts=T0-5, raw=None, typ="wifi"):
    return DeviceObservation(mac=mac(i), device_type=typ, first_seen=ts, last_seen=ts, rssi=-40,
        ssid=None, oui_vendor=None, is_randomized=False, raw_record=raw)
class Kismet:
    def __init__(s, seen): s.seen = seen
    def get_devices_since(s, since, **kw): return [o for o in s.seen if o.last_seen >= since]
NEW = Ruleset(rules=[Rule(name="new_device_alert", rule_type="new_non_randomized_device", severity="low")])
WL = Ruleset(rules=[Rule(name="watchlisted", rule_type="watchlist_mac", severity="high")])
HOLD = """
import sys,time
from lynceus.db import Database
db=Database(sys.argv[1]); time.sleep(float(sys.argv[2]))
with db.transaction() as c:
    c.execute("INSERT INTO poller_state(key,value) VALUES('holder','1') ON CONFLICT(key) DO UPDATE SET value='1'")
    print('HELD',flush=True); time.sleep(float(sys.argv[3]))
print('RELEASED',flush=True)
"""
def holder(path, delay, secs):
    return subprocess.Popen([sys.executable, "-c", HOLD, path, str(delay), str(secs)], stdout=subprocess.PIPE, text=True)
def q(path, sql, *a):
    c = sqlite3.connect(path); r = c.execute(sql, a).fetchall(); c.close(); return r
```

`r1.py <seed> 5.5` (watchlist control: same script with `WL` rules and 300 watchlist rows)

```python
# poller process vs a second process that takes the write lock once, 5.5 s, at a random moment
from common import *
import tempfile
def trial(seed, hold):
    random.seed(seed); d = tempfile.mkdtemp(dir="."); p = d + "/l.db"; Database(p).close()
    N = 300; note = d + "/sent"; open(note, "w").close()
    db = Database(p); cfg = Config(db_path=p, evidence_capture_enabled=True)
    k = Kismet([obs(i, raw={"kismet.device.base.macaddr": mac(i)}) for i in range(N)])
    h = None
    if hold: h = holder(p, random.uniform(0.3, 1.2), hold)
    if hold: time.sleep(0.6)
    for t in range(6):  # six poll ticks, one minute apart
        try: poll_once(k, db, cfg, T0 + 60*t, ruleset=NEW, notifier=FileNotifier(note))
        except Exception as e: print("  tick raised:", e)
    if h: h.wait()
    a = q(p, "SELECT COUNT(DISTINCT mac) FROM alerts")[0][0]
    ev = q(p, "SELECT COUNT(*) FROM alerts WHERE id NOT IN (SELECT alert_id FROM evidence_snapshots)")[0][0]
    lost = [r[0] for r in q(p, "SELECT mac FROM devices WHERE mac NOT IN (SELECT mac FROM alerts)")]
    print(f"seed={seed} hold={hold}s devices={q(p,'SELECT COUNT(*) FROM devices')[0][0]} alerted={a} "
          f"pushes={sum(1 for _ in open(note))} never_alerted={lost} alerts_without_evidence={ev} "
          f"sightings={q(p,'SELECT COUNT(*) FROM sightings')[0][0]}", flush=True)
if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR); trial(int(sys.argv[1]), float(sys.argv[2]))
```

`r1b.py`

```python
# no lock at all: SIGKILL (power loss) the poller mid-tick, restart it, Kismet still reports every device
from common import *
import tempfile, signal
CHILD = """
from common import *
p=sys.argv[1]; ts=int(sys.argv[2]); db=Database(p); k=Kismet([obs(i,ts-5) for i in range(300)])
print('GO',flush=True); poll_once(k,db,Config(db_path=p),ts,ruleset=NEW,notifier=FileNotifier(p+'.sent'))
"""
lost = 0; N = 40
for n in range(N):
    p = tempfile.mkdtemp(dir=".") + "/l.db"; Database(p).close(); ts = T0
    c = subprocess.Popen([sys.executable, "-c", CHILD, p, str(ts)], stdout=subprocess.PIPE, text=True); c.stdout.readline()
    time.sleep(random.uniform(.02, .3)); c.send_signal(signal.SIGKILL); c.wait()
    db = Database(p); k = Kismet([obs(i, ts-5) for i in range(300)])
    for t in range(1, 4): poll_once(k, db, Config(db_path=p), ts+60*t, ruleset=NEW, notifier=FileNotifier(p+".sent"))
    db.close(); m = q(p, "SELECT mac FROM devices WHERE mac NOT IN (SELECT mac FROM alerts)")
    lost += bool(m)
print(f"{lost}/{N} random kills left a device stored but never alerted on; watermark at restart was unset, all 300 re-fetched")
```

`r2.py`

```python
# BLE bridge flush (own connection, no radio) vs another process holding the write lock 6 s
from common import *
from lynceus.bridges.ble import BleBridge
import tempfile
for hold in (0, 6):
    d = tempfile.mkdtemp(dir="."); p = d + "/l.db"; db = Database(p); cfg = Config(db_path=p)
    db.add_watchlist(pattern=mac(1), pattern_type="mac", severity="high")
    b = BleBridge(db=db, config=cfg, ruleset=WL, allowlist_provider=Allowlist, notifier=FileNotifier(d+"/sent"),
        severity_overrides=None, location_id="home", location_label="Home", adapter="hci0", flush_interval=60)
    b._ensure_startup_location()
    b._record_advert(mac_raw=mac(1), rssi=-50, manufacturer_data={}, service_uuids=(), service_data=None)
    if hold:
        h = holder(p, 0, hold); h.stdout.readline()
    b._flush(T0)
    if hold: h.wait()
    for t in (60, 120): b._flush(T0 + t)     # lock is free again; two more windows
    # and the poller's own ticks, which run the undelivered-alert sweep
    for t in (180, 240): poll_once(Kismet([]), db, cfg, T0+t, ruleset=WL, notifier=FileNotifier(d+"/sent"))
    print(f"hold={hold}s devices={q(p,'SELECT COUNT(*) FROM devices')[0][0]} alerts={q(p,'SELECT COUNT(*) FROM alerts')[0][0]} pushes={os.path.exists(d+'/sent') and sum(1 for _ in open(d+'/sent')) or 0}", flush=True)
```

`r3.py`

```python
# SIGKILL the detecting process between "alert row committed" and "attempt counted"; restart; run the sweep
from common import *
import tempfile, signal
from lynceus.bridges.ble import BleBridge
CHILD = """
from common import *
from lynceus.bridges.ble import BleBridge
p=sys.argv[1]; db=Database(p)
b=BleBridge(db=db,config=Config(db_path=p),ruleset=WL,allowlist_provider=Allowlist,notifier=FileNotifier(p+'.sent'),
  severity_overrides=None,location_id='home',location_label='Home',adapter='hci0',flush_interval=60)
b._ensure_startup_location()
for i in range(200): b._record_advert(mac_raw=mac(i),rssi=-50,manufacturer_data={},service_uuids=(),service_data=None)
print('GO',flush=True); b._flush(T0)
"""
if __name__ == "__main__":
    hits = 0; N = 25
    for n in range(N):
        d = tempfile.mkdtemp(dir="."); p = d + "/l.db"; db = Database(p)
        for i in range(200): db.add_watchlist(pattern=mac(i), pattern_type="mac", severity="high")
        db.close()
        c = subprocess.Popen([sys.executable, "-c", CHILD, p], stdout=subprocess.PIPE, text=True); c.stdout.readline()
        time.sleep(random.uniform(0.02, 0.25)); c.send_signal(signal.SIGKILL); c.wait()
        before = q(p, "SELECT id, notify_attempts, notified_at FROM alerts WHERE notified_at IS NULL")
        db = Database(p)                                    # restart
        for t in range(1, 62): poll_once(Kismet([]), db, Config(db_path=p), T0+60*t, ruleset=WL, notifier=FileNotifier(p+".sent"))
        after = q(p, "SELECT id, notify_attempts, notified_at FROM alerts WHERE notified_at IS NULL")
        db.close()
        if before: print(f"trial {n}: undelivered (id, attempts) at kill={[r[:2] for r in before]}  still undelivered after 1 h of ticks={[r[:2] for r in after]}", flush=True)
        hits += bool(after)
    print(f"{hits}/{N} random kills left an alert that is never pushed; integrity={q(p,'PRAGMA integrity_check')}")
```

`r6.py`

```python
# shadow counters: poll loop and BLE bridge are two connections doing get_state + set_state
from common import *
import tempfile
from types import SimpleNamespace as NS
C = """
from common import *
from types import SimpleNamespace as NS
from lynceus.poller import _record_shadow_hits
db=Database(sys.argv[1]); time.sleep(max(0,float(sys.argv[2])-time.time()))
for _ in range(1000): _record_shadow_hits(db,[NS(rule_name='r')],T0)
"""
p = tempfile.mkdtemp(dir=".") + "/l.db"; Database(p).close(); at = str(time.time()+1.5)
ps = [subprocess.Popen([sys.executable, "-c", C, p, at]) for _ in range(2)]; [x.wait() for x in ps]
print("shadow hits recorded: 2000 expected,", q(p, "SELECT value FROM poller_state WHERE key='shadow:r'")[0][0], "stored")
```

`r7.py <trials> <schema version>...`

```python
# two processes open the same not-yet-migrated database at the same moment (poller + UI after an upgrade)
from common import *
import tempfile, collections, concurrent.futures as cf
OPEN = """
import sys,time
from lynceus.db import Database
time.sleep(max(0,float(sys.argv[2])-time.time()))
try: Database(sys.argv[1]).close(); print('ok')
except Exception as e: print(type(e).__name__+': '+str(e)[:110])
"""
def make(p, v):
    import lynceus.db as m
    orig = m.Database._iter_up_migration_files
    class Old(m.Database):
        def _iter_up_migration_files(s): return [f for f in orig(s) if int(f.name[:3]) <= v]
    Old(p).close()
ref = tempfile.mkdtemp(dir=".") + "/ref.db"; Database(ref).close()
schema = lambda p: {(t, c[1]) for (t,) in q(p, "SELECT name FROM sqlite_master WHERE type='table'") for c in q(p, f"PRAGMA table_info({t})")}
idx = lambda p: {r[0] for r in q(p, "SELECT name FROM sqlite_master WHERE type='index'")}
REF, RIDX = schema(ref), idx(ref)
def trial(v):
    p = tempfile.mkdtemp(dir=".") + "/l.db"
    if v: make(p, v)
    at = str(time.time() + 1.2)
    ps = [subprocess.Popen([sys.executable, "-c", OPEN, p, at], stdout=subprocess.PIPE, text=True) for _ in range(2)]
    out = sorted(x.communicate()[0].strip() for x in ps)
    try: Database(p).close(); re = "reopens"           # systemd restarts the loser
    except Exception as e: re = f"REOPEN FAILS {type(e).__name__}: {str(e)[:90]}"
    return v, tuple(out), re, tuple(sorted(REF - schema(p))), tuple(sorted(RIDX - idx(p)))
if __name__ == "__main__":
    c = collections.Counter()
    for v in map(int, sys.argv[2:]):
        for _ in range(int(sys.argv[1])): c[trial(v)] += 1
    for (v, out, re, miss, mi), n in sorted(c.items()): print(f"from v{v:<2} x{n}: {out} | {re} | missing columns={miss} missing indexes={mi}")
```

`r7b.py <trials>`

```python
# upgrade from schema 13 with both services starting together; then run the poller on the result
from r7 import *
bad = None; n = int(sys.argv[1]); lost = 0
for _ in range(n):
    p = tempfile.mkdtemp(dir=".") + "/l.db"; make(p, 13); at = str(time.time() + .8)
    ps = [subprocess.Popen([sys.executable, "-c", OPEN, p, at], stdout=subprocess.PIPE, text=True) for _ in range(2)]
    out = [x.communicate()[0].strip() for x in ps]
    if REF - schema(p): lost += 1; bad = bad or (p, out)
print(f"{lost}/{n} simultaneous starts lost a column")
if bad:
    p, out = bad; print("the two processes said:", out); db = Database(p)
    print("schema version", q(p, "SELECT MAX(version) FROM schema_migrations")[0][0], "- missing", REF - schema(p))
    try: db.upsert_device(mac(1), "wifi", None, 0, T0)
    except Exception as e: print("storing any device:", type(e).__name__, e)
    for t in range(6): poll_once(Kismet([obs(1)]), db, Config(db_path=p), T0+60*t, ruleset=NEW, notifier=FileNotifier(p+".sent"))
    print("after 6 ticks: devices", q(p, "SELECT COUNT(*) FROM devices")[0][0], "alerts", q(p, "SELECT COUNT(*) FROM alerts")[0][0])
```

`r8.py`

```python
# two processes add the same MAC to the watchlist at the same moment
from common import *
import tempfile
C = """
from common import *
db=Database(sys.argv[1]); time.sleep(max(0,float(sys.argv[2])-time.time()))
for i in range(300): db.add_watchlist(pattern=mac(i),pattern_type='mac',severity=sys.argv[3])
"""
p = tempfile.mkdtemp(dir=".") + "/l.db"; Database(p).close(); at = str(time.time()+1.5)
ps = [subprocess.Popen([sys.executable, "-c", C, p, at, s]) for s in ("low", "high")]; [x.wait() for x in ps]
print("300 patterns added by both;", q(p, "SELECT COUNT(*) FROM watchlist")[0][0], "rows,",
      len(q(p, "SELECT pattern FROM watchlist GROUP BY pattern HAVING COUNT(DISTINCT severity)=2")), "patterns stored twice with different severities")
db = Database(p); m = q(p, "SELECT pattern FROM watchlist GROUP BY pattern HAVING COUNT(DISTINCT severity)=2")[:1]
if m: print("rows for one of them:", q(p, "SELECT id,severity FROM watchlist WHERE pattern=?", m[0][0]), "-> rule uses", db.resolve_matched_mac_for_eval(m[0][0]))
```

`r12.py`

```python
# `systemctl stop` while ntfy hangs: real Poller.run_forever + BLE bridge thread, fake scanner, 6 watchlisted devices heard once
from common import *
import tempfile, signal, socket, threading
CHILD = """
from common import *
import lynceus.bridges.ble as B
from lynceus.poller import Poller
class Scan:
    def __init__(s,b): s.b=b
    async def start(s):
        for i in range(6): s.b._record_advert(mac_raw=mac(i),rssi=-50,manufacturer_data={},service_uuids=(),service_data=None)
    async def stop(s): pass
B._BLEAK_IMPORT_ERROR=None; B.BleBridge._make_scanner=lambda s: Scan(s)
p,port,rules=sys.argv[1:4]
cfg=Config(db_path=p,rules_path=rules,kismet_fixture_path=sys.argv[4],kismet_health_check_on_startup=False,
  ntfy_url=f'http://127.0.0.1:{port}',ntfy_topic='t',ble_bridge={'enabled':True,'adapter':'hci0','flush_interval':2})
Poller(cfg).run_forever()
"""
def run(hang):
    s = socket.create_server(("127.0.0.1", 0)); keep = []
    def serve():
        while True:
            c, _ = s.accept(); keep.append(c)
            if not hang: c.recv(65536); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"); c.close()
    threading.Thread(target=serve, daemon=True).start()
    d = tempfile.mkdtemp(dir="."); p = d + "/l.db"; db = Database(p)
    for i in range(6): db.add_watchlist(pattern=mac(i), pattern_type="mac", severity="high")
    db.close(); open(d+"/k.json", "w").write("[]")
    open(d+"/rules.yaml", "w").write("rules:\n  - {name: watchlisted, rule_type: watchlist_mac, severity: high, patterns: []}\n")
    c = subprocess.Popen([sys.executable, "-c", CHILD, p, str(s.getsockname()[1]), d+"/rules.yaml", d+"/k.json"])
    end = time.time()+20
    while time.time() < end and not q(p, "SELECT COUNT(*) FROM alerts")[0][0]: time.sleep(.1)
    time.sleep(.5); t = time.time(); c.send_signal(signal.SIGTERM); rc = c.wait(60)
    print(f"ntfy hangs={hang}: exit={rc} {time.time()-t:.1f}s after SIGTERM; 6 devices heard, stored={q(p,'SELECT COUNT(*) FROM devices')[0][0]} "
          f"alerts={q(p,'SELECT COUNT(*) FROM alerts')[0][0]} status={q(p,chr(83)+'ELECT value FROM poller_state WHERE key=?','ble_bridge_status')}", flush=True)
run(False); run(True)
```

Not pasted, to keep this readable: the position-delete timing, the in-flight resend, the uncommitted-read and the watchlist-type versions of the scripts above.
