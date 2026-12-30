#!/usr/bin/env python3
"""
ServerScrub - Real-Time File Monitor Daemon
Watches filesystem paths for new/modified PHP files and scans for malware.
Uses inotify_simple if available, falls back to polling.

Started by: RealTimeMonitor::start() (PHP) or systemd unit
Environment: SG_ROOT must be set (defaults to 2 dirs up from this script)
"""

import os, re, sys, time, signal, logging, sqlite3, shutil, datetime, hashlib, errno
import json, subprocess, stat, bisect, collections, binascii, struct, base64, codecs, zlib
from itertools import islice
from pathlib import Path
from typing import Optional, List, Dict

SG_ROOT  = os.environ.get('SG_ROOT', str(Path(__file__).resolve().parent.parent.parent))
SG_DB    = os.path.join(SG_ROOT, 'database', 'serverscrub.db')
PID_FILE = '/var/run/serverscrub-monitor.pid'

# force= requires Python 3.8. RHEL-family servers -- which is what cPanel runs
# on -- ship 3.6, where this raises ValueError before the daemon does anything
# at all. systemd still reported the unit as started, because the process did
# launch, so the dashboard said "Monitor started" over a daemon that had already
# died and was being restarted in a loop.
#
# The equivalent without force=: drop any handlers configured by an import, then
# configure normally.
for _h in list(logging.root.handlers):
    logging.root.removeHandler(_h)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [sg-monitor] %(levelname)s %(message)s',
    datefmt='%Y-%m-%dT%H:%M:%S',
    stream=sys.stdout,
)
log = logging.getLogger('sg')

_running = True
def _on_sig(sig, frame):
    global _running
    log.info('Signal %s - shutting down', sig)
    _running = False
signal.signal(signal.SIGTERM, _on_sig)
signal.signal(signal.SIGINT,  _on_sig)

def write_pid():
    try:
        open(PID_FILE, 'w').write(str(os.getpid()))
        os.chmod(PID_FILE, 0o644)
    except Exception as e:
        log.warning('PID write failed: %s', e)

def remove_pid():
    try:
        os.path.exists(PID_FILE) and os.unlink(PID_FILE)
    except: pass

def db_connect():
    conn = sqlite3.connect(SG_DB, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    return conn

def db_get(conn, key, default=''):
    try:
        r = conn.execute('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
        return str(r['value']) if (r and r['value'] is not None) else default
    except: return default

def db_set(conn, key, value):
    try:
        conn.execute(
            "INSERT INTO settings(key,value,updated_at) VALUES(?,?,strftime('%s','now')) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",
            (key, value))
        conn.commit()
    except Exception as e:
        log.debug('db_set %s: %s', key, e)

# -- CPU throttle ----------------------------------------------------------------
# Maps the user-facing cpu_limit_percent setting (Settings -> CPU usage limit)
# to process priority and inter-scan sleeps. Restored after the v3.3.7 rewrite
# dropped it while the UI/DB kept the setting.
DEFAULT_CPU_LIMIT = 50   # percent
_SCAN_SLEEP = 0.0        # set in main() from the CPU limit

def cpu_to_nice(cpu_pct):
    """Map CPU % (10-100) to a nice value (19-0). Lower % = lower priority."""
    cpu_pct = max(10, min(100, int(cpu_pct)))
    return round(19 * (1.0 - cpu_pct / 100.0))

def cpu_to_scan_sleep(cpu_pct):
    """Seconds to sleep between file scans in inotify mode.
       10% -> 0.50s, 50% -> 0.28s, 100% -> 0s."""
    cpu_pct = max(10, min(100, int(cpu_pct)))
    return max(0.0, (1.0 - cpu_pct / 100.0) * 0.55)

def get_cpu_limit(conn):
    """Read cpu_limit_percent from settings; clamp to 10-100."""
    try:
        return max(10, min(100, int(db_get(conn, 'cpu_limit_percent', str(DEFAULT_CPU_LIMIT)))))
    except (ValueError, TypeError):
        return DEFAULT_CPU_LIMIT

def get_poll_interval(conn):
    """Poll interval (seconds) for polling mode -- rt_poll_interval setting,
       default 300 (5 min), clamped to >= 10."""
    try:
        return max(10, int(db_get(conn, 'rt_poll_interval', '300') or '300'))
    except (ValueError, TypeError):
        return 300

# -- Resource profiles -----------------------------------------------------------
# Real-time monitoring was reported as putting excessive load on a live server.
# The throttle that existed only slowed the gap BETWEEN file scans; it did
# nothing about the three things that actually cost:
#
#   1. Polling mode walks every watched path and stats every file, every
#      interval, holding a path->mtime dict for the whole tree. On a shared host
#      with /home that is the dominant cost by a wide margin.
#   2. inotify adds one watch per directory with no ceiling. Tens of thousands
#      of watches is both kernel memory and a long startup walk, and exceeding
#      max_user_watches failed silently, leaving partial coverage nobody knew
#      about.
#   3. Every event reads the whole file and runs the pattern set over it, with
#      no ceiling on events per second and no coalescing of repeats.
#
# So the limits are explicit, named, and settable. A profile sets them all at
# once; 'custom' leaves whatever the user chose.

PROFILES = {
    # name        nice  files/s  max MB  poll s  watches  debounce s
    'light':     (19,     5,       4,     900,     5000,   10),
    'balanced':  (10,    25,      16,     300,    20000,    5),
    'thorough':  ( 5,   100,      50,     120,   100000,    2),
}
DEFAULT_PROFILE = 'balanced'

# The highest watch cap anything may set. Production has 639,742 folders under
# /home/*/public_html; the old bound of 500,000 could not cover them even when
# the kernel and memory could. SERV-87: 5,000,000, asked for. The SAME number
# is RealTimeMonitor::WATCH_MAX (settings API) and max= on both panel fields;
# tests/test_watch_limit.php fails if they differ.
WATCH_BOUND = 5000000
WATCH_MIN = 100
WATCH_BYTES = 1024          # kernel memory per watch, roughly
# The monitor's own memory per watched folder: the wd -> path map (203 bytes a
# folder measured over 200,000 typical paths, 18 Dec 2026) plus the walk's
# set. Not measured at 5,000,000 folders (SERV-87 AC8).
WATCH_PY_BYTES = 300
WATCH_RAM_SHARE = 0.10      # never more than this share of RAM on watches
WATCH_KERNEL_HEADROOM = 8192  # left for other inotify users running as root
WATCH_COUNT_MAX = 6000000   # folders counted for coverage, at most
WATCH_UNKNOWN_CAP = 2000000  # memory or kernel limit unreadable: at most this
WATCH_LOW_MEM = 0.05        # stop adding watches below this share of RAM free
_autosize = [0]             # the cap auto-sizing settled on, 0 = none yet
_ceiling = [0]              # kernel/memory ceiling found at startup
_cov = {'total': 0}         # folders known: set-up walk, + created, - deleted

DEFAULT_EXCLUDES = {'node_modules', '.git', '__pycache__', '.svn', 'cache',
                    '.cache', 'vendor', 'backup', 'backups', '.trash'}


def load_profile(conn):
    """Effective resource limits, re-read from settings on every reload tick."""
    name = (db_get(conn, 'rt_profile', DEFAULT_PROFILE) or DEFAULT_PROFILE).strip().lower()
    base = PROFILES.get(name, PROFILES[DEFAULT_PROFILE])
    nice_v, fps, mb, poll, watches, debounce = base

    def num(key, fallback, lo, hi):
        try:
            return max(lo, min(hi, int(db_get(conn, key, str(fallback)) or fallback)))
        except (ValueError, TypeError):
            return fallback

    if name == 'custom':
        nice_v   = num('rt_nice',              10,  0, 19)
        fps      = num('rt_max_files_per_sec', 25,  1, 1000)
        mb       = num('rt_max_file_size_mb',  16,  1, 512)
        poll     = num('rt_poll_interval',    300, 10, 86400)
        watches  = num('rt_max_watches',    20000, WATCH_MIN, WATCH_BOUND)
        debounce = num('rt_debounce_seconds',   5,  0, 3600)
    # What set the number before the guards: the operator's Custom value or
    # the profile's own (a stored limit is not used with a preset profile).
    src = 'setting' if name == 'custom' else 'profile'

    # Auto-sizing (on unless set to '0'): the cap found at startup -- the
    # folder count plus 20%, inside what the kernel and memory allow -- is
    # kept across reloads, or the 60-second reload would shrink it again.
    autosize = (db_get(conn, 'rt_watch_autosize', '1') or '1').strip() != '0'
    if autosize and _autosize[0] > watches:
        watches, src = _autosize[0], 'autosize'

    extra = db_get(conn, 'rt_exclude_dirs', '') or ''
    excludes = set(DEFAULT_EXCLUDES)
    excludes.update(d.strip() for d in extra.split(',') if d.strip())

    return {
        'profile': name if name in PROFILES or name == 'custom' else DEFAULT_PROFILE,
        'nice': nice_v,
        'files_per_sec': fps,
        'max_file_size': mb * 1024 * 1024,
        'poll_interval': poll,
        'max_watches': watches,
        'watch_src': src,
        'autosize': autosize,
        'debounce': debounce,
        'excludes': excludes,
    }


class RateLimiter:
    """Token bucket over files examined per second.

    A fixed sleep between scans cannot express "no more than N files a second":
    it makes every scan slower whether or not anything is happening, and it
    still lets a burst of ten thousand events through back to back. This caps
    the rate and costs nothing while idle.
    """

    def __init__(self, per_sec):
        self.rate = max(1, int(per_sec))
        self.allowance = float(self.rate)
        self.last = time.time()

    def update(self, per_sec):
        per_sec = max(1, int(per_sec))
        if per_sec != self.rate:
            self.rate = per_sec
            self.allowance = min(self.allowance, float(per_sec))

    def take(self):
        """Block just long enough to stay under the limit."""
        now = time.time()
        self.allowance += (now - self.last) * self.rate
        self.last = now
        if self.allowance > self.rate:
            self.allowance = float(self.rate)
        if self.allowance < 1.0:
            time.sleep((1.0 - self.allowance) / self.rate)
            self.allowance = 0.0
            self.last = time.time()
        else:
            self.allowance -= 1.0


class Debouncer:
    """Suppress repeat events for the same path within a window.

    An editor writing a file, a deploy, or a log rotation produces several
    CREATE/MODIFY events for one path in quick succession. Scanning it each time
    is pure waste: the content is read and pattern-matched again for no new
    information.
    """

    def __init__(self, seconds):
        self.window = max(0, int(seconds))
        self.seen = {}

    def update(self, seconds):
        self.window = max(0, int(seconds))

    def should_skip(self, path):
        """Skip only a repeat of the SAME bytes: same size and mtime as the
        last scan inside the window.

        SERV-46 retest R2: keyed on the path alone, a file first seen while
        `cp` had created it empty was scanned at 0 bytes, and the write that
        followed inside the window was skipped -- the scan quarantined that
        .htaccess and the monitor never read its content. Create-empty-then-
        write is also simply a way past a path-only debounce.
        """
        if self.window <= 0:
            return False
        now = time.time()
        try:
            st = os.stat(path)
            sig = (st.st_size, st.st_mtime_ns)
        except OSError:
            sig = None
        last = self.seen.get(path)
        if last is not None and (now - last[0]) < self.window and last[1] == sig:
            return True
        self.seen[path] = (now, sig)
        if len(self.seen) > 20000:      # bounded: this must not become a leak
            cutoff = now - self.window
            self.seen = {k: v for k, v in self.seen.items() if v[0] > cutoff}
        return False


class BackupActivityDetector:
    """Is a backup or a bulk transfer running right now?

    JetBackup walks every account on the server and rsync streams the result
    off-box. Both touch enormous numbers of files, and a real-time scanner
    trying to keep up with that is competing with the backup for the same
    disks at exactly the moment the server can least afford it.

    While one is running the monitor suspends: it keeps reading inotify events
    so the kernel queue does not overflow, but throws them away instead of
    scanning. It resumes once the processes have been gone for a settling
    period.

    TWO THINGS THIS DELIBERATELY DOES NOT PRETEND
    ---------------------------------------------
    1. Suspending creates a blind spot. Events during the window are discarded,
       not queued -- queueing them would just move the same work to the moment
       the backup finishes. The gap is recorded and raised as a security event
       so it appears in the log rather than being silently absent.

    2. "Pause while rsync runs" is a trigger anyone on the box can pull. A
       process merely NAMED rsync is enough, so someone who can start a process
       can suppress monitoring. That is why the suspension is capped: past
       `rt_backup_max_suspend_secs` the monitor resumes regardless and says so.
       The cap is what stops a permanent pause; the event log is what makes an
       unusual one visible.
    """

    # Matched against the process name (/proc/<pid>/comm). Exact names, not
    # substrings: 'rsync' as a substring would also match a shell script called
    # rsync-my-photos, and more importantly would match far more than intended.
    # Names that mean WORK IS HAPPENING, not that software is installed.
    #
    # 'jetbackupd' used to be in this list and '/jetapps/' used to be a
    # command-line hint. Both were wrong in the same way: JetBackup runs a
    # permanent daemon, and every JetBackup process lives under /usr/local/
    # jetapps whether or not a backup is running. On any server with JetBackup
    # installed the monitor therefore suspended itself immediately and never
    # resumed -- real-time scanning was permanently off on exactly the servers
    # this feature was written for, while the dashboard said "Paused --
    # jetbackup" over an idle daemon sitting at 0% CPU.
    #
    # The test for anything added here is not "is it part of the backup
    # software" but "does its existence mean a backup is currently running".
    # 'jetbackup' stays: a process by that exact name is a JOB. 'jetbackupd'
    # is the daemon and lives in DEFAULT_EXCLUDES below. Keeping the name here
    # also keeps the command-line job detection alive, since that is gated on
    # JetBackup being something we care about at all.
    DEFAULT_NAMES = ('jetbackup', 'rsync')

    # Always-on processes that must never count as a running backup, whatever
    # else matches them. Applied to both the name and the command line.
    DEFAULT_EXCLUDES = ('jetbackupd', 'jetbackup5d', 'jetbackupmysqld')

    # Command-line fragments that indicate a backup TASK. An install path is
    # not one of these; a queue worker or a running job is.
    CMDLINE_HINTS = ('jetbackup5/core/queue', 'jetbackup/core/queue',
                     'jb5 backup', 'jetbackup backup')

    def __init__(self, conn):
        self.enabled = True
        self.names = set(self.DEFAULT_NAMES)
        self.check_every = 20
        self.resume_after = 60
        self.max_suspend = 14400
        self.suspended = False
        self.reason = ''
        self.evidence = ''
        self.excludes = set(self.DEFAULT_EXCLUDES)
        self.since = None
        self.clear_since = 0.0
        self.capped_out = False
        # None, not 0: the first poll must check immediately. Starting the
        # daemon in the middle of a nightly backup and then scanning hard for
        # the first check interval is precisely the load this avoids.
        self._last_check = None
        self._self_pids = self._own_pids()
        self.reload(conn)

    # ---- settings -------------------------------------------------------
    def reload(self, conn):
        self.enabled = (db_get(conn, 'rt_pause_on_backup', '1') or '1').strip() == '1'

        raw = (db_get(conn, 'rt_backup_procs', '') or '').strip()
        if raw:
            names = set()
            for part in raw.split(','):
                part = part.strip().lower()
                # A blank or '*' entry would match every process on the server
                # and suspend the monitor permanently.
                if part and part != '*':
                    names.add(part)
            self.names = names or set(self.DEFAULT_NAMES)
        else:
            self.names = set(self.DEFAULT_NAMES)

        raw_ex = (db_get(conn, 'rt_backup_exclude', '') or '').strip()
        if raw_ex:
            self.excludes = set(
                x.strip().lower() for x in raw_ex.split(',') if x.strip())
        else:
            self.excludes = set(self.DEFAULT_EXCLUDES)

        self.check_every  = self._num(conn, 'rt_backup_check_secs',       20,  5, 600)
        self.resume_after = self._num(conn, 'rt_backup_resume_secs',      60,  0, 3600)
        self.max_suspend  = self._num(conn, 'rt_backup_max_suspend_secs', 14400, 60, 86400)

    @staticmethod
    def _num(conn, key, fallback, lo, hi):
        try:
            return max(lo, min(hi, int(db_get(conn, key, str(fallback)) or fallback)))
        except (ValueError, TypeError):
            return fallback

    @staticmethod
    def _own_pids():
        """This process and its parent, so the monitor cannot detect itself."""
        pids = set()
        try:
            pids.add(os.getpid())
            pids.add(os.getppid())
        except Exception:
            pass
        return pids

    # ---- detection ------------------------------------------------------
    def find_running(self):
        """Names of matching processes, or an empty list.

        Reads /proc directly rather than shelling out to pgrep: this runs every
        20 seconds for the life of the daemon, and forking a process to ask
        whether the server is busy is a poor way to avoid loading the server.
        """
        found = []
        self.evidence = ''
        try:
            entries = os.listdir('/proc')
        except OSError:
            return found

        for entry in entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in self._self_pids:
                continue

            comm = ''
            try:
                with open('/proc/%d/comm' % pid, 'r') as fh:
                    comm = fh.read().strip().lower()
            except (IOError, OSError):
                continue

            # An always-on daemon is never evidence of a running backup.
            if comm in self.excludes:
                continue

            if comm in self.names:
                found.append(comm)
                if not self.evidence:
                    self.evidence = 'pid %d (%s)' % (pid, comm)
                continue

            # Only read the (larger) cmdline when the name alone was not
            # conclusive, and only when JetBackup is among the things we care
            # about -- there is no point paying for this on every process.
            if 'jetbackup' in self.names:
                try:
                    with open('/proc/%d/cmdline' % pid, 'rb') as fh:
                        cmd = fh.read().replace(b'\x00', b' ').decode('utf-8', 'replace').lower()
                except (IOError, OSError):
                    continue
                if not cmd:
                    continue
                if any(x in cmd for x in self.excludes):
                    continue
                if any(h in cmd for h in self.CMDLINE_HINTS):
                    found.append('jetbackup')
                    if not self.evidence:
                        self.evidence = 'pid %d (%s)' % (pid, cmd[:120])

        return found

    # ---- state machine --------------------------------------------------
    def poll(self, conn, now=None):
        """Update suspension state. Returns True while the monitor should idle."""
        now = now if now is not None else time.time()

        if not self.enabled:
            if self.suspended:
                self._resume(conn, now, 'the pause-during-backup setting was turned off')
            return False

        # The cap is checked before anything else: a detector that keeps seeing
        # a matching process must still let go eventually.
        if self.suspended and self.since is not None and (now - self.since) >= self.max_suspend:
            if not self.capped_out:
                self.capped_out = True
                log.warning('still suspended after %ds (%s) - resuming anyway; '
                            'monitoring will not stay off indefinitely',
                            int(now - self.since), self.reason)
                db_event(conn, 'monitor_suspend_capped',
                         'Real-time monitoring resumed after the maximum suspension of %ds '
                         'while "%s" was still running. A backup this long, or a process '
                         'holding that name open, is worth checking.'
                         % (self.max_suspend, self.reason))
            self._resume(conn, now, 'maximum suspension reached')
            return False

        if self._last_check is not None and (now - self._last_check) < self.check_every:
            return self.suspended
        self._last_check = now

        running = self.find_running()

        if running:
            self.clear_since = 0.0
            if not self.suspended:
                self._suspend(conn, now, ', '.join(sorted(set(running))))
            return True

        if not self.suspended:
            return False

        # Nothing matched. Wait out the settling period before resuming: rsync
        # in particular is often a series of short invocations, and flapping
        # the monitor between them costs more than staying down for another
        # minute.
        if self.clear_since == 0.0:
            self.clear_since = now
            return True
        if (now - self.clear_since) < self.resume_after:
            return True

        self._resume(conn, now, 'finished')
        return False

    def _suspend(self, conn, now, reason):
        self.suspended = True
        self.capped_out = False
        self.reason = reason
        self.since = now
        self.clear_since = 0.0
        log.info('suspending real-time scanning: %s running', reason)
        db_set(conn, 'rt_suspended', '1')
        db_set(conn, 'rt_suspend_reason', reason)
        db_set(conn, 'rt_suspend_since', str(int(now)))
        # What actually matched. "Paused -- jetbackup" with nothing behind it
        # is impossible to argue with when the operator can see no backup
        # running; the pid and command line make it checkable.
        db_set(conn, 'rt_suspend_evidence', self.evidence or reason)
        db_event(conn, 'monitor_suspended',
                 'Real-time scanning paused while %s is running. File changes during '
                 'this window are not scanned.' % reason)

    def _resume(self, conn, now, why):
        gap = int(now - self.since) if self.since is not None else 0
        was = self.reason or 'backup'
        self.suspended = False
        self.reason = ''
        self.clear_since = 0.0
        log.info('resuming real-time scanning after %ds (%s: %s)', gap, was, why)
        db_set(conn, 'rt_suspended', '0')
        db_set(conn, 'rt_suspend_reason', '')
        db_set(conn, 'rt_suspend_evidence', '')
        db_set(conn, 'rt_last_gap_seconds', str(gap))
        db_set(conn, 'rt_last_gap_end', str(int(now)))
        # Stated plainly: for that many seconds this server was not being
        # watched in real time, and the scheduled scan is what covers it.
        db_event(conn, 'monitor_resumed',
                 'Real-time scanning resumed after %ds paused for %s (%s). Changes made '
                 'during the pause were not scanned in real time; the next scheduled '
                 'scan covers them.' % (gap, was, why))
        self.since = None


def apply_memory_cap(conn):
    """SERV-226 (Shakaal #25): a hard ceiling on this daemon's heap.

    One crafted archive took it to 422 MB; nothing stopped it going further.
    RLIMIT_DATA (heap and private mappings, Linux 4.7+) makes an allocation
    past it a MemoryError, which scan() turns into "not fully checked".
    Setting rt_memory_mb; 0 leaves the limit as it is."""
    try:
        mb = int(db_get(conn, 'rt_memory_mb', '1024') or '1024')
    except ValueError:
        mb = 1024
    if mb <= 0:
        return
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
        cap = mb * 1024 * 1024
        if hard != resource.RLIM_INFINITY:
            cap = min(cap, hard)
        resource.setrlimit(resource.RLIMIT_DATA, (cap, hard))
        log.info('memory cap %d MB (RLIMIT_DATA)', cap // (1024 * 1024))
    except Exception as e:      # never a reason not to watch
        log.warning('memory cap not set: %s', e)


def apply_io_priority():
    """Best-effort idle I/O priority.

    Real-time monitoring is background work: it should yield to the web server
    and the database rather than compete with them. nice() only covers CPU, and
    the cost here is mostly disk.
    """
    try:
        os.system('ionice -c3 -p %d >/dev/null 2>&1' % os.getpid())
    except Exception as e:
        log.debug('ionice failed: %s', e)


def apply_cpu_priority_nice(target):
    """Set an absolute nice value (best effort).

    os.nice() is RELATIVE and a process cannot lower its own niceness without
    privilege, so re-applying on reload can only ever raise it. Called on every
    profile change so lowering the load takes effect immediately; raising it
    again needs a restart, which is the safe direction to fail in.
    """
    try:
        current = os.nice(0)
        if target > current:
            os.nice(target - current)
    except Exception as e:
        log.debug('nice failed: %s', e)


def apply_cpu_priority(cpu_pct):
    """Lower process priority according to the CPU limit (best-effort)."""
    target = cpu_to_nice(cpu_pct)
    try:
        current = os.nice(0)
        if target > current:
            os.nice(target - current)
    except Exception as e:
        log.debug('nice failed: %s', e)
    log.info('CPU limit %d%% -> nice %d, scan_sleep %.2fs',
             cpu_pct, target, cpu_to_scan_sleep(cpu_pct))

ACCOUNT_READ_REFUSED = [0]
IN_DONT_FOLLOW = 0x02000000   # inotify(7): do not follow a link as the last part
_treeread = []


def _tr():
    """daemon/treeread.py, the same judge of a name as AccountRead.php."""
    if not _treeread:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'sg_treeread', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'treeread.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _treeread.append(mod)
    return _treeread[0]


def account_open(path):
    """Open a file that may be in a tree another user can change, checked
    AFTER the open (treeread.py): what is open must be what the name leads to
    now, inside its tree, and not a second name for somebody else's file.
    Opened without blocking, so a FIFO swapped in cannot stop the monitor.
    Raises OSError(EPERM) when refused, so callers treat it as unreadable.

    Shakaal 4, 2026-12-15: an account swapped a folder for a link to /root
    while root read it by name."""
    if os.name == 'nt':          # a developer's machine: no owners, no links
        return os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0)), 'rb')
    try:
        fd = _tr().open_checked(path)
    except OSError as e:
        if e.errno == errno.EPERM:
            ACCOUNT_READ_REFUSED[0] += 1
        raise
    try:
        os.set_blocking(fd, True)
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def watch_in_tree(path):
    """May an inotify watch be put on this folder? Not through a link out of
    its tree (Shakaal 4: a watch landed on /root/mon through u1's link)."""
    return os.name == 'nt' or _tr().in_tree(path)


def sha256_of(path):
    """sha256 of a file, or '' if it cannot be read.

    Streamed, not read whole: this runs against arbitrary files on a shared
    host and some of them are gigabytes.
    """
    try:
        h = hashlib.sha256()
        with account_open(path) as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ''


_SITE_HOME_RE = re.compile(r'^/home\d*/[^/]+/(.+)$')
_SITE_WP_RE = re.compile(r'(?:^|/)((?:wp-content|wp-admin|wp-includes)/.+)$')


def site_relative(path):
    """Where a file sits within its site; None outside /homeN/<user>/.

    Mirrors Verdicts::siteRelative(): from wp-content/, wp-admin/ or
    wp-includes/ when present, else relative to the account's home. A
    not-malware verdict carries to the same bytes at the same site-relative
    path on another account (GoDaddy's SSO mu-plugin, cleared on three sites
    and reported on a fourth, 16 Dec 2026).
    """
    path = (path or '').strip().replace('\\', '/')
    if '/../' in path or '/./' in path:
        return None
    m = _SITE_HOME_RE.match(path)
    if not m:
        return None
    rest = m.group(1)
    w = _SITE_WP_RE.search(rest)
    return w.group(1) if w else rest


# Rows closed BY a verdict, which may since be withdrawn (Verdicts::markedFinding()).
_MARKED_SKIP = ('marked not malware',)
_MARKED_SKIP_DETAIL = 'Left in place: an operator marked these bytes not malware%'


def marked_finding(conn, path, digest):
    """Verdicts::markedFinding(): these bytes at this path closed as not malware with no verdict row."""
    try:
        return conn.execute(
            "SELECT 1 FROM threats WHERE status='not_malware' AND file_path=? AND lower(hash)=?"
            " AND COALESCE(action_taken,'') NOT IN (?) AND COALESCE(detail,'') NOT LIKE ? LIMIT 1",
            (path, digest.lower(), _MARKED_SKIP[0], _MARKED_SKIP_DETAIL)).fetchone() is not None
    except Exception as e:
        log.debug('marked_finding: %s', e)
        return False


def is_cleared(conn, path, digest):
    """Has an operator already judged these exact bytes at this exact path?

    Mirrors Verdicts::isCleared() in PHP. The daemon cannot call into PHP, so
    the rule is reimplemented against the same table -- and tested from both
    sides rather than assumed to agree.

    An empty digest returns False. A file we could not hash must never read as
    cleared: that would make an unreadable file a silently trusted one.
    """
    if not path or not digest:
        return False
    try:
        row = conn.execute(
            "SELECT 1 FROM file_verdicts WHERE file_path=? AND sha256=? LIMIT 1",
            (path, digest)).fetchone()
        if row is not None:
            return True
        # The same bytes at the same place on another site (Verdicts.php).
        rel = site_relative(path)
        if rel is not None:
            for (p,) in conn.execute(
                    "SELECT file_path FROM file_verdicts WHERE sha256=? AND verdict='not_malware'"
                    " ORDER BY id LIMIT 500", (digest,)):
                if site_relative(p or '') == rel:
                    return True
        return marked_finding(conn, path, digest)
    except Exception as e:
        # No table yet (pre-4.14.0 database, or a migration that has not run).
        # Fail OPEN -- report the threat. A monitor that silently stops
        # reporting because of a schema problem is worse than a duplicate row.
        log.debug('is_cleared: %s', e)
        return False


_SUPPRESSED = None
_SUPPRESSED_AT = 0.0
_SUPPRESS_TTL = 60.0


def is_suppressed(conn, name):
    """Has an operator switched this signature off by name?

    The scan honours suppressions through ThreatStore::record(); this is the
    realtime side, which writes its own rows. Without this check, suppressing
    a signature would silence the scan and leave the daemon recording the same
    finding every time a file changed -- the operator would have switched it
    off and watched it keep arriving, which is worse than no suppression at
    all because it looks like the feature is broken.

    Re-read every 60 seconds. The daemon runs for days, and a suppression
    added during an incident has to take effect without restarting it.
    """
    global _SUPPRESSED, _SUPPRESSED_AT
    if not name:
        return None

    now = time.time()
    if _SUPPRESSED is None or (now - _SUPPRESSED_AT) > _SUPPRESS_TTL:
        rows = []
        try:
            for r in conn.execute(
                    'SELECT id, name, is_prefix FROM signature_suppressions'):
                rows.append((int(r[0]), r[1] or '', int(r[2] or 0) == 1))
        except Exception as e:
            # No table yet, or an unreadable database. Failing closed here
            # would mean failing SILENT: the finding is recorded, which is the
            # safe direction.
            log.debug('is_suppressed: %s', e)
            rows = []
        _SUPPRESSED = rows
        _SUPPRESSED_AT = now

    for sid, nm, prefix in _SUPPRESSED:
        bare = nm.rstrip('*')
        if prefix:
            if bare and name.startswith(bare):
                return sid
        elif name == nm:
            return sid
    return None


def db_threat(conn, path, name, sev='high'):
    """Record a realtime detection, unless an operator verdict covers it.

    Stores the hash and size, which this did not do before 4.14.0: every
    realtime row in the UI read "0 B", and with no hash there was nothing for a
    not-malware verdict to be keyed on.
    """
    # JetBackup is trusted, ahead of every operator lever (TrustedSoftware).
    if trusted_silent(conn, path):
        log.debug('JetBackup, trusted: %s', path)
        return 0

    digest = sha256_of(path)

    if is_cleared(conn, path, digest):
        log.debug('suppressed by verdict: %s', path)
        return 0

    # A signature an operator has switched off is not a finding -- and the
    # match is counted, because a hole in the defence that nobody can see is
    # indistinguishable from a scanner that has stopped working.
    sup_id = is_suppressed(conn, name)
    if sup_id:
        try:
            conn.execute(
                'UPDATE signature_suppressions SET hits = hits + 1, '
                "last_hit_at = strftime('%s','now') WHERE id = ?", (sup_id,))
            conn.commit()
        except Exception as e:
            log.debug('is_suppressed count: %s', e)
        log.debug('suppressed by signature: %s (%s)', path, name)
        return 0

    try:
        size = os.path.getsize(path)
    except Exception:
        size = 0

    try:
        cur = conn.execute(
            "INSERT INTO threats(file_path,threat_name,threat_type,severity,status,"
            "hash,size,detected_at)"
            " VALUES(?,?,?,?,?,?,?,strftime('%s','now'))",
            (path, name, 'realtime_detection', sev, 'active', digest or None, size))
        conn.commit()
        return cur.lastrowid or 0
    except Exception as e:
        log.warning('db_threat: %s', e)
        return 0

def db_event(conn, etype, msg, sev='medium'):
    try:
        conn.execute("INSERT INTO security_events(type,severity,description) VALUES(?,?,?)",
                     (etype,sev,msg))
        conn.commit()
    except: pass

PATTERNS = [
    ('eval_base64',    re.compile(rb'eval\s*\(\s*base64_decode\s*\(',    re.I)),
    ('eval_gzinflate', re.compile(rb'eval\s*\(\s*gzinflate\s*\(',        re.I)),
    ('eval_rot13',     re.compile(rb'eval\s*\(\s*str_rot13\s*\(',        re.I)),
    ('assert_b64',     re.compile(rb'assert\s*\(\s*base64_decode\s*\(',  re.I)),
    ('preg_eval',      re.compile(rb'preg_replace\s*\([\'"][^\'"]*\/e[\'"]', re.I)),
    ('c99_shell',      re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\[.{0,30}?\]\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', re.I|re.S)),
    ('sys_shell',      re.compile(rb'\$_(?:GET|POST|REQUEST)\[.{0,30}?\]\s*;\s*(?:system|exec|passthru|shell_exec)', re.I|re.S)),
    ('rev_shell',      re.compile(rb'(?:bash|sh)\s+-i\s+>&?\s*/dev/tcp', re.I)),
    ('fsock_bd',       re.compile(rb'fsockopen\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)', re.I)),
    ('xmri' 'g',       re.compile(rb'stratum\+tcp://|xmri[g]|moneropoo[l]|minergat[e]', re.I)),
    ('coinhive',       re.compile(rb'CoinHive\.Anonymous|coinhive\.min\.js', re.I)),
    # In quotes, as Signatures.php: an unquoted run is a comment or a data file.
    ('long_b64',       re.compile(rb'[\'"][A-Za-z0-9+/]{500,}={0,2}[\'"]')),
    ('hex_str',        re.compile(rb'(?<![0-9a-fA-F])[0-9a-fA-F]{200}')),
]


def _weak_names(which='names'):
    """WeakPatterns::names() and singles(): the same file, so both engines have one list."""
    f = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'weak-patterns.json')
    try:
        with open(f) as fh:
            return frozenset(json.load(fh)[which])
    except (OSError, ValueError, KeyError, TypeError) as e:
        log.error('weak-patterns.json: %s; every pattern counts as strong', e)
        return frozenset()


WEAK = _weak_names()
SINGLE = _weak_names('single')
_WEAK_LEARNED = re.compile(r'\A(?:SG\.Learned\.(?:exact|variant|ioc)\.)+')
_WEAK_NAME = re.compile(r'\ASG\.(?:RT|PHP)\.(\w+?)(?:\.recurring)*\Z', re.A)
_SINGLE_NAME = re.compile(r'\ASG\.(?:WP|RT|PHP)\.(\w+?)(?:\.recurring)*\Z', re.A)
_P_COREFILE = re.compile(r'/wp-(?:admin|includes)/|/wp-[a-z-]+\.php\Z')
_WFLOGS = re.compile(r'/wp-content/wflogs/[^/]+\Z')
_HS_GAP = rb'(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|(?://|\#(?!\[))(?:(?!\?>)[^\r\n])*[\r\n])'
_HARD_STOP = re.compile(
    rb'\A<\?php(?=\s|/|\#)' + _HS_GAP + rb'+(?:exit|die)' + _HS_GAP + rb'*(?:\(' + _HS_GAP
    + rb'*(?:\'(?:[^\'\\]|\\.)*\'|"[^"$\\]*"|\d+)?' + _HS_GAP + rb'*\)' + _HS_GAP + rb'*)?;' + _HS_GAP
    + rb'*__halt_compiler\s*\(\s*\)\s*(?:;\s*(?:\?>)?|\?>)', re.I | re.S)
_HIDDEN_RUN = re.compile(rb'(?:[A-Za-z0-9+/]{32,}[\r\n]*)+[A-Za-z0-9+/]*={0,2}')
_HIDDEN_PHP = re.compile(rb'<\?(?:php\b|=)|(?<![\w$])(?<!->|::)(?:eval|assert|system|shell_exec|passthru|exec)\s*\(\s*[\w$@\'"]'
                         rb'|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[', re.I)
_HEX_RUN = re.compile(rb'[0-9A-Fa-f]+\Z')


# SERV-209: EncodedData.php. A long encoded run that is JSON, in a file that
# cannot run code, is data: no finding. Same constants, same order.
ENCODED = frozenset(('long_b64', 'hex_str', 'long_base64', 'hex_string_long'))
_ENC_DECODE_MAX = 4194304
_ENC_JSON_MS = 50
_ENC_RUNS_MAX = 32
_ENC_B64 = re.compile(rb'[\'"]([A-Za-z0-9+/]{500,}={0,2})[\'"]')
_ENC_HEX = re.compile(rb'(?<![0-9a-fA-F])([0-9a-fA-F]{200,})(?![0-9a-fA-F])')
_ENC_SINK = re.compile(
    rb'(?<![\w$>:])(?:eval|assert|create_function|call_user_func(?:_array)?|system|exec|shell_exec|passthru|popen|proc_ope[n])\s*\('
    rb'|preg_replace\s*\(\s*([\'"]).{0,200}?/[a-z]*e[a-z]*\1'
    rb'|(?<![\w$>:])(?:include|require)(?:_once)?\b[^;]{0,200}\$'
    rb'|(?<![\w$>:&])\$\w+\s*\(', re.I | re.S)
_ENC_ASKED_CALL = re.compile(
    rb'(?<![\w$>:])(?:array_map|array_filter|array_walk(?:_recursive)?|array_reduce|u[ak]?sort|iterator_apply|register_shutdown_function'
    rb'|register_tick_function|set_error_handler|set_exception_handler|ob_start|forward_static_call(?:_array)?)\s*\([^;]{0,120}?'
    rb'\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b', re.I)
_ENC_WRITES = re.compile(rb'(?<![\w$>:])(?:file_put_contents|fopen|copy|rename|move_uploaded_file)\s*\(\s*([^,;]{1,200}?)\s*,', re.I)
_ENC_LOADS = re.compile(rb'(?<![\w$>:])(?:include|require)(?:_once)?\b\s*\(?\s*([^;]{1,200}?)\s*\)?\s*;', re.I)
_ENC_PHP_IN = re.compile(r'<\?(?:php\b|=)', re.I)
_ENC_TO_JSON = re.compile(rb'json_decode\s*\(\s*(?:base64_decode|hex2bin)\s*\(\s*[\'"]', re.I)
_ENC_RULE = re.compile(r'\ASG\.(?:RT|PHP)\.(\w+?)(?:\.recurring)*\Z', re.A)


def encoded_rule(t):
    """EncodedData::rule(): the rule, if the finding is one of the four that see only an encoded run."""
    m = _ENC_RULE.match(_WEAK_LEARNED.sub('', t or ''))
    return m.group(1) if m and m.group(1) in ENCODED else None


def _enc_norm(b):
    return re.sub(rb'\s+', b'', b.strip(b' \t\r\n()')).lower()


def encoded_sink(data):
    """EncodedData::sink(): anything that could run what it decodes."""
    if _ENC_SINK.search(data) or _ENC_ASKED_CALL.search(data):
        return True
    targets = set(_enc_norm(m.group(1)) for m in islice(_ENC_WRITES.finditer(data), 2000))
    if not targets:
        return False
    return any(_enc_norm(m.group(1)) in targets for m in islice(_ENC_LOADS.finditer(data), 2000))


def _enc_holds_php(raw):
    """EncodedData::holdsPhp(): PHP code in the decoded text, also once JSON escapes are undone."""
    t = raw.decode('utf-8', 'replace')
    if _ENC_PHP_IN.search(t):
        return True
    try:
        v = json.loads(t)
    except ValueError:
        return False
    return _ENC_PHP_IN.search(json.dumps(v, ensure_ascii=False).replace('\\/', '/')) is not None


def _enc_json(raw):
    raw = raw.lstrip(b'\xef\xbb\xbf \t\r\n')
    if not raw or raw[:1] not in (b'{', b'['):
        return False
    try:
        json.loads(raw.decode('utf-8'))
        return True
    except (ValueError, UnicodeDecodeError):
        return False


def encoded_blob(data):
    """EncodedData::blob(): every encoded run is JSON, or handed to json_decode(), and nothing can run code."""
    try:
        if encoded_sink(data):
            return False
        runs = [('b', m.group(1), m.start(1)) for m in _ENC_B64.finditer(data)]
        runs += [('h', m.group(1), m.start(1)) for m in _ENC_HEX.finditer(data)]
        if not runs or len(runs) > _ENC_RUNS_MAX:
            return False
        direct = set(m.end() for m in _ENC_TO_JSON.finditer(data))
        t0 = time.time()
        for k, s, at in runs:
            if len(s) > _ENC_DECODE_MAX * 2:
                return False
            if k == 'b' and _HEX_RUN.match(s.rstrip(b'=')):
                continue
            if k == 'h' and any(kk == 'b' and o <= at < o + len(ss) and not _HEX_RUN.match(ss.rstrip(b'=')) for kk, ss, o in runs):
                continue
            try:
                raw = base64.b64decode(s + b'=' * (-len(s) % 4), validate=True) if k == 'b' else binascii.unhexlify(s[:len(s) & ~1])
            except (binascii.Error, ValueError):
                return False
            if (not _enc_json(raw) and at not in direct) or _enc_holds_php(raw):
                return False
            if (time.time() - t0) * 1000 > _ENC_JSON_MS:
                return False
        return True
    except Exception as e:
        log.debug('encoded_blob: %s', e)
        return False


def weak_name(t):
    """WeakPatterns::is(): a finding that only says something is encoded."""
    m = _WEAK_NAME.match(_WEAK_LEARNED.sub('', t))
    return m is not None and m.group(1) in WEAK


def _single_name(t):
    """WeakPatterns::single(): a rule genuine login and backup plugins meet as well."""
    m = _SINGLE_NAME.match(_WEAK_LEARNED.sub('', t))
    return m is not None and m.group(1) in SINGLE


def code_only(data):
    """WeakPatterns::code(): nothing after an unconditional exit and __halt_compiler() runs."""
    if data[:5].lower() != b'<?php':
        return data
    head = data[:4096]
    if b'__halt_compiler' not in head.lower():
        return data
    m = _HARD_STOP.match(head)
    return m.group(0) if m else data


def hides_code(path, data):
    """WeakPatterns::hidesCode()."""
    at = len(code_only(data))
    if at == len(data) or _WFLOGS.search(path.replace('\\', '/')):
        return False
    left = 1048576
    for run in _HIDDEN_RUN.findall(data[at:at + 1048576])[:256]:
        run = b''.join(run.split())
        if left <= 0:
            break
        tries = []
        if _HEX_RUN.match(run):
            tries.append(binascii.unhexlify(run[:len(run) & ~1]))
        b = run.rstrip(b'=')
        tries.append(binascii.a2b_base64(b[:len(b) - (len(b) % 4 == 1)] + b'=='))
        for s in tries:
            left -= len(s)
            if _HIDDEN_PHP.search(s):
                return True
    return False


SEV = {'c99_shell':'critical','rev_shell':'critical','fsock_bd':'critical',
       'eval_base64':'high','sys_shell':'high','assert_b64':'high'}
# Rules the scanner has had for longer than this daemon (SERV-73: it knew 20 of
# the 28 rows, so a file could be clean here and critical in a scan). They are
# recorded under the same name and severity, but left in place here for now:
# rules that start moving files on every server at once have cost customers
# before. A pattern above that already acted on such a file still does.
# GenuineFiles: a product's own file, known by its exact bytes at its own place
# (backend/data/withdrawn-false-positives.json, entries with "exempt"). Never by
# folder or shape: those let upload shells and a login back door through.
GENUINE_FILE = os.environ.get('SG_WITHDRAWN_FP_FILE', os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'withdrawn-false-positives.json'))
_genuine = {'key': None, 'rules': {}}


def _genuine_rules():
    """rule -> sha256 -> (exempt, why, compiled place), re-read when the list changes."""
    try:
        st = os.stat(GENUINE_FILE)
        key = (st.st_mtime, st.st_size)
    except OSError:
        key = None
    if key == _genuine['key']:
        return _genuine['rules']
    out = {}
    try:
        with open(GENUINE_FILE, encoding='utf-8') as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    for rule, v in (d.items() if isinstance(d, dict) else []):
        if not isinstance(v, dict):
            continue
        for e in v.get('files') or []:
            if not isinstance(e, dict):
                continue
            sha = str(e.get('sha256', '')).lower()
            ex = e.get('exempt')
            place = str(e.get('place', ''))
            if not re.match(r'^[a-f0-9]{64}$', sha) or ex not in ('none', 'report') or len(place) < 3:
                continue
            try:
                rx = re.compile(place[1:place.rindex(place[0])])
            except (ValueError, re.error):
                continue
            out.setdefault(rule, {})[sha] = (ex, str(e.get('why', '')), rx)
    _genuine['key'] = key
    _genuine['rules'] = out
    return out


def genuine_known(sha):
    """GenuineFiles::known(): listed for any rule, at any place."""
    return any(sha in files for files in _genuine_rules().values())


def genuine_for(name, path, sha):
    """GenuineFiles::forRule(): (exempt, why) or None."""
    n = re.sub(r'^SG\.Learned\.[a-z]+\.', '', name)
    n = re.sub(r'(?:\.recurring)+$', '', re.sub(r'^SG\.WP\.', '', n))
    e = _genuine_rules().get(n, {}).get(sha)
    if e is None or not e[2].search(path.replace('\\', '/')):
        return None
    return e[0], e[1]


def genuine_excuse(name, path, cap=4194304):
    """GenuineFiles::excuse() as the monitor needs it: 'none', 'report' or None."""
    if not _genuine_rules():
        return None
    try:
        if os.path.islink(path) or os.path.getsize(path) > cap:
            return None
        # Through account_open, as every read of an account's file: the name
        # is checked after the open (4.40.4's excuse read it by name alone).
        with account_open(path) as f:
            data = f.read(cap + 1)
        if len(data) > cap:
            return None
        sha = hashlib.sha256(data).hexdigest()
    except OSError:
        return None
    e = genuine_for(name, path, sha)
    if e is not None:
        return e[0]
    if name.startswith('SG.Learned.') and genuine_known(sha):
        return 'report'
    return None


MONITOR_REPORT = {'role_injection', 'login_password_capture', 'login_token_plant', 'wpconfig_injection',
                  'charmap_obfuscation', 'hidden_payload_stash', 'duplicated_core_dir'}
FLAGGED_ONLY = 'flagged: report only'   # Scanner::FLAGGED_ONLY
# Heuristics with 'report_only' => true in Heuristics::rules().
REPORT_ONLY = {'seo_gambling_doorway', 'seo_gambling_stuffed', 'seo_gambling_hidden_links', 'eval_decoded_payload'}
# Heuristics::REVIEW_REASONS (SERV-61).
REVIEW_ONLY = {'auth_cookie_from_request_review', 'self_healing_dropper_review'}
PAGE_CACHE = re.compile(r'/wp-content/(?:cache|litespeed|wpo-cache|et-cache|w3tc-cache)/|/cache/page_enhanced/')
EXTLESS = re.compile(r'/wp-content/im[0-9a-f]{6,}/[^/.]+$|/public_html/(?:[^/]+/)?[0-9a-f]{5}/[^/.]+$')
MAX_SZ   = 52_428_800

# ── Conjunction rules ───────────────────────────────────────────────────────
#
# PATTERNS above asks one question per rule: "does this regex appear?" Every
# file that mattered during the October 2026 incident response answered no to
# all of them. Three of them, and why a single regex could never have worked:
#
#   - An upload backdoor whose only tell was hash_equals() against a 32-hex
#     constant sitting next to move_uploaded_file(). Each of those three
#     things appears in ordinary code; together they are a shell.
#
#   - A 456-byte mu-plugin, health-monitor.php, made entirely of documented
#     WordPress calls: read a query parameter, look up a token in usermeta,
#     call wp_set_auth_cookie(). No obfuscation to find. What condemns it is
#     where it lives and what it does together.
#
#   - A persistence loader in wp-content/db.php, a WordPress drop-in, which
#     loads before every plugin on every request.
#
# Mirrors backend/lib/Heuristics.php. The two must agree: an operator who sees
# a real-time alert and then runs a scan that finds nothing stops trusting
# both. When a rule changes in one, change it in the other.
# Heuristics::CORE_OR_LIBRARY: core and bundled libraries, where the behaviour
# rules below describe ordinary code (1,392 official files on production).
# Case-sensitive, as in PHP. A str pattern in none() is matched on the path.
CORE_OR_LIBRARY = re.compile(r'/wp-(?:includes|admin)/|/(?:vendor|vendor_prefixed|vendor-prefixed|jetpack_vendor|node_modules)/')

# Heuristics::EXFIL and WP_EXEC_PATH.
EXFIL = re.compile(rb'curl_exec\s*\(|curl_init\s*\(|fsockopen\s*\(|stream_socket_client\s*\('
                   rb'|wp_remote_(?:post|get)\s*\(|file_get_contents\s*\(\s*[\'"]https?:', re.I)
WP_EXEC_PATH = re.compile(r'/wp-content/(?:mu-plugins|plugins|themes)/|'
                          r'/wp-content/(?:db|object-cache|advanced-cache)\.php$')

# Heuristics::evalHidden().
_EVAL_RUN = re.compile(rb'(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(', re.I)
_EVAL_OF = re.compile(rb'base64_decode|gz(?:inflate|uncompress|decode)|convert_uudecode|hex2bin|openssl_decrypt|str_rot13|\$_(?:GET|POST|REQUEST|COOKIE)\b', re.I)
_EVAL_SH = re.compile(rb'(?<![\w$])(?<!->|::)(?:system|exec|shell_exec|passthru|popen|proc_ope[n])\s*\(', re.I)
_EVAL_ASKED = re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE)\b', re.I)
_EVAL_VAR = re.compile(rb'''(?<![\w$])(?<!->|::)(?:(?:eval|create_function)\s*\(\s*(?:['\"]\s*\?>\s*['\"]\s*\.\s*)?\$|assert\s*\(\s*\$\w+\s*\))''', re.I)
_EVAL_DECODES = re.compile(rb'''(?<![\w$])(?<!->|::)(?:base64_decode|gz(?:inflate|uncompress|decode)|convert_uudecode|hex2bin|openssl_decrypt)\s*\(''', re.I)


def pairs(a, gap, b, s, stop=';', most=None, jump=True):
    """Every a with a b at most gap bytes after it and none of stop between.

    PhpFlow::pairs(). What a[^;]{0,gap}?b finds; that reads gap bytes again
    from every a, and 2 MB of "eval(" took 10 seconds. Each b is looked for
    once. jump: go on after the pair, as finditer() does.
    """
    if isinstance(s, bytes):
        stop = stop.encode()
    ends = [stop[i:i + 1] for i in range(len(stop))]
    at, x, n = 0, None, 0
    for m in a.finditer(s):
        end = m.end()
        if m.start() < at:
            continue
        if x is None or x.start() < end:
            x = b.search(s, end)
            if x is None:
                return
        if x.start() - end > gap or any(s.find(c, end, x.start()) >= 0 for c in ends):
            continue
        yield m, x
        n += 1
        if n == most:
            return
        if jump:
            at = x.end()


def near(a, gap, b, s, stop=';'):
    return next(pairs(a, gap, b, s, stop, 1), None) is not None


def _eval_seen(data):
    return bool(near(_EVAL_RUN, 400, _EVAL_OF, data) or near(_EVAL_SH, 200, _EVAL_ASKED, data) or (_EVAL_VAR.search(data) and _EVAL_DECODES.search(data)))


_CHAIN_EVAL = re.compile(rb'(?<![\w$>:])(?:eval|assert)\s*\(', re.I)
_CHAIN_INCLUDE = re.compile(rb'(?<![\w$>:])(?:include|require)(?:_once)?\s*\(?\s*\$', re.I)
_CHAIN_TEMP = re.compile(rb'(?<![\w$>:])(?:tempnam|sys_get_temp_dir|tmpfile)\s*\(|[\'"](?:data:|php://(?:memory|temp))', re.I)


KEY_UP_MAX = 4096
_KEY_REQ = rb'\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,64}\](?:\s*\?\?\s*[\'"][^\'"]{0,16}[\'"])?'
_KEY_UP_FM = re.compile(rb'(?<![\w$>:])(unlink|rmdir|rename|chmod|scandir|opendir|readdir|file_put_contents|fwrite|copy)\s*\(', re.I)
_KEY_LIT = rb'[\'"]([^\'"\r\n]{4,64})[\'"]'


def _key_like(s):
    return bool(re.search(rb'\d', s) or (re.search(rb'[a-z]', s) and re.search(rb'[A-Z]', s)))


def key_gated_upload(data):
    """Heuristics::keyGatedUpload(): a request value compared with a key-like literal, in a small file."""
    if len(data) > KEY_UP_MAX:
        return False
    mk = PhpFlow.masks(data.decode('latin-1'))
    t = mk[0].encode('latin-1') if mk is not None else data
    if len({x.lower() for x in _KEY_UP_FM.findall(t)}) >= 2:
        return False   # a file manager: SERV-82's rules decide
    names = []
    for v in re.findall(rb'\$(\w+)\s*=\s*(?:\(?\s*(?:isset\s*\([^)]{0,80}\)\s*\?\s*)?)' + _KEY_REQ, t):
        if v not in names:
            names.append(v)
    names = names[:16]
    subj = b'(?:' + _KEY_REQ + ((b'|\\$(?:' + b'|'.join(re.escape(v) for v in names) + b')(?!\\w)') if names else b'') + b')'
    wrap = (b'(?:(?:md5|sha1|trim|hash\\s*\\(\\s*[\'"]\\w+[\'"]\\s*,)\\s*\\(?\\s*' + subj + b'[^;)]{0,20}\\)|' + subj + b')')
    pats = [wrap + rb'\s*\)?\s*[!=]==?\s*' + _KEY_LIT,
            _KEY_LIT + rb'\s*[!=]==?\s*' + wrap,
            rb'(?<![\w$>:])(?:strcmp|hash_equals)\s*\(\s*' + wrap + rb'\s*,\s*' + _KEY_LIT,
            rb'(?<![\w$>:])(?:strcmp|hash_equals)\s*\(\s*' + _KEY_LIT + rb'\s*,\s*' + wrap]
    for i, p in enumerate(pats):
        for lit in re.findall(p, t, re.I if i > 1 else 0):
            if _key_like(lit):
                return True
    return False


# Heuristics::REMOTE_ALL / REMOTE_ANY (remote_code_loader).
_REMOTE_ALL = re.compile(b'eval\\s*\\(\\s*[\\\'"]\\?>[\\\'"]\\s*\\.|\\$(\\w+)\\s*=\\s*@?(?:curl_exec\\s*\\(|file_get_contents\\s*\\(|stream_get_contents\\s*\\()[\\s\\S]{0,4000}?(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\\\'"]\\?>[\\\'"]\\s*\\.\\s*)?\\$\\1\\b|(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*[\\\'"]\\?>[\\\'"]\\s*\\.\\s*\\$\\w+\\s*\\)|(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\\\'"]\\?>[\\\'"]\\s*\\.\\s*)?(?:@?[a-z_]\\w*\\s*\\(\\s*){0,3}@?(?:curl_exec\\s*\\(|wp_remote_(?:get|post|request|retrieve_body)\\s*\\(|(?:file_get_contents|fopen|readfile|stream_get_contents)\\s*\\(\\s*(?:[\\\'"](?:https?|ftps?|data|php):|\\$_(?:GET|POST|REQUEST|COOKIE)\\b)|\\$_(?:GET|POST|REQUEST|COOKIE)\\b)|\\$(\\w+)\\s*=\\s*@?(?:curl_exec\\s*\\(|wp_remote_retrieve_body\\s*\\(|(?:file_get_contents|stream_get_contents)\\s*\\(\\s*(?:[\\\'"](?:https?|ftps?|data|php):|\\$_(?:GET|POST|REQUEST|COOKIE)\\b))[\\s\\S]{0,4000}?(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\\\'"]\\?>[\\\'"]\\s*\\.\\s*)?\\$\\2\\b|\\$(\\w+)\\s*=\\s*[\\\'"](?:https?|ftps?)://[^\\\'"]*[\\\'"]\\s*;[\\s\\S]{0,2000}?\\$(\\w+)\\s*=\\s*@?file_get_contents\\s*\\(\\s*\\$\\3\\b[\\s\\S]{0,4000}?(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\\\'"]\\?>[\\\'"]\\s*\\.\\s*)?\\$\\4\\b', re.I)
_REMOTE_ANY = [re.compile(b'curl_exec\\s*\\(', re.I), re.compile(b'file_get_contents\\s*\\(\\s*[\\\'"]?https?:', re.I), re.compile(b'fopen\\s*\\(\\s*[\\\'"]https?:', re.I), re.compile(b'(?:file_get_contents|fopen)\\s*\\(\\s*\\$\\w+\\s*[,)][\\s\\S]{0,2000}?https?://|https?://[\\s\\S]{0,2000}?(?:file_get_contents|fopen)\\s*\\(\\s*\\$', re.I), re.compile(b'(?:file_get_contents|fopen|readfile)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b', re.I), re.compile(b'wp_remote_(?:get|post|request)\\s*\\(', re.I)]


def code_loader(data):
    """Heuristics::codeLoader(): remote_code_loader with comments and inline HTML blanked."""
    mk = PhpFlow.masks(data.decode('latin-1')) if len(data) <= _UPL_MAX else None
    t = mk[0].encode('latin-1') if mk is not None else data
    return bool(_REMOTE_ALL.search(t) and any(r.search(t) for r in _REMOTE_ANY))


def chain_run(data):
    """Heuristics::chainRun(): eval/assert, or an include of a temporary file, outside comments."""
    mk = PhpFlow.masks(data.decode('latin-1')) if len(data) <= _UPL_MAX else None
    t = mk[0].encode('latin-1') if mk is not None else data
    return bool(_CHAIN_EVAL.search(t) or (_CHAIN_INCLUDE.search(t) and _CHAIN_TEMP.search(t)))


# Heuristics::WPO_SIGNATURE_TEST: WP-Optimize's server-signature test.php, the whole file.
WPO_SIGNATURE_TEST = re.compile(rb"\A<\?php\s+if\s*\(\s*isset\s*\(\s*\$_SERVER\['SERVER_SIGNATURE'\]\s*\)\s*&&\s*"
                                rb"\(\s*\$_SERVER\['SERVER_SIGNATURE'\]\s*!=\s*''\s*\)\s*\)\s*\{\s*echo\s+[01]\s*;\s*\}\s*"
                                rb"else\s*\{\s*echo\s+[01]\s*;\s*\}\s*(?:\?>\s*)?\Z")


def eval_hidden(data):
    """Runs what it decodes, or what a visitor sends. Heuristics::evalHidden(): asked again without comments."""
    if not _eval_seen(data):
        return False
    mk = PhpFlow.masks(data.decode('latin-1'))
    return mk is None or _eval_seen(mk[0].encode('latin-1'))


# Heuristics::shellStash(): a shell stash one folder below a site root.
_STASH_PLACE = re.compile(r'/public_html/(?:(?!wp-)[^/]+/)?(?!wp-|cgi-bin/|\.)[^/]+/([^/]+)\Z')
_STASH_HEX = re.compile(r'\A[0-9a-f]{8}\.php\Z')
_STASH_UP = re.compile(rb'(?<![\w$>:])(?:move_uploaded_file|file_put_contents|fwrite|copy)\s*\(', re.I)
_STASH_READ = 524288   # Heuristics::STASH_READ
_STASH_SIBS = 8        # Heuristics::STASH_SIBS
_stash_dirs = {}


def _stash_shape(c):
    return bool(re.search(rb'\$_(?:POST|REQUEST)\b', c)
                and re.search(rb'(?<![\w$>:])(?:str_rot13|base64_decode)\s*\(', c, re.I)
                and eval_hidden(c))


def shell_stash(path, data):
    p = path.replace('\\', '/')
    m = _STASH_PLACE.search(p)
    if not m:
        return False
    if _STASH_HEX.match(m.group(1)):
        return _stash_shape(data)
    if m.group(1).lower() != 'index.php':
        return False
    mk = PhpFlow.masks(data.decode('latin-1'))
    t = mk[0].encode('latin-1') if mk else data
    if not _STASH_UP.search(t) or len(re.findall(rb'\$_(?:GET|POST|REQUEST|FILES)\s*\[', t)) < 3:
        return False
    d = os.path.dirname(p)
    if d not in _stash_dirs:
        n = asked = 0
        try:
            names = sorted(os.listdir(d))
        except OSError:
            names = []
        for e in names:
            f = d + '/' + e
            if not _STASH_HEX.match(e) or os.path.islink(f) or not os.path.isfile(f):
                continue
            asked += 1
            if asked > _STASH_SIBS or n >= 2:
                break
            try:
                with account_open(f) as fh:
                    c = fh.read(_STASH_READ)
            except Exception:
                continue
            if _stash_shape(c):
                n += 1
        if len(_stash_dirs) > 1000:
            _stash_dirs.clear()
        _stash_dirs[d] = n >= 2
    return _stash_dirs[d]


# How many any() patterns must match, where it is not one ('min_hits').
HEUR_MIN = {'seo_gambling_stuffed': 3, 'payment_key_harvest': 2}

_GAMBLING_WORD = rb'(?:\btoto\b|\btogel|gaco[r]|\bjudi\b|slot\s*(?:online|gaco[r]|8[8])|maxwi[n]|sbobe[t]|casino\s*online)'
HEUR = [
    # name, severity, all(), any(), none(), path or None
    # Every row of Heuristics::rules(), pattern for pattern.
    # tests/test_serv73_rules_everywhere.php fails when one is missing here.
    ('request_to_exec_oneliner', 'critical',
     [re.compile(rb'(?:system|exec|passthru|shell_exec|popen|proc_ope[n]|pcntl_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[', re.I)], [], [], None),
    ('seo_gambling_doorway', 'medium',
     [re.compile(rb'<titl[e]>[^<]{0,300}(?:gaco[r]|slot\s*online|situs\s*slot|togel|judi\s*online|maxwi[n]|rtp\s*slot|scatter\s*hitam|sbobe[t]|bandar\s*(?:togel|judi|slot)|slot8[8]|casino\s*online)', re.I),
      re.compile(rb'daftar', re.I), re.compile(rb'login|masuk', re.I)],
     [re.compile(rb'(?:gaco[r]|maxwi[n]|rtp|slot8[8]|scatter|bonus\s*new\s*member)', re.I)], [], None),
    # Heuristics::HIDDEN_GAMBLING. No possessive quantifiers on Python 3.6:
    # one character per step, which stays linear.
    ('seo_gambling_hidden_links', 'medium',
     [re.compile(rb'<(?:div|span|p|section|ul|ol|li|font|small)\b[^>]{0,200}style\s*=\s*["\'][^"\']{0,200}'
                 rb'(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px)?\s*[;"\']|(?:left|top|text-indent)\s*:\s*-\d{3,})'
                 rb'[^>]{0,200}>(?:[^<]|<(?!/(?:div|section|ul|ol)>))*?<a\s[^>]{0,300}>[^<]{0,80}' + _GAMBLING_WORD +
                 rb'(?:[^<]|<(?!/(?:div|section|ul|ol)>))*?<a\s[^>]{0,300}>[^<]{0,80}' + _GAMBLING_WORD, re.I)],
     [], [], None),
    ('seo_gambling_stuffed', 'medium', [],
     [re.compile(x, re.I) for x in (rb'gaco[r]', rb'maxwi[n]', rb'scatter\s*hitam', rb'rtp\s*slot', rb'slot8[8]',
                                    rb'situs\s*slot', rb'sbobe[t]', rb'bocoran\s*(?:rtp|slot)')], [], None),
    ('seo_cloaking', 'medium',
     [re.compile(rb'HTTP_USER_AGENT'), re.compile(rb'googlebot|bingbot|google\.com/bot', re.I)],
     [re.compile(rb'file_get_contents\s*\(\s*[\'"]https?:', re.I), re.compile(rb'curl_exec\s*\(', re.I),
      re.compile(rb'readfile\s*\(\s*[\'"]https?:', re.I)], [re.compile(rb'prerender|rendertron|seo4ajax|ostr\.io', re.I)], None),
    # December 2026 compromise; kept in step with Heuristics::rules().
    ('shell_self_tail_decompress', 'critical',
     [re.compile(rb'\(\s*\$\w+\s*\(\s*__FILE__\s*\)\s*,\s*-\d+\s*\)', re.I),
      re.compile(rb'eval\s*\(', re.I)], [], [], None),
    ('remote_code_loader', 'critical',
     # Heuristics.php: REMOTE_ALL / REMOTE_ANY, asked again without comments
     # (HEUR_FLOW code_loader; SERV-179, Shakaal 4.42.1 #83).
     [_REMOTE_ALL], _REMOTE_ANY, [], None),
    # Heuristics.php goto_cloaker (SERV-71).
    ('goto_cloaker', 'critical',
     [re.compile(rb'\bgoto\s+[A-Za-z_]\w*\s*;(?:[\s\S]{0,20000}?\bgoto\s+[A-Za-z_]\w*\s*;){4}'), re.compile(rb'(?:curl_exec|file_get_contents)\s*\(', re.I),
      re.compile(rb'base64_decode\s*\(', re.I),
      re.compile(rb'\$_(?:GET|REQUEST)\b|\$_SERVER\s*\[\s*[\'\"](?:QUERY_STRING|REQUEST_URI|HTTP_USER_AGENT|HTTP_REFERER)', re.I)], [], [], None),
    ('eval_encoded_close_tag', 'critical',
     [re.compile(rb'eval\s*\(\s*"(?:\\77\\x3e|\\x3f\\76|\\x3f\\x3e|\\77\\76)"', re.I)], [], [], None),
    ('goto_flattened_dropper', 'critical',
     [re.compile(rb'\bgoto\s+\w')], [], [], None),     # goto_scrambled() in HEUR_FLOW decides
    ('xncrypt_packed', 'critical',
     [re.compile(rb'Protection by xNcryp[t]', re.I)], [], [], None),
    # The random-directory web-shell kit, December 2026; kept in step with
    # Heuristics::rules(). Its php.ini and .htaccess rules are kit_config() below;
    # fake_well_known needs context a regex cannot give and is fake_well_known().
    ('kit_upload_stub', 'high',
     [re.compile(rb'move_uploaded_file\s*\(', re.I),
      re.compile(rb'\$_GET\s*\[[^\]]{1,64}\]\s*\)*\s*[!=]==?\s*[\'"]'
                 rb'|[\'"][^\'"\r\n]{0,64}[\'"]\s*[!=]==?\s*(?:[a-z_]\w*\s*\(\s*)*\$_GET\s*\[', re.I)],
     [re.compile(rb'[\'"]\.\./[\'"]\s*\.\s*\$_FILES\s*\[[^\]]{1,64}\]\s*\[\s*[\'"]name[\'"]\s*\]', re.I),
      re.compile(rb'(\$[A-Za-z_]\w*)\s*=\s*\$_FILES\s*\[[^\]]{1,64}\]\s*\[\s*[\'"]name[\'"]\s*\]\s*;'
                 rb'[\s\S]{0,4000}?[\'"]\.\./[\'"]\s*\.\s*\1(?!\w)', re.I)],
     [], None),
    ('upload_backdoor_hashkey', 'critical',
     [re.compile(rb'hash_equals\s*\(', re.I),
      re.compile(rb'[\'"][0-9a-fA-F]{32}[\'"]')],
     [re.compile(rb'move_uploaded_file\s*\(', re.I),
      re.compile(rb'file_put_contents\s*\(.{0,120}base64_decode', re.I | re.S),
      re.compile(rb'fwrite\s*\(.{0,80}base64_decode', re.I | re.S)],
     [re.compile(rb'wp_verify_nonce\s*\(|check_admin_referer\s*\(', re.I),
      re.compile(rb'current_user_can\s*\(', re.I)],
     None),
    # Heuristics: a small uploader behind a key in the address (/.Nx_l574di.php, 3 Dec 2026).
    ('key_gated_uploader', 'critical',
     [re.compile(rb'(?<![\w$>:])move_uploaded_file\s*\(', re.I), re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE)\s*\[')],
     [],
     [re.compile(rb'(?<![\w$>:])(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can)\s*\(', re.I)],
     None),
    ('upload_backdoor_gifmask', 'critical',
     [re.compile(rb'\\x47\\x49\\x46\\x38\\x39\\x61'),
      re.compile(rb'(?:echo|print|die|exit)\s*\(?\s*["\']\\x47\\x49\\x46\\x38\\x39\\x61', re.I)],
     [], [], None),
    # A consumed one-time token is excused by unconsumed_login_token() (HEUR_FLOW).
    ('auth_cookie_from_request', 'critical',
     [re.compile(rb'wp_set_auth_cookie\s*\(', re.I),
      re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE)\s*\['),
      re.compile(rb'usermeta|get_user_meta\s*\(|update_user_meta\s*\(', re.I)],
     [],
     [re.compile(rb'wp_verify_nonce\s*\(|check_admin_referer\s*\(|check_ajax_referer\s*\(', re.I),
      re.compile(rb'openssl_verify\s*\(|hash_hmac\s*\(|wp_signon\s*\(|wp_check_password\s*\(|wp_authenticate\s*\(', re.I),
      CORE_OR_LIBRARY],
     None),
    ('auth_cookie_in_dropin', 'critical',
     [re.compile(rb'wp_set_auth_cookie\s*\(|wp_set_current_user\s*\(', re.I)],
     [], [],
     re.compile(r'/wp-content/mu-plugins/|'
                r'/wp-content/(?:db|object-cache|advanced-cache)\.php$')),
    # Heuristics: a drop-in that decrypts code and evals it (db.php, 15 Dec 2026).
    ('dropin_decrypt_eval', 'critical',
     [re.compile(rb'(?<![\w$>:])openssl_decrypt\s*\(', re.I),
      re.compile(rb'(?<![\w$>:])eval\s*\(', re.I)],
     [], [],
     re.compile(r'/wp-content/(?:db|object-cache|advanced-cache)\.php$')),
    # Heuristics: code fetched from a blockchain node or a cloaking service, then run (HSEO, Dec 2026).
    ('blockchain_payload_eval', 'critical',
     [re.compile(rb'publicnode\.com|binance\.org|infura\.io|alchemy(?:api)?\.(?:com|io)|rpc\.ankr\.com|cloudflare-eth\.com|llamarpc\.com|polygon-rpc\.com|adspect\.(?:net|ai)|[\'"]eth_call[\'"]', re.I)],
     [re.compile(rb'(?<![\w$>:])(?:eval|assert)\s*\(', re.I),
      re.compile(rb'(?<![\w$>:])(?:include|require)(?:_once)?\s*\(?\s*\$', re.I)],
     [], None),
    ('admin_creator', 'critical',
     [re.compile(rb'wp_insert_user\s*\(|wp_create_user\s*\(', re.I),
      re.compile(rb'[\'"]administrator[\'"]', re.I),
      re.compile(rb'wp_create_user\s*\(\s*[\'"][^\'"]{1,60}[\'"]|[\'"]user_(?:login|pass)[\'"]\s*=>\s*[\'"][^\'"]{1,100}[\'"]', re.I)],
     [],
     [re.compile(rb'current_user_can\s*\(\s*[\'"](?:create_users|promote_users'
                 rb'|manage_options)', re.I),
      CORE_OR_LIBRARY],
     None),
    ('role_injection', 'high',
     [re.compile(rb'add_role\s*\(\s*[\'"][a-z0-9_\-]*(?:cache|sync|backup|system|internal|helper|monitor|cron|daemon)'
                 rb'[a-z0-9_\-]*[\'"]', re.I)],
     [re.compile(rb'[\'"]edit_users[\'"]', re.I),
      re.compile(rb'[\'"]manage_options[\'"]\s*=>\s*(?:true|1)', re.I),
      re.compile(rb'[\'"]promote_users[\'"]', re.I),
      re.compile(rb'[\'"]unfiltered_upload[\'"]', re.I)], [], WP_EXEC_PATH),
    ('payment_key_harvest', 'critical',
     [EXFIL],
     [re.compile(rb'STRIPE_(?:SECRET|KEY|API)', re.I),
      re.compile(rb'AWS_SECRET_ACCESS_KEY', re.I),
      re.compile(rb'BRAINTREE_PRIVATE_KEY', re.I),
      re.compile(rb'AUTHORIZE_NET_TRANSACTION_KEY', re.I),
      re.compile(rb'PAYPAL_CLIENT_SECRET', re.I)],
     [], None),
    ('session_cookie_harvest', 'critical',
     [EXFIL],
     [re.compile(rb'\$_COOKIE\s*\[\s*(?:SECURE_AUTH_COOKIE|LOGGED_IN_COOKIE|AUTH_COOKIE)\s*\]'),
      re.compile(rb'[\'"]session_tokens[\'"]')],
     [CORE_OR_LIBRARY, re.compile(r'/wp-includes/pluggable\.php')], None),
    ('login_password_capture', 'critical',
     [re.compile(rb'add_action\s*\(\s*[\'"](?:wp_login|wp_authenticate|login_form)', re.I),
      re.compile(rb'\$_POST\s*\[\s*[\'"](?:pwd|password|user_pass)[\'"]\s*\]', re.I), EXFIL], [], [], None),
    # The two regexes are only a pre-gate. The verdict is
    # stored_payload_to_file() (HEUR_FLOW below): the value read from the
    # database must be what is written. See Heuristics::storedPayloadToFile().
    ('self_healing_dropper', 'critical',
    # Write first: about 1 file in 190 writes a file, so the longer read
    # pattern is tried on almost nothing (it cost +5s per 16,120 files first).
     [re.compile(rb'file_put_contents\s*\(|fwrite\s*\(|fputs\s*\(', re.I),
      re.compile(rb'get_(?:option|site_option|network_option|transient|site_transient|post_meta|theme_mod)\s*\('
                 rb'|\$wpdb\s*->\s*get_', re.I)],
     [],
     [re.compile(r'/wp-content/plugins/(?:w3-total-cache|wp-super-cache'
                 r'|litespeed-cache|wp-rocket|autoptimize|wp-optimize|backuply|gtranslate)/')],
     re.compile(r'/wp-content/(?:mu-plugins|plugins|themes)/|'
                r'/wp-content/(?:db|object-cache|advanced-cache)\.php$')),
    ('self_deleting_script', 'critical',
     [re.compile(rb'@?unlink\s*\(\s*__FILE__\s*\)', re.I)],
     [], [re.compile(r'/(?:wp-admin/includes/upgrade|wp-admin/install)\.php$'
                     r'|/wp-content/(?:plugins|themes)/[^/]+/[^/]+/')], None),
    ('login_token_plant', 'critical',
     [re.compile(rb'(?:update|add)_user_meta\s*\([^;]{0,300}?[\'"](?=[A-Za-z0-9]{24,}[\'"])(?=[A-Za-z]*\d)'
                 rb'(?=\d*[A-Za-z])[A-Za-z0-9]{24,}[\'"]', re.I)],
     [re.compile(rb'[\'"]administrator[\'"]', re.I), re.compile(rb'WHERE\s+meta_key|usermeta', re.I)],
     [CORE_OR_LIBRARY, re.compile(rb'current_user_can\s*\(', re.I), re.compile(rb'wp_verify_nonce\s*\(', re.I)],
     WP_EXEC_PATH),
    ('wpconfig_injection', 'critical', [],
     [re.compile(rb'(?:include|require)(?:_once)?\s*[\(\s][^;]{0,200}wp-content', re.I),
      re.compile(rb'function\s+[a-z_][a-z0-9_]*\s*\(', re.I),
      re.compile(rb'eval\s*\(|base64_decode\s*\(|gzinflate\s*\(', re.I),
      re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE)\s*\[')], [], re.compile(r'/wp-config\.php$')),
    ('charmap_obfuscation', 'high',
     [re.compile(rb'\'[^\'\\\n]{2000,}\'|"[^"\\\n]{2000,}"'),
      re.compile(rb'strtr\s*\(|str_replace\s*\(\s*(?:array|\[)', re.I),
      re.compile(rb'\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*\$')], [], [], None),
    ('php_in_uploads', 'high',
     [],
     [re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\s*\['),
      re.compile(rb'\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_ope[n])\s*\(', re.I),
      re.compile(rb'base64_decode\s*\(', re.I),
      re.compile(rb'move_uploaded_file\s*\(', re.I)],
     [WPO_SIGNATURE_TEST],
     re.compile(r'/wp-content/uploads/')),
    ('hidden_payload_stash', 'high', [],
     [re.compile(rb'^<\?php'), re.compile(rb'^[A-Za-z0-9+/]{512,}={0,2}$', re.M),
      re.compile(rb'[\x00-\x08\x0e-\x1f]{32,}')], [],
     re.compile(r'/wp-content/(?:uploads|upgrade|cache)/.*/?\.[0-9a-f]{16,}(?:\.(?:cache|tmp|dat|bin))?$')),
    ('duplicated_core_dir', 'medium', [re.compile(rb'<\?php')], [], [],
     re.compile(r'/wp-(?:admin|includes)[0-9_][^/]*/')),
    ('eval_decoded_payload', 'high', [re.compile(rb'<\?')], [], [], None),
]

# ── Data-flow conditions ────────────────────────────────────────────────────
#
# Kept in step with Heuristics::storedPayloadToFile(): same regexes, same order
# of work, same caps (PHP spells Python's end-of-string anchor as z, not Z).
# tests/test_self_healing_dropper.php runs both on the same inputs and fails
# on any disagreement.
_N = rb'[A-Za-z_\x80-\xff][\w\x80-\xff]*'
_FLOW_SRC = re.compile(rb'\b(?:get_option|get_site_option|get_network_option|get_transient'
                       rb'|get_site_transient|get_post_meta|get_theme_mod)\s*\('
                       rb'|\$wpdb\s*->\s*get_(?:var|row|col|results)\s*\([^;]{0,512}?'
                       rb'(?:options|postmeta|option_value|meta_value)', re.I)
_FLOW_DECODE = re.compile(rb'\b(?:base64_decode|gzinflate|gzuncompress|openssl_decrypt)\s*\(', re.I)
_FLOW_PHP_SRC = re.compile(rb'[\'"]<\?php', re.I)
_FLOW_PHP_PATH = re.compile(rb'\.php[\'"]', re.I)
_FLOW_NONEXEC = re.compile(rb'\.(?:json|txt|log|css|js|map|xml|csv|dat|ini|md|svg|png|jpe?g|gif|webp|ico|zip|gz|sql|html?)[\'"]\s*$', re.I)
_FLOW_MU = re.compile(rb'WPMU_PLUGIN_DIR|mu-plugins', re.I)
_FLOW_MASK = re.compile(
    rb'<<<[ \t]*([\'"]?)(' + _N + rb')\1\r?\n[\s\S]{0,65535}?\n[ \t]*\2(?![\w\x80-\xff])'
    rb"|'[^'\\]{0,65535}(?:\\[\s\S][^'\\]{0,65535})*'"
    rb'|"[^"\\]{0,65535}(?:\\[\s\S][^"\\]{0,65535})*"'
    rb'|/\*[\s\S]{0,65535}?\*/'
    rb'|(?://|#(?!\[))[^\n]{0,65535}'
    rb'|\?>[\s\S]{0,65535}?(?:<\?php|<\?=|\Z)')
_FLOW_STRUCT = bytes.maketrans(b';{}()[],', b'        ')
_FLOW_SERIAL = re.compile(rb'\b(?:json_encode|wp_json_encode|var_export|serialize|maybe_serialize)\s*\(', re.I)
_FLOW_NUMERIC = re.compile(rb'\b(?:intval|absint|floatval|boolval|count|strlen|crc32|md5|sha1|hash|hash_hmac|wp_hash)\s*\(', re.I)
# Code that runs what it is given, read on the RAW text (string contents
# included): the written data is about to be executed, so a serialiser in it
# is a way of embedding the stored value, not of making it inert.
# Code that runs what it is given: searched in an approximation of the
# GENERATED code (see _flow_exec), because the written data is about to be
# executed and a serialiser in it embeds the stored value rather than making
# it inert.
_FLOW_EXEC = re.compile(
    rb'\b(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_ope[n]|pcntl_exec'
    rb'|call_user_func(?:_array)?|forward_static_call(?:_array)?|array_map|array_filter|array_walk'
    rb'|usort|uasort|uksort|preg_replace_callback|register_shutdown_function|register_tick_function'
    rb'|iterator_apply)\s*\('
    rb'|\b(?:include|require)(?:_once)?\b'
    rb'|\bnew\s+Reflection(?:Function|Method)\b'
    rb'|\$' + _N + rb'\s*\('
    rb'|`', re.I)
_FLOW_ESC = re.compile(rb'\\(?:x([0-9A-Fa-f]{1,2})|u\{([0-9A-Fa-f]{1,6})\}|([0-7]{1,3})|([$\\\'"])|[nrtvef])')
_FLOW_JOIN = re.compile(rb'[\'"]\s*\.\s*[\'"]')
_FLOW_CCOMMENT = re.compile(rb'/\*[\s\S]{0,4096}?\*/')
# The one quoted splice that is data: a whole expression that is exactly a
# define('NAME', '<variable>'); line. Only exempt where the write's target is
# wp-config.php (Really Simple Security's key); anywhere else it is payload.
_FLOW_DEFINE_LINE = re.compile(
    rb'\s*(["\'])\s*define\s*\(\s*\\?["\'][A-Za-z_][A-Za-z0-9_]*\\?["\']\s*,\s*\\?["\']\1'
    rb'\s*\.\s*\$[A-Za-z_\x80-\xff][\w\x80-\xff]*\s*\.\s*'
    rb'(["\'])\\?["\']\s*\)\s*;(?:\s|\\[nrt])*\2\s*\Z')
_FLOW_CFG_PATH = re.compile(rb'wp-config\.php[\'"]', re.I)
# A template shipped in the plugin's own directory, read whole: Hyper Cache
# reads dirname(__FILE__) . '/advanced-cache.php' and str_replace()s its
# settings into it. Not __FILE__ itself (r05), not ABSPATH (r06).
_FLOW_OWN_TPL = re.compile(
    rb'\s*file_get_contents\s*\(\s*(?:__DIR__|dirname\s*\(\s*__FILE__\s*\)|plugin_dir_path\s*\(\s*__FILE__\s*\))'
    rb'\s*\.\s*[\'"](?![^\'"]*\.\.)[^\'"]{1,200}[\'"]\s*\)\s*\Z', re.I)   # no '..' out of the plugin
# Filling that template: str_replace('LITERAL', B, $same) -- the variable's
# only other assignments. A search argument that is not one literal string (an
# array, array_keys() of a stored map) or anything else assigned to the
# variable (.=, a plain read) ends the exemption.
_FLOW_TPL_FILL = re.compile(rb'\A\s*str_i?replace\s*\(\s*(?:\'[^\'\\]*\'|"[^"\\$]*")\s*,'
                            rb'[\s\S]*,\s*\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\)\s*\Z')
# ... and written whole to the advanced-cache.php drop-in with
# file_put_contents(): what Hyper Cache writes, nothing else.
_FLOW_ADV_CACHE = re.compile(rb'[\'"]/?advanced-cache\.php[\'"]\s*\Z')
# A file read back from a path that is then written: file_get_contents($p).
# What it returns is that file's content, not the stored value that named it
# (WP Time Capsule rewriting a staging index.php in place).
_FLOW_READBACK = re.compile(rb'\A\s*@?\s*file_get_contents\s*\(\s*\$(this->)?([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\)\s*\Z')
_FLOW_TARGET_VAR = re.compile(rb'\A\s*\$(this->)?([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\Z')
_FLOW_ONLY_VAR = re.compile(rb'\A\s*\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\Z')
_FLOW_CAST = re.compile(rb'\(\s*(?:int|integer|bool|boolean|float|double)\s*\)\s*'
                        rb'(?:(' + _N + rb')\s{0,16}\(|\$(?:this->)?' + _N + rb'(?![\w\x80-\xff])(?:\s{0,16}->\s{0,16}' + _N + rb')?)', re.I)
_FLOW_FN = re.compile(rb'\bfunction\b\s*&?\s*(' + _N + rb')?\s*\(', re.I)
_FLOW_ASSIGN = re.compile(rb'(\$this->|\$)(' + _N + rb')(?:\[[^\[\];\n]{0,128}\]){0,3}\s*\.?=(?![=>])([^;]{0,2048})')
_FLOW_LIST = re.compile(rb'(?:\blist\s*\(|(?<![\w\x80-\xff$\])>])\[)([^\[\]()=;]{0,512})[\])]\s*=(?![=>])([^;]{0,2048})', re.I)
_FLOW_FOREACH = re.compile(rb'\bforeach\s*\(([^;]{0,2048}?)\bas\s+(?:&?\$(' + _N + rb')\s*=>\s*)?&?\$(' + _N + rb')', re.I)
_FLOW_RETURN = re.compile(rb'\breturn\b([^;]{0,2048})', re.I)
_FLOW_GLOBAL = re.compile(rb'\bglobal\s+([^;]{0,512});', re.I)
_FLOW_USE = re.compile(rb'\s*use\s*\(([^)]{0,512})\)', re.I)
_FLOW_SINK = re.compile(rb'\b(?:file_put_contents|fwrite|fputs)\s*\(', re.I)
_FLOW_VAR = re.compile(rb'(\$this->|\$)(' + _N + rb')(?![\w\x80-\xff])(?!\s{0,16}(?:\(|->))')
_FLOW_PLAIN_VAR = re.compile(rb'\$(' + _N + rb')')
_FLOW_CALL = re.compile(rb'(?<![$\w\x80-\xff])(' + _N + rb')\s{0,16}\(')
_FLOW_PAREN = re.compile(rb'[()\[\]]')
_FLOW_BRACE = re.compile(rb'[{}]')
_FLOW_DECL_BEFORE = re.compile(rb'\bfunction\s*&?\s*$', re.I)
# A literal .css/.json/... target is data only while nothing in the file runs
# it: include executes whatever the extension says, and a rename or copy gives
# it another one. See Heuristics::storedPayloadToFile().
_FLOW_RUN_INC = re.compile(rb'(?<!->)(?<!::)(?<!function )(?<![\w$\x80-\xff])'
                           rb'(?:(?:include|require)(?:_once)?(?![\w\x80-\xff])|load_template(?=\s*\())', re.I)
_FLOW_RUN_MOVE = re.compile(rb'(?:(?<!->)(?<!::)(?<![\w$\x80-\xff])(?:rename|copy|link|symlink)'
                            rb'|->\s*(?:move|copy|rename))\s*\(', re.I)
_FLOW_RUN_EVAL = re.compile(rb'(?<!->)(?<!::)(?<![\w$\x80-\xff])(?:ev[a]l|assert|create_function)\s*\(', re.I)
_FLOW_OPERAND_STOP = re.compile(rb'[;{}()\[\],]')
_FLOW_NAME_END = re.compile(rb'([^\'"]*?([\w.\-]+))[\'"]\s*\Z')
# An expression ending in one literal file name: whatever comes before it, the
# file it names is known.
_FLOW_FIXED = re.compile(rb'[/\'"][\w\-][\w.\-]*\.\w+[\'"][\s)]*\Z')
_FLOW_MAX_PASSES = 8
_FLOW_RUN_MAX = 32     # data-file names checked per file; past that a file that runs anything is not excused
_FLOW_ARGS_MAX = 2048


def _flow_mask(data):
    def rep(m):
        s = m.group(0)
        if s[:1] in (b'/', b'#', b'?'):
            return re.sub(rb'[^\n]', b' ', s)
        return s.translate(_FLOW_STRUCT)
    return _FLOW_MASK.sub(rep, data)


def _flow_close(code, open_at, limit):
    """Offset of the bracket closing the one at open_at, or -1 within limit bytes."""
    depth = 0
    for t in _FLOW_PAREN.finditer(code, open_at, min(len(code), open_at + limit)):
        if t.group(0) in (b'(', b'['):
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return t.start()
    return -1


def _flow_split(text):
    """Top-level comma split (brackets are code-only: strings are masked)."""
    out, depth, start = [], 0, 0
    for i, c in enumerate(text):
        if c in (0x28, 0x5b):
            depth += 1
        elif c in (0x29, 0x5d):
            depth -= 1
        elif c == 0x2c and depth == 0:
            out.append(text[start:i])
            start = i + 1
    out.append(text[start:])
    return out


def _flow_blank_args(code, rx):
    b = bytearray(code)
    for m in rx.finditer(code):
        o = m.end() - 1
        c = _flow_close(code, o, 4096)
        if c > o:
            b[o + 1:c] = b' ' * (c - o - 1)
    return bytes(b)


def _flow_neutralize(code):
    """Blank what cannot carry a payload: numeric-call arguments, and a cast
    with its operand ((int) get_site_option(..)). Serialisers are blanked
    separately (_flow_serial), because they are inert only when the written
    data is not about to be executed."""
    b = bytearray(_flow_blank_args(code, _FLOW_NUMERIC))
    for m in _FLOW_CAST.finditer(code):
        end = m.end()
        if m.group(1) is not None:
            c = _flow_close(code, m.end() - 1, 4096)
            if c < 0:
                continue
            end = c + 1
        b[m.start():end] = b' ' * (end - m.start())
    return bytes(b)


def _flow_esc(m):
    if m.group(1) is not None:
        return bytes((int(m.group(1), 16),))
    if m.group(2) is not None:
        c = int(m.group(2), 16)
        return bytes((c,)) if c < 0x80 else b'?'
    if m.group(3) is not None:
        return bytes((int(m.group(3), 8) & 0xff,))
    if m.group(4) is not None:
        return m.group(4)
    return b' '


def _flow_exec(raw):
    r"""Does the code this expression generates run something? An
    approximation of the generated text: string escapes decoded (\x, \u{},
    octal, \$, \\, \n...), adjacent literals joined ("ev" . "al("), and
    /* comments */ dropped, then searched for code-running forms."""
    return _FLOW_EXEC.search(_flow_text(raw)) is not None


def _flow_text(raw):
    t = _FLOW_ESC.sub(_flow_esc, raw)
    t = _FLOW_JOIN.sub(b'', t)
    return _FLOW_CCOMMENT.sub(b' ', t)


def _flow_operand_end(bare, at):
    """End of the expression starting at `at`: ; { } or a top-level , ) ]."""
    depth = 0
    end = min(len(bare), at + _FLOW_ARGS_MAX)
    for t in _FLOW_OPERAND_STOP.finditer(bare, at, end):
        c = t.group(0)
        if c in (b'(', b'['):
            depth += 1
        elif c in (b')', b']') and depth:
            depth -= 1
        elif c != b',' or not depth:
            return t.start()
    return end


def _flow_name_rx(target):
    """Matches the file name that ends this literal write target."""
    t = _flow_text(target)
    m = _FLOW_NAME_END.search(t)
    if m is None:
        return None
    name = m.group(2)
    if b'$' in m.group(1):      # "{$dir}/x$n.css": only the extension is literal
        name = name[name.rfind(b'.'):]
    return re.compile((b'' if name[:1] == b'.' else rb'(?<![\w.\-])') + re.escape(name) + rb'(?![\w.\-])')


def _flow_serial(code):
    return _flow_blank_args(code, _FLOW_SERIAL)


def within_review_budget(data):
    """Heuristics::withinReviewBudget(): the advisory checks skip big or dense files."""
    return len(data) <= 131072 and data.count(b'(') <= 2048 and data.count(b'$') <= 4096


class FlowOver(Exception):
    """A rule could not follow this file's code. Not a verdict of clean (SERV-72)."""


# Heuristics::FLOW_BYTES, FLOW_RECS, FLOW_REFS, FLOW_WORK, FLOW_BRACES and
# FLOW_HEREDOCS; the reasons are there.
_FLOW_BYTES = 8388608
_FLOW_RECS = 20000
_FLOW_REFS = 100000
_FLOW_WORK = 2000000
_FLOW_BRACES = 200000
_FLOW_HEREDOCS = 2000


def stored_payload_to_file(data, review_data_targets=False):
    """Is a value read from the database written to a file, decoded or as PHP?

    Same algorithm as Heuristics::storedPayloadToFile(), step for step; read
    the docblock there. Anything unexpected means "does not fire": this runs
    in the monitor loop. Only FlowOver leaves it, and heuristic() catches that.
    """
    try:
        if review_data_targets and not within_review_budget(data):
            return False
        if len(data) > _FLOW_BYTES:
            raise FlowOver('larger than %d bytes' % _FLOW_BYTES)
        if data.count(b'<<<') > _FLOW_HEREDOCS:
            raise FlowOver('too many heredocs')
        code_n = _flow_neutralize(_flow_mask(data))
        code = _flow_serial(code_n)
        if code.count(b'{') > _FLOW_BRACES:
            raise FlowOver('too many blocks')
        # Function bodies: brace pairs.
        pair = {}
        stack = []
        for t in _FLOW_BRACE.finditer(code):
            if t.group(0) == b'{':
                stack.append(t.start())
            elif stack:
                pair[stack.pop()] = t.start()
        opens = sorted(pair)
        fns = []      # (body_start, body_end, name or b'', params list, decl_pos)
        for m in _FLOW_FN.finditer(code):
            po = m.end() - 1
            pc = _flow_close(code, po, 1024)
            if pc < 0:
                continue
            i = bisect.bisect_left(opens, pc)
            if i >= len(opens):
                continue
            bo = opens[i]
            if b';' in code[pc:bo]:
                continue        # abstract / interface method: no body
            params = []
            for piece in _flow_split(code[po + 1:pc]):
                v = _FLOW_PLAIN_VAR.search(piece)
                params.append(v.group(1) if v else None)
            uses = []
            u = _FLOW_USE.match(code, pc + 1)
            if u and u.end() <= bo:
                uses = _FLOW_PLAIN_VAR.findall(u.group(1))
            fns.append((bo, pair[bo], m.group(1) or b'', params, m.start(), uses))
            if len(fns) > _FLOW_RECS:
                raise FlowOver('too many functions')
        fns.sort(key=lambda f: (f[0], f[4]))

        starts = [f[0] for f in fns]

        # Innermost body containing pos: walk back from the last body starting
        # before it. Nesting is shallow; capped at 64 steps.
        def scope_of(pos):
            i = bisect.bisect_right(starts, pos) - 1
            steps = 0
            while i >= 0 and steps < 64:
                if fns[i][0] < pos < fns[i][1]:
                    return i
                i -= 1
                steps += 1
            return -1

        globals_in = {}
        for m in _FLOW_GLOBAL.finditer(code):
            s = scope_of(m.start())
            globals_in.setdefault(s, set()).update(_FLOW_PLAIN_VAR.findall(m.group(1)))

        def key(scope, name, prop):
            if prop:
                return (b'P', name)
            if scope != -1 and name in globals_in.get(scope, ()):
                scope = -1
            return (scope, name)

        def refs(text, at):
            s = scope_of(at)
            out = set()
            for v in _FLOW_VAR.finditer(text):
                prop = v.group(1) == b'$this->' or (v.start() >= 2 and text[v.start() - 2:v.start()] == b'::')
                if v.group(2) == b'this':
                    continue
                out.add(key(s, v.group(2), prop))
            for c in _FLOW_CALL.findall(text):
                out.add((b'R', c))
            return out

        used = [0, 0, 0]        # records, names in them, records visited for in-place rewrites

        def rec(lhs, text, at, name=None):
            rf = refs(text, at)
            used[0] += 1
            used[1] += len(rf)
            if used[0] > _FLOW_RECS or used[1] > _FLOW_REFS:
                raise FlowOver('too many assignments')
            raw = data[at:at + len(text)]
            f = _FLOW_TPL_FILL.match(raw) if name is not None else None
            rb_ = _FLOW_READBACK.match(raw)
            rbk = key(scope_of(at), rb_.group(2), rb_.group(1) is not None) if rb_ is not None else None
            return (lhs, rf, _FLOW_SRC.search(text) is not None,
                    _FLOW_DECODE.search(text) is not None,
                    _FLOW_PHP_SRC.search(text) is not None,
                    _FLOW_PHP_PATH.search(text) is not None,
                    _FLOW_CFG_PATH.search(text) is not None,
                    _FLOW_OWN_TPL.match(raw) is not None,
                    _FLOW_DEFINE_LINE.match(raw) is not None,
                    f is not None and f.group(1) == name,
                    rbk, raw)

        recs = []
        for m in _FLOW_ASSIGN.finditer(code):
            prop = m.group(1) == b'$this->' or (m.start() >= 2 and code[m.start() - 2:m.start()] == b'::')
            recs.append(rec(key(scope_of(m.start()), m.group(2), prop), m.group(3), m.start(3),
                            None if prop else m.group(2)))
        for m in _FLOW_LIST.finditer(code):
            s = scope_of(m.start())
            for v in _FLOW_PLAIN_VAR.findall(m.group(1)):
                recs.append(rec(key(s, v, False), m.group(2), m.start(2)))
        for m in _FLOW_FOREACH.finditer(code):
            s = scope_of(m.start())
            for v in (m.group(2), m.group(3)):
                if v:
                    recs.append(rec(key(s, v, False), m.group(1), m.start(1)))
        for m in _FLOW_RETURN.finditer(code):
            s = scope_of(m.start())
            if s != -1 and fns[s][2]:
                recs.append(rec((b'R', fns[s][2]), m.group(1), m.start(1)))
        byname = {}
        for i, f in enumerate(fns):
            if f[2]:
                byname.setdefault(f[2], []).append(i)
            for v in f[5]:   # closure use($v): the outer variable flows in
                recs.append(rec(key(i, v, False), b'$' + v, f[4]))
        for m in _FLOW_CALL.finditer(code):
            targets = byname.get(m.group(1))
            if not targets or _FLOW_DECL_BEFORE.search(code, max(0, m.start() - 24), m.start()):
                continue    # unknown function, or this is its declaration
            o = m.end() - 1
            c = _flow_close(code, o, _FLOW_ARGS_MAX)
            if c < 0:
                continue
            args = _flow_split(code[o + 1:c])
            at, offs = o + 1, []
            for a in args:
                offs.append(at)
                at += len(a) + 1
            for fi in targets:
                for pi, pname in enumerate(fns[fi][3]):
                    if pname is not None and pi < len(args) and args[pi].strip():
                        recs.append(rec((fi, pname), args[pi], offs[pi]))

        php_src = set(r[0] for r in recs if r[4])
        php_path = set(r[0] for r in recs if r[5])
        cfg_path = set(r[0] for r in recs if r[6])
        # tpl: every assignment is the own-template read or a fill of itself.
        tpl = set(r[0] for r in recs if r[7]) - set(r[0] for r in recs if not (r[7] or r[9]))
        for _p in range(_FLOW_MAX_PASSES):
            changed = False
            for r in recs:
                if r[1] & php_path and r[0] not in php_path:
                    php_path.add(r[0]); changed = True
                if r[1] & cfg_path and r[0] not in cfg_path:
                    cfg_path.add(r[0]); changed = True
            if not changed:
                break

        def propagate(readback_of):
            # tainted, decoded, and tainted_cfg (the same, except that a
            # define('NAME', '$v'); line carries nothing -- used only where
            # the target is wp-config.php). readback_of: the target variable
            # of an in-place rewrite; file_get_contents() of it carries none
            # of its path's taint.
            used[2] += len(recs)
            if used[2] > _FLOW_WORK:
                raise FlowOver('too many rewritten files')
            rs = [r for r in recs if readback_of is None or r[10] != readback_of]
            t = set(r[0] for r in rs if r[2])
            tc = set(r[0] for r in rs if r[2] and not r[8])
            d = set()
            for _q in range(_FLOW_MAX_PASSES):
                ch = False
                for lhs, rf, src, dec, _s, _pp, _c, _t, dline, _f, _rb, _raw in rs:
                    if not dline and (src or rf & tc) and lhs not in tc:
                        tc.add(lhs); ch = True
                    if not (src or rf & t):
                        continue
                    if lhs not in t:
                        t.add(lhs); ch = True
                    if (dec or rf & d) and lhs not in d:
                        d.add(lhs); ch = True
                if not ch:
                    break
            return t, d, tc
        base = tainted, decoded, tainted_cfg = propagate(None)
        readbacks = set(r[10] for r in recs if r[10] is not None)

        def in_place(tk):
            # An in-place rewrite only if the path variable is assigned once
            # (i06: reassigned to a mu-plugin path, it is a copy) and nothing
            # assigned along the read content's flow decodes (i02: decoded in
            # a separate statement and written back).
            used[2] += len(recs)
            if used[2] > _FLOW_WORK:
                raise FlowOver('too many rewritten files')
            if sum(1 for r in recs if r[0] == tk) > 1:
                return False
            content = set(r[0] for r in recs if r[10] == tk)
            for _q in range(_FLOW_MAX_PASSES):
                more = set(r[0] for r in recs if r[1] & content) - content
                if not more:
                    break
                content |= more
            return not any(r[3] for r in recs if r[0] in content)

        ops = []    # [is_include, raw, refs, scope], filled on first use
        ran = {}
        texts = []

        def operands():
            bare = _FLOW_MASK.sub(lambda m: re.sub(rb'[^\n]', b' ', m.group(0)), data)
            for m in _FLOW_RUN_INC.finditer(bare):
                e = _flow_operand_end(bare, m.end())
                ops.append((True, data[m.end():e], refs(code_n[m.end():e], m.end()), scope_of(m.start())))
            for rx, move in ((_FLOW_RUN_MOVE, True), (_FLOW_RUN_EVAL, False)):
                for m in rx.finditer(bare):
                    b = m.end()
                    e = _flow_close(code, b - 1, _FLOW_ARGS_MAX)
                    if e < 0:
                        continue
                    if move:
                        a = _flow_split(code[b:e])
                        if len(a) < 2 or _FLOW_NONEXEC.search(a[1].rstrip()):
                            continue    # still a data file after the move
                        e = b + len(a[0])
                    ops.append((False, data[b:e], refs(code_n[b:e], b), scope_of(m.start())))

        def dynamic(raw, scope):
            """Could this include be of any file at all?"""
            if _FLOW_FIXED.search(_flow_text(raw)):
                return False
            v = _FLOW_ONLY_VAR.match(raw.strip(b' \t\n\r\x0b\x0c()'))
            if v is None:
                return True
            k = key(scope, v.group(1), False)
            vals = [r[11] for r in recs if r[0] == k]
            return not vals or any(not _FLOW_FIXED.search(_flow_text(x)) for x in vals)

        def runs(target, at):
            """Is the literally named data file written here run by this file?
            Its name reaches an include, an eval or a rename to a code name,
            directly or through a variable; or the same function includes a
            path that cannot be read from the code."""
            rx = _flow_name_rx(target)
            if rx is None:
                return True
            s = scope_of(at)
            if (rx.pattern, s) in ran:
                return ran[(rx.pattern, s)]
            if len(ran) >= _FLOW_RUN_MAX:
                return bool(ops)
            if not ran:
                operands()
                texts.extend((r[0], _flow_text(r[11])) for r in recs)
            w = set(k for k, t in texts if rx.search(t))
            for _q in range(_FLOW_MAX_PASSES):
                more = set(r[0] for r in recs if r[1] & w) - w
                if not more:
                    break
                w |= more
            ran[(rx.pattern, s)] = any(rf & w or rx.search(_flow_text(raw)) or (inc and sc == s and dynamic(raw, sc))
                                       for inc, raw, rf, sc in ops)
            return ran[(rx.pattern, s)]

        for m in _FLOW_SINK.finditer(code):
            o = m.end() - 1
            c = _flow_close(code, o, _FLOW_ARGS_MAX)
            if c < 0:
                continue
            args = _flow_split(code[o + 1:c])
            if len(args) < 2:
                continue
            target, body = args[0], args[1]
            # A literal .json/.txt/... name: not code, unless this file runs it.
            inert = _FLOW_NONEXEC.search(target.rstrip()) is not None
            if inert != review_data_targets:
                continue
            t_raw = data[o + 1:o + 1 + len(target)]
            b0 = o + 2 + len(target)
            raw = data[b0:b0 + len(body)]
            if _flow_exec(raw):
                body = code_n[b0:b0 + len(body)]    # serialisers embed, not neutralise
            dv = refs(body, o + 1)
            tv = refs(target, o + 1)
            tm = _FLOW_TARGET_VAR.match(target)
            tk = key(scope_of(o), tm.group(2), tm.group(1) is not None) if tm is not None else None
            if tk is not None and tk in readbacks and in_place(tk):
                tainted, decoded, tainted_cfg = propagate(tk)    # rewriting the file it read
            else:
                tainted, decoded, tainted_cfg = base
            dec = _FLOW_DECODE.search(body) is not None or bool(dv & decoded)
            if dec and _FLOW_MU.search(target):
                if not inert or runs(t_raw, o):
                    return True
                continue
            to_cfg = _FLOW_CFG_PATH.search(target) is not None or bool(tv & cfg_path)
            if to_cfg and _FLOW_DEFINE_LINE.match(raw) is not None:
                continue    # define('NAME', '$v'); written into wp-config.php
            if not (_FLOW_SRC.search(body) is not None or dv & (tainted_cfg if to_cfg else tainted)):
                continue
            if dec:
                if not inert or runs(t_raw, o):
                    return True
                continue
            ov = _FLOW_ONLY_VAR.match(body)
            if (ov is not None and key(scope_of(o), ov.group(1), False) in tpl
                    and m.group(0).lower().startswith(b'file_put_contents')
                    and _FLOW_ADV_CACHE.search(target) is not None):
                continue    # exactly the plugin's own template, settings filled in, not decoded
            if (_FLOW_PHP_SRC.search(body) is not None
                    or _FLOW_PHP_PATH.search(target) is not None
                    or dv & php_src or tv & php_path):
                if not inert or runs(t_raw, o):
                    return True
                continue
        return False
    except FlowOver:
        raise
    except Exception:
        return False


_TOK_CALL = re.compile(rb'\b(get|delete|update|add)_user_meta\s*\(', re.I)
_TOK_NOBODY = re.compile(rb'\A(?:0+|\'\'|""|null|false)\Z', re.I)
_TOK_REQ = re.compile(rb'\$_(?:GET|POST|REQUEST|COOKIE)\b')
_TOK_LIT = re.compile(rb'\A([\'"])([^\'"$]*)\1\Z')
_TOK_VAR = re.compile(rb'\A\$(' + _N + rb')\Z')
_TOK_USERS = re.compile(rb'usermeta|\bget_users\s*\(|\bWP_User_Query\b', re.I)
_TOK_LOOKUP = re.compile(rb'\bmeta_key\b|\bmeta_value\b|\bprepare\s*\(', re.I)
_TOK_STMT = re.compile(rb'[;{}]')
_TOK_HELD = re.compile(rb'\'[^\'$]{1,255}\'|"[^"$]{1,255}"|[A-Za-z_\\][\w\\]{0,255}::\$?\w{1,255}|\$this->\w{1,255}'
                       rb'|(?<![\w$])[A-Z_][A-Z0-9_]{1,255}(?![\w(:])')
_TOK_MAX = 512     # user-meta calls read per file


def _tok_norm(arg):
    """A meta-key argument as text that compares equal however it is spaced or split."""
    return re.sub(rb'\s+', b'', _flow_text(arg)).replace(b'"', b"'")


def _tok_in(key, t):
    """Is this key an argument in the normalised text, rather than an array index or name?"""
    if _TOK_LIT.match(key):
        return re.search(re.escape(key) + rb'(?!=>|\])', t) is not None
    return re.search(rb'(?<![\w$\x80-\xff])' + re.escape(key) + rb'(?![\w\x80-\xff])', t) is not None


def unconsumed_login_token(data):
    """False when the login token is used once: the key that is looked up is the
    key that is deleted. Any other delete_user_meta() call proves nothing.

    Same algorithm as Heuristics::unconsumedLoginToken(), step for step.
    """
    if not within_review_budget(data):
        return False
    if re.search(rb'delete_user_meta\s*\(', data, re.I) is None:
        return True
    try:
        code = _flow_mask(data)
        read, gone, rest = set(), set(), bytearray(code)
        for n, m in enumerate(_TOK_CALL.finditer(code)):
            if n >= _TOK_MAX:
                break
            o = m.end() - 1
            c = _flow_close(code, o, _FLOW_ARGS_MAX)
            if c < 0:
                continue
            rest[o + 1:c] = b' ' * (c - o - 1)
            args = _flow_split(code[o + 1:c])
            k = _tok_norm(args[1]) if len(args) > 1 else b''
            if k in (b'', b"''"):
                continue
            verb = m.group(1).lower()
            if verb == b'get':
                read.add(k)
            elif verb == b'delete' and not _TOK_NOBODY.match(_tok_norm(args[0])):
                gone.add(k)
        # delete_user_meta($u, $k) in a loop or after $k = ...: what $k holds.
        held = set(v.group(1) for v in map(_TOK_VAR.match, gone) if v is not None)
        if held:
            src = [m.group(3) for m in _FLOW_ASSIGN.finditer(code) if m.group(1) == b'$' and m.group(2) in held]
            src += [m.group(1) for m in _FLOW_FOREACH.finditer(code) if m.group(3) in held]
            for x in src[:_TOK_MAX]:
                gone.update(_tok_norm(q) for q in _TOK_HELD.findall(x))
        rest = bytes(rest)
        # A user found BY the token the request carries: that token is the one
        # that has to go, whatever other meta the file reads and deletes.
        if re.search(rb'\bmeta_value\b', rest, re.I) and _TOK_USERS.search(rest):
            fed = set(m.group(2) for m in _FLOW_ASSIGN.finditer(rest) if _TOK_REQ.search(m.group(3)))
            look = [x for x in _TOK_STMT.split(rest) if _TOK_LOOKUP.search(x)]
            if any(_TOK_REQ.search(x) or fed & set(_FLOW_PLAIN_VAR.findall(x)) for x in look):
                t = _tok_norm(b';'.join(look))
                return not any(_tok_in(k, t) for k in gone)
        return not gone & read
    except Exception:
        return False


# Rule name -> extra condition on the content, checked after the regexes.
_DELETE_META = re.compile(rb'delete_user_meta\s*\(', re.I)
for i, (name, sev, alls, anys, nones, pathre) in enumerate(HEUR[:]):
    if name == 'auth_cookie_from_request':
        HEUR[i] = (name, sev, alls, anys, nones + [_DELETE_META], pathre)
        HEUR.append((name + '_review', 'low', alls + [_DELETE_META], anys, nones, pathre))
    elif name == 'self_healing_dropper':
        HEUR.append((name + '_review', 'low', alls, anys, nones, pathre))

del i, name, sev, alls, anys, nones, pathre

_GOTO_OPEN = re.compile(rb'\A\s*<\?php\s+goto\s+[A-Za-z0-9_]{4,8};\s*[A-Za-z0-9_]{4,8}:\s*\$')
_GOTO_CURL = re.compile(rb'(?<![\w$])(?<!->|::)curl_exec\s*\(', re.I)
_GOTO_PUT = re.compile(rb'(?<![\w$])(?<!->|::)file_put_contents\s*\(', re.I)
_GOTO_OWN = re.compile(rb'\bdefined\s*\(|\b(?:class|interface|trait|namespace)\s+\w|\badd_(?:action|filter)\s*\(', re.I)
_GOTO_TO = re.compile(rb'\bgoto\s+([A-Za-z_]\w{3,11})\s*;')
_GOTO_LABEL = re.compile(rb'(?<![\w$:>?])([A-Za-z_]\w{3,11})\s*:(?!:)')


def goto_scrambled(data):
    """Heuristics::gotoScrambled(), step for step."""
    if _GOTO_OPEN.search(data):
        return True
    if (len(data) > 1048576 or not _GOTO_CURL.search(data) or not _GOTO_PUT.search(data)
            or _GOTO_OWN.search(data)):
        return False
    to = set(_GOTO_TO.findall(data)) & set(_GOTO_LABEL.findall(data))
    odd = sum(1 for x in to if bool(re.search(rb'[a-z]', x)) + bool(re.search(rb'.[A-Z]', x))
              + bool(re.search(rb'[0-9]', x)) >= 2)
    return len(to) >= 4 and odd * 4 >= len(to) * 3


# ── charmap_obfuscation: one chain, not three parts ─────────────────────────
# Heuristics::charmapBound(), step for step. A genuine theme setup wizard had
# all three parts 1,000 lines apart and unrelated.
_CM_LIT = re.compile(rb'\'[^\'\\\n]{2000,}\'|"[^"\\\n]{2000,}"')
_CM_SUB = re.compile(rb'(?<![\w$>:])(?:strtr\s*\(|str_replace\s*\(\s*(?:array|\[))', re.I)
_CM_SET = re.compile(rb'\$(\w{1,40})\s*=\s*@?\s*\Z')
_CM_ARGS = 600
_CM_NEAR = 600


def charmap_bound(c):
    lm = list(islice(_CM_LIT.finditer(c), 16))
    if not lm:
        return False
    sm = list(islice(_CM_SUB.finditer(c), 64))
    if not sm:
        return False
    lits = []
    hold = []
    for m in lm:
        lits.append((m.start(), m.end()))
        v = _CM_SET.search(c[max(0, m.start() - 60):m.start()])
        if v and v.group(1) not in hold:
            hold.append(v.group(1))
    for m in sm:
        at, b = m.start(), m.end()
        r = _CM_SET.search(c[max(0, at - 60):at])
        if not r:
            continue
        end = None
        for lo, hi in lits:
            if b <= lo < b + _CM_ARGS:
                e = c.find(b';', hi)
                end = len(c) if e < 0 else e
                break
        if end is None:
            e = c[b:b + _CM_ARGS].find(b';')
            if e < 0:
                continue
            end = b + e
            args = c[b:end]
            if not any(re.search(rb'\$' + v + rb'\b', args) for v in hold[:16]):
                continue
        after = c[end:end + _CM_NEAR]
        n = r.group(1)
        if re.search(rb'\$' + n + rb'\s*\(|\$\w+\s*\([^;]{0,200}\$' + n + rb'\b', after):
            return True
    return False


HEUR_FLOW = {'goto_flattened_dropper': goto_scrambled,
             'remote_code_loader': code_loader,
             'charmap_obfuscation': charmap_bound,
             'eval_decoded_payload': eval_hidden,
             'blockchain_payload_eval': chain_run,
             'key_gated_uploader': key_gated_upload,
             'self_healing_dropper': stored_payload_to_file,
             'self_healing_dropper_review': lambda data: stored_payload_to_file(data, True),
             'auth_cookie_from_request_review': unconsumed_login_token}

# ── Sentinel paths ──────────────────────────────────────────────────────────
#
# THE MOST USEFUL THING IN THIS FILE.
#
# These positions in a WordPress install should not change without somebody
# knowing. A scanner cannot tell you a file is new -- it sees a filesystem,
# not a history. A daemon watching inotify can, and that is the one detection
# no amount of signature work replaces: health-monitor.php was 456 bytes of
# textbook WordPress code and no rule above would ever have fired on it, but
# a mu-plugin APPEARING on a site that had none is reportable on its own.
#
# wp-content/{db,object-cache,advanced-cache}.php load before every plugin on
# every request, including wp-login.php. Legitimate ones exist -- Redis and
# Memcached object caches, Query Monitor's db.php -- so this is reported, not
# acted on. "A drop-in appeared on this site twenty minutes ago" is something
# the operator can check in one look.
SENTINELS = [
    (re.compile(r'/google[0-9a-f]{16}\.html$'),
     'A Google Search Console verification file appeared. If the site owner did '
     'not just verify the site with Google, someone else is claiming it -- the '
     'December 2026 spam campaign planted 68 of these to push gambling pages.'),
    (re.compile(r'/wp-content/(?:db|object-cache|advanced-cache)\.php$'),
     'A WordPress drop-in appeared or changed. These load before every plugin '
     'on every request. If you did not install a Redis/Memcached cache or '
     'Query Monitor, read this file now.'),
    (re.compile(r'/wp-content/mu-plugins/[^/]+\.php$'),
     'A must-use plugin appeared or changed. mu-plugins load automatically and '
     'cannot be deactivated from the admin UI.'),
    (re.compile(r'/wp-config\.php$'),
     'wp-config.php changed. It loads before everything else, which makes it '
     'the most valuable injection point on a WordPress site.'),
    (re.compile(r'/wp-content/themes/[^/]+/functions\.php$'),
     'A theme functions.php changed. Expected after a theme update or an edit '
     'in the admin UI; otherwise worth reading.'),
]

# Files worth reading even though they are not named *.php. The persistence
# framework stashed an encrypted copy of itself at
# wp-content/uploads/.<64 hex>.cache -- hidden, no PHP extension, and so
# invisible to this daemon, which filtered on suffix before doing anything.
STASH = re.compile(r'/wp-content/(?:uploads|upgrade|cache)/'
                   r'.*/?\.[0-9a-f]{16,}(?:\.(?:cache|tmp|dat|bin))?$')


# ── Never examined ──────────────────────────────────────────────────────────
#
# These detections came from THIS daemon. On a live server it reported five
# HIGH threats against ai-bolit -- Imunify360's own scanner, shipped by
# CloudLinux. Every one was SG.RT.eval_base64, and every one was technically
# correct: a malware scanner carries the patterns it hunts for.
#
# A scanner that flags other scanners teaches the operator that HIGH findings
# are usually wrong, and the next one that matters gets the same shrug.
#
# Kept in step with Heuristics::BUILTIN_SKIP in the PHP side -- both must skip
# the same trees, or a file is quarantined in real time and then declared clean
# by the next scheduled scan.
BUILTIN_SKIP = re.compile(
    # cPanel's per-user jail mirrors of system folders. Watching them meant a
    # quarantine through /home/virtfs/<user>/usr/local/... moved the REAL
    # system file -- Softaculous's and Backuply's licences, 33 times.
    r'^/home\d*/virtfs(?:/|$)'
    r'|(?:^|/)ai-bolit(?:/|$)'
    r'|^/opt/alt/'
    r'|^/(?:usr/share|var|opt)/imunify360(?:/|$)'
    r'|^/usr/share/av-defender(?:/|$)'
    r'|^/var/imunify360-webshield(?:/|$)'
    r'|^/usr/local/maldetect(?:/|$)'
    r'|^/usr/local/cpguard(?:/|$)'
    r'|^/var/lib/(?:clamav|rkhunter)(?:/|$)'
    r'|^/usr/share/clamav(?:/|$)'
    r'|^/usr/local/cpanel/3rdparty/'
    r'|/(?:malscan_quarantine|malscan_backup)/'
    r'|/serverscrub[_-]?quarantine/'
    # An account's logs and statistics (Heuristics::BUILTIN_SKIP, 16 Dec 2026).
    r'|^/home\d*/[^/]+/(?:logs|access-logs|tmp/(?:awstats|analog|webalizer|webalizerftp))/'
)

_user_excl = []


def load_exclusions(conn):
    """The operator's own exclusions, from the same setting the panel writes.

    Plain paths and * globs, never regular expressions: an operator typing a
    path should not be able to switch the scanner off with a stray character.
    """
    global _user_excl
    raw = db_get(conn, 'scan_exclusions', '')
    out = []
    for line in re.split(r'[\r\n,]+', raw or ''):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line in ('/', '*', '/*', '**'):
            continue            # would exclude everything
        out.append(line)
    _user_excl = out
    return out


def _excluded(path):
    if BUILTIN_SKIP.search(path):
        return True
    for rule in _user_excl:
        if '*' not in rule:
            r = rule.rstrip('/')
            if path == r or path.startswith(r + '/'):
                return True
        else:
            rx = re.escape(rule).replace(r'\*\*', '\x00')
            rx = rx.replace(r'\*', '[^/]*').replace('\x00', '.*')
            if re.match(rx, path):
                return True
    return False


def interesting(path):
    """Is this path worth opening?

    A name check only. Still a string comparison --
    no syscall -- because it runs on every inotify event on the server.
    """
    low = path.replace('\\', '/')
    if _excluded(low):
        return False
    if _PHP_NAME.search(low) or disguise_name(low):
        return True
    # SERV-126: the cron daemon's hidden hex-named file, no extension.
    if CRON_HEXDOT.match(os.path.basename(low)):
        return True
    # The kit's php.ini and .htaccess, for the kit rules only; see scan().
    if kit_config_name(low):
        return True
    if os.path.basename(low) in ('db.php', 'object-cache.php', 'advanced-cache.php'):
        return True
    # Extensionless names, for the learned exact match only (SERV-45 R1.1).
    # The size is checked in scan(); here only the name, so no syscall.
    if '.' not in low.rsplit('/', 1)[-1] and not EXTLESS.search(low):
        return True
    # Extensionless payloads in this attacker's random folders; same rule as
    # Heuristics::shouldInspect().
    if EXTLESS.search(low):
        return True
    # The "vault" kit's hidden folders in uploads (VaultKit.php): any name.
    if '/.' in low and vault_kit_place(low):
        return True
    # The entry-registry kit's registry, any name (VaultKit::registry()).
    if low.lower().endswith('.json'):
        return True
    # HTML, for injected SEO doorway pages; same rule as Heuristics::shouldInspect().
    if os.path.splitext(low)[1].lower() in ('.html', '.htm'):
        return not PAGE_CACHE.search(low)
    return bool(STASH.search(low))


# Heuristics.php 'pre': literals a rule's regexes need one of. Checked
# against one lowercased copy of the file, so most rules cost an 'in' rather
# than a regex over the whole file (SERV-46 finding 4: +21-24%).
HEUR_PRE = {
    'seo_gambling_hidden_links': (b'display', b'visibility', b'font-size', b'left', b'top', b'text-indent'),
    'request_to_exec_oneliner': (b'$_',),
    'seo_gambling_doorway': (b'<titl' b'e>',),
    'seo_gambling_stuffed': (b'gaco' b'r', b'maxwi' b'n', b'hitam', b'slot8' b'8', b'sbobe' b't', b'bocoran'),
    'seo_cloaking': (b'http_user_agent',),
    'shell_self_tail_decompress': (b'__file__',),
    'remote_code_loader': (b'eval',),
    'goto_cloaker': (b'goto',),
    'eval_encoded_close_tag': (b'eval',),
    'goto_flattened_dropper': (b'goto',),
    'xncrypt_packed': (b'xncrypt',),
    'eval_decoded_payload': (b'eval', b'assert', b'create_function'),
    'kit_upload_stub': (b'move_uploaded_file',),
    'upload_backdoor_hashkey': (b'hash_equals',),
    'auth_cookie_from_request': (b'wp_set_auth_cookie',),
    'auth_cookie_from_request_review': (b'wp_set_auth_cookie',),
    'auth_cookie_in_dropin': (b'wp_set_auth_cookie', b'wp_set_current_user'),
    'dropin_decrypt_eval': (b'openssl_decrypt',),
    'key_gated_uploader': (b'move_uploaded_file',),
    # In pieces, so this file does not name a node next to its own eval() checks.
    'blockchain_payload_eval': (b'public' b'node', b'binance' b'.org', b'infura' b'.io', b'alche' b'my', b'ankr' b'.com',
                                b'cloudflare' b'-eth', b'llama' b'rpc', b'polygon' b'-rpc', b'ad' b'spect', b'eth_' b'call'),
    'admin_creator': (b'wp_insert_user', b'wp_create_user'),
    'role_injection': (b'add_role',),
    'login_password_capture': (b'add_action',),
    'self_deleting_script': (b'unlink',),
    'login_token_plant': (b'_user_meta',),
    'charmap_obfuscation': (b'strtr', b'str_replace'),
    'payment_key_harvest': (b'stripe_', b'aws_secret_access_key', b'braintree_private_key',
                            b'authorize_net_transaction_key', b'paypal_client_secret'),
    'session_cookie_harvest': (b'$_cookie', b'session_tokens'),
    'upload_backdoor_gifmask': (b'\\x47\\x49\\x46',),
    'self_healing_dropper': (b'file_put_contents', b'fwrite', b'fputs'),
    'self_healing_dropper_review': (b'file_put_contents', b'fwrite', b'fputs'),
}


SEV_ORDER = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}


def acts(name):
    """Does this daemon hand a finding of this rule to the policy?"""
    return name not in REPORT_RULES and name not in MONITOR_REPORT


def heuristic(path, data):
    """Highest-severity conjunction rule matching this file, or None."""
    low = path.replace('\\', '/')
    whole, data = data, code_only(data)
    if disguise_name(low):
        return disguise_hit(low, data)
    hits = []
    wsha = None
    ldata = data.lower()
    for name, sev, alls, anys, nones, pathre in HEUR:
        pre = HEUR_PRE.get(name)
        if pre is not None and not any(x in ldata for x in pre):
            continue
        if pathre is not None and not pathre.search(low):
            continue
        if not alls and not anys:
            continue
        if any(not r.search(low if isinstance(r.pattern, str) else data)
               for r in alls):
            continue
        need = HEUR_MIN.get(name, 1)
        if anys and (not any(r.search(data) for r in anys) if need == 1
                     else sum(1 for r in anys if r.search(data)) < need):
            continue
        if any(r.search(low if isinstance(r.pattern, str) else data)
               for r in nones):
            continue
        if name in HEUR_FLOW:
            try:
                if not HEUR_FLOW[name](data):
                    continue
            except FlowOver as e:
                # Said, not passed over: the scan counts such a file in its
                # reason (Scanner::noteUnchecked()).
                log.warning('NOT FULLY CHECKED %s: rule %s: %s', path, name, e)
                continue
        # GenuineFiles: the product's own bytes at its own place.
        if wsha is None:
            wsha = hashlib.sha256(whole).hexdigest()
        g = genuine_for(name, low, wsha)
        if g is not None and g[0] == 'none':
            continue
        hits.append((name, sev))
    if any(h[0] == 'self_deleting_script' for h in hits) and not signs(path, data):
        if softaculous_signon(path, data):
            # SERV-204: Heuristics::signonFresh(): no finding while it can be the sign-on in progress.
            review = None if signon_fresh(path) else ('softaculous_signon_review', 'medium')
        else:
            review = ('self_deleting_script_review', 'medium')
        hits = [h if h[0] != 'self_deleting_script' else review for h in hits]
        hits = [h for h in hits if h is not None]
    if not any(acts(n) and SEV_ORDER[s] >= SEV_ORDER['high'] for n, s in hits) and fake_well_known(path, data):
        hits.append(('fake_well_known', 'high'))
    hits.extend(prevent_hits(path, data))
    if _PHP_NAME.search(low) and _REPEATED.search(low) and b'<?' in ldata and eval_hidden(data):
        hits.append(('eval_in_repeated_dir', 'critical'))
    elif _PHP_NAME.search(low) and _TWIN_DIR.search(low) and b'<?' in ldata and eval_hidden(data):
        # SERV-86: x/x is enough for a place sign; apply-policy (TwoSigns.php) decides.
        hits.append(('eval_in_twin_dir', 'high'))
    if _PHP_NAME.search(low) and b'<?' in ldata and shell_stash(low, data):
        hits.append(('shell_stash_dir', 'critical'))
    try:
        # SERV-63: what keeps rewriting index.php after every repair.
        if _PHP_NAME.search(low) and CoreRewriter.find(low, data, ldata) is not None:
            hits.append(('timed_core_rewriter', 'critical'))
    except Exception as e:      # one rule that fails costs that rule
        log.warning('NOT FULLY CHECKED %s: rule timed_core_rewriter: %s', path, e)
    try:
        up = open_upload_page(path, data, ldata) if _PHP_NAME.search(low) else None
    except FlowOver as e:
        log.warning('NOT FULLY CHECKED %s: rule open_upload_page: %s', path, e)
        up = None
    if up == 'report' and projectsend_file(path):
        up = None
    if up is not None:
        hits.append(('open_upload_page', 'high') if up == 'act' else ('open_upload_page_review', 'medium'))
    try:
        lp = password_stealer(low, data, ldata) if _PHP_NAME.search(low) else None
    except FlowOver as e:
        log.warning('NOT FULLY CHECKED %s: rule login_password_stealer: %s', path, e)
        lp = None
    if lp is not None:
        hits.append(('login_password_stealer', 'critical') if lp == 'act' else ('login_password_stealer_review', 'medium'))
    try:
        fm = file_manager(path, data, ldata) if _PHP_NAME.search(low) else None
    except FlowOver as e:
        log.warning('NOT FULLY CHECKED %s: rule standalone_file_manager: %s', path, e)
        fm = None
    if fm == 'report' and projectsend_file(path):
        fm = None
    if _PHP_NAME.search(low):
        if any(x in ldata for x in (b'eval', b'assert', b'create_function', b'exec', b'system', b'passthru', b'popen', b'proc_' b'open')):
            mk = PhpFlow.masks(data.decode('latin-1')) if len(data) <= _UPL_MAX else None
            if mk is not None:
                if shell_behind_login(ldata, mk[0]):
                    hits.append(('shell_behind_login', 'critical'))
                pl = packed_loader(path, mk[0], mk[1], data.decode('latin-1'))
                if pl is not None:
                    hits.append(('packed_loader', 'critical') if pl == 'act' else ('packed_loader_review', 'medium' if pl == 'marked' else 'critical'))
        en = eval_by_name(data, ldata, path)
        if en is not None:
            hits.append(('eval_by_variable_name', 'critical') if en == 'act' else ('eval_by_variable_name_review', 'medium'))
        ca = core_asset_php(path, data)
        if ca is not None:
            hits.append(('php_in_core_assets', 'high') if ca == 'act' else ('php_in_core_assets_review', 'medium'))
    # SERV-200: a script that starts as a picture, or behind a few bytes of something else.
    hd = header_hit(path, whole)
    if hd is not None:
        hits.append(hd)
    sf = static_folder_hit(path, data)
    if sf is not None:
        hits.append(sf)
    if fm is not None:
        hits.append(('standalone_file_manager', 'critical') if fm == 'act' else ('standalone_file_manager_review', 'medium'))
    if data is not whole and hides_code(path, whole):
        hits.append(('hidden_code_in_data', 'medium'))
    if not hits:
        return None
    if len(hits) > 1:
        hits = [h for h in hits if h[0] != 'packed_loader_review']
    if len(hits) > 1:
        hits = [h for h in hits if h[0] != 'eval_decoded_payload']
        if any((acts(h[0]) and h[0] != 'packed_loader') or h[0] == 'packed_code_review' for h in hits):
            hits = [h for h in hits if h[0] != 'packed_loader']
        if any(h[0] == 'one_time_admin_creator' for h in hits):
            hits = [h for h in hits if not h[0].startswith('self_deleting_script')]
        elif any(h[0] == 'one_time_admin_creator_review' for h in hits):
            hits = [h for h in hits if h[0] != 'self_deleting_script_review']
    # As Heuristics::evaluate(): a rule that acts first, then the highest
    # severity, then the order of the table.
    best = max(hits, key=lambda h: (acts(h[0]), SEV_ORDER[h[1]], 2 if h[0] == 'shell_behind_login' else 1 if h[0] == 'login_password_stealer'
                                    else -1 if h[0] in SINGLE else 0))
    # That it makes an administrator is what the owner has to know.
    if best[0] == 'self_deleting_script':
        best = next((h for h in hits if h[0] == 'admin_creator'), best)
    return best


# -- Independent signs (SERV-77, SERV-86): Heuristics::signs() ----------------
_SIGN_DECODES = re.compile(r'(?<![\w$])(?<!->|::)(?:base64_decode|gz(?:inflate|uncompress|decode)|convert_uudecode|hex2bin|openssl_decrypt)\s*\(', re.I | re.A)
_SIGN_RUN = re.compile(r'(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(', re.I | re.A)
_SIGN_SH = re.compile(r'(?<![\w$])(?<!->|::)(?:system|exec|shell_exec|passthru|popen|proc_ope[n])\s*\(', re.I | re.A)
_SIGN_ASKED = re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE)\b', re.I | re.A)
_SIGN_FETCH = re.compile(r'(?<![\w$])(?<!->)(?<!::)(?:curl_exec|fsockopen|wp_remote_(?:get|post|request))\s*\(|file_get_contents\s*\(\s*[\'"]https?:', re.I | re.A)
_SIGN_CHR = re.compile(r'(?:\bchr\s*\(\s*\d+\s*\)\s*\.\s*){4}', re.I | re.A)
_SIGN_MORE = re.compile(r'\b(?:function\s*&?\s*\w|class\s+\w|namespace\s|(?:include|require)(?:_once)?\b)', re.I | re.A)
_SIGN_ADMIN = re.compile(r'(?<![\w$])(?:wp_(?:insert|create)_user\s*\(|INSERT\s+INTO\s[^;]{0,120}(?:users|usermeta)'
                         r'|(?:update|add)_user_meta\s*\([^;]{0,200}?[\'"][\w-]{24,}[\'"]\s*\))', re.I | re.A)
_SIGN_NAME = re.compile(r'^(?:wp-[\w.-]+|class-wp[\w.-]*|xmlrpc)\.php\Z', re.A)
_core_names = set()


_SOFTACULOUS_PASS = re.compile(rb'\$_(?:GET|REQUEST)\s*\[\s*[\'"]pass[\'"]\s*\]\s*(?:!==?|===?)\s*[\'"][A-Za-z0-9]{32}[\'"]'
                               rb'|[\'"][A-Za-z0-9]{32}[\'"]\s*(?:!==?|===?)\s*\$_(?:GET|REQUEST)\s*\[\s*[\'"]pass[\'"]\s*\]')
_UNLINK_SELF = re.compile(rb'@?unlink\s*\(\s*__FILE__\s*\)', re.I)


SIGNON_FRESH = 3600       # Heuristics::SIGNON_FRESH


def signon_fresh(path):
    """Heuristics::signonFresh(): written less than an hour ago, by mtime; unknown is not fresh."""
    try:
        return time.time() - os.path.getmtime(path) < SIGNON_FRESH
    except OSError:
        return False


def softaculous_signon(path, data):
    """Heuristics::softaculousSignon(): Softaculous's one-time sign-on file."""
    if os.path.basename(path.replace('\\', '/')).lower() != 'sapp-wp-signon.php' or len(data) > 65536:
        return False
    mk = PhpFlow.masks(data.decode('latin-1'))
    t = mk[0].encode('latin-1') if mk is not None else data
    return bool(_SOFTACULOUS_PASS.search(t) and _UNLINK_SELF.search(t))


def signs(path, data):
    """The kinds of sign in this file that no genuine file has."""
    data = code_only(data)
    mk = PhpFlow.masks(data.decode('latin-1'))
    if mk is None:
        return set()
    txt, code = mk
    raw = txt.encode('latin-1')
    out = set()
    if near(_SIGN_RUN, 400, _SIGN_ASKED, txt) or near(_SIGN_SH, 200, _SIGN_ASKED, txt):
        out.add('asked')
    if near(_SIGN_RUN, 400, _SIGN_DECODES, txt) or (
            _EVAL_VAR.search(raw) and (_EVAL_DECODES.search(raw) or _SIGN_FETCH.search(txt))):
        out.add('hidden')
    if goto_scrambled(data) or _SIGN_CHR.search(code):
        out.add('scrambled')
    if fake_core_name(path):
        out.add('name')
    if out and 'name' not in out and not _SIGN_MORE.search(code):
        out.add('only')
    if 'administrator' in txt.lower() and not _ONCE_DUMP.search(txt) and _SIGN_ADMIN.search(txt):
        out.add('admin')
    return out


def fake_core_name(path):
    """Heuristics::fakeCoreName()."""
    path = path.replace('\\', '/')
    p = path.lower()
    base = p.rsplit('/', 1)[-1]
    if not _SIGN_NAME.match(base):
        return False
    root = path[:len(path) - len(base)]
    if os.path.isfile(root + 'wp-load.php') and os.path.isdir(root + 'wp-includes'):
        return base not in WP_ROOT_CORE
    core_release('', b'')                                            # loads the list
    rel = p
    while '/' in rel:
        rel = rel.split('/', 1)[1]
        if rel in _core_rel['f']:
            return '/' not in rel
    if not _core_names:
        _core_names.update(r.rsplit('/', 1)[-1].lower() for r in _core_rel['f'])
    return base in _core_names


def sentinel(path):
    """Why this path's appearance is worth telling the operator about."""
    low = path.replace('\\', '/')
    for rx, why in SENTINELS:
        if rx.search(low):
            return why
    return None

# -- The random-directory web-shell kit (December 2026) ----------------------
#
# Mirrors Heuristics::kitConfigName(), kitPhpIni() and kitHtaccess(). The kit's
# php.ini (6,088 copies) and .htaccess files were never opened by this daemon:
# interesting() admitted neither name.
KIT_CONFIG_MAX = 1048576   # Heuristics::KIT_CONFIG_MAX
KIT_INI = {
    'safe_mode': ('off',), 'disable_functions': ('none',), 'safe_mode_gid': ('off',),
    'open_basedir': ('off', 'none'), 'exec': ('on', '1'), 'shell_exec': ('on', '1'),
}
_INI_LINE = re.compile(r'^([A-Za-z0-9_.\-]+)\s*=\s*(.*)$')
_FILESMATCH = re.compile(rb'<FilesMatch\s+(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))\s*>(.*?)</FilesMatch\s*>',
                         re.I | re.S)
_ALLOW_ALL = re.compile(rb'\bAllow\s+from\s+all\b', re.I)
_GRANTED = re.compile(rb'\bRequire\s+all\s+granted\b', re.I)
_DENIED = re.compile(rb'\bDeny\s+from\s+all\b|\bRequire\s+all\s+denied\b', re.I)


# Heuristics::siteRedirectAway(): a site sent elsewhere while WordPress's own paths still work.
_WP_EXEMPT = ('wp-admin', 'wp-login', 'wp-content', 'wp-includes', 'wp-json')
_CATCH_ALL = {'^', '.', '.*', '^.*', '^.*$', '(.*)', '^(.*)', '(.*)$', '^(.*)$', '^/?(.*)$', '^/(.*)$', '/', '^/?'}
_REDIR = re.compile(r'^RewriteRule\s+(\S+)\s+https?://([a-z0-9.-]+)(?::\d+)?(?:[/?]\S*)?\s+\[([^\]]*)\]', re.I)
_RFLAG = re.compile(r'(?:^|,)\s*R(?:=30[1278])?\s*(?:,|$)', re.I)


def account_domains(path):
    """Heuristics::accountDomains(): DNS= lines of the account's cPanel file, or None."""
    m = re.match(r'^/home\d*/([a-z0-9][a-z0-9_.-]{0,31})/', path.replace('\\', '/'))
    user = m.group(1) if m else None
    if not CPUSERS_DIR:
        # SERV-137: the inventory's domains for the account, or for the owner
        # of the site holding the path on plain Linux.
        if user is None:
            s = inventory_site_for_path(path)
            if not s or s.get('owner') == 'server':
                return None
            user = str(s.get('owner'))
        a = site_inventory().get('accounts', {}).get(user) or {}
        d = [str(x).lower() for x in (a.get('domains') or [])][:200]
        return d or None
    if not m:
        return None
    f = CPUSERS_DIR + '/' + m.group(1)
    try:
        if os.path.islink(f) or not os.path.isfile(f) or os.path.getsize(f) > 262144:
            return None
        with open(f, 'rb') as fh:
            raw = fh.read().decode('utf-8', 'replace')
    except OSError:
        return None
    out = []
    for line in raw.splitlines():
        d = re.match(r'^DNS\d*=([a-z0-9][a-z0-9.-]{0,252})$', line.strip(), re.I)
        if d and d.group(1).lower() not in out:
            out.append(d.group(1).lower())
        if len(out) >= 200:
            break
    return out or None


def site_redirect_away(path, data):
    """Severity ('high' foreign target, 'medium' domains unreadable) or None."""
    if len(data) > KIT_CONFIG_MAX or b'rewriterule' not in data.lower():
        return None
    seen = set()
    for line in data.decode('latin-1').splitlines():
        l = line.strip()
        if not l or l[0] == '#':
            continue
        r = _REDIR.match(l)
        if r:
            if r.group(1) not in _CATCH_ALL or not _RFLAG.search(r.group(3)) or len(seen) < 3:
                continue
            host = r.group(2).lower().rstrip('.')
            doms = account_domains(path)
            if doms is None:
                return 'medium'
            for d in doms:
                if host == d or host.endswith('.' + d) or d.endswith('.' + host):
                    return None
            return 'high'
        if re.match(r'^Rewrite(?:Rule|Cond)\b', l, re.I):
            seen.update(w for w in _WP_EXEMPT if w in l.lower())
    return None


def kit_config_name(path):
    """'php.ini' or '.htaccess' when the kit's config rules own this file."""
    name = path.replace('\\', '/').rsplit('/', 1)[-1]
    if name == 'php.ini':
        return 'php.ini'
    if name.lower() == '.htaccess':
        return '.htaccess'
    return None


def _ini_value(v):
    v = v.strip()
    if v[:1] in ('"', "'"):
        end = v.find(v[0], 1)
        v = v[1:] if end < 0 else v[1:end]
    elif ';' in v:
        v = v[:v.index(';')]
    return v.strip().lower()


def kit_php_ini(data):
    """None, or {'whole': bool}. Same rule as Heuristics::kitPhpIni()."""
    text = data.decode('latin-1')
    exe = df_none = ob_off = False
    whole = True
    for line in re.split(r'\r\n|\r|\n', text):
        l = line.strip()
        if not l or l[0] in ';#':
            continue
        m = _INI_LINE.match(l)
        if not m:
            whole = False
            continue
        key, val = m.group(1).lower(), _ini_value(m.group(2))
        if key in ('exec', 'shell_exec') and val in ('on', '1'):
            exe = True
        if key == 'disable_functions' and val == 'none':
            df_none = True
        if key == 'open_basedir' and val in ('off', 'none'):
            ob_off = True
        if val not in KIT_INI.get(key, ()):
            whole = False
    if not exe and not (df_none and ob_off):
        return None
    return {'whole': whole}


_P_PHPFORM = re.compile(r'(?<![A-Za-z])[Pp][Hh][Pp](?![A-Za-z0-9])')
_P_DATADIR = re.compile(r'/wp-content/(?:uploads|cache|upgrade|backup[^/]*|updraft|wflogs|ai1wm-backups|wpvividbackups)/', re.I)
_P_CODEDIR = re.compile(r'/wp-content/(?:plugins|themes|mu-plugins)/|/wp-(?:includes|admin)/')


def php_code_dir(path):
    """Heuristics::phpCodeDir(): a folder whose PHP the site runs."""
    p = path.replace('\\', '/')
    if _P_DATADIR.search(p):
        return False
    if _P_CODEDIR.search(p):
        return True
    d = p.rsplit('/', 1)[0]
    return os.path.isfile(d + '/wp-load.php') and os.path.isdir(d + '/wp-includes')


def kit_htaccess(data, path=''):
    """'kit_htaccess', 'lock_htaccess' or None. Same rule as Heuristics::kitHtaccess()."""
    code_dir = bool(path) and php_code_dir(path)
    php_granted = scripts_allowed = lock_deny = index_only = False
    for m in _FILESMATCH.finditer(data):
        pat = (m.group(1) or m.group(2) or m.group(3) or b'').decode('latin-1')
        body = m.group(4) or b''
        ext = set(t for t in re.split(r'[^a-z0-9]+', pat.lower()) if t)
        allow_all = bool(_ALLOW_ALL.search(body))
        granted = bool(_GRANTED.search(body))
        denied = bool(_DENIED.search(body))
        if 'php' in ext and granted:
            php_granted = True
        if 'php' in ext and allow_all and ext & {'sh', 'pl', 'bash', 'perl'}:
            scripts_allowed = True
        if 'php' in ext and 'suspected' in ext and denied:
            lock_deny = True
        # php spelt three or more ways, denied where the site runs PHP.
        # SERV-49: only with py or exe beside it; php spellings (+ phtml)
        # alone are a plugin's own hardening.
        if code_dir and denied and len(set(_P_PHPFORM.findall(pat))) >= 3 \
                and ext & {'py', 'exe'}:
            lock_deny = True
        if re.sub(r'[\s^$()\\]', '', pat).lower() == 'index.php' and (allow_all or granted):
            index_only = True
    if php_granted and scripts_allowed:
        return 'kit_htaccess'
    # SERV-45: the December 10 variant allows .* instead of index.php only,
    # so the deny on php + suspected decides alone (Heuristics::kitHtaccess()).
    if lock_deny:
        return 'lock_htaccess'
    return None


_OPENS_DIR = re.compile(r'/(?:wp-content|uploads?|images?|img|media|gallery)/', re.I)
_OPENS = re.compile(rb'^[ \t]*<Files(?:Match|[ \t]*~)\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))\s*>(.*?)</Files(?:Match)?\s*>', re.I | re.M | re.S)
_OPENS_YES = re.compile(rb'^\s*(?:Allow\s+from\s+all|Require\s+all\s+granted)\b', re.I | re.M)
_OPENS_NO = re.compile(rb'^\s*(?:Deny\s+from\s+all|Require\s+all\s+denied)\b', re.I | re.M)


def opens_scripts(data, path):
    """Heuristics::opensScripts(): PHP and Perl opened where only pictures or uploads belong."""
    if not _OPENS_DIR.search(path.replace('\\', '/')):
        return False
    for m in _OPENS.finditer(data):
        body = m.group(4)
        if not _OPENS_YES.search(body) or _OPENS_NO.search(body):
            continue
        ext = set(re.split(rb'[^a-z0-9]+', (m.group(1) or m.group(2) or m.group(3) or b'').lower()))
        if b'php' in ext and ext & {b'pl', b'perl', b'sh', b'bash', b'cgi', b'py', b'suspected'}:
            return True
    return False


# -- The December 10 reinfection (SERV-45) -----------------------------------
#
# Mirrors Heuristics::preventHits(), exactOnlyName() and lockHtaccessWhole().
# None of these is a file-name rule on its own: edit.php, my-sites.php,
# link-parse-opml.php and admin.php were all used by the attacker and are
# all real WordPress file names.
PREVENT_RULES = {'alfa_web_shell', 'file_manager_shell', 'fake_plugin_dropper',
                 'hidden_numeric_mailer', 'hex_dropper_dir', 'mu_link_injector',
                 'sql_admin_creator', 'packed_web_shell', 'open_upload_page', 'php_disguised',
                 'eval_in_repeated_dir', 'attack_toolkit_file', 'copied_site_config', 'standalone_file_manager',
                 'eval_by_variable_name', 'php_in_core_assets', 'one_time_admin_creator', 'shell_behind_login', 'packed_loader',
                 'login_password_stealer', 'php_in_core_twin_dir',
                 'vault_kit_manifest', 'vault_kit_file', 'vault_kit_payload', 'vault_kit_snapshot',
                 'php_in_twin_dir', 'eval_layered_decode', 'one_variable_obfuscation',
                 'entry_registry', 'entry_registry_shell', 'entry_registry_file', 'shell_stash_dir',
                 'cron_php_daemon', 'php_behind_media_header', 'php_behind_prefix', 'php_in_static_folder'}
# TwoSigns::RULES (SERV-86): handed to apply-policy, which decides.
TWO_SIGN_RULES = {'request_to_exec_oneliner', 'php_in_uploads', 'eval_in_repeated_dir', 'eval_in_twin_dir',
                  'remote_code_loader', 'packed_code_review', 'eval_decoded_payload',
                  'shell_self_tail_decompress', 'wp_root_typosquat', 'php_in_twin_dir'}
PREVENT_REPORT = {'entry_registry_target', 'entry_registry_log', 'timed_core_rewriter',
                  'cron_php_daemon_review', 'cron_php_daemon_cron', 'cron_php_daemon_process','php_in_twin_dir_review', 'php_in_twin_dir_leftover', 'product_file_changed', 'htaccess_opens_scripts', 'link_out_of_account', 'link_unclear_review', 'self_deleting_script_review', 'softaculous_signon_review', 'hidden_numeric_php', 'hex_dir_php', 'wp_root_typosquat', 'site_redirect_away', 'seo_gambling_hidden_links', 'sql_admin_creator_review', 'one_time_admin_creator_review',
                  'packed_code_review', 'packed_loader_review', 'foreign_owner_php', 'open_upload_page_review',
                  'php_disguised_review', 'attack_toolkit_dir', 'standalone_file_manager_review',
                  'hidden_code_in_data', 'eval_by_variable_name_review', 'php_in_core_assets_review', 'login_password_stealer_review',
                  'media_header_php_name', 'php_prefix_review', 'php_in_static_folder_review'}
# Every rule that reports and never acts: the SEO content rules and the
# SERV-45 name-or-folder-only rules.
REPORT_RULES = REPORT_ONLY | REVIEW_ONLY | PREVENT_REPORT
# Prevent::KIT_INDICATORS and Prevent::KIT_FROM.
KIT_INDICATORS = {'random_dir_chain', 'kit_php_ini', 'lock_htaccess'}
KIT_FROM = ('web-shell-kit-2026-12', 'web-shell-kit-2026-12b', 'sql-admin-creator-2026-12', 'packed-shell-2026-12',
            'incident-2026-12-12', 'incident-2026-12-13', 'incident-2026-12-13b', 'incident-2026-12-13c', 'cache-dropin-2026-12-13')
WP_ROOT_CORE = {'wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php',
                'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php',
                'wp-login.php', 'wp-mail.php', 'wp-settings.php', 'wp-signup.php',
                'wp-trackback.php', 'wp-config.php'}
# Heuristics::ALFA_MARK, ALFA_NAME, ALFA_DOES
_P_ALFA_MARK = re.compile(rb'__ALF[A]_(?:SHELL_CODE|VERSION__|UPDATE__|SAFEMODE__|SECURE_LOGIN__)')
_ALFA_NAME = r'(?:\bALF[A]_DATA\b|(?<!\\/)alfacgiap[i]|\bAlfaTea[m]\b)'
_ALFA_DOES = (r'(?<![\w$])(?<!->)(?<!::)(?:(?:mkdir|chdir|file_put_contents|symlink)\s*\([^;,]{0,120}?'
              r'|(?:system|exec|shell_exec|passthru|popen|proc_ope[n])\s*\([^;]{0,200}?)')
_P_ALFA_NAME = re.compile(_ALFA_NAME, re.A)
_P_ALFA_USE = re.compile(_ALFA_DOES + _ALFA_NAME, re.I | re.A)
_P_ALFA_VAR = re.compile(r'(?:\$(\w+)\s*=(?![=>])|\bdefine\s*\(\s*[\'"](\w+)[\'"]\s*,)[^;,()\[]{0,120}?' + _ALFA_NAME, re.A)


def alfa_shell(path, data):
    """Heuristics::alfaShell(): the shell, and not a file that only names it."""
    if _P_ALFA_MARK.search(data):
        return True
    raw = data.decode('latin-1')
    if not _P_ALFA_NAME.search(raw):
        return False
    mk = PhpFlow.masks(raw)
    if mk is None or _P_ALFA_USE.search(mk[0]):
        return True
    for m in islice(_P_ALFA_VAR.finditer(mk[0]), 8):
        v = r'\$' + m.group(1) if m.group(1) else r'\b' + m.group(2)
        if re.search(_ALFA_DOES + v + r'\b', mk[0], re.I | re.A):
            return True
    return bool(signs(path, data) & {'asked', 'hidden'})


_P_FM_SKIP = re.compile(r'/wp-content/(?:plugins|themes)/|/vendor/|/node_modules/')
_P_FM = [re.compile(rb'\$_(?:POST|REQUEST|GET|COOKIE)\s*\['),
         re.compile(rb'(?<![\w$])(?<!->|::)(?:shell_exec|passthru|proc_ope[n]|popen|system|exec)\s*\(', re.I),
         re.compile(rb'(?<![\w$])(?<!->|::)move_uploaded_file\s*\(', re.I),
         re.compile(rb'(?<![\w$])(?<!->|::)(?:scandir|opendir)\s*\(', re.I),
         re.compile(rb'(?<![\w$])(?<!->|::)(?:php_uname|posix_getpwuid|get_current_user|disk_free_space)\s*\(', re.I),
         re.compile(rb'(?<![\w$])(?<!->|::)(?:unlink|rmdir|chmod|rename)\s*\(', re.I)]
_P_M3FD = re.compile(rb'Plugin\s+URI\s*:\s*\S*github\.com/m3fd/c332d', re.I)
_P_WPSC = re.compile(rb'Plugin\s+Name\s*:\s*WP\s+Super\s+Cache\b', re.I)
_P_NUMNAME = re.compile(r'^\.[0-9]{10,20}\.php$')
_P_REQ = re.compile(rb'\$_(?:GET|POST|REQUEST)\s*\[')
_P_SEND = re.compile(rb'(?<![\w$])(?<!->|::)mail\s*\(|fsockopen\s*\(|stream_socket_client\s*\(|\bSMTP\b|PHPMailer', re.I)
# Heuristics::coreTwinDir(): a folder named like its parent under wp-admin/wp-includes.
_P_TWIN = re.compile(r'/wp-(?:admin|includes)/(?:[^/]+/)*?([^/]+)/\1/')
_P_HEXDIR = re.compile(r'/wp-(?:content|includes)/(?:br|x)[0-9a-f]{5,6}/[^/]+$')
_P_HEXBARE = re.compile(r'/(?:wp-content|public_html(?:/[^/]+)?)/(?=[0-9a-f]{0,5}[0-9])[0-9a-f]{5,6}/[^/]+$')
_P_MU = re.compile(r'/wp-content/mu-plugins/[^/]+\.php$')
_P_HOOK = re.compile(rb'add_(?:action|filter)\s*\(\s*[\'"](?:wp_footer|wp_head|wp_body_open|the_content|wp_meta|get_footer)[\'"]', re.I)
_P_REMOTE = re.compile(rb'wp_remote_get\s*\(|wp_remote_retrieve_body\s*\(|file_get_contents\s*\(\s*[\'"]https?:|curl_init\s*\(', re.I)
_P_ECHO = re.compile(rb'\b(?:echo|print|printf)\b', re.I)
_P_LINK = re.compile(rb'<a\s[^>]*href\s*=\s*\\?[\'"]https?://', re.I)
_P_HIDE = re.compile(rb'display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|(?:left|top|text-indent)\s*:\s*-\d{3,}', re.I)
_P_WPNAME = re.compile(r'^wp[\w.-]*\.php$', re.I)


# -- PhpFlow: backend/lib/PhpFlow.php, step for step --------------------------
# Where a value in one PHP file comes from, and what has to be true for a line
# of it to run. Two rules quarantine on the answer, so whatever this cannot
# follow is "no". Read the docblocks there. Text, not bytes: latin-1 keeps
# every offset.
def _rx(p, i=True):
    return re.compile(p, re.A | (re.I if i else 0))


_PF_MASK = _rx(r'(?P<w>(?:(?:\'\w{0,64}\'|"\w{0,64}")[^\'"/#?<]*)+)'          # words in quotes, and code between them
                  r'|<<<[ \t]*(?P<q>[\'"]?)(?P<h>[A-Za-z_\x80-\xff][\w\x80-\xff]*)(?P=q)\r?\n[\s\S]{0,65535}?\n[ \t]*(?P=h)(?![\w\x80-\xff])'
               r"|'[^'\\]*(?:\\(?:[\s\S]|\Z)[^'\\]*)*(?:'|\Z)"
               r'|"[^"\\]*(?:\\(?:[\s\S]|\Z)[^"\\]*)*(?:"|\Z)'
               r'|/\*[\s\S]*?(?:\*/|\Z)'
               r'|(?://|#(?!\[))[^\n?]*(?:\?(?!>)[^\n?]*)*'
               r'|\?>[\s\S]*?(?:<\?php|<\?=|\Z)', False)
_PF_NL = re.compile(r'[^\n]')
_PF_ALT = _rx(r'\b(?:endif|endswitch|goto)\b')
_PF_STOP = re.compile(r'[(){};]')
_PF_FN = _rx(r'\bfunction\b\s*(?:&\s*)?(?:(\w+)\s*)?\(')
_PF_CLOSURE = _rx(r'\$(\w+)\s*=\s*(?:static\s+)?\Z')
_PF_V = _rx(r'\$(\w+)')
_PF_CLASS = _rx(r'\b(?:class|trait|interface|enum)\b')
_PF_ASG = _rx(r'\$(\w+)(?:\s*\[([^\]]{0,64})\]|\s*->\s*(\w+))?\s*(\.|\?\?)?=(?![=>])')
_PF_KEY = _rx(r'([\'"]?)(\w+)\1\Z')
_PF_LIST = _rx(r'(?:\blist\s*\(|(?<![\w\])$])\[)([^\[\]()=;]{1,200})[\])]\s*=(?![=>])')
_PF_LISTV = _rx(r'\s*\$(\w+)\s*\Z')
_PF_EACH = _rx(r'\bforeach\s*\(')
_PF_AS = _rx(r'([\s\S]*)\bas\s+(?:&?\$\w+\s*=>\s*)?&?\$(\w+)\s*\Z')
_PF_OPER = re.compile(r'[;,()\[\]{}]')
_PF_CALLED = _rx(r'(?<![\w\\$])(?<!->|::)(\$?\w+)\s*\(')
_PF_USE = _rx(r'\$(\w+)(?:\s*->\s*(\w+)\b(?!\s*\()|\s*\[\s*[\'"]?(\w+)[\'"]?\s*\])?')
_PF_ARR = _rx(r'\s*(?:\[|array\s*\()')
_PF_ELEM = _rx(r'\s*([\'"]?)(\w+)\1\s*=>')
_PF_ONECALL = _rx(r'\s*(\$?\w+)\s*\([^;]*\)\s*\Z')
_PF_RETURN = _rx(r'\breturn\b')
_PF_DECL = _rx(r'\bfunction\s*&?\s*\Z')
_PF_BADHEAD = _rx(r'\b(?:class|match|function)\b')
_PF_BRANCH = _rx(r'&&|\|\||\?(?!->|>)|\b(?:and|or|xor)\b')
_PF_LEAVE = _rx(r'(?<![\w$])(?<!->|::)(?:exit|die|return|throw|__halt_compiler)\b')
_PF_LEAD = _rx(r'(?:\s+|@|<\?(?:php|=)?)+')
_PF_PLAIN = _rx(r'(?:try|finally|do)\b')
_PF_OTHER = _rx(r'(catch|else\s*if|else|switch|case|default)\b')
_PF_CTL = _rx(r'(if|for|foreach|while)\s*\(')
_PF_STR = re.compile(r'\'[^\']*\'?|"[^"]*"?')
_PF_PAREN = re.compile(r'[()]')
_PHP_WS = ' \t\n\r\0\x0b'
_PF_GLOBAL = _rx(r'\bglobal\b([^;]{0,400})')


class PhpFlow(object):
    MAX_BLOCKS, MAX_DEFS, MAX_FNS, MAX_STEPS, MAX_EXPR = 4000, 600, 64, 600, 4096
    MAX_STARTS, MAX_WAYS = 60000, 400

    _last = (None, None)

    @staticmethod
    def masks(content):
        """Several rules ask about the same file in turn, and 2 MB take 0.1 s."""
        last = PhpFlow._last
        if last[0] != content:
            last = PhpFlow._last = (content, PhpFlow._masks(content))
        return last[1]

    @staticmethod
    def _masks(content):
        def blank(s):
            return _PF_NL.sub(' ', s) if '\n' in s else ' ' * len(s)

        o = content.find('<?')
        if content.count('<<<') > 64 or o < 0:
            return None
        content = blank(content[:o]) + content[o:]
        txt, code, at = [], [], 0
        for m in _PF_MASK.finditer(content):
            if m.lastgroup == 'w':
                continue
            s = m.group(0)
            keep = content[at:m.start()]
            at = m.end()
            if s[0] in '/#?':
                a = b = blank(s)
            else:
                a = b = s
                if s[0] == '<':
                    b = blank(s)
                else:
                    b = s[0] + blank(s[1:-1]) + (s[-1] if len(s) > 1 else '')
            txt.append(keep)
            txt.append(a)
            code.append(keep)
            code.append(b)
        return ''.join(txt) + content[at:], ''.join(code) + content[at:]

    def __init__(self, txt, code, leaf):
        self.txt, self.code, self.leaf = txt, code, leaf
        self.seen, self.tries = {}, 0
        self.steps, self.blocks, self.starts, self.fns, self.defs = 0, [], [(0, 0)], [], {}
        self.ok = len(txt) == len(code) and not _PF_ALT.search(code) \
            and self._read_blocks() and self._read_functions() and self._read_defs()

    def _read_blocks(self):
        n, paren, start, stack = len(self.code), 0, 0, []
        for m in _PF_STOP.finditer(self.code):
            i, c = m.start(), m.group(0)
            if c == '(':
                paren += 1
                continue
            if c == ')':
                if paren > 0:
                    paren -= 1
                continue
            if c == ';':
                if paren > 0:
                    continue
                start = i + 1
            elif c == '{':
                if len(self.blocks) >= self.MAX_BLOCKS:
                    return False
                stack.append((len(self.blocks), start, paren))
                self.blocks.append([i, n, start])
                paren, start = 0, i + 1
            else:
                if not stack:
                    return False
                b, was, paren = stack.pop()
                self.blocks[b][1] = i
                start = was if paren > 0 else i + 1
            if len(self.starts) >= self.MAX_STARTS:
                return False
            self.starts.append((i, start))
        return not stack

    def _read_functions(self):
        found = list(islice(_PF_FN.finditer(self.code), 4096))
        if len(found) > self.MAX_FNS:
            return False
        for f in found:
            o = f.end()
            args = self.args(o)
            end = args[-1][1] if args else o
            body = next((b for b in self.blocks if b[0] > end), None)
            if body is None or ';' in self.code[end:body[0]]:
                continue
            name = f.group(1) or ''
            if name == '':
                v = _PF_CLOSURE.search(self.code[max(0, f.start() - 80):f.start()])
                if v:
                    name = '$' + v.group(1)
            params = []
            for a, z in args:
                v = _PF_V.search(self.code[a:z])
                params.append(v.group(1) if v else '')
            cls = any(b[0] < body[0] < b[1] and _PF_CLASS.search(self.code[b[2]:b[0]]) for b in self.blocks)
            self.fns.append({'name': name, 'params': params, 'open': body[0], 'close': body[1], 'class': cls})
        return True

    def _read_defs(self):
        def add(v, off, key, op, frm, to, idx, each):
            self.defs.setdefault(v, []).append({'off': off, 'fn': self.fn_at(off), 'key': key, 'op': op,
                                                'from': frm, 'to': to, 'idx': idx, 'each': each})
        found = list(islice(_PF_ASG.finditer(self.code), 4096))
        n = len(found)
        if n > self.MAX_DEFS:
            return False
        for a in found:
            key = None
            if a.group(3) is not None:
                key = a.group(3)
            elif a.group(2) is not None:
                k = _PF_KEY.match(a.group(2).strip(_PHP_WS))
                key = k.group(2) if k else '*'
            add(a.group(1), a.start(), key, a.group(4) or '', a.end(), self.operand_end(a.end()), None, False)
        found = list(islice(_PF_LIST.finditer(self.code), 4096))
        n += len(found)
        if n > self.MAX_DEFS:
            return False
        for a in found:
            for i, v in enumerate(a.group(1).split(',')):
                w = _PF_LISTV.match(v)
                if w:
                    add(w.group(1), a.start(), None, '', a.end(), self.operand_end(a.end()), str(i), False)
        found = list(islice(_PF_EACH.finditer(self.code), 4096))
        n += len(found)
        if n > self.MAX_DEFS:
            return False
        for f in found:
            a = _PF_AS.match(self.code[f.end():self.operand_end(f.end())])
            if a:
                add(a.group(2), f.start(), None, '', f.end(), f.end() + len(a.group(1)), None, True)
        for d in self.defs.values():
            d.sort(key=lambda x: x['off'])
        return True

    def fn_at(self, o):
        best = -1
        for i, f in enumerate(self.fns):
            if f['open'] < o < f['close'] and (best < 0 or f['open'] > self.fns[best]['open']):
                best = i
        return best

    def operand_end(self, at):
        end, depth = min(len(self.code), at + self.MAX_EXPR), 0
        for m in _PF_OPER.finditer(self.code, at, end):
            c = m.group(0)
            if c in '([{':
                depth += 1
            elif depth == 0:
                return m.start()
            elif c not in ';,':
                depth -= 1
        return end

    def once(self, key, read):
        if key not in self.seen:
            self.seen[key] = read()
        return self.seen[key]

    def args(self, at):
        return self.once(('a', at), lambda: self._read_args(at))

    def _read_args(self, at):
        out, n = [], len(self.code)
        while len(out) < 64:
            e = self.operand_end(at)
            if out or self.code[at:e].strip(_PHP_WS) != '':
                out.append((at, e))
            if e >= n or self.code[e] != ',':
                break
            at = e + 1
        return out

    def last_value(self, v, fn, before):
        for d in reversed(self.defs.get(v, [])):
            if d['fn'] == fn and d['off'] < before and d['key'] is None:
                return self.txt[d['from']:d['to']]
        return ''

    def live(self, o):
        """Could this offset run by opening the file? PhpFlow::live()."""
        now, been, d = {self.fn_at(o)}, set(), 0
        while now:
            nxt = set()
            for fn in now:
                if fn < 0:
                    return True
                if fn in been or self.fns[fn]['class'] or d > 5:
                    continue
                been.add(fn)
                nxt.update(self.fn_at(c) for c in self._calls(fn))
            now, d = nxt, d + 1
        return False

    # -- where a value comes from --
    def _step(self, d):
        if d > 10:
            return False
        self.steps += 1
        return self.steps <= self.MAX_STEPS

    def holds(self, e, fn, before, callers=True, d=0):
        if not self.ok or not self._step(d):
            return False
        if self.leaf(e, self, fn, before):
            return True
        names = []
        for name in _PF_CALLED.findall(e):
            if name not in names:
                names.append(name)
        for name in names[:16]:
            if self._returns(name, None, d + 1):
                return True
        seen = set()
        for v, prop, key in _PF_USE.findall(e):
            k = prop or key or None
            if (v, k) in seen or len(seen) >= 16:
                continue
            seen.add((v, k))
            if self._variable(v, k, fn, before, callers, d + 1):
                return True
        return False

    def _variable(self, v, k, fn, before, callers, d):
        if v == 'this' or not self._step(d):
            return False
        for x in reversed(self.defs.get(v, [])):
            if x['fn'] != fn or x['off'] >= before:
                continue
            if x['key'] == k:
                if x['idx'] is not None:
                    return k is None and self._element(x['from'], x['to'], x['idx'], fn, callers, d + 1)
                if self.holds(self.txt[x['from']:x['to']], fn, x['off'], callers, d + 1):
                    return True
                if x['op'] == '.':
                    continue
                return False
            if k is None:
                continue
            if x['key'] == '*' or x['each'] or x['idx'] is not None:
                return False
            if x['key'] is None:
                return self._element(x['from'], x['to'], k, fn, callers, d + 1)
        if fn < 0:
            return False
        f = self.fns[fn]
        if v in self.once(('g', fn), lambda: set(_PF_V.findall(' '.join(_PF_GLOBAL.findall(self.code[f['open']:f['close']]))))):
            return self._variable(v, k, -1, len(self.code), callers, d + 1)
        if v not in f['params'] or not callers:
            return False
        i, calls = f['params'].index(v), self._calls(fn)
        for o in calls:
            args = self.args(o)
            if i >= len(args):
                return False
            (a, z), into = args[i], self.fn_at(o)
            if not (self.holds(self.txt[a:z], into, o, True, d + 1) if k is None
                    else self._element(a, z, k, into, True, d + 1)):
                return False
        return bool(calls)

    def _element(self, frm, to, k, fn, callers, d):
        if d > 10:
            return False
        c = self.code[frm:to]
        m = _PF_ARR.match(c)
        if m:
            for i, (a, z) in enumerate(self.args(frm + m.end())):
                e = self.txt[a:z]
                q = _PF_ELEM.match(e)
                if q:
                    if q.group(2) == k:
                        return self.holds(e[q.end():], fn, frm, callers, d + 1)
                elif str(i) == k:
                    return self.holds(e, fn, frm, callers, d + 1)
            return False
        m = _PF_ONECALL.match(c)
        if m:
            return self._returns(m.group(1), k, d + 1)
        m = _PF_LISTV.match(c)
        if m:
            return self._variable(m.group(1), k, fn, frm, callers, d + 1)
        return False

    def _returns(self, name, k, d):
        for i, f in enumerate(self.fns):
            if f['name'] == '' or f['class'] or f['name'].lower() != name.lower():
                continue
            n = 0
            for at in self.once(('r', i), lambda: [m.end() for m in islice(_PF_RETURN.finditer(self.code[f['open']:f['close']]), 4096)]):
                frm = f['open'] + at
                if self.fn_at(frm) != i:
                    continue
                n += 1
                to = self.operand_end(frm)
                if not (self.holds(self.txt[frm:to], i, frm, False, d + 1) if k is None
                        else self._element(frm, to, k, i, False, d + 1)):
                    return False
            return n > 0
        return False

    def _calls(self, fn):
        return self.once(('c', fn), lambda: self._read_calls(fn))

    def _read_calls(self, fn):
        name = self.fns[fn]['name']
        if name == '' or self.fns[fn]['class']:
            return []
        rx = _rx(r'(?<![\w' + ('' if name[0] == '$' else '$') + r'])(?<!->|::)' + re.escape(name) + r'\s*\(')
        return [m.end() for m in islice(rx.finditer(self.code), 32)
                if not _PF_DECL.search(self.code[max(0, m.start() - 16):m.start()])]

    # -- what has to be true for it to run --
    def ways(self, o, d=0):
        self.tries += 1
        if not self.ok or d > 5 or self.tries > self.MAX_WAYS:
            return []
        fn = self.fn_at(o)
        if fn >= 0 and self.fns[fn]['class']:
            return []
        here = self._conditions(o, fn)
        if here is None:
            return []
        if fn < 0:
            return [here]
        out = []
        for c in self._calls(fn):
            if self.fn_at(c) == fn:
                continue
            for w in self.ways(c, d + 1):
                out.append(here + w)
                if len(out) >= 8:
                    return out
        return out

    def _conditions(self, o, fn):
        lo = -1 if fn < 0 else self.fns[fn]['open']
        mine, out = set(), []
        for i, b in enumerate(self.blocks):
            if b[0] <= lo or b[0] >= o or b[1] <= o:
                continue
            mine.add(i)
            h = self._header(b[2], b[0])
            if h[0] != '' or _PF_BADHEAD.search(h[2]):
                return None
            out = out + h[1]
        h = self._header(self._statement(o), o)
        if h[0] != '' or _PF_BRANCH.search(h[2]):
            return None
        out = out + h[1]
        leave = list(islice(_PF_LEAVE.finditer(self.code[max(0, lo):o]), 33))
        if len(leave) > 32:
            return None
        for m in leave:
            x = m.start() + max(0, lo)
            if self.fn_at(x) != fn:
                continue
            h = self._header(self._statement(x), x)
            if h[2].strip(_PHP_WS) != '':
                continue
            kind, c = h[0], h[1]
            for i, b in enumerate(self.blocks):
                if b[0] <= lo or b[0] >= x or b[1] <= x or i in mine:
                    continue
                h = self._header(b[2], b[0])
                if h[0] != '':
                    kind = h[0]
                c = c + h[1]
            if kind == 'catch':
                continue
            if kind != '' or not c:
                return None
            out = out + c
        return out

    def _statement(self, o):
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) >> 1
            if self.starts[mid][0] < o:
                lo = mid
            else:
                hi = mid - 1
        return self.starts[lo][1]

    def _header(self, frm, to):
        conds = []
        for _q in range(16):
            s = self.code[frm:to]
            m = _PF_LEAD.match(s)
            if m:
                frm += m.end()
                s = s[m.end():]
            m = _PF_PLAIN.match(s)
            if m:
                frm += m.end()
                continue
            m = _PF_OTHER.match(s)
            if m:
                return m.group(1).lower(), conds, s
            m = _PF_CTL.match(s)
            if not m:
                return '', conds, _PF_STR.sub(' ', s)
            a, depth, e = frm + m.end(), 1, -1
            for q in _PF_PAREN.finditer(self.code, a, to):
                depth += 1 if q.group(0) == '(' else -1
                if depth == 0:
                    e = q.start()
                    break
            if e < 0:
                return '', conds, _PF_STR.sub(' ', self.code[a:to])
            if m.group(1).lower() == 'if':
                conds.append((self.txt[a:e], a))
            frm = e + 1
        return 'deep', conds, ''


# -- packed_web_shell (SERV-69): Heuristics::packedCode() --
PACKED_LINE = 50000
PACKED_PIECE = 20000
_PACKED_RUN = re.compile(rb'(?<![\w$])(?<!->|::)(?<![\w\x22\x27/]>)(?:ev[a]l|assert|create_function)\s{0,16}\(')
_PACKED_REQ = re.compile(rb'_(?:GET|POST|REQUEST|COOKIE)\b')
_PACKED_SOLD = _rx(r'\bdefined\s*\(|ioncube|_il_exec|sg_load|SourceGuardian|ZendGuard|Zend\s?Optimizer')
_PACKED_EVAL = _rx(r'(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(')
_PACKED_ASKS = _rx(r'\$_(?:GET|POST|REQUEST|COOKIE)\b', False)
_PACKED_QUOTE = re.compile(rb'[\'"]')


def packed_code(p, data, ld):
    """'act', 'report' or None."""
    if len(data) < PACKED_LINE:
        return None
    if b'base64_decode' not in ld and b'str_rot13' not in ld:
        return None
    if b'gzinflate' not in ld and b'gzuncompress' not in ld and b'gzdecode' not in ld:
        return None
    if _PACKED_RUN.search(ld) is None:
        return None
    i, n, short, frm, packed, too_long = 0, len(data), b'', 0, False, False
    while n - i >= PACKED_LINE:
        e = data.rfind(b'\n', i, i + PACKED_LINE)
        if e >= 0:
            i = e + 1
            continue
        e = data.find(b'\n', i)
        if e < 0:
            e = n
        if data.count(b' ', i, e) * 200 < e - i:
            packed = True
            if len(short) + i - frm > _SQLA_MAX:
                too_long = True
            if not too_long:
                short += data[frm:i] + _packed_short(data[i:e])
            frm = e
        i = e + 1
    if not packed:
        return None
    if not _PACKED_REQ.search(data) or _SQLA_SKIP.search(p) or too_long or len(short) + n - frm > _SQLA_MAX:
        return 'report'
    try:
        return 'act' if _packed_on_request((short + data[frm:]).decode('latin-1')) else 'report'
    except Exception:
        return 'report'


def _packed_short(line):
    for cut in (b"'.'", b"' . '", b'"."', b'" . "'):
        line = line.replace(cut, b'')
    out, size, i = [], 0, 0
    for m in _PACKED_QUOTE.finditer(line):
        if size > _SQLA_MAX:
            break
        s = line[i:m.start()]
        out.append((b'SGPACKEDBLOB' if len(s) >= PACKED_PIECE else s) + m.group(0))
        size += len(out[-1])
        i = m.end()
    if size <= _SQLA_MAX:
        out.append(b'SGPACKEDBLOB' if len(line) - i >= PACKED_PIECE else line[i:])
    return b''.join(out)


def _packed_on_request(c):
    if 'SGPACKEDBLOB' not in c or _PACKED_SOLD.search(c):
        return False
    mk = PhpFlow.masks(c)
    if mk is None:
        return False
    f = PhpFlow(mk[0], mk[1], lambda e, _f, _n, _b: 'SGPACKEDBLOB' in e)
    if not f.ok:
        return False
    for m in islice(_PACKED_EVAL.finditer(mk[1]), 16):
        a = m.end()
        if not f.holds(mk[0][a:f.operand_end(a)], f.fn_at(a), a):
            continue
        for way in f.ways(a):
            for cond, at in way:
                if _PACKED_ASKS.search(cond):
                    return True
                if any(_PACKED_ASKS.search(f.last_value(x, f.fn_at(at), at)) for x in _PF_V.findall(cond)):
                    return True
    return False


# -- sql_admin_creator (SERV-68) ---------------------------------------------
# Heuristics::sqlAdminCreator(), step for step; read that docblock.
_SQLA_SKIP = re.compile(r'/wp-content/(?:plugins|themes)/|/wp-(?:includes|admin)/|/vendor/|/node_modules/')
_SQLA_MAX = 131072
_SQLA_CORE = [_rx(r'(?<![\w$])(?<!->|::)(?:file_get_contents|file|fopen|token_get_all|readfile|php_strip_whitespace)\s*\(|SplFileObject'),
              _rx(r'DB_NAME|DB_PASSWORD|table_prefix', False),
              _rx(r'\bnew\s+\\?(?:mysqli|PDO)\b|\bmysqli?_connect\s*\('),
              _rx(r'\b(?:INSERT|REPLACE)\s[^;]{0,300}?(?:users\b|user_login)'),
              _rx(r'administrator', False)]
_SQLA_WP = _rx(r'\b(?:require|include)(?:_once)?\b[^;]{0,200}wp-(?:load|blog-header|settings|config)\b')
_SQLA_INPUT = _rx(
    r'\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://(?:input|stdin)|\bfilter_input\s*\(|\$arg[vc]\b'
    r'|[\'"]argv[\'"]|\bSTDIN\b|\bphp_sapi_name\s*\(|\bPHP_SAPI\b|\bgetopt\s*\(|\breadline\s*\(|PHP_AUTH_'
    r'|\$_(?:SESSION|ENV)\b|\bgetenv\s*\(|\bdefined\s*\(|\$_SERVER\s*\[\s*[\'"](?!DOCUMENT_ROOT|HTTP_HOST|SERVER_NAME|HTTPS)')
_SQLA_HUNT = _rx(r'(?<![\w$])(?<!->|::)(?:glob|scandir|opendir)\s*\('
                 r'|\bnew\s+\\?(?:Recursive|Filesystem)?(?:Directory|Glob)?Iterator')
_SQLA_COND = _rx(r'\b(?:is_file|file_exists|is_readable|filesize)\s*\(\s*(?:\$|[^;]{0,100}wp-config)|\b(?:preg_match\w*|strpos|stripos|str_contains'
                 r'|file_get_contents|is_dir|mysqli\w*|basename|glob|scandir)\s*\(|connect_err'
                 r'|->\s*(?:query|prepare|execute|fetch\w*|num_rows|insert_id|affected_rows)\b')
_SQLA_LIST = _rx(r'(?<!\w)(\w+)\s*=\s*(?:\[|array\s*\(|explode\s*\()(?=\s*[\'"][^\'"]{0,400}[\'"]\s*,\s*[\'"])')
_SQLA_SHUFFLE = _rx(r'(?<![\w$])(?<!->|::)shuffle\s*\(\s*\$(\w+)')
_SQLA_RAND = _rx(r'(?<![\w$])(?<!->|::)(?:mt_rand|rand|random_int|array_rand)\s*\(')
_SQLA_PICK = _rx(r'(?<!\w)(\w+)\s*\[([^\[\];]{1,120})\]')
_SQLA_FLIP = _rx(r'(?<![\w$])(?<!->|::)array_rand\s*\(\s*array_flip\s*\(\s*(?:\$|\w+::)?(\w+)')
_SQLA_STMT = _rx(r'\b(?:INSERT|REPLACE)\s|[\'"]user_login[\'"]\s*=>')
_SQLA_SEND = _rx(r'(?:\b(?:query|exec|prepare|execute)|\w{0,40}insert\w{0,40})\s*\(')
_SQLA_INTO = _rx(r'\$(\w+)\s*\.?=')
_SQLA_INS = _rx(r'(?:INSERT|REPLACE)\s[^;]{0,300}?\(([^()]{0,800}?user_login[^()]{0,800})\)\s*VALUES\s*\(')
_SQLA_BARE = _rx(r'(?:INSERT|REPLACE)\s[^;]{0,300}?users[`"\'\s.]{0,8}VALUES\s*\(')
_SQLA_SET = _rx(r'(?:INSERT|REPLACE)\s[^;]{0,300}?\bSET\b[^;]{0,300}?user_login[`\s]{0,4}=\s*([^,;]{1,300})')
_SQLA_BIND = _rx(r'bind_param\s*\(')
_SQLA_EXEC = _rx(r'execute\s*\(\s*(?:\[|array\s*\()')
_SQLA_RUN = _rx(r'\bexecute\s*\(')
_SQLA_FMT = _rx(r'\)[^()\'"]{0,200}[\'"]\s*,')
_SQLA_STOP = re.compile(r'[()\[\],;]')


def _sqla_args(t, at):
    out, depth, start = [], 0, at
    end = min(len(t), at + 2048)
    stop = end
    for m in _SQLA_STOP.finditer(t, at, end):
        c = m.group(0)
        if c in '([':
            depth += 1
        elif c == ',':
            if depth == 0:
                out.append(t[start:m.start()])
                start = m.end()
        elif c == ';' or depth == 0:
            stop = m.start()
            break
        else:
            depth -= 1
    out.append(t[start:stop])
    return out


def _sqla_at(a, i):
    return a[i] if 0 <= i < len(a) else ''


def _sqla_login_value(t):
    """(the expression given to user_login or '', was it a placeholder)"""
    idx, q = 1, _SQLA_INS.match(t)
    if q:
        idx = next(i for i, c in enumerate(q.group(1).split(',')) if 'user_login' in c.lower())
    else:
        q = _SQLA_BARE.match(t)
        if not q:
            q = _SQLA_SET.match(t)
            return (q.group(1) if q else ''), False
    at = q.end()
    args = _sqla_args(t, at)
    x, was, tail = _sqla_at(args, idx), ','.join(args[:idx]), t[at:at + 4096]
    if re.match(r'[\s\'"`]*\?', x, re.A):
        nth = was.count('?')
        b = _SQLA_BIND.search(tail)
        if b:
            return _sqla_at(_sqla_args(tail, b.end()), nth + 1), True
        b = _SQLA_EXEC.search(tail)
        return (_sqla_at(_sqla_args(tail, b.end()), nth) if b else ''), True
    ph = re.match(r'[\s\'"`]*:(\w+)', x, re.A)
    if ph:
        b = re.search(r'[\'"]:?' + ph.group(1) + r'[\'"]\s*(?:=>|,)\s*([^;]{1,300})', tail, re.A)
        return (_sqla_args(b.group(1), 0)[0] if b else ''), True
    ph = re.match(r'[\s\'"`]*%(?:(\d)\$)?s', x, re.A)
    if ph:
        nth = int(ph.group(1)) - 1 if ph.group(1) else q.group(0).count('%s') + was.count('%s')
        b = _SQLA_FMT.search(tail)
        return (_sqla_at(_sqla_args(tail, b.end()), nth) if b else ''), False
    return x, False


def _sqla_inserts(txt, code):
    out = []
    for m in islice(_SQLA_STMT.finditer(txt), 32):
        o = m.start()
        frm = max([0, o - 4096] + [code.rfind(c, 0, o) for c in ';{}'])
        head, end = code[frm:o], code.find(';', o)
        if end < 0:
            continue
        used = run = o
        if m.group(0)[0] in '\'"':
            x = _sqla_args(txt, m.end())[0]
        else:
            x, bound = _sqla_login_value(_flow_text(txt[o:o + 6000].encode('latin-1')).decode('latin-1'))
            if x == '':
                continue
            if bound:
                b = _SQLA_RUN.search(code, end)
                if not b:
                    continue
                used = run = b.start()
        if not _SQLA_SEND.search(head):
            v = _SQLA_INTO.search(head)
            b = v and _rx(r'\b(?:query|exec|prepare|execute)\s*\([^;]{0,200}\$' + v.group(1) + r'\b').search(code, end)
            if not b:
                continue
            run = max(run, b.start())
        out.append((x, used, run))
    return out


def _sqla_on_open(content):
    mk = PhpFlow.masks(content)
    if mk is None or content.startswith('#!'):
        return False
    txt, code = mk
    lists = set(_SQLA_LIST.findall(txt))
    if not lists:
        return False
    mixed = set(_SQLA_SHUFFLE.findall(code))

    def leaf(e, f, fn, before):
        for name, at in _SQLA_PICK.findall(e):
            if name not in lists:
                continue
            if name in mixed or _SQLA_RAND.search(at):
                return True
            if any(_SQLA_RAND.search(f.last_value(x, fn, before)) for x in _PF_V.findall(at)):
                return True
        m = _SQLA_FLIP.search(e)
        return m is not None and m.group(1) in lists

    f = PhpFlow(txt, code, leaf)
    if not f.ok:
        return False

    def about(cond, at):
        if _SQLA_COND.search(cond):
            return True
        return any(_SQLA_COND.search(f.last_value(x, f.fn_at(at), at))
                   or _rx(r'\bpreg_match\w*\s*\([^;]{0,400}\$' + x + r'\b').search(code) for x in _PF_V.findall(cond))

    for login, used, run in _sqla_inserts(txt, code):
        if f.holds(login, f.fn_at(used), used) and any(all(about(c, at) for c, at in way) for way in f.ways(run)):
            return True
    return False


def sql_admin_creator(p, data, ld):
    """'act', 'report' or None."""
    if len(data) > _SQLA_MAX:
        return None
    if not ((b'insert' in ld or b'replace' in ld) and b'user' in ld and b'admin' in ld and b'capabilities' in ld):
        return None
    try:
        t = _flow_text(data).decode('latin-1')
        low = t.lower()
        if any(w not in low for w in ('wp-config', 'usermeta', 'capabilities')):
            return None
        if any(not r.search(t) for r in _SQLA_CORE) or _SQLA_WP.search(t):
            return None
        act = _SQLA_INPUT.search(t) is None and _SQLA_HUNT.search(t) is not None and _sqla_on_open(data.decode('latin-1'))
        if _SQLA_SKIP.search(p):
            return 'report' if act else None
        return 'act' if act else 'report'
    except Exception:
        return None


_ONCE_INSERT = _rx(r'\b(?:INSERT|REPLACE)\s[^;]{0,120}?users\b')
_ONCE_SELF = r'(?:__FILE__|\$_SERVER\s*\[\s*[\'"]SCRIPT_FILENAME[\'"]\s*\])'
_ONCE_GONE = _rx(r'(?<![\w$])(?<!->|::)unlink\s*\(\s*(?:(?:realpath|basename)\s*\(\s*)?(?:__FILE__'
                 r'|\$_SERVER\s*\[\s*[\'"](?:SCRIPT_FILENAME|PHP_SELF|SCRIPT_NAME)[\'"]\s*\]|\$(\w+))\s*\)')
_ONCE_OWN = _rx(_ONCE_SELF)
_ONCE_DUMP = _rx(r'\.sql\b|\bCREATE\s+TABLE\b')
_ONCE_PART = _rx(r'\b(?:class|interface|trait|namespace)\s+\w|(?<![\w$])(?<!->|::)(?:add_action|add_filter|wp_[a-z_]+|update_user_meta)\s*\(|\$wpdb\b')


def one_time_admin(data, ld):
    """Heuristics::oneTimeAdmin(): inserts an administrator with its own password, then deletes itself."""
    if len(data) > 32768 or b'capabilities' not in ld or not (b'insert' in ld or b'replace' in ld):
        return None
    mk = PhpFlow.masks(data.decode('latin-1'))
    if mk is None:
        return None
    t = _flow_text(data).decode('latin-1')
    low = t.lower()
    if ('usermeta' not in low or 'administrator' not in low or 'wp-config' in low or not _SQLA_CORE[2].search(t)
            or not _ONCE_INSERT.search(t) or _SQLA_WP.search(t) or _SQLA_INPUT.search(_ONCE_OWN.sub('', t)) or _ONCE_PART.search(mk[1])):
        return None
    at = None
    for g in islice(_ONCE_GONE.finditer(mk[0]), 32):
        if mk[1][g.start()] != ' ' and (g.group(1) is None or re.search(
                r'\$' + g.group(1) + r'\s*=\s*(?:(?:realpath|basename)\s*\(\s*)?' + _ONCE_SELF, mk[0], re.A | re.I)):
            at = g.start()
            break
    if at is None or _ONCE_DUMP.search(t):
        return 'report'
    f = PhpFlow(mk[0], mk[1], lambda *a: False)
    return 'act' if not f.ok or f.live(at) else 'report'


# -- timed_core_rewriter (SERV-63): backend/lib/CoreRewriter.php -------------
_CW_PLACE = re.compile(r'^(.*)/wp-content/(?:(?:mu-plugins|plugins|themes)/(?:.*/)?)?[^/]+\.php\Z', re.I)
_CW_TOP = re.compile(r'/wp-content/(?:[^/]+|mu-plugins/[^/]+|themes/[^/]+/functions)\.php\Z', re.I)
_CW_ROOTS = (b'abspath', b'__dir__', b'__file__', b'get_home_path', b'document_root', b'wp_content_dir', b'wp_plugin_dir', b'wpmu_plugin_dir')
_CW_NAMES = re.compile(rb'(?:index|wp-(?:config|load|settings|blog-header|login|cron|activate|signup|mail|comments-post|links-opml|trackback))\.php[\'"]'
                       rb'|\.htaccess[\'"]|wp-(?:includes|admin)(?:/[\w./-]*)?[\'"{$]')
_CW_WRITE = re.compile(rb'file_put_contents|fopen|put_contents|(?:copy|rename|move)[\'"\s]*\(|[\'"](?:copy|rename)[\'"]')
_CW_LOADS = re.compile(rb'(?:require|include)(?:_once)?[\s(]*(?:abspath|get_home_path\s*\(\s*\))\s*\.\s*(?:\'[^\']*\'|"[^"]*")[\s)]*;')
_CW_CODERS = (b'base64_decode', b'str_rot13', b'strrev', b'hex2bin', b'chr')
_CW_CODED = re.compile(rb'(?:base64_decode|str_rot13|strrev|hex2bin|\bchr)\s*\(')
_CW_PIECES = re.compile(rb'(?:base64_decode|str_rot13|strrev|hex2bin|\bchr)\s*\([^()]*\)\s*\.|\.\s*(?:base64_decode|str_rot13|strrev|hex2bin|chr)\s*\(')
_CW_ESCAPED = re.compile(rb'\\[x0-7]')
_CW_ANYJOIN = re.compile(rb'[\'"]\s*\.\s*[\'"]')
_CW_JOIN = re.compile(rb'([\'"])\s*\.\s*\1')
_CW_TARGET = re.compile(r'\A\x01/(?:(index\.php|wp-(?:load|settings|blog-header|login|cron|activate|signup|mail|comments-post|links-opml|trackback)\.php'
                        r'|wp-(?:admin|includes)/.+\.php)|(wp-config\.php|(?:wp-(?:admin|includes)/)?\.htaccess))\Z', re.S)
_CW_LOAD = {'muplugins_loaded', 'plugins_loaded', 'setup_theme', 'after_setup_theme', 'init', 'widgets_init', 'wp_loaded', 'parse_request',
            'send_headers', 'wp', 'template_redirect', 'wp_head', 'wp_footer', 'shutdown', 'admin_init', 'cron_schedules'}
_CW_ASKED = _rx(r'(?<![\w$])(?:current_user_can|check_admin_referer|check_ajax_referer|wp_verify_nonce)\s*\(|\$_(?:GET|POST|REQUEST)\b')
_CW_READS = _rx(r'(?<![\w$])(?:file_get_contents|file|fread|fgets|stream_get_contents|insert_with_markers|extract_from_markers)\s*\(|->\s*(?:get_contents\w*|read)\s*\(')
_CW_STORED = _rx(r'(?<![\w$])(?:get_option|get_site_option|get_transient|get_site_transient)\s*\(')
_CW_DECODES = _rx(r'(?<![\w$])(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode)\s*\(')
_CW_RULES = _rx(r'\b(?:RewriteRule|SetHandler|AddHandler|FilesMatch|ErrorDocument|Redirect(?:Match|Permanent)?)\b|auto_(?:prepend|append)_file')
_CW_PASS = {'dirname', 'trailingslashit', 'untrailingslashit', 'rtrim', 'realpath', 'wp_normalize_path', 'base64_decode', 'str_rot13', 'strrev', 'hex2bin'}
_CW_SINK = _rx(r'(?<![\w$])(function\s+)?(->\s*)?(?<!::)(\$\w+|file_put_contents|fopen|copy|rename|put_contents|move)\s*\(')
_CW_FUNC = _rx(r'(?<![\w$>:])function\b\s*&?\s*(\w*)\s*\(')
_CW_SET = _rx(r'(?:(\$\w+(?:\s*->\s*\w+)?)|\bconst\s+(\w+))\s*=(?![=>~])')
_CW_DEFINE = _rx(r'(?<![\w$>:])define\s*\(\s*[\'"](\w+)[\'"]\s*,')
_CW_EACH = _rx(r'(?<![\w$>:])foreach\s*\(')
_CW_AS = _rx(r'\sas\s+(?:\$\w+\s*=>\s*)?&?(\$\w+)\s*\Z')
_CW_CALL = re.compile(r'(?<![\w$])(?<!function )(\w+)\s*\(', re.A)
_CW_JOB = _rx(r'(?<![\w$>:])(wp_schedule_(?:single_)?event|as_(?:schedule_(?:recurring|single|cron)|enqueue_async)_action)\s*\(')
_CW_HOOK = _rx(r'(?<![\w$>:])(add_action|add_filter|register_\w+|add_\w+_page|add_shortcode)\s*\(')
_CW_BR = re.compile(r'[(){}\[\]]')
_CW_END = re.compile(r'[;,()\[\]{}]')
_CW_OP = re.compile(r'[\'".()\[\]{}]')
_CW_VAR = re.compile(r'\$(\w+)', re.A)
_CW_VAR2 = re.compile(r'\$\w+(?:\s*->\s*\w+)?', re.A)
_CW_ESC = re.compile(r'\\(?:x([0-9a-fA-F]{1,2})|([0-7]{1,3})|(.))', re.S)
_CW_DQ = re.compile(r'(\{?\$\w+(?:->\w+)?\}?)', re.A)


class CoreRewriter(object):
    """CoreRewriter.php, step for step: which core file the code writes, and when."""
    MAX, MAX_TOKENS, MAX_FNS, MAX_SINKS, MAX_STEPS = 2097152, 200000, 3000, 400, 2000

    @staticmethod
    def find(path, data, low=None):
        """(target, timed) or None. FlowOver: not judged."""
        p = path.replace('\\', '/')
        m = _CW_PLACE.search(p)
        if m is None:
            return None
        low = data.lower() if low is None else low
        top = _CW_TOP.search(p) is not None
        if not CoreRewriter.maybe(low, top):
            return None
        if len(data) > CoreRewriter.MAX:
            raise FlowOver('larger than %d bytes' % CoreRewriter.MAX)
        mk = PhpFlow.masks(_CW_JOIN.sub(b'', data).decode('latin-1'))
        if mk is None:
            return None
        return CoreRewriter(mk[0], mk[1], '\x01' + p[len(m.group(1)):])._judge(top or b'plugin name:' in low)

    @staticmethod
    def maybe(low, top):
        """Can this file be one at all? Plain searches, so that nearly every file ends here."""
        # Not one pattern: re looks for a fixed word many times faster.
        if not top and b'add_action' not in low and b'add_filter' not in low and b'wp_schedule_' not in low and b'plugin name:' not in low:
            return False
        if not any(x in low for x in _CW_ROOTS):
            return False
        if b'\\' in low and _CW_ESCAPED.search(low):
            low = CoreRewriter._unescape(low.decode('latin-1')).encode('latin-1')
        # Loading a core file is what every plugin does.
        low = _CW_ANYJOIN.sub(b'', _CW_LOADS.sub(b'', low))
        name = _CW_NAMES.search(low) is not None
        coded = any(x in low for x in _CW_CODERS)
        if not coded and not name:
            return False
        write = _CW_WRITE.search(low) is not None
        if name and write:
            return True
        # One of the two is encoded whole, or both are and in pieces.
        return coded and (_CW_CODED if name or write else _CW_PIECES).search(low) is not None

    def __init__(self, txt, code, rel):
        self.txt, self.code, self.rel = txt, code, rel
        self.pair, self.fns, self.sets, self.calls, self.steps, self.at = {}, [], {}, None, 0, {}

    @staticmethod
    def _all(rx, s):
        return list(islice(rx.finditer(s), 4096))

    def _judge(self, top_runs):
        sinks = self._sinks()
        if not sinks:
            return None
        self._brackets()
        self._functions()
        self._assignments()
        found = []
        for at, what in sinks:
            fn = self._fn_at(at)
            a = self._args(at)
            if what[0] == '$':
                names = self._values(what, at, fn, 0)
                what = ''
                for n in names:
                    if n.lower() in ('file_put_contents', 'fopen', 'copy', 'rename'):
                        what = n.lower()
                if not what:
                    continue
            two = what in ('copy', 'rename', 'move')
            if len(a) <= (1 if two else 0):
                continue
            t = a[1 if two else 0]
            if what == 'fopen' and not re.match(r'\s*[\'"](?:[wacx]|r\+|rb\+)', self._slice(a[1]) if len(a) > 1 else '', re.I):
                continue
            for v in self._values(self._slice(t), t[0], fn, 0):
                m = _CW_TARGET.match(self._tidy(v))
                if not m:
                    continue
                if what == 'fopen':
                    body = self._body(fn)
                else:
                    body = self._expand(self._slice(a[0]) if two else self._slice(a[1]) if len(a) > 1 else '', at, fn, 0)
                found.append((fn, m.group(0)[2:], bool(m.group(2)), body, two))
                break
        if not found:
            return self._none()
        timed, load = self._reached(top_runs)
        for fn, target, shared, body, copied in found:
            t = fn in timed
            # Asked for by somebody signed in: the owner pressed a button.
            if not t and (fn not in load or _CW_ASKED.search(self._body(fn))):
                continue
            if shared:
                if _CW_READS.search(body):
                    continue
                new = '<?' in body if target == 'wp-config.php' else _CW_RULES.search(body) is not None
                if not _CW_DECODES.search(body) and not (t and (copied or new or _CW_STORED.search(body))):
                    continue
            return target, t
        return self._none()

    def _none(self):
        """"No" only when everything was looked at."""
        if self.steps > self.MAX_STEPS:
            raise FlowOver('more to follow than the rule reads')
        return None

    def _sinks(self):
        out = []
        for m in self._all(_CW_SINK, self.code):
            if m.group(1):
                continue
            n = m.group(3) if m.group(3)[0] == '$' else m.group(3).lower()
            if (n not in ('put_contents', 'copy', 'move')) if m.group(2) else (n in ('put_contents', 'move')):
                continue
            out.append((m.end(), n))
            if len(out) >= self.MAX_SINKS:
                break
        return out

    def _brackets(self):
        stack, k = [], 0
        for m in _CW_BR.finditer(self.code):
            k += 1
            if k > self.MAX_TOKENS:
                raise FlowOver('more brackets than the rule reads')
            c = m.group(0)
            if c in '({[':
                stack.append((m.start(), {'(': ')', '{': '}', '[': ']'}[c]))
                continue
            while stack:
                o, want = stack.pop()
                if want == c:
                    self.pair[o] = m.start()
                    break

    def _functions(self):
        found = self._all(_CW_FUNC, self.code)
        if len(found) > self.MAX_FNS:
            raise FlowOver('more functions than the rule reads')
        for m in found:
            o = m.end() - 1
            if o not in self.pair:
                continue
            b = self.pair[o] + 1
            while b < len(self.code) and self.code[b] not in '{;':
                b += 1
            if b >= len(self.code) or self.code[b] != '{':
                continue
            self.fns.append({'name': m.group(1).lower(), 'open': b, 'close': self.pair.get(b, len(self.code)),
                             'params': _CW_VAR.findall(self.code[o:self.pair[o]]), 'from': m.start()})

    def _fn_at(self, o):
        if o in self.at:
            return self.at[o]
        best = -1
        for i, f in enumerate(self.fns):
            if f['open'] < o < f['close'] and (best < 0 or f['open'] > self.fns[best]['open']):
                best = i
        self.at[o] = best
        return best

    def _body(self, fn):
        return self.txt if fn < 0 else self.txt[self.fns[fn]['open']:self.fns[fn]['close']]

    def _assignments(self):
        for m in self._all(_CW_SET, self.code):
            k = self._key(m.group(1)) if m.group(1) else m.group(2)
            self.sets.setdefault(k, []).append((m.start(), m.end(), self._end_of(m.end()), ''))
        for m in self._all(_CW_DEFINE, self.code):
            self.sets.setdefault(m.group(1), []).append((m.start(), m.end(), self._end_of(m.end()), ''))
        for m in self._all(_CW_EACH, self.code):
            s = m.end()
            e = self.pair.get(s - 1, s)
            v = _CW_AS.search(self.code[s:e]) if e - s < 4096 else None
            if v:
                self.sets.setdefault(self._key(v.group(1)), []).append((m.start(), s, s + v.start(), 'each'))

    @staticmethod
    def _key(v):
        v = re.sub(r'[ \t\n\r\f\v]+', '', v)
        i = v.find('->')
        return v if i < 0 else v[i:]

    def _end_of(self, at):
        n = len(self.code)
        while True:
            m = _CW_END.search(self.code, at)
            if m is None:
                return n
            if m.group(0) in '([{' and m.start() in self.pair:
                at = self.pair[m.start()] + 1
                continue
            return m.start()

    def _args(self, at):
        out, n = [], len(self.code)
        while len(out) < 16:
            e = self._end_of(at)
            out.append((at, e))
            if e >= n or self.code[e] != ',':
                break
            at = e + 1
        return out

    def _slice(self, r):
        return self.txt[r[0]:min(r[1], r[0] + 1048576)]

    def _calls_of(self, name):
        if self.calls is not None:
            return self.calls.get(name, ())
        self.calls = {}
        known = set(f['name'] for f in self.fns if f['name'])
        for m in self._all(_CW_CALL, self.code):
            n = m.group(1).lower()
            if n in known:
                self.calls.setdefault(n, []).append(m.end())
        return self.calls.get(name, ())

    @staticmethod
    def _times(a, b):
        return [(x + y)[:4096] for x in a for y in b][:8]

    def _values(self, e, at, fn, d):
        """Up to 8 texts: \\x01 is the site's own folder, \\x02 what is not known."""
        if d > 12:
            return ['\x02']
        self.steps += 1
        if self.steps > self.MAX_STEPS:
            return ['\x02']
        out = ['']
        for o in self._operands(e):
            out = self._times(out, self._operand(o, at, fn, d + 1))
        return out

    @staticmethod
    def _operands(e):
        ws = ' \t\n\r\0\x0b'
        e = e.strip(ws)
        if len(e) > 65536:
            return ['?']
        out, start, depth, i, n = [], 0, 0, 0, len(e)
        while True:
            m = _CW_OP.search(e, i)
            if m is None:
                break
            i, c = m.start(), m.group(0)
            if c in '\'"':
                i += 1
                while i < n and e[i] != c:
                    i += 2 if e[i] == '\\' else 1
                if i >= n:
                    break
            elif c == '.':
                if depth == 0:
                    out.append(e[start:i].strip(ws))
                    start = i + 1
            else:
                depth += 1 if c in '([{' else -1
            i += 1
        out.append(e[start:].strip(ws))
        return out[:64]

    def _operand(self, o, at, fn, d):
        o = o.lstrip('@ \t\r\n\\')
        if o == '':
            return ['\x02']
        if o[0] == "'":
            if not re.match(r"'(?:[^'\\]|\\.)*'\Z", o, re.S):
                return ['\x02']
            return [o[1:-1].replace("\\'", "'").replace('\\\\', '\\')]
        if o[0] == '"':
            if not re.match(r'"(?:[^"\\]|\\.)*"\Z', o, re.S):
                return ['\x02']
            out = ['']
            for i, s in enumerate(_CW_DQ.split(o[1:-1], 32)):
                out = self._times(out, self._values(s.strip('{}'), at, fn, d) if i % 2 else [self._unescape(s)])
            return out
        if o[0] == '(' and o[-1] == ')':
            return self._values(o[1:-1], at, fn, d)
        if re.match(r'\$_SERVER\s*\[\s*[\'"]DOCUMENT_ROOT[\'"]\s*\]\Z', o):
            return ['\x01']
        if re.match(r'\$\w+(?:\s*->\s*\w+)?\Z', o, re.A):
            return self._named(self._key(o), at, fn, d)
        m = re.match(r'\w+\s*::\s*(\$?\w+)\Z', o, re.A)
        if m:
            return self._named(m.group(1), at, fn, d)
        if re.match(r'\w+\Z', o, re.A):
            if o == '__DIR__':
                return [self.rel[:self.rel.rfind('/')]]
            fixed = {'ABSPATH': '\x01/', 'WP_CONTENT_DIR': '\x01/wp-content', 'WP_PLUGIN_DIR': '\x01/wp-content/plugins',
                     'WPMU_PLUGIN_DIR': '\x01/wp-content/mu-plugins', '__FILE__': self.rel, 'DIRECTORY_SEPARATOR': '/'}.get(o)
            if fixed is not None:
                return [fixed]
            return [o] if re.match(r'[0-9]+\Z', o) else self._named(o, at, fn, d)
        m = re.match(r'(\w+)\s*\(([\s\S]*)\)\Z', o, re.A)
        if not m:
            return ['\x02']
        f, arg, more = m.group(1).lower(), m.group(2), ''
        if f == 'get_home_path':
            return ['\x01/']
        if f == 'chr':
            q = re.match(r'\s*([0-9]{1,3})\s*\Z', arg)
            return [chr(int(q.group(1)) & 255)] if q else ['\x02']
        if f not in _CW_PASS:
            return ['\x02']
        if f in ('dirname', 'rtrim', 'base64_decode'):
            q = re.match(r'([\s\S]*),\s*([0-9]+|true|false|[\'"][^\'"]*[\'"])\s*\Z', arg, re.I)
            if q:
                arg, more = q.group(1), q.group(2)
        return ['\x02' if '\x02' in v else self._call(f, v, more) for v in self._values(arg, at, fn, d)]

    def _call(self, f, v, more):
        if f == 'dirname':
            v = self._tidy(v)
            for _ in range(int(more) if re.match(r'[0-9]{1,2}\Z', more) else 1):
                v = '\x02' if '/' not in v else v[:v.rfind('/')]
            return v
        if f == 'trailingslashit':
            return v.rstrip('/') + '/'
        if f in ('untrailingslashit', 'rtrim'):
            return v.rstrip('/')
        if f == 'base64_decode':
            # As PHP, not strict: other characters are passed over.
            s = re.sub(r'[^A-Za-z0-9+/]', '', v)
            s = s[:len(s) - (1 if len(s) % 4 == 1 else 0)]
            return base64.b64decode((s + '=' * (-len(s) % 4)).encode('latin-1')).decode('latin-1')
        if f == 'str_rot13':
            return codecs.encode(v, 'rot13')
        if f == 'strrev':
            return v[::-1]
        if f == 'hex2bin':
            return binascii.unhexlify(v.encode('latin-1')).decode('latin-1') if re.match(r'(?:[0-9a-fA-F]{2})*\Z', v) else '\x02'
        return v

    def _named(self, k, at, fn, d):
        best = None
        for s in self.sets.get(k, ()):
            if s[1] <= at < s[2]:
                continue                    # $f = $f . 'x'
            if k[0] == '$':
                inside = self._fn_at(s[0])
                if fn >= 0:
                    # A static property is set outside the function; so is a global.
                    if (s[0] > at) if inside == fn else (inside != -1 or (best is not None and self._fn_at(best[0]) == fn)):
                        continue
                elif inside != -1 or s[0] > at:
                    continue
            best = s
        params = self.fns[fn]['params'] if k[0] == '$' and fn >= 0 else []
        param = params.index(k[1:]) if k[1:] in params else None
        if best is not None and not (param is not None and self._fn_at(best[0]) != fn):
            e = self._slice((best[1], best[2]))
            if best[3] != 'each':
                return self._values(e, best[1], self._fn_at(best[0]), d + 1)
            m = re.match(r'\s*(?:array\s*\(|\[)', e, re.I)
            if not m:
                return ['\x02']
            return [self._values(re.sub(r'\A\s*[\'"]?\w+[\'"]?\s*=>', '', self._slice(a), flags=re.A), a[0], fn, d + 1)[0]
                    for a in self._args(best[1] + m.end())[:8]]
        out = []
        if param is not None and self.fns[fn]['name']:
            for c in self._calls_of(self.fns[fn]['name'])[:8]:
                a = self._args(c)
                if param < len(a):
                    out.append(self._values(self._slice(a[param]), a[param][0], self._fn_at(c), d + 1)[0])
        return out or ['\x02']

    @staticmethod
    def _unescape(s):
        def one(m):
            if m.group(1) is not None:
                return chr(int(m.group(1), 16))
            if m.group(2) is not None:
                return chr(int(m.group(2), 8) & 255)
            return {'n': '\n', 't': '\t', 'r': '\r'}.get(m.group(3), m.group(3))
        return _CW_ESC.sub(one, s)

    @staticmethod
    def _tidy(p):
        out = []
        for i, s in enumerate(p.split('/')):
            if i > 0 and s in ('', '.'):
                continue
            if s == '..' and out:
                out.pop()
                continue
            out.append(s)
        return '/'.join(out)

    def _expand(self, e, at, fn, d):
        if d > 4 or len(e) > 65536:
            return e
        self.steps += 1
        if self.steps > self.MAX_STEPS:
            return e
        out, seen = e, []
        for v in _CW_VAR2.findall(e):
            if v not in seen:
                seen.append(v)
        for v in seen[:16]:
            for s in self.sets.get(self._key(v), ())[:8]:
                if (self._fn_at(s[0]) == fn or v != self._key(v)) and not s[1] <= at < s[2] and len(out) < 1048576:
                    out += '\n' + self._expand(self._slice((s[1], s[2])), s[1], fn, d + 1)
        called = set(x.lower() for x in re.findall(r'(?<![\w$])(\w+)\s*\(', e, re.A))
        for i, f in enumerate(self.fns):
            if f['name'] and f['name'] in called and len(out) < 1048576:
                out += '\n' + self._body(i)
        return out

    def _reached(self, top_runs):
        """Functions that a timed job, and that every load, leads to."""
        jobs = set()
        for m in self._all(_CW_JOB, self.code)[:64]:
            n = m.group(1).lower()
            i = 0 if 'async' in n else 1 if 'single' in n else 2
            a = self._args(m.end())
            if len(a) <= i:
                continue
            jobs.add(self._slice(a[i]).strip())
            jobs.update('=' + v for v in self._values(self._slice(a[i]), a[i][0], self._fn_at(m.end()), 0) if '\x02' not in v)
        timed, load, given = set(), set(), []
        for m in self._all(_CW_HOOK, self.code):
            at, n = m.end(), m.group(1).lower()
            if n == 'register_shutdown_function':
                continue
            given.append((at, self.pair.get(at - 1, at)))
            if n not in ('add_action', 'add_filter'):
                continue
            a = self._args(at)
            if len(a) < 2:
                continue
            raw = self._slice(a[0]).strip()
            is_ = 1 if raw in jobs else 0
            for v in self._values(raw, a[0][0], self._fn_at(at), 0):
                if '=' + v in jobs:
                    is_ = 1
                elif is_ == 0 and v in _CW_LOAD:
                    is_ = 2
            if is_:
                (timed if is_ == 1 else load).update(self._callback(a[1]))
        if top_runs:
            load.add(-1)
        return self._spread(timed, given), self._spread(load, given)

    def _callback(self, r):
        for i, f in enumerate(self.fns):
            if f['name'] == '' and r[0] <= f['from'] < r[1]:
                return [i]
        e = self._slice(r)
        m = re.search(r'[\'"](?:\w+::)?(\w+)[\'"]\s*[)\]]?\s*\Z', e, re.A)
        n = (m.group(1) if m else self._values(e, r[0], self._fn_at(r[0]), 0)[0]).lower()
        return [i for i, f in enumerate(self.fns) if f['name'] and f['name'] == n]

    def _spread(self, start, given):
        if not start:
            return start
        edges = {}
        for i, f in enumerate(self.fns):
            if f['name']:
                for c in self._calls_of(f['name']):
                    edges.setdefault(self._fn_at(c), set()).add(i)
            # A closure runs where it is written, unless it is handed to a hook.
            elif not any(a <= f['from'] < b for a, b in given):
                edges.setdefault(self._fn_at(f['from']), set()).add(i)
        out, todo = set(start), list(start)
        while todo:
            for y in edges.get(todo.pop(), ()):
                if y not in out:
                    out.add(y)
                    todo.append(y)
        return out


# -- open_upload_page (SERV-74): Heuristics::openUploadPage() ----------------
_UPL_INPUT = _rx(r'<input\b')
_UPL_FORM = _rx(r'\btype\s*=\s*\\?["\']?file\b')          # in an <input ...>
_UPL_SINK = _rx(r'(?<![\w$])(?<!->|::)(move_uploaded_file|copy|rename|file_put_contents)\s*\(')
_UPL_NAME = _rx(r'\$_FILES\s*(?:\[[^\[\]]{0,80}\]\s*){1,2}\[\s*[\'"]?name[\'"]?\s*\]|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[', False)
_UPL_REQ = _rx(r'\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_SERVER\s*\[\s*[\'"]REMOTE_ADDR', False)
_UPL_AUTH = _rx(
    r'(?<![\w$])(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can\w*|user_can|auth_redirect'
    r'|is_super_admin|password_verify|hash_equals|\w*logged_?in|\w*check_?(?:login|auth|access|permission|session|admin)\w*'
    r'|\w*require_?(?:login|auth|admin)\w*|is_?(?:login|auth|admin)\w*|\w*authenticat\w*|\w*authoriz\w*)\s*\('
    r'|\$_SESSION\s*(?:\[[^\[\]]{0,80}\]\s*)+(?!\s*(?:\[|[.+*/-]?=(?!=)))|\$_SERVER\s*\[\s*[\'"](?:PHP_AUTH_\w+|REMOTE_USER)')
_UPL_STRCMP = _rx(r'(?<![\w$])(?<!->|::)str(?:case)?cmp\s*\(')
_UPL_LOADS = _rx(r'(?<![\w$])(?<!->|::)(?:require|include)(?:_once)?\b')
_UPL_TYPED = _rx(
    r'\bPATHINFO_EXTENSION\b|(?<![\w$])(?<!->|::)(?:getimagesize|exif_imagetype|mime_content_type|finfo_\w+|in_array|array_search|array_key_exists|pathinfo|strrchr|explode|substr|str_ends_with|stri?pos|preg_match'
    r'|wp_[a-z_]+|get_option|add_action|esc_[a-z]+|plugins_url)\s*\(|\bnew\s+\\?finfo\b|\[\s*[\'"]type[\'"]\s*\]'
    r'|\$_SESSION\b(?!\s*\[)|(?<![\w$])\w{0,30}(?:auth|login|session|user)\w{0,30}\s*::\s*\w+\s*\(')
_UPL_FIXED = _rx(r'\.\s*[\'"][\w-]{0,40}\.(?:pdf|txt|jpe?g|png|gif|webp|docx?|xlsx?|csv|zip|mp[34])[\'"]\s*[;,)]|\$\w+\}?\.(?:pdf|txt|jpe?g|png|gif|webp|docx?|xlsx?|csv|zip|mp[34])"\s*[;,)]')
_UPL_MAX = 1048576
_UPL_FILES = _rx(r'\A\s*\$_FILES\b\s*(?:\[[^\[\]]{0,80}\]\s*)?\Z', False)
_UPL_VNAME = _rx(r'\$(\w+)\s*\[\s*[\'"]?name[\'"]?\s*\]', False)
_UPL_CONST = _rx(r'(?<![\w$])(?<!->|::)defined\s*\(\s*[\'"](\w+)[\'"]\s*\)[\s)]*(?:\|\||or\b|\{)?')
_UPL_STOPS = _rx(r'\b(?:exit|die|return|throw)\b')
_UPL_OWNC = _rx(r'\A(?:PHP_|E_|STD|DIRECTORY_|UPLOAD_)', False)
_UPL_SET = _rx(r'\$(\w+)\s*=(?!=)', False)
_UPL_SENT = _rx(r'\$_(?:GET|POST|REQUEST|COOKIE)\b')
_UPL_ASKED = _rx(r'\$_(?:GET|POST|REQUEST|COOKIE)\b|REMOTE_ADDR', False)
_UPL_ANYSET = _rx(r'\$(\w+)\s*=', False)
_UPL_TMPN = _rx(r'tmp_name', False)
_UPL_FIRST = _rx(r'\$(\w+)\s*\.?=', False)
_UPL_DEFINE = _rx(r'(?<![\w$])(?<!->|::)define\s*\(\s*[\'"](\w+)[\'"]')
_UPL_COOKIE = _rx(r'\$_COOKIE\b', False)
_UPL_LOOKUP = _rx(r'(?:query|prepare|get_row|get_var)\s*\(')
_UPL_END = _rx(r'\)\s*\{?\s*(?:exit|die)\b')
_UPL_COMPARED = re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE)\b.{0,120}[!=]==?.{0,120}\Z', re.A | re.S)
_UPL_CMP = re.compile(r'[!=]==?')
_UPL_CUT = re.compile(r'[;{}&|?,]')
_UPL_STR = re.compile(r'\A[\s(]*([\'"])(.*?)\1[\s)]*\Z', re.A | re.S)
_UPL_PLAIN = _rx(r'\A[\s(]*(?:-?\d+|true|false|null)?[\s)]*\Z|\$_FILES\b|\bUPLOAD_ERR_')


_PS_FILES = ('includes/functions.php', 'branding.php')


def projectsend_file(path):
    """ProjectSend's own helper in a ProjectSend install. Withdraws a report only. Mirrors Heuristics::projectSendFile()."""
    p = str(path).replace('\\', '/')
    for rel in _PS_FILES:
        if not p.endswith('/' + rel):
            continue
        root = p[:-len(rel)]
        if not os.path.isfile(root + 'process.php') or not os.path.isfile(root + 'manage-files.php'):
            return False
        try:
            with open(root + 'includes/sys.config.sample.php', 'rb') as f:
                return b'projectsend' in f.read(4096).lower()
        except OSError:
            return False
    return False


def open_upload_page(path, data, ld):
    """'act', 'report' or None: an upload page that asks nobody who they are."""
    if b'tmp_name' not in ld or b'<input' not in ld:
        return None
    raw = data.decode('latin-1')
    if not near(_UPL_INPUT, 400, _UPL_FORM, raw, '>') or not _UPL_SINK.search(raw):
        return None
    if len(data) > _UPL_MAX:
        raise FlowOver('an upload page larger than %d bytes' % _UPL_MAX)
    mk = PhpFlow.masks(raw)
    txt, code = mk if mk is not None else (raw, raw)

    def leaf(e, f, fn, before):
        if _UPL_NAME.search(e):
            return True
        return any(_UPL_FILES.search(f.last_value(v, fn, before)) for v in _UPL_VNAME.findall(e))

    f = PhpFlow(txt, code, leaf)
    ok = mk is not None and f.ok
    found, temp, first = False, None, None
    for s in islice(_UPL_SINK.finditer(code), 64):
        at = s.end()
        a = f.args(at)
        if len(a) < 2 or (ok and not f.live(at)):
            continue
        arg = [txt[x:y] for x, y in a]
        how = s.group(1).lower()
        src, dst = (arg[1], arg[0]) if how == 'file_put_contents' else (arg[0], arg[1])
        if how != 'move_uploaded_file' and 'tmp_name' not in src:
            if temp is None:                       # $t = $_FILES['x']['tmp_name']; copy($t, ...)
                temp = {q.group(1) for q, _x in pairs(_UPL_ANYSET, 300, _UPL_TMPN, txt, jump=False)}
            if not temp.intersection(_PF_V.findall(src)):
                continue
        if not ok and first is None:
            first = _first_set(txt)
        if f.holds(dst, f.fn_at(at), at) if ok else _upl_named(dst, first, txt):
            found = True
            break
    if not found:
        return None
    second = not _UPL_LOADS.search(code) and not _FM_FRAMEWORK.search(code) and second_sign(path, txt, data)
    if _upl_checked(txt, code, raw, f, ok):
        return 'act' if second else None
    return ('act' if second or ok and not _UPL_LOADS.search(code) and not _UPL_TYPED.search(code)
            and not _UPL_FIXED.search(txt) and not stops_visitor(code) else 'report')


# -- Code a visitor supplies (SERV-88): Heuristics::runsSupplied() and friends
_RUN_SRC = re.compile(r'\$_(?:GET|POST|REQUEST|COOKIE|SESSION)\b|php(?:://|___)input', re.I | re.A)
_RUN_VAR = re.compile(r'(?<![\w$])(?<!->|::)(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_ope[n])\s*\(\s*'
                      r'(?:[\'"][^\'"]{0,9}[\'"]\s*[.,]\s*)?@?\s*\$(\w+)', re.I | re.A)
_LOGIN_OWN = re.compile(r'(?<![\w$])(?<!->)(?<!::)(?:password_verify|hash_equals|(?:md5|sha1|hash|crypt)\s*\([^;]{0,120}\$_(?:GET|POST|REQUEST|COOKIE)\b)', re.I | re.A)
_LOGIN_HASH = re.compile(r'[\'"](?:\$2[aby]?\$\d\d\$[./A-Za-z0-9]{53}|\$argon2\w+\$[^\'"]{20,200}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})[\'"]', re.I | re.A)
_PACK_CALL = re.compile(r'\$\w+\s*\(|\$\{', re.A)
_PACK_NAME = re.compile(r'[\'"]\w{1,12}[\'"]\s*\.\s*[\'"]\w{1,12}[\'"]', re.A)
_PACK_OWN = re.compile(r'/(?:plugins|themes|mu-plugins|modules|vendor|node_modules|includes|lib|libraries|addons|extensions|components|templates)/', re.I)
_PACK_PLACE = re.compile(r'/wp-(?:admin|includes)/|/wp-content/(?:uploads|cache|upgrade|backup[^/]*|updraft|wflogs|ai1wm-backups|wpvividbackups)/'
                         r'|/(?:images?|img|uploads|fonts)/[^/]*\Z|/\.[^/]+/[^/]*\Z', re.I)
_PACK_SET = re.compile(r'\$(\w+)\s*(?:\[[^\];]{0,80}\]\s*)?\.?=(?![=>])([^;]*)', re.A)
_PACK_EACH = re.compile(r'(?<![\w$])foreach\s*\(([^;{}]{1,200}?)\bas\b(?:\s*\$\w+\s*=>)?\s*&?\s*\$(\w+)', re.I | re.A)
_PACK_VCALL = re.compile(r'\$\w+\s*\(', re.A)
_PACK_WS = re.compile(r'\s+', re.A)
_PACK_DATA = re.compile(r'[^\s\'"]{60}')
_PACK_MARK = re.compile(r'plugin name:|theme name:|@package|@license|copyright|licen[cs]ed? ', re.I)


def runs_supplied(txt):
    """Does it run what a visitor, a session, a download or decoded data gives it?"""
    if (near(_SIGN_RUN, 400, _RUN_SRC, txt) or near(_SIGN_SH, 200, _RUN_SRC, txt) or near(_SIGN_RUN, 400, _SIGN_DECODES, txt)
            or near(_SIGN_RUN, 400, _SIGN_FETCH, txt)):
        return True
    for v in sorted({m.group(1) for m in islice(_RUN_VAR.finditer(txt), 200)})[:16]:
        of = re.compile(r'\$' + v + r'\s*\.?=(?!=)', re.A)
        if any(near(of, 300, x, txt) for x in (_RUN_SRC, _SIGN_DECODES, _SIGN_FETCH)):
            return True
    return False


_PW_CORE_FILE = re.compile(r'(?:^|/)(?:wp-login\.php|wp-includes/(?:user|pluggable)\.php)\Z', re.I)
_PW_FIELD = r'\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?(?:pwd|password|passwd|pass|user_pass|user_password)[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"](?:pwd|password|passwd|pass|user_pass|user_password)[\'"]'
_PW_WP = r'\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?pwd[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"]pwd[\'"]'
_ID_FIELD = r'\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?(?:log|login|username|user_name|user_login|user|email)[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"](?:log|login|username|user_name|user_login|user|email)[\'"]'
_ID_WP = r'\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?log[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"]log[\'"]'
_PW_CORE = (r'\$credentials\s*\[\s*[\'"]user_password[\'"]\s*\]|\$(?:password|user_password|user_pass|pwd|pass)\b(?!\s*\[)'
            r'|\$_(?:POST|REQUEST)\b(?!\s*\[)|php://input|filter_input_array\s*\(\s*INPUT_POST')
_PW_SAFE = re.compile(r'\b(?:isset|empty|strlen|mb_strlen|is_string|is_array|count|array_keys|md5|sha1|hash|hash_hmac|crypt|password_hash|password_verify|wp_hash_password'
                      r'|wp_check_password|wp_hash|wp_authenticate|wp_signon|wp_set_password)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)', re.I | re.A)
_PW_KEEP = re.compile(r'(?<![\w$>:])(?:file_put_contents|fwrite|fputs|fputcsv|error_log|mail|wp_mail|mb_send_mail)\s*\(', re.I | re.A)
_PW_SEND = re.compile(r'(?<![\w$>:])(?:curl_init|curl_setopt|curl_setopt_array|wp_(?:safe_)?remote_(?:get|post|request|head)|stream_context_create'
                      r'|file_get_contents|fopen|readfile|get_headers|copy|fsockopen)\s*\(', re.I | re.A)
_PW_HOOK = re.compile(r'add_(?:action|filter)\s*\(\s*[\'"](?:wp_login|wp_authenticate|wp_authenticate_user|authenticate|check_password|login_init|login_form\w*)[\'"]', re.I | re.A)
_PW_EACH = re.compile(r'\bforeach\s*\(\s*\$_(?:POST|REQUEST)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)', re.I | re.A)
_PW_SET = re.compile(r'\$([A-Za-z_]\w{0,40})\s*(?:\[[^\]]{0,60}\]\s*)?\.?=(?![=>])', re.A)


_PW_CARRY = re.compile(r'(?<![\w$>:])(?!(?:trim|urlencode|rawurlencode|base64_encode|json_encode|wp_json_encode|serialize|http_build_query|implode|join|sprintf'
                       r'|stripslashes|addslashes|wp_unslash|strrev|bin2hex|str_rot13|strval|print_r|var_export|array|array_merge|array_map|openssl_encrypt|gzdeflate|gzcompress'
                       r'|chr|ord|dechex)\s*\()'
                       r'[A-Za-z_]\w*\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)', re.I | re.A)
_PW_FUNC = re.compile(r'\bfunction\s+&?\s*(\w+)\s*\(([^)]{0,600})', re.I | re.A)
_PW_HEAD = re.compile(r'\bfunction\b[^(;{}]{0,80}\([^)]{0,600}', re.I | re.A)
_PW_GIVEN = {'authenticate': 2, 'wp_authenticate': 1, 'wp_authenticate_user': 1, 'check_password': 1}
_PW_GIVES = re.compile(r'add_(?:action|filter)\s*\(\s*[\'"](authenticate|wp_authenticate|wp_authenticate_user|check_password)[\'"]\s*,\s*'
                       r'(?:(?:static\s+)?function\s*&?\s*\(([^)]{0,300})\)|(?:array\s*\(|\[)[^\])]{0,120}?,\s*[\'"](\w+)[\'"]|[\'"](?:[\w\\]+::)?(\w+)[\'"])', re.I | re.A)
_PW_NAME = re.compile(r'\$(\w+)', re.A)
_PW_DEF = re.compile(r'\bfunction\s+&?\s*\Z', re.I | re.A)
_PW_SENT = [re.compile(x, re.I | re.A) for x in (_PW_WP, _ID_WP, _PW_FIELD, _ID_FIELD, '(?!)', '(?!)')]
# Heuristics::PW_MORE, PW_ALIAS, PW_JS_READ, PW_JS_SEND, PW_JS_NEAR.
_PW_MORE = re.compile(r'(?<![\w$>:])(?:gzwrite|gzputs|bzwrite|setcookie|setrawcookie|header|wp_redirect|wp_safe_redirect|getimagesize|exif_read_data'
                      r'|imagecreatefrom\w+|simplexml_load_file|file|dns_get_record|gethostbyname|gethostbynamel|checkdnsrr|getmxrr|stream_socket_client'
                      r'|socket_connect|socket_sendto|exec|shell_exec|system|passthru|popen|proc_open|update_option|add_option|update_site_option'
                      r'|add_site_option|set_transient|set_site_transient|update_user_meta|add_user_meta)\s*\(|->\s*(?:fwrite|fputcsv|insert|replace|query|update)\s*\(', re.I | re.A)
_PW_ALIAS = re.compile(r'\$(\w{1,40})\s*=\s*([\'"])(_(?:POST|REQUEST|GET)|file_put_contents|fwrite|fputs|error_log|mail|wp_mail|mb_send_mail|curl_init'
                       r'|curl_setopt|wp_remote_post|wp_remote_get|file_get_contents|fopen|fsockopen|exec|shell_exec|system|passthru|popen|update_option'
                       r'|setcookie|header|gethostbyname|getimagesize|gzwrite)\2\s*;', re.I | re.A)
_PW_GLOBALS = re.compile(r'\$GLOBALS\s*\[\s*([\'"])(_(?:POST|REQUEST|GET))\1\s*\]', re.A)
_PW_BRACED = re.compile(r'\$\{\s*([\'"])(_(?:POST|REQUEST|GET))\1\s*\}', re.A)
_PW_JS_READ = re.compile(r'(?:getElementById\(\s*[\'"](?:user_pass|pwd|password)[\'"]\s*\)|querySelector(?:All)?\(\s*[\'"][^\'"]{0,60}(?:user_pass|pwd|password)[^\'"]{0,60}[\'"]\s*\)(?:\[\d+\])?'
                         r'|\b(?:user_pass|pwd)|elements\s*\[\s*[\'"](?:pwd|user_pass)[\'"]\s*\])\s*\.value\b(?!\s*(?:\.length|[=!<>]))', re.I | re.A)
_PW_JS_SEND = re.compile(r'\bfetch\s*\(|sendBeacon\s*\(|XMLHttpRequest|new\s+Image\b|\.src\s*=|\$\.(?:post|ajax|get)\s*\(|\bjQuery\.(?:post|ajax|get)\s*\(|WebSocket\s*\(', re.I | re.A)
_PW_JS_NEAR = 400
_PW_LONE = re.compile(r'/wp-content/(?:themes|mu-plugins)/')


def pw_plain(c, lower):
    """Heuristics::pwPlain(): the form and the sinks under other names, spelled out."""
    if '$globals' in lower:
        c = _PW_GLOBALS.sub(lambda m: '$' + m.group(2), c)
    if '${' in c:
        c = _PW_BRACED.sub(lambda m: '$' + m.group(2), c)
    for x in islice(_PW_ALIAS.finditer(c), 8):
        v, to = x.group(1), x.group(3)
        if to[0] == '_':
            c = re.sub(r'\$\$' + v + r'\b|\$\{\s*\$' + v + r'\s*\}', lambda m, t=to: '$' + t.upper(), c, flags=re.A)
        else:
            c = re.sub(r'\$' + v + r'(?=\s*\()', lambda m, t=to: t.lower(), c, flags=re.A)
    return c


def pw_script(c):
    """Heuristics::pwScript(): a script on the login page that reads the password box and sends it."""
    if '.value' not in c.lower():
        return False
    for m in islice(_PW_JS_READ.finditer(c), 16):
        lo = max(0, m.start() - _PW_JS_NEAR)
        if _PW_JS_SEND.search(c, lo, m.end() + _PW_JS_NEAR):
            return True
    return False


def password_stealer(path, data, ld):
    """Heuristics::passwordStealer(): 'act', 'report' or None."""
    # A plugin's template may have that name.
    core = _PW_CORE_FILE.search(path) is not None and not re.search(r'/wp-content/(?:plugins|mu-plugins|themes)/', path)
    # A theme or must-use plugin has no business keeping the password of the
    # login form at all, with or without the user name.
    lone = not core and _PW_LONE.search(path) is not None
    if len(data) > _UPL_MAX:
        return None
    raw = data.decode('latin-1')
    if core and pw_script(raw):
        return 'act'
    plain = pw_plain(raw, ld.decode('latin-1'))
    if plain != raw:
        raw = plain
        ld = raw.lower().encode('latin-1')
    given = not core and (b'authenticate' in ld or b'check_password' in ld) and _PW_GIVES.search(raw) is not None
    if b'pwd' not in ld and b'pass' not in ld and not core and not given:
        return None
    if not core and not given and b'filter_input' not in ld and b'$_post' not in ld and b'$_request' not in ld and b'$_get' not in ld:
        return None
    if not _PW_KEEP.search(raw) and not _PW_SEND.search(raw) and not (core and _PW_MORE.search(raw)):
        return None
    mk = PhpFlow.masks(raw)
    if mk is None:
        return None
    txt, code = mk

    def say(at):
        n = code.find(';', at, at + 1500)
        return _PW_SAFE.sub(' ', txt[at:n if n >= 0 else at + 1500])

    of = list(_PW_SENT)
    if core:
        of[2] = re.compile(_PW_FIELD + '|' + _PW_CORE, re.I | re.A)
    cuts = [0]
    fns = collections.OrderedDict()             # name -> [(part, its variables)]
    for m in islice(_PW_FUNC.finditer(code), 4096):
        fns.setdefault(m.group(1).lower(), []).append((len(cuts), _PW_NAME.findall(m.group(2))))
        cuts.append(m.start())

    def part(at):
        return bisect.bisect_right(cuts, at) - 1

    uses = collections.OrderedDict()

    def note(sink, kind):
        for m in islice(sink.finditer(code), 4096):
            if _PW_DEF.search(code[max(0, m.start() - 20):m.start()]):
                continue
            s = say(m.end())
            if '$' in s or 'php:' in s or 'filter_input' in s.lower():
                uses.setdefault(part(m.start()), []).append((kind, s))

    note(_PW_KEEP, 0)
    note(_PW_SEND, 1)
    if core:
        note(_PW_MORE, 2)
    if not uses:
        return None
    # function ($a = "", $b = "") sets nothing from anything.
    heads = [(m.start(), m.end()) for m in islice(_PW_HEAD.finditer(code), 4096)]
    sets = {}
    hi = 0
    for m in islice(_PW_SET.finditer(code), 4096):
        while hi < len(heads) and heads[hi][1] <= m.start(1):
            hi += 1
        if hi < len(heads) and m.start(1) >= heads[hi][0]:
            continue
        p = part(m.start(1))
        if len(sets.get(p, ())) >= 600 or m.group(1) in ('_POST', '_GET', '_REQUEST', 'this'):   # PW_SETS
            continue
        s = say(m.end())
        if '$' in s or 'php:' in s or 'filter_input' in s.lower():
            sets.setdefault(p, []).append((m.group(1), s, _PW_CARRY.sub(' ', s)))
    # What each part starts with: 2 from a loop over the form, 4 the password
    # WordPress hands it, 5 anything its caller hands it.
    start = {}

    def begin(p, k, v):
        have = start.setdefault(p, [[], [], [], [], [], []])[k]
        if v not in have:
            have.append(v)

    if core:
        for m in islice(_PW_EACH.finditer(code), 8):
            begin(part(m.start(1)), 2, m.group(1))
    if given:
        for m in islice(_PW_GIVES.finditer(txt), 16):
            n = _PW_GIVEN[m.group(1).lower()]
            if m.group(2):
                v = _PW_NAME.findall(m.group(2))
                if n < len(v):
                    begin(part(m.start(1)), 4, v[n])
            for p, v in fns.get((m.group(3) or m.group(4) or '').lower(), ()):
                if n < len(v):
                    begin(p, 4, v[n])

    def flow(p, first):
        names = [list(x) for x in first] if first else [[], [], [], [], [], []]
        made = {}

        def has(k, s):
            if of[k].search(s):
                return True
            if not names[k]:
                return False
            key = (k, len(names[k]))
            if key not in made:
                made[key] = re.compile(r'\$(?:' + '|'.join(names[k]) + r')\b', re.A)
            return made[key].search(s) is not None

        for _ in range(3):
            for v, s, carried in sets.get(p, ()):
                for k in range(6):
                    if v not in names[k] and len(names[k]) < 24 and (_PW_SENT[k].search(s) or has(k, carried)):
                        names[k].append(v)
        return has

    # A function of the file that keeps or sends what it is given.
    own = collections.OrderedDict()
    for name, defs in fns.items():
        for p, v in defs:
            if not v or p not in uses or len(own) >= 32:
                continue
            has = flow(p, [[], [], [], [], [], list(collections.OrderedDict.fromkeys(v[:12]))])
            for kind, s in uses[p]:
                if kind < 2 and has(5, s):
                    own[name] = min(own.get(name, 1), kind)
    for name, kind in own.items():
        note(re.compile(r'\bnew\s+\w+\s*\(' if name == '__construct' else r'(?<![\w$])' + re.escape(name) + r'\s*\(', re.I | re.A), kind)
    hook = not core and _PW_HOOK.search(txt) is not None
    report = False
    for p, calls in uses.items():
        has = flow(p, start.get(p))
        for kind, s in calls:
            # Kind 2, the other ways out: only the login form's own field
            # counts, not the variables WordPress keeps a password in.
            if kind == 2:
                if has(0, s):
                    return 'act'
                continue
            form = (has(0, s) and has(1, s)) or has(4, s)
            if has(2, s) if core else (kind == 0 and (form or (lone and has(0, s)))):
                return 'act'
            report = report or (not core and (form or (hook and has(2, s) and has(3, s))))
    return 'report' if report else None


def shell_behind_login(ld, txt):
    """Heuristics::shellBehindLogin()."""
    if not any(x in ld for x in (b'password_verify', b'hash_equals', b'md5', b'sha1', b'hash', b'crypt')):
        return False
    return bool(_LOGIN_HASH.search(txt) and _LOGIN_OWN.search(txt) and runs_supplied(txt))


def pack_place(p):
    """Heuristics::packPlace(): a folder where nobody's software keeps packed PHP."""
    if _PACK_OWN.search(p):
        return False
    d = p.rsplit('/', 1)[0]
    return bool(_PACK_PLACE.search(p)) or (os.path.isfile(d + '/wp-load.php') and os.path.isdir(d + '/wp-includes'))


def packed_loader(path, txt, code, raw):
    """Heuristics::packedLoader(): 'act', 'review', 'marked' or None."""
    if not _SIGN_RUN.search(code) or _billing(path):
        return None
    own = len(code) - code.count(' ') - code.count('\n')
    if len(txt) - txt.count(' ') - txt.count('\n') < 2 * own + 200:
        return None
    run = _runs_block(txt, code)
    if run is None:
        return None
    p = path.replace('\\', '/')
    front = false_front(p, raw)
    if _EVN_SOLD.search(txt) or _PACK_MARK.search(re.sub(r'@package\s+WordPress\b', '', raw, flags=re.I | re.A)):
        return 'marked'
    if front or fake_core_name(path) or library_misfit(p):
        return 'act'
    if not _SIGN_MORE.search(code):
        return 'act' if pack_place(p) or _PACK_CALL.search(code) or _PACK_NAME.search(txt) else 'review'
    d, b = p.rsplit('/', 1) if '/' in p else ('.', p)
    if os.path.isfile(d + '/wp-load.php') and b.lower() in WP_ROOT_CORE | {'index.php'}:
        return 'review'
    return 'act' if pack_place(p) or _PACK_VCALL.search(run[1]) or _PACK_NAME.search(run[0]) else 'review'


# SERV-200, Heuristics::headerHit() and its helpers, step for step.
_RUN_NAME = re.compile(r'\.(?:php\d{0,2}|pht|phtml|phar)\Z', re.I)
_OWN_COPY = re.compile(r'/\.?serverscrub/(?:quarantine|backups?)/', re.I)
_HDR_TAG = re.compile(rb'<\?(?:php\b|=)', re.I)
PREFIX_MAX = 64
_OBF_DECODE = re.compile(rb'(?<![\w$>:])(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\('
                         rb'|chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(', re.I)
_OBF_RUN = re.compile(rb'(?<![\w$>:])(?:eval|assert)\s*\([^;]{0,300}?(?:base64_decode|gzinflate|gzuncompress|str_rot13|strrev|hex2bin)', re.I)
_VAR_CALL = re.compile(rb'(?<![\w$>:&])\$\w+\s*\(')


def media_magic(c):
    """Heuristics::mediaMagic(): the picture format a file's first bytes announce, or None."""
    if c[:3] == b'\xff\xd8\xff': return 'JPEG'
    if c[:8] == b'\x89PNG\r\n\x1a\n': return 'PNG'
    if c[:6] in (b'GIF87a', b'GIF89a'): return 'GIF'
    if c[:4] == b'RIFF' and c[8:12] == b'WEBP': return 'WebP'
    if c[:4] in (b'II*\x00', b'MM\x00*'): return 'TIFF'
    if c[:4] == b'\x00\x00\x01\x00': return 'ICO'
    if c[:2] == b'BM' and len(c) >= 14 and c[6:10] == b'\x00\x00\x00\x00': return 'BMP'
    return None


def obfuscated(c):
    """Heuristics::obfuscated()."""
    if _OBF_RUN.search(c):
        return True
    if not _OBF_DECODE.search(c):
        return False
    return sum(1 for _ in islice(_VAR_CALL.finditer(c), 3)) >= 3


def tag_prefix(c):
    """Heuristics::tagPrefix(): 'binary', 'shebang' or None."""
    m = _HDR_TAG.search(c[:PREFIX_MAX + 8])
    if not m:
        return None
    pre = c[:m.start()]
    if pre[:3] == b'\xef\xbb\xbf':
        pre = pre[3:]
    if not pre or not pre.strip() or len(pre) > PREFIX_MAX:
        return None
    if re.match(rb'#![\x20-\x7e]{1,60}\r?\n\Z', pre):
        return 'shebang'
    return 'binary' if re.search(rb'[\x00-\x08\x0e-\x1f\x7f-\xff]', pre) else None


def archive_magic(c):
    """Heuristics::archiveMagic(): SERV-219."""
    if c[:2] == b'\x1f\x8b':
        return 'gzip'
    if c[:4] in (b'PK\x03\x04', b'PK\x05\x06'):
        return 'zip'
    if c[:3] == b'BZh' and c[3:4] in b'123456789' and len(c) > 3:
        return 'bzip2'
    if c[:6] == b'\xfd7zXZ\x00':
        return 'xz'
    if c[:6] == b'7z\xbc\xaf\x27\x1c':
        return '7z'
    if c[:6] == b'Rar!\x1a\x07':
        return 'rar'
    return None


ZIP_PHAR_ENTRIES = 4096   # Heuristics::ZIP_PHAR_ENTRIES


def zip_phar(c):
    """Heuristics::zipPhar(): #98, a zip-format phar as PHP writes it."""
    n = len(c)
    if n < 52 or c[:4] != b'PK\x03\x04':
        return False
    hn, hm = struct.unpack('<HH', c[26:30])
    t = _HDR_TAG.search(c)
    if not t or t.start() < 30 + hn + hm:
        return False
    e = c.rfind(b'PK\x05\x06', n - min(n, 65557))
    if e < 0 or e + 22 > n:
        return False
    count, size, off = struct.unpack('<HII', c[e + 10:e + 20])
    if count < 1 or off + size > e:
        return False
    o = off
    for _ in range(min(count, ZIP_PHAR_ENTRIES)):
        if o + 46 > e or c[o:o + 4] != b'PK\x01\x02':
            return False
        dn, dm, dk = struct.unpack('<HHH', c[o + 28:o + 34])
        if c[o + 46:o + 46 + dn] == b'.phar/stub.php':
            return True
        o += 46 + dn + dm + dk
    return False


# SERV-226: PharRead.php, step for step. A .phar read for the rules without
# running or unserializing any of it.
PHAR_MAX_ENTRIES = 2000        # PharRead::MAX_ENTRIES
PHAR_MAX_BYTES = 20971520      # PharRead::MAX_BYTES
PHAR_MAX_SECONDS = 10          # PharRead::MAX_SECONDS
PHAR_BROKEN_HEAD = 65536       # PharRead::BROKEN_HEAD
_PHAR_TOKEN = b'__HALT_COMPILER();'
_PHAR_CODE = re.compile(r'\.(?:php\d{0,2}|pht|phtml|phps|phar|inc)\Z', re.I)
_PHAR_DATA = re.compile(r'\.(?:json|md|txt|lock|xml|dist|yml|yaml|neon|png|gif|svg|css|js|map|html?|crt|pem)\Z', re.I)
_PHAR_NAME = re.compile(r'\.phar\Z', re.I)
ARCHIVE_QUIET = {'std' 'in_exec'}   # Scanner::ARCHIVE_QUIET (split: a rule marker must not stand whole in a shipped file)
_PHAR_INSIDE = {}   # path -> True: the finding came from inside the archive, so it only reports


class _PharBroken(Exception):
    pass


def _phar_is_code(name, head):
    if _PHAR_CODE.search(name):
        return True
    h = head[:96].lstrip(b'\xef\xbb\xbf \t\r\n')
    if h[:2] == b'#!':
        i = h.find(b'\n')
        h = h[i:].lstrip(b'\r\n') if i >= 0 else b''
    return h[:2] == b'<?'


def phar_unpack(data, kind, cap):
    """PharRead::unpack(): bytes, None past cap ("too large"), False if it will not unpack.

    Shakaal #25: bz2.decompress() of a 435-byte entry took this daemon to
    422 MB. Never the stated size; both decompressors stop at cap."""
    try:
        if kind == 'bz2':
            try:
                import bz2
            except ImportError:
                return False
            d = bz2.BZ2Decompressor()
            out = d.decompress(data, cap + 1)
            if len(out) > cap or (not d.eof and not d.needs_input):
                return None
            return out if out else False
        d = zlib.decompressobj(31 if kind == 'gzip' else -15)
        out = d.decompress(data, cap + 1)
        if len(out) > cap or d.unconsumed_tail:
            return None
        return out
    except Exception:
        return False


def _phar_entry(r, name, data, kind):
    """PharRead::unpackEntry(): (bytes or None, stop)."""
    d = phar_unpack(data, kind, PHAR_MAX_BYTES - r['bytes'])
    if isinstance(d, bytes):
        return d, False
    r['complete'] = False
    r['count'] += 1
    if d is None:
        r['why'] = ('not fully read: %s is too large (it unpacks to more than the %d-byte limit '
                    'for code in one archive)' % (name, PHAR_MAX_BYTES))
        return None, True
    r['why'] = 'not fully read: %s would not unpack' % name
    return None, False


def _phar_go_on(r, deadline):
    """PharRead::mayGoOn()."""
    if r['count'] >= PHAR_MAX_ENTRIES:
        r['complete'] = False
        r['why'] = 'not fully read: more than %d entries' % PHAR_MAX_ENTRIES
        return False
    if time.time() > deadline:
        r['complete'] = False
        r['why'] = 'not fully read: over the %d-second limit' % PHAR_MAX_SECONDS
        return False
    return True


def _phar_take(r, name, data, deadline):
    r['count'] += 1
    if r['count'] > PHAR_MAX_ENTRIES:
        r['complete'] = False
        r['why'] = 'not fully read: more than %d entries' % PHAR_MAX_ENTRIES
        return False
    if time.time() > deadline:
        r['complete'] = False
        r['why'] = 'not fully read: over the %d-second limit' % PHAR_MAX_SECONDS
        return False
    r['bytes'] += len(data)
    if r['bytes'] > PHAR_MAX_BYTES:
        r['complete'] = False
        r['why'] = 'not fully read: more than %d bytes of code inside' % PHAR_MAX_BYTES
        return False
    if name == '.phar/stub.php':
        r['stub'] = data
        return True
    if name.startswith('.phar/'):
        return True
    r['entries'].append((name, data))
    return True


def _phar_skip(r):
    r['count'] += 1
    if r['count'] > PHAR_MAX_ENTRIES:
        r['complete'] = False
        r['why'] = 'not fully read: more than %d entries' % PHAR_MAX_ENTRIES
        return False
    return True


def _phar_new(fmt, stub=b''):
    return {'kind': 'archive', 'format': fmt, 'stub': stub, 'entries': [], 'complete': True,
            'why': '', 'count': 0, 'bytes': 0}


def _phar_phar(c, t, deadline):
    n = len(c)
    after = t + len(_PHAR_TOKEN)
    at = None
    for sfx in (b' ?>\r\n', b' ?>\n', b' ?>', b'?>\r\n', b'?>\n', b'?>', b'\r\n', b'\n', b''):
        if sfx and c[after:after + len(sfx)] != sfx:
            continue
        m = after + len(sfx)
        if m + 4 > n:
            continue
        ln = struct.unpack('<I', c[m:m + 4])[0]
        if ln >= 18 and m + 4 + ln <= n:
            at = m
            break
    if at is None:
        raise _PharBroken('there is no manifest after __HALT_COMPILER();')
    r = _phar_new('phar', c[:after + (3 if c[after:after + 3] == b' ?>' else 0)])
    ln = struct.unpack('<I', c[at:at + 4])[0]
    p = at + 4
    end = p + ln
    nfiles = struct.unpack('<I', c[p:p + 4])[0]
    p += 4 + 2 + 4
    alias = struct.unpack('<I', c[p:p + 4])[0]
    p += 4 + alias
    if p + 4 > end:
        raise _PharBroken('its manifest is shorter than it says')
    meta = struct.unpack('<I', c[p:p + 4])[0]
    p += 4 + meta
    if p > end:
        raise _PharBroken('its manifest is shorter than it says')
    lst = []
    for i in range(nfiles):
        if i >= PHAR_MAX_ENTRIES:
            r['complete'] = False
            r['why'] = 'not fully read: more than %d entries' % PHAR_MAX_ENTRIES
            break
        if p + 4 > end:
            raise _PharBroken('its manifest lists more files than it holds')
        nl = struct.unpack('<I', c[p:p + 4])[0]
        if nl < 1 or nl > 4096 or p + 4 + nl + 24 > end:
            raise _PharBroken('an entry in its manifest is malformed')
        name = c[p + 4:p + 4 + nl].decode('latin-1').replace('\\', '/').lstrip('/')
        usize, _ts, csize, _crc, flags, fmeta = struct.unpack('<IIIIII', c[p + 4 + nl:p + 4 + nl + 24])
        p += 4 + nl + 24 + fmeta
        if p > end:
            raise _PharBroken('an entry in its manifest is malformed')
        lst.append((name, usize, csize, flags))
    o = end
    for name, usize, csize, flags in lst:
        if not _phar_go_on(r, deadline):
            break
        if o + csize > n:
            raise _PharBroken('its file data is shorter than its manifest says')
        data = c[o:o + csize]
        o += csize
        packed = flags & 0x3000
        code = _phar_is_code(name, b'' if packed else data)
        if not code and packed and not _PHAR_DATA.search(name):
            code = True
        if not code:
            if not _phar_skip(r):
                break
            continue
        if packed:
            data, stop = _phar_entry(r, name, data, 'raw' if flags & 0x1000 else 'bz2')
            if data is None:
                if stop:
                    break
                continue
        if not _phar_is_code(name, data):
            r['count'] += 1
            continue
        if not _phar_take(r, name, data, deadline):
            break
    return r


def _phar_zip(c, deadline):
    n = len(c)
    w = min(n, 65557)
    e = c.rfind(b'PK\x05\x06', n - w)
    if e < 0 or e + 22 > n:
        raise _PharBroken('it has no zip directory')
    count, size, off = struct.unpack('<HII', c[e + 10:e + 20])
    if off + size > e:
        raise _PharBroken('its zip directory points past its end')
    r = _phar_new('zip')
    o = off
    for _ in range(count):
        if not _phar_go_on(r, deadline):
            break
        if o + 46 > e or c[o:o + 4] != b'PK\x01\x02':
            raise _PharBroken('its zip directory is malformed')
        method = struct.unpack('<H', c[o + 10:o + 12])[0]
        csize, usize, nl, xl, kl = struct.unpack('<IIHHH', c[o + 20:o + 34])
        local = struct.unpack('<I', c[o + 42:o + 46])[0]
        name = c[o + 46:o + 46 + nl].decode('latin-1')
        o += 46 + nl + xl + kl
        if name.endswith('/'):
            continue
        if local + 30 > n or c[local:local + 4] != b'PK\x03\x04':
            raise _PharBroken('an entry of its zip directory has no local header')
        lnl, lxl = struct.unpack('<HH', c[local + 26:local + 30])
        at = local + 30 + lnl + lxl
        if at + csize > n:
            raise _PharBroken('an entry is shorter than its zip directory says')
        name_ok = bool(_PHAR_CODE.search(name)) or name == '.phar/stub.php'
        raw = c[at:at + csize]
        if not name_ok and method == 0 and not _phar_is_code(name, raw):
            r['count'] += 1
            continue
        if not name_ok and method != 0 and _PHAR_DATA.search(name):
            r['count'] += 1
            continue
        if method == 0:
            data = raw
        else:
            kind = 'raw' if method == 8 else ('bz2' if method == 12 else '')
            if not kind:
                r['complete'] = False
                r['why'] = 'not fully read: %s uses a compression this reader does not open' % name
                r['count'] += 1
                continue
            data, stop = _phar_entry(r, name, raw, kind)
            if data is None:
                if stop:
                    break
                continue
        if not name_ok and not _phar_is_code(name, data):
            r['count'] += 1
            continue
        if not _phar_take(r, name, data, deadline):
            break
    return r


def _phar_tar(c, deadline):
    n = len(c)
    r = _phar_new('tar')
    o = 0
    while o + 512 <= n:
        if not _phar_go_on(r, deadline):
            break
        h = c[o:o + 512]
        if not h.strip(b'\0'):
            break
        if h[257:262] != b'ustar':
            raise _PharBroken('a tar header is malformed')
        name = h[:100].rstrip(b'\0').decode('latin-1')
        pre = h[345:500].rstrip(b'\0').decode('latin-1')
        if pre:
            name = pre + '/' + name
        try:
            sz = int(h[124:136].strip(b'\0 ') or b'0', 8)
        except ValueError:
            raise _PharBroken('a tar header is malformed')
        typ = h[156:157]
        o += 512
        if o + sz > n:
            raise _PharBroken('an entry is shorter than its tar header says')
        if typ in (b'0', b'\0'):
            data = c[o:o + sz]
            if _phar_is_code(name, data) or name == '.phar/stub.php':
                if not _phar_take(r, name, data, deadline):
                    break
            elif not _phar_skip(r):
                break
        o += -(-sz // 512) * 512
    return r


def _phar_broken(c, why):
    t = c.find(_PHAR_TOKEN)
    head = PHAR_BROKEN_HEAD if t < 0 else min(max(PHAR_BROKEN_HEAD, t + len(_PHAR_TOKEN)), PHAR_MAX_BYTES)
    return {'kind': 'broken', 'format': '', 'stub': c[:head], 'entries': [], 'complete': False,
            'why': 'could not be read as an archive: ' + why, 'count': 0}


def phar_read(c, deadline=None):
    """PharRead::read(): kind text, archive or broken; the stub; the code files inside."""
    deadline = time.time() + PHAR_MAX_SECONDS if deadline is None else deadline
    raw = c
    whole = 'gzip' if c[:2] == b'\x1f\x8b' else (
        'bz2' if c[:3] == b'BZh' and len(c) > 3 and c[3:4] in b'123456789' else '')
    if whole:
        # Phar::GZ and Phar::BZ2: PHP runs code out of either (Shakaal #27).
        d = phar_unpack(c, whole, PHAR_MAX_BYTES)
        if not isinstance(d, bytes):
            return _phar_broken(raw, 'too large: it unpacks to more than %d bytes' % PHAR_MAX_BYTES if d is None
                                else 'it is %s data that would not unpack' % whole)
        c = d
    try:
        if c[:4] in (b'PK\x03\x04', b'PK\x05\x06'):
            r = _phar_zip(c, deadline)
        elif len(c) >= 512 and c[257:262] == b'ustar':
            r = _phar_tar(c, deadline)
        elif _PHAR_TOKEN in c:
            r = _phar_phar(c, c.find(_PHAR_TOKEN), deadline)
        elif c is not raw:
            return _phar_broken(raw, 'it is %s data with no archive inside' % whole)
        else:
            return {'kind': 'text', 'format': '', 'stub': c, 'entries': [], 'complete': True, 'why': '', 'count': 0}
    except _PharBroken as e:
        return _phar_broken(raw, str(e))
    except (struct.error, UnicodeDecodeError) as e:
        return _phar_broken(raw, 'it is malformed (%s)' % e)
    r.pop('bytes', None)
    return r


def phar_inside(path, entries):
    """Scanner::pharEntryVerdict() over each code file in the archive: the first match, or None."""
    for name, data in entries:
        p = path + '/' + name
        lx = learned_exact(data)
        if lx:
            return lx
        h = heuristic(p, data)
        # The rules that act on a loose file, and the two-sign rules, which
        # act there through apply-policy: inside an archive both only report.
        if h and (acts(h[0]) or h[0] in TWO_SIGN_RULES):
            return ('SG.WP.' + h[0], h[1])
        lm = learned_match(data)
        if lm and not lm[0].startswith(LEARNED_ADDRESS):
            return lm
        # The flat patterns that act (Shakaal #26). This daemon has no
        # the one rule Scanner::ARCHIVE_QUIET leaves out.
        code = code_only(data)
        for n, pat in PATTERNS:
            if n not in WEAK and n not in ARCHIVE_QUIET and pat.search(code):
                return ('SG.RT.' + n, SEV.get(n, 'medium'))
    return None


def tag_within(c):
    """Heuristics::tagWithin()."""
    m = _HDR_TAG.search(c[:PREFIX_MAX + 5])
    return bool(m) and m.start() <= PREFIX_MAX


def header_hit(path, raw):
    """Heuristics::headerHit(): SERV-200 requirements 7 and 8."""
    p = path.replace('\\', '/')
    if not _RUN_NAME.search(p) or _OWN_COPY.search(p) or not raw:
        return None
    if media_magic(raw[:16]) is not None:
        return ('php_behind_media_header', 'critical') if _HDR_TAG.search(raw) else ('media_header_php_name', 'medium')
    arc = archive_magic(raw[:16])
    if arc == 'zip' and zip_phar(raw):   # #98: PHP's own zip phar layout
        return None
    if arc is not None and tag_within(raw):   # SERV-219
        return ('php_behind_media_header', 'critical')
    kind = tag_prefix(raw)
    if kind is None:
        return None
    if obfuscated(raw):
        return ('php_behind_prefix', 'critical')
    return ('php_prefix_review', 'medium') if kind == 'binary' else None


# SERV-201, Heuristics::staticFolderHit() and its helpers, step for step.
_STATIC_FILE = re.compile(r'\.(?:m?js|css|map|scss|less|png|jpe?g|gif|svg|webp|ico|bmp|woff2?|ttf|eot|otf|md|markdown|json|txt)\Z'
                          r'|\A(?:license|licence|readme|changelog|authors|contributing)(?:\.\w+)?\Z', re.I)
_STATIC_PARENT = {'dist', 'build', 'min', 'js', 'css'}
STATIC_LIST_MAX = 200
STATIC_MIN = 3
STATIC_TTL = 300
_static_dirs = {}
_ENCODER_MARK = re.compile(rb'ionCube Loader|sg_load\s*\(|SourceGuardian|Zend Encoder|@Zend;', re.I)
_BUILT_RUN = re.compile(rb'(?<![\w$>:])(?:eval|assert|create_function)\s*\(\s*(?![\'"\s)])', re.I)
_PIECE_FEED = re.compile(rb'(?<![\w$>:])(?:chr|ord|strrev|base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(', re.I)
_LONG_LITERAL = re.compile(rb"'[^'\\]{20000}|\"[^\"\\$]{20000}")
_JUNK_FN = re.compile(rb'\bfunction\s+([A-Za-z]{10,30})\s*\(')
ASSET_MAX = 8192   # Heuristics::ASSET_MAX
_ASSET_LEXEME = re.compile(rb"""'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|/\*.*?\*/|//[^\n]*""", re.S)
_ASSET_FILE = re.compile(rb'\A(?:\xEF\xBB\xBF)?<\?php\s+(?:if\s*\(\s*!\s*defined\s*\(\s*S\s*\)\s*\)\s*(?:\{\s*(?:exit|die)\s*(?:\(\s*\))?\s*;\s*\}|(?:exit|die)\s*(?:\(\s*\))?\s*;)\s*|defined\s*\(\s*S\s*\)\s*(?:\|\||or)\s*(?:exit|die)\s*(?:\(\s*\))?\s*;\s*)?return\s*((?:array\s*\(|\[)[^;]*)\s*;\s*(?:\?>\s*)?\Z', re.I)
_ASSET_TOKEN = re.compile(rb'\s+|S|array(?=\s*\()|=>|[()\[\],]|-?\d+(?:\.\d+)?|(?i:true|false|null)(?![A-Za-z0-9_])|[A-Z_][A-Z0-9_]*(?![A-Za-z0-9_]|\s*[(:\\])')


def build_asset_file(p, code):
    """Heuristics::buildAssetFile(): a genuine WordPress *.asset.php, nothing but `return` of a literal array."""
    if not p.lower().endswith('.asset.php') or not code or len(code) > ASSET_MAX:
        return False
    bad = []

    def lex(m):
        x = m.group(0)
        if x[:1] == b'"':
            if b'$' in x:
                bad.append(1)
            return b'S'
        if x[:1] == b"'":
            return b'S'
        if x[1:2] == b'/' and b'?>' in x:
            bad.append(1)
        return b' '
    t = _ASSET_LEXEME.sub(lex, code)
    m = None if bad else _ASSET_FILE.match(t)
    return bool(m) and _ASSET_TOKEN.sub(b'', m.group(1)) == b''


def static_only(d, except_=''):
    """Heuristics::staticOnly(): only static files besides except_, at least STATIC_MIN; None if unknown."""
    key = (d, except_)
    now = time.time()
    hit = _static_dirs.get(key)
    if hit is not None and now - hit[1] < STATIC_TTL:
        return hit[0]
    if len(_static_dirs) > 4096:
        _static_dirs.clear()
    res = None
    try:
        n = static = 0
        ok = True
        with os.scandir(d) as it:
            for e in it:
                n += 1
                if n > STATIC_LIST_MAX:
                    raise StopIteration
                if e.name == except_ or e.is_dir(follow_symlinks=False):
                    continue
                if _STATIC_FILE.search(e.name):
                    static += 1
                else:
                    ok = False
        res = ok and static >= STATIC_MIN
    except (OSError, StopIteration):
        res = None
    _static_dirs[key] = (res, now)
    return res


def static_place(p):
    """Heuristics::staticPlace()."""
    p = p.replace('\\', '/')
    d, b = p.rsplit('/', 1) if '/' in p else ('.', p)
    parts = d.split('/')
    if any(x.lower() in _STATIC_PARENT for x in parts[-3:]) and static_only(d, b) is True:
        return True
    for _ in range(2):
        d = d.rsplit('/', 1)[0] if '/' in d else ''
        if d in ('', '/', '.'):
            return False
        if d.rsplit('/', 1)[-1].lower() in _STATIC_PARENT and static_only(d) is True:
            return True
    return False


def junk_names(code):
    """Heuristics::junkNames()."""
    n = 0
    for m in islice(_JUNK_FN.finditer(code), 200):
        l = m.group(1).decode('ascii').lower()
        v = sum(1 for ch in l if ch in 'aeiou')
        if v / len(l) < 0.3 or re.search(r'[^aeiou]{5}', l):
            n += 1
    return n >= 5


def static_folder_hit(path, code):
    """Heuristics::staticFolderHit(): SERV-201."""
    p = path.replace('\\', '/')
    if not _RUN_NAME.search(p) or _OWN_COPY.search(p) or not code:
        return None
    if build_asset_file(p, code):
        return None
    if _ASSET_DIR.match(p):   # WordPress's own folders: core_asset_php() judges those
        return None
    if inert_guard(code) or _ENCODER_MARK.search(code):
        return None
    if not static_place(p):
        return None
    if ((_VAR_CALL.search(code) and _PIECE_FEED.search(code)) or _LONG_LITERAL.search(code)
            or junk_names(code) or _BUILT_RUN.search(code)):
        return ('php_in_static_folder', 'critical')
    return ('php_in_static_folder_review', 'medium')


# SERV-200: Heuristics::LIBRARY_NAMES, with the same evidence (PHPMailer releases
# 5.2-6.9 ship only phpmailer.lang-<code>.php in language/).
LIBRARY_NAMES = (
    (re.compile(r'/phpmailer(?:/phpmailer)?/language/[^/]+\Z', re.I), re.compile(r'\Aphpmailer\.lang-[a-z]{2,3}(?:[_-][a-z0-9]{2,8})?\.php\Z', re.I)),
)


def library_misfit(p):
    """Heuristics::libraryMisfit(): in a fixed-name library folder under a name the library never uses."""
    p = p.replace('\\', '/')
    b = p.rsplit('/', 1)[-1]
    return any(d.search(p) and not n.match(b) for d, n in LIBRARY_NAMES)


def false_front(p, raw):
    """Heuristics::falseFront()."""
    d, b = p.rsplit('/', 1) if '/' in p else ('.', p)
    if b.lower() != 'index.php' or 'wp-blog-header' not in raw.lower() or not os.path.isdir(d):
        return False
    for up in ('', '/..'):
        if os.path.isfile(d + up + '/wp-blog-header.php') or os.path.isfile(d + up + '/wp-load.php'):
            return False
    try:
        for n, e in enumerate(os.listdir(d)):
            if n >= 2000 or os.path.isfile(d + '/' + e + '/wp-blog-header.php'):
                return False
    except OSError:
        return False
    return True


def _runs_block(txt, code):
    """Heuristics::runsBlock(): is the block what is run? (text, code) of what is run, or None."""
    held = set()

    def has(at, end):
        s, c = txt[at:end], code[at:end]
        if _PACK_DATA.search(s):
            return True
        n = end - at
        if n >= 300:
            full = len(_PACK_WS.sub('', s))
            if 20 * (n - full) < n and full - len(_PACK_WS.sub('', c)) >= 300:
                return True
        return bool(held) and any(v in held for v in _PF_V.findall(c))

    def stop(o):
        z = code.find(';', o)
        return z if z >= 0 else len(code)
    sets = [(m.group(1), m.start(2), m.end(2)) for m in islice(_PACK_SET.finditer(code), 200)]
    sets += [(m.group(2), m.start(1), m.end(1)) for m in islice(_PACK_EACH.finditer(code), 32)]
    for _ in range(4):
        was = len(held)
        for name, at, end in sets:
            if name not in held and has(at, end):
                held.add(name)
        if len(held) == was:
            break
    for e in islice(_SIGN_RUN.finditer(code), 32):
        z = stop(e.end())
        if has(e.end(), z):
            return txt[e.end():z], code[e.end():z]
    return None


def second_sign(path, txt, data):
    """Heuristics::secondSign(): more than a login of its own explains."""
    return runs_supplied(txt) or eval_by_name(data, data.lower(), path) == 'act' or fake_core_name(path)


def _upl_named(dst, first, txt):
    if _UPL_NAME.search(dst):
        return True
    for x in list(dict.fromkeys(_PF_V.findall(dst)))[:16]:
        if x in first and _UPL_NAME.search(txt[first[x]:first[x] + 400].split(';', 1)[0]):
            return True
    return False


def _first_set(txt):
    """Where the value of each variable's first assignment begins."""
    out = {}
    for m in _UPL_FIRST.finditer(txt):
        out.setdefault(m.group(1), m.end())
    return out


def stops_visitor(code):
    """Ends for some visitors after comparing what they sent, or looks a cookie
    up in a database. Heuristics::stopsVisitor()."""
    if near(_UPL_COOKIE, 300, _UPL_LOOKUP, code, ''):
        return True
    for n, m in enumerate(_UPL_END.finditer(code)):
        if n >= 2000:
            return True
        b = code[max(0, m.start() - 260):m.start()]
        if _UPL_COMPARED.search(b[max(b.rfind(';'), b.rfind('{'), b.rfind('}')) + 1:]):
            return True
    return False


def _own_constants(code):
    return {n.lower() for n in _UPL_DEFINE.findall(code)}


def _upl_checked(txt, code, raw, f, ok):
    """Does code that runs ask who the visitor is? Heuristics::uplChecked()."""
    def live(o):
        return not ok or f.live(o)
    for m in islice(_UPL_AUTH.finditer(code), 64):
        o = m.start()
        if not _PF_DECL.search(code[max(0, o - 16):o]) and live(o):
            return True
    if any(live(a.start()) for a, _x in pairs(_UPL_STRCMP, 200, _UPL_SENT, code, ';', 64)):
        return True
    own = None
    for d, _x in pairs(_UPL_CONST, 200, _UPL_STOPS, code, '{}', 64, False):
        own = _own_constants(code) if own is None else own
        if not _UPL_OWNC.search(d.group(1)) and live(d.start()) and d.group(1).lower() not in own:
            return True
    names = list(dict.fromkeys(a.group(1) for a, _b in pairs(_UPL_SET, 300, _UPL_ASKED, code)))[:64]
    mine = re.compile(r'\$(?:' + '|'.join(names) + r')\b' if names else r'(?!)', re.A)
    for c in islice(_UPL_CMP.finditer(code), 256):
        o, r = c.start(), c.end()
        if not live(o):
            continue
        lo = max(0, o - 200)
        cuts = list(_UPL_CUT.finditer(code, lo, o))
        left = txt[cuts[-1].end() if cuts else lo:o]
        cut = _UPL_CUT.search(code, r, min(len(code), r + 200))
        right = txt[r:cut.start() if cut else r + 200]
        lr = bool(_UPL_REQ.search(left) or mine.search(left))
        rr = bool(_UPL_REQ.search(right) or mine.search(right))
        if lr == rr:
            continue
        other = right if lr else left
        q = _UPL_STR.search(other)
        if q:
            x = re.escape(q.group(2))
            if q.group(2) != '' and not re.search(
                    r'(?:value|name|action|href|method|id|placeholder)\s*=\s*\\?["\'][^"\'<>]{0,200}' + x
                    + r'|[>=]\s*' + x + r'\s*\\?[<&"\']', raw, re.A | re.I):
                return True
            continue
        if not _UPL_PLAIN.search(other):
            return True
    return False


# -- standalone_file_manager (SERV-82): Heuristics::fileManager() ------------
_FM_OPS = (('upload', 'move_uploaded_file'), ('write', 'file_put_contents|fwrite|fputs'), ('remove', 'unlink|rmdir'),
           ('rename', 'rename'), ('chmod', 'chmod'), ('list', 'scandir|opendir|glob|dir|DirectoryIterator|FilesystemIterator'))
_FM_REQ = _rx(r'\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php___input|\$_SERVER\s*\[\s*[\'"](?:QUERY_STRING|PATH_INFO|REQUEST_URI|HTTP_\w+)', False)
_FM_LOGIN = _rx(
    r'(?<![\w$])(?:password_verify|hash_equals|\w*logged_?in|\w*(?:check|require)_?(?:login|auth|access|admin|password)\w*|\w*authenticat\w*)\s*\('
    r'|\$_SESSION\b|(?<![\w$])\w{0,30}(?:auth|login|session|user)\w{0,30}\s*::\s*\w+\s*\(|\$_SERVER\s*\[\s*[\'"](?:PHP_AUTH_\w+|REMOTE_USER|REMOTE_ADDR)'
    r'|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*[\'"]\w*(?:pass|pwd|login|auth|token|secret)\w*[\'"]'
    r'|(?<![\w$])(?<!->|::)(?:md5|sha1|hash)\s*\([^;]{0,80}\$_(?:GET|POST|REQUEST|COOKIE)\b')
_FM_FRAMEWORK = _rx(r'(?<![\w$])(?<!->|::)(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can\w*|is_super_admin|auth_redirect)\s*\(')
_FM_CLASS = _rx(r'(?<![\w$])(?<!->|::)class\s+\w+[^;{}()]{0,200}\{')
_FM_WP_DIR = _rx(r'/wp-(?:admin|includes|content/(?:uploads|languages|upgrade|cache|mu-plugins))/')
_FM_ESC = re.compile(r'\\(?:x([0-9a-f]{2})|([0-7]{2,3}))', re.I)
_FM_CHR = re.compile(r'[\w./ -]', re.A)
_FM_SET = re.compile(r'\$(\w+)\s*(?:\[[^\[\]]{0,80}\]\s*)*[.?]{0,2}=(?![=>~])([^;]{0,400})', re.A)
_FM_EACH = _rx(r'\bforeach\s*\(')
_FM_AS = _rx(r'\bas\s+&?\$(\w+)(?:\s*=>\s*&?\$(\w+))?')
_FM_SRC = 40000                   # values followed in one file
_FM_ANYCALL = _rx(r'(?<![\w$])(?<!function )(\w+)\s*\(')
_FM_DEF = _rx(r'\bfunction\s*&?\s*(\w+)\s*\(((?:[^(){}]|\([^(){}]{0,80}\)){0,400})\)')
_FM_PROP = re.compile(r'->(\w+)\s*(?:\[[^\[\]]{0,80}\]\s*)*[.?]{0,2}=(?![=>~])([^;]{0,400})', re.A)
_FM_CHDIR = _rx(r'(?<![\w$])(?<!->|::)chdir\s*\(([^;]{1,300})')
_FM_RET = _rx(r'\breturn\b([^;]{1,400})')
_FM_USE = re.compile(r'->\w+\b(?!\s*\()|\b\w+\s*\(', re.A)
_FM_TMP = _rx(r'tmp_name')
_FM_PUT = _rx(r'(?<![\w$])(?<!->|::)(?:copy|rename|file_put_contents)\s*\(')
_FM_HIDDEN = re.compile(r'/(?:(?=[a-f]*\d)[0-9a-f]{8,40}|\d{3,12})/[^/]+\Z', re.A)
_FM_KNOWN = _rx(r'tiny ?file ?manager|tinyfilemanager|elfinder|prasathmani|alexantr|encode[- ]explorer|filegator|responsive ?file ?manager|monsta')
_FM_GOTO = re.compile(r'\bgoto\s+([A-Za-z_]\w*)\s*;', re.A)


def _fm_char(m):
    c = chr((int(m.group(1), 16) if m.group(1) else int(m.group(2), 8)) & 255)
    return c if _FM_CHR.match(c) else ' '


def file_manager(path, data, ld):
    """'act', 'report' or None: one file that is a whole file manager."""
    if b'$_' not in ld or b'<?' not in ld:
        return None
    raw = None
    if ld.count(b'\\') > 64:
        raw = data.decode('latin-1')
        if len(_FM_ESC.findall(raw)) > 64:
            raw = _FM_ESC.sub(_fm_char, raw)
            ld = raw.encode('latin-1').lower()

    def has(*words):
        return any(w in ld for w in words)
    if (not has(b'move_uploaded_file', b'tmp_name') or not has(b'unlink', b'rmdir') or not has(b'rename', b'chmod', b'file_put_contents', b'fwrite', b'fputs')
            or not has(b'scandir', b'opendir', b'glob', b'directoryiterator', b'filesystemiterator', b'dir(')):
        return None
    if raw is None:
        raw = data.decode('latin-1')
    if len(raw) > _UPL_MAX:
        raise FlowOver('a file manager larger than %d bytes' % _UPL_MAX)
    raw = raw.replace('php://input', 'php___input')                  # a bare word, so masks() keeps it
    mk = PhpFlow.masks(raw)
    code = mk[1] if mk is not None else raw
    src = [m.groups() for m in islice(_FM_SET.finditer(code), 3000)]
    for a, b in pairs(_FM_EACH, 300, _FM_AS, code, ';{}', 300):
        e = code[a.end():b.start()]
        src.append((b.group(1), e))
        if b.group(2):
            src.append((b.group(2), e))
    flow = PhpFlow(code, code, lambda *a: False)
    src.extend(('->' + a, e) for a, e in _FM_PROP.findall(code)[:1000])
    src.extend(('getcwd(', e) for e in _FM_CHDIR.findall(code)[:16])
    defs = list(islice(_FM_DEF.finditer(code), 150))
    calls = {d.group(1).lower(): [] for d in defs}           # every call of one of them, in one pass
    for c in _FM_ANYCALL.finditer(code) if calls else ():
        got = calls.get(c.group(1).lower())
        if got is not None and len(got) < 30:
            got.append(c.end())
    for n, d in enumerate(defs):
        name = d.group(1)
        end = defs[n + 1].start() if n + 1 < len(defs) else len(code)
        src.extend((name.lower() + '(', e) for e in _FM_RET.findall(code[d.end():min(end, d.end() + 20000)])[:16])
        par = _PF_V.findall(d.group(2))
        if not par:
            continue
        for c in calls[name.lower()]:
            for i, (a, z) in enumerate(flow.args(c) if len(src) < _FM_SRC else ()):
                if i < len(par):
                    src.append((par[i], code[a:z]))
    def reads(e):                 # variables, ->properties, and what functions return
        out = set(_PF_V.findall(e))
        out.update(x if x[0] == '-' else x.rstrip('( \t\r\n').lower() + '(' for x in _FM_USE.findall(e))
        return out
    mine, to, todo = set(), {}, []
    for v, e in src:
        if v in mine:
            continue
        if _FM_REQ.search(e):
            mine.add(v)
            todo.append(v)
            continue
        for x in reads(e):
            to.setdefault(x, set()).add(v)
    while todo:
        new = to.get(todo.pop(), set()) - mine
        mine |= new
        todo.extend(new)

    def asked(e):
        return bool(_FM_REQ.search(e)) or not mine.isdisjoint(reads(e))
    can, driven = 0, set()
    for op, fn in _FM_OPS:
        names = list(dict.fromkeys(re.findall(r'\$(\w+)\s*=\s*[\'"](?:' + fn + r')[\'"]', code, re.A | re.I)))[:16]
        rx = r'(?<![\w$])(?<!->|::)(?:' + fn + r')\s*\(' + (r'|\$(?:' + '|'.join(names) + r')\s*\(' if names else '')
        hit = [m.end() for m in islice(re.finditer(rx, code, re.A | re.I), 64)]
        if op == 'upload' and not hit:
            tmp = list(dict.fromkeys(a.group(1) for a, _b in pairs(_UPL_ANYSET, 300, _FM_TMP, code)))[:16]
            want = _rx(r'tmp_name' + (r'|\$(?:' + '|'.join(tmp) + r')\b' if tmp else ''))
            hit = [b.end() for _a, b in pairs(_FM_PUT, 300, want, code, ';', 1)]
        can += bool(hit)
        for at in hit[:64]:
            arg = code[at:at + 400].split(';', 1)[0]
            if asked(arg) or (op == 'list' and 'getcwd(' in mine and re.match(r'\s*[\'"]', arg)):
                driven.add(op)
                break
    if can < 4 or len(driven) < 4 or not {'upload', 'remove', 'list'} <= driven:
        return None
    own, defined = _FM_FRAMEWORK.search(code) is not None, None
    for d, _x in pairs(_UPL_CONST, 200, _UPL_STOPS, code, '{}', 64, False):
        defined = _own_constants(code) if defined is None else defined
        own = own or (not _UPL_OWNC.search(d.group(1)) and d.group(1).lower() not in defined)
    if own:
        return None if _FM_CLASS.search(code) else 'report'
    if len(set(_FM_GOTO.findall(code))) >= 10 or _FM_WP_DIR.search(path.replace('\\', '/')):
        return 'act'
    loads = _UPL_LOADS.search(code) is not None
    if can < 5 or _FM_CLASS.search(code):
        return 'report'
    if not _FM_LOGIN.search(code) and not stops_visitor(code):
        return 'report' if loads else 'act'
    if not loads and second_sign(path, mk[0] if mk is not None else raw, data):
        return 'act'
    return 'act' if _FM_HIDDEN.search(path.replace('\\', '/')) and not _FM_KNOWN.search(raw) and not loads else 'report'


# -- eval_by_variable_name, php_in_core_assets (SERV-82) ---------------------
_EVN_EVAL = _rx(r'(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(\s*(?:[\'"]\s*\?>\s*[\'"]\s*\.\s*)?@?\s*\$(\w+)\s*(\(|[,)])')
_EVN_BUILT = _rx(
    r'\$\w+\s*[\[{]\s*\d+\s*[\]}]|(?<![\w$])(?<!->|::)(?:substr|strrev|str_replace|str_rot13|strtr|implode|join|chr|hex2bin|base64_decode)\s*\('
    r'|\\x[0-9a-f]{2}|\\[0-7]{2,3}|[\'"]\w{1,8}[\'"]\s*\.\s*[\'"]'
    r'|[\'"](?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|convert_uudecode|hex2bin)[\'"]')
_EVN_SOLD = _rx(
    r'ioncube|source_?guardian|\bsg_load\b|zend_?(?:loader|guard|optimizer)|@Zend;|phpshield|nusphere|swoole_?loader|bcompiler'
    r'|extension_loaded\s*\(|(?<![\w$])(?<!->|::)defined\s*\(\s*[\'"](?!PHP_|E_|DIRECTORY_)\w+')
_EVN_WRAP = re.compile(rb'[\'"](?:[A-Za-z0-9+/=]{60,200}[\s\'".]{1,12}){10}')
_EVN_SAVED = _rx(r'(?<![\w$])(?<!->|::)file_put_contents\s*\(\s*\$(\w+)\s*,\s*@?\s*\$(\w+)\s*(\(|[,)])')
_BILLING = re.compile(r'/(?:modules/(?:addons|servers|gateways|registrars|fraud|notifications|reports|mail|security|social|support|widgets)'
                      r'|includes/(?:hooks|classes|api))/', re.I)
_EVN_BLOB = re.compile(rb'[\'"][^\s\'"]{1000}')


def eval_by_name(data, ld, path=''):
    """Heuristics::evalByName(): eval($f($g($blob))) with made-up function names."""
    saved = b'file_put_contents' in ld and (b'include' in ld or b'require' in ld)
    if (not (saved or any(x in ld for x in (b'eval', b'assert', b'create_function'))) or len(data) > _UPL_MAX
            or not (_EVN_BLOB.search(data) or _EVN_WRAP.search(data))):
        return None
    raw = data.decode('latin-1')
    mk = PhpFlow.masks(raw)
    txt = mk[0] if mk is not None else raw
    found = [(e.group(1), e.group(2)) for e in islice(_EVN_EVAL.finditer(txt), 32)]
    if saved:
        for e in islice(_EVN_SAVED.finditer(txt), 16):
            if re.search(r'\b(?:include|require)(?:_once)?\b[\s(@]*\$' + e.group(1) + r'\b', txt, re.A | re.I):
                found.append((e.group(2), e.group(3)))
    for name, then in found:
        if then != '(':
            v = re.search(r'\$' + name + r'\s*=\s*@?\s*\$(\w+)\s*\(', txt, re.A)
            if not v:
                continue
            name = v.group(1)
        for _ in range(4):
            v = re.search(r'\$' + name + r'\s*\.?=(?!=)([^;]{1,600})', txt, re.A)
            if not v:
                break
            if _EVN_BUILT.search(v.group(1)):
                return 'report' if _EVN_SOLD.search(raw) or _billing(path) else 'act'
            v = re.match(r'\s*\$(\w+)\s*\Z', v.group(1), re.A)
            if not v:
                break
            name = v.group(1)
    return None


def _billing(path):
    """Heuristics::billing()."""
    return _BILLING.search(path.replace('\\', '/')) is not None


_ASSET_DIR = re.compile(r'\A(.*/)(wp-(?:admin/(?:css|images|js)|includes/(?:css|fonts|images|js))/(?:[^/]+/)*[^/]+)\Z')
_ASSET_OLD = re.compile(
    r'\A(?:wp-admin/js/revisions-js|wp-includes/js/tinymce/(?:langs/wp-langs|tiny_mce_config|wp-mce-help|wp-tinymce|plugins/spellchecker/(?:rpc|config|includes/general'
    r'|classes/(?:EnchantSpell|GoogleSpell|PSpell|PSpellShell|SpellChecker|utils/JSON|utils/Logger))))\.php\Z')
_ASSET_DATA = _rx(r'\A\s*(?:<\?(?:php|=)?\s*(?:return\s*(?:array\s*\(|\[)(?:\barray\s*\(|(?!\w\s*\()[^;$`])*;\s*)?(?:\?>\s*)?)?\Z')


def core_asset_php(path, data):
    """Heuristics::coreAssetPhp(): PHP where WordPress keeps stylesheets and pictures."""
    m = _ASSET_DIR.match(path.replace('\\', '/'))
    if not m or b'<?' not in data or _ASSET_OLD.match(m.group(2)):
        return None
    core_release('', b'')                                            # loads the list
    if m.group(2) in _core_rel['f']:
        return None
    raw = data.decode('latin-1')
    mk = PhpFlow.masks(raw)
    code = mk[1] if mk is not None else raw
    if _ASSET_DATA.search(code):
        return None
    v = re.search(rb"\$wp_version\s*=\s*'([^']+)'", _read_head(m.group(1) + 'wp-includes/version.php', 65536) or b'')
    code = re.sub(' {64,}', ' ', code)                                # blanked comments: 2 MB of them cost 0.7 s
    return 'act' if (_DISGUISE_DOES.search(code.encode('latin-1')) and v
                     and v.group(1).decode('latin-1') in _core_rel['v']) else 'report'

_TWIN_DIR = re.compile(r'/([^/]+)/\1/(?:[^/]+/)*[^/]+\Z', re.I)   # SERV-86: x/x

# -- php_disguised (SERV-75): Heuristics::disguisedPhp() and disguiseHit() ----
_MEDIA_NAME = re.compile(r'\.(?:gif|png|jpe?g|ico|webp|bmp|tiff?|avif|ttf|otf|woff2?|eot|mp[34]|m4[av]|mov|avi|webm|og[gv]|wav|flv|wmv)\Z', re.I)      # Heuristics::MEDIA_NAME
_MEDIA_EXT = frozenset('gif png jpg jpeg ico webp bmp tif tiff avif ttf otf woff woff2 eot mp3 mp4 m4a m4v mov avi webm '
                       'ogg ogv wav flv wmv'.split())
_QUIET_NAME = re.compile(r'\.(?:js|css|map|php\.(?:bak|old|orig|save|txt))\Z|/wp-(?:admin|includes)/(?:[^/]+/)*[^/]+\.[a-z0-9]{1,5}\Z', re.I)
_REPEATED = re.compile(r'/([^/]+)/\1/\1/(?:[^/]+/)*[^/]+\Z', re.I)
_DISGUISE_HEAD = 512
# What a PHP file can start with: the tag, blank space, a byte-order mark.
_DISGUISE_FIRST = (b'<', b' ', b'\t', b'\r', b'\n', b'\x0b', b'\x0c', b'\xef')
_DISGUISE_MAX = 1048576
_DISGUISE_PHP = re.compile(rb'\A(?:\xEF\xBB\xBF)?\s*<\?(?:php|=|\s)', re.I)
_DISGUISE_BLANK = re.compile(rb'\A(?:\xEF\xBB\xBF)?\s*(?:<(?:\?(?:ph?)?)?)?\Z', re.I)
# The first two letters are looked at before anything else: 2 MB took 0.6 s, and takes 0.1.
_DISGUISE_DOES = re.compile(
    rb'(?=[a-z][a-z])(?<![\w$])(?<!->|::)(?:eval|assert|create_function|base64_decode|gz(?:inflate|uncompress|decode)|str_rot13|hex2bin|convert_uudecode|openssl_decrypt|unserialize|system|exec|shell_exec|passthru|popen|proc_ope[n]|pcntl_exec|file_put_contents|fwrite|fputs|fopen|copy|rename|move_uploaded_file|curl_\w+|fsockopen|stream_socket_client|file_get_contents|readfile|mail)\s*\(|(?=[a-z][a-z])(?<![\w$])(?<!->|::)(?:include|require)(?:_once)?\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|\$\w+\s*\(|\$\{', re.I)


def disguise_name(p):
    """Heuristics::disguiseName(): a name that should never hold PHP."""
    # Asked of every event on the server: the plain media names are answered
    # without a regex.
    dot = p.rfind('.')
    if dot >= 0 and p[dot + 1:].lower() in _MEDIA_EXT:
        return True
    p = p.replace('\\', '/')
    return bool(_QUIET_NAME.search(p) and not _PHP_NAME.search(p) and not kit_config_name(p)
                and not p.lower().endswith(('.html', '.htm')))


def disguise_hit(p, data):
    """Heuristics::disguiseHit()."""
    if not _DISGUISE_PHP.search(data):
        return None
    never = _MEDIA_NAME.search(p) or re.search(r'/wp-(?:admin|includes)/', p, re.I)
    if _DISGUISE_DOES.search(data) if never else eval_hidden(data):
        return ('php_disguised', 'critical')
    if '/wp-content/' not in p and _P_TWIN.search(p):
        return ('php_in_core_twin_dir', 'high')
    if not never:
        return None
    return ('php_disguised_review', 'medium')


def disguised_php(path):
    """The PHP such a file holds, up to 1 MiB, or None. One open and 512 bytes for an honest one."""
    held = account_open(path)
    fd = os.dup(held.fileno())
    held.close()
    try:
        c = os.read(fd, _DISGUISE_HEAD)
        if c[:1] not in _DISGUISE_FIRST:
            return None
        with os.fdopen(os.dup(fd), 'rb') as fh:
            if len(c) == _DISGUISE_HEAD and _DISGUISE_BLANK.search(c):
                c += fh.read(_DISGUISE_MAX - len(c))
            if not _DISGUISE_PHP.search(c):
                return None
            return c + fh.read(_DISGUISE_MAX - len(c)) if len(c) == _DISGUISE_HEAD else c
    finally:
        os.close(fd)


# Heuristics::packageTwinDir(), OfficialChecksums::inPackage(), obfuscationShape().
_P_PKG_TWIN = re.compile(r'/wp-content/(?:plugins|themes)/(?:[^/]+/)*?([^/]+)/\1/[^/]+$')
_P_CORE_REL = re.compile(r'^(.*)/(wp-content/themes/[^/]+/.+|wp-admin/.+|wp-includes/.+)$')
_OB_EVAL = re.compile(rb'(?<![\w$>:])eval\s*\(', re.I)
_OB_LONG = re.compile(rb'[^\n]{1000}')
_OB_DECL = re.compile(rb'\bfunction\s+&?[A-Za-z_]\w*\s*\(|\bclass\s+[A-Za-z_]', re.I)
_OB_VAR = re.compile(rb'\$([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)')
_OB_RUN = re.compile(rb'(?<![\w$>:])(?:eval|assert|create_function)\s*\(|\$[A-Za-z_\x80-\xff][\w\x80-\xff]*(?:\s*\[[^\]]{1,80}\])*\s*\(', re.I)
_OB_COMMON = {b'this', b'lang', b'l10n', b'data', b'html', b'output', b'out', b'str', b'string', b'text', b'txt',
              b'options', b'args', b'arr', b'array', b'list', b'items', b'item', b'result', b'return', b'rows',
              b'row', b'sql', b'query', b'config', b'settings', b'vars', b'content', b'buffer', b'tmp', b'value', b'values'}


# Heuristics::inertGuard() (SERV-132): a guard file that runs nothing.
_GUARD_TOK = re.compile(rb'(\s+|//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/)|(\'(?:[^\'\\]|\\.)*\'|"(?:[^"\\$]|\\.)*")|([A-Za-z_]\w*)|(\d+)|([();,])|(\?>\s*$)')
_GUARD_40X = re.compile(rb'\b40[34]\b')


def inert_guard(data):
    if len(data) > 1024:
        return False
    if data.startswith(b'\xef\xbb\xbf'):
        data = data[3:]
    if not re.match(rb'<\?php\s', data + b'\n', re.I):
        return False
    c, i, t = data[5:], 0, []
    # A comment ends at ?> (Shakaal 2 #31): anything after a ?> is not a guard.
    close = c.find(b'?>')
    if close >= 0 and c[close + 2:].strip():
        return False
    while i < len(c):
        m = _GUARD_TOK.match(c, i)
        if not m or m.end() == i:
            return False
        i = m.end()
        if m.group(1) is not None or m.group(6) is not None:
            continue
        if m.group(2) is not None:
            t.append(('s', m.group(2)))
        elif m.group(3) is not None:
            t.append(('w', m.group(3).lower()))
        elif m.group(4) is not None:
            t.append(('n', m.group(4)))
        else:
            t.append(('p', m.group(5)))
    k = [0]

    def at(typ, v=None):
        if k[0] < len(t) and t[k[0]][0] == typ and (v is None or t[k[0]][1] == v):
            k[0] += 1
            return True
        return False
    if t and t[0] == ('w', b'header'):
        k[0] = 1
        if not at('p', b'('):
            return False
        if not (k[0] < len(t) and t[k[0]][0] == 's' and _GUARD_40X.search(t[k[0]][1])):
            return False
        k[0] += 1
        if at('p', b','):
            if not (k[0] < len(t) and t[k[0]][0] == 'w' and t[k[0]][1] in (b'true', b'false')):
                return False
            k[0] += 1
            if at('p', b','):
                if not (k[0] < len(t) and t[k[0]][0] == 'n' and t[k[0]][1] in (b'403', b'404')):
                    return False
                k[0] += 1
        if not (at('p', b')') and at('p', b';')):
            return False
    if k[0] < len(t) and t[k[0]][0] == 'w' and t[k[0]][1] in (b'exit', b'die'):
        k[0] += 1
        if at('p', b'('):
            if k[0] < len(t) and t[k[0]][0] in ('s', 'n'):
                k[0] += 1
            if not at('p', b')'):
                return False
        at('p', b';')
    return k[0] == len(t)


def in_package(p):
    """True/False when the official list of the installed version does/does not list p; None without one."""
    if '/../' in p:
        return None
    m = _P_PLUGIN.match(p)
    if m:
        v = _plugin_version(m.group(1) + m.group(2), m.group(2))
        lst = _plugin_list(m.group(2), v) if v else None
        return None if lst is None else (m.group(3) in lst)
    m = _P_CORE_REL.match(p)
    if not m or not os.path.isfile(m.group(1) + '/wp-includes/version.php'):
        return None
    h = _read_head(m.group(1) + '/wp-includes/version.php', 65536)
    mv = _P_WPVER.search(h or b'')
    if not mv:
        return None
    ml = _P_WPLOC.search(h)
    sums = _json_cached(os.path.join(CORE_SUMS_DIR, 'checksums-%s-%s.json' % (
        mv.group(1).decode('ascii', 'replace'), ml.group(1).decode('ascii') if ml else 'en_US')))
    if not sums:
        return None
    rel = m.group(2)
    if rel in sums:
        return True
    if rel.startswith('wp-content/themes/'):
        t = 'wp-content/themes/' + rel.split('/')[2] + '/'
        return False if any(k.startswith(t) for k in sums) else None
    return False


def obfuscation_shape(data):
    """Heuristics::obfuscationShape(): (rule, severity) or None."""
    if len(data) > 262144:
        return None
    ld = data.lower()
    if (b'str_rot13' in ld and b'hex2bin' in ld and b'base64_decode' in ld
            and len(_OB_EVAL.findall(data)) >= 3 and _OB_LONG.search(data)):
        return ('eval_layered_decode', 'critical')
    if data.count(b'$') < 200 or _OB_DECL.search(data):
        return None
    names = _OB_VAR.findall(data)
    if len(names) < 200:
        return None
    top, n = collections.Counter(names).most_common(1)[0]
    if n < 200 or n < 0.6 * len(names) or len(top) < 5 or top.lower() in _OB_COMMON:
        return None
    return ('one_variable_obfuscation', 'high') if _OB_RUN.search(data) else None


def prevent_hits(path, data):
    """[(name, severity)] for the SERV-45 rules. Heuristics::preventHits()."""
    p = path.replace('\\', '/')
    base = p.rsplit('/', 1)[-1]
    php = bool(_PHP_NAME.search(p))
    opn = bool(_OPEN_TAG.search(data))
    hits = []
    ld = data.lower()   # literal gates, as Heuristics::preventHits()
    if opn and b'alfa' in ld and alfa_shell(p, data):
        hits.append(('alfa_web_shell', 'critical'))
    if opn and php and b'move_uploaded_file' in ld and not _P_FM_SKIP.search(p) and all(r.search(data) for r in _P_FM):
        hits.append(('file_manager_shell', 'critical'))
    if opn and ((b'm3fd' in ld and _P_M3FD.search(data)) or (base == 'connects.php' and _P_WPSC.search(data)
                                         and '/wp-content/plugins/wp-super-cache/' not in p)):
        hits.append(('fake_plugin_dropper', 'critical'))
    once = one_time_admin(data, ld) if php and opn else None
    if once is not None:
        hits.append(('one_time_admin_creator', 'critical') if once == 'act' else ('one_time_admin_creator_review', 'medium'))
    sql = sql_admin_creator(p, data, ld) if php and opn else None
    if sql == 'act':
        hits.append(('sql_admin_creator', 'critical'))
    elif sql == 'report':
        hits.append(('sql_admin_creator_review', 'medium'))
    pk = packed_code(p, data, ld) if php and opn else None
    if pk == 'act':
        hits.append(('packed_web_shell', 'critical'))
    elif pk == 'report':
        hits.append(('packed_code_review', 'medium'))
    if _P_NUMNAME.match(base):
        if _P_REQ.search(data) and _P_SEND.search(data):
            hits.append(('hidden_numeric_mailer', 'critical'))
        else:
            hits.append(('hidden_numeric_php', 'medium'))
    if php and opn and _P_PKG_TWIN.search(p):
        inp = in_package(p)
        if inp is False and in_earlier_cached(p):
            hits.append(('php_in_twin_dir_leftover', 'low'))
        elif inp is False:
            hits.append(('php_in_twin_dir', 'high'))
        elif inp is None and p.lower().endswith('/index.php') and not inert_guard(data):
            hits.append(('php_in_twin_dir_review', 'medium'))
    if php and opn:
        ob = obfuscation_shape(data)
        if ob:
            hits.append(ob)
    if opn and '/wp-content/' not in p and _P_TWIN.search(p):
        hits.append(('php_in_core_twin_dir', 'high'))
    if php and opn and _P_HEXDIR.search(p):
        hits.append(('hex_dropper_dir', 'high'))
    elif php and opn and _P_HEXBARE.search(p):
        hits.append(('hex_dir_php', 'medium'))
    if opn and _P_MU.search(p) and _P_HOOK.search(data) and (
            (_P_REMOTE.search(data) and _P_ECHO.search(data))
            or (_P_LINK.search(data) and _P_HIDE.search(data))):
        hits.append(('mu_link_injector', 'high'))
    if php and _P_WPNAME.match(base) and base.lower() not in WP_ROOT_CORE:
        d = p.rsplit('/', 1)[0]
        if (os.path.isfile(d + '/wp-load.php') and os.path.isdir(d + '/wp-includes')
                and not softaculous_config_copy(base, data)):
            hits.append(('wp_root_typosquat', 'medium'))
    return hits


_PLAIN_CONFIG_CALLS = {'define', 'defined', 'dirname', 'require_once', 'require', 'if', 'isset'}


def softaculous_config_copy(base, data):
    """Heuristics::softaculousConfigCopy(): Softaculous's wp-config.<10 digits>.php copy, a plain wp-config."""
    if not re.match(r'^wp-config\.\d{10}\.php$', base) or len(data) > 65536 or b'db_name' not in data.lower():
        return False
    mk = PhpFlow.masks(data.decode('latin-1'))
    if mk is None:
        return False
    txt, code = mk
    if '`' in code or re.search(r'(?<![\w$>:])(?:include|include_once|eval|goto)\b', code, re.I):
        return False
    if set(re.findall(r'\$(\w+)', code)) - {'table_prefix'}:
        return False
    if {f.lower() for f in re.findall(r'(?<![\w$>:])([A-Za-z_]\w*)\s*\(', code)} - _PLAIN_CONFIG_CALLS:
        return False
    for arg in re.findall(r'(?<![\w$>:])require(?:_once)?\b([^;]*)', txt, re.I):
        if not re.match(r'^\s*\(?\s*ABSPATH\s*\.\s*[\'"]wp-settings\.php[\'"]\s*\)?\s*$', arg):
            return False
    return True


def exact_only_name(path, size):
    """Heuristics::exactOnlyName(): extensionless, up to 1 MiB, exact hash only."""
    p = path.replace('\\', '/')
    if size <= 0 or size > KIT_CONFIG_MAX:
        return False
    if '.' in p.rsplit('/', 1)[-1]:
        return False
    return not EXTLESS.search(p)


def indicator_rule(name):
    """Prevent::indicatorRule(): the SERV-45 rule a finding belongs to, or None."""
    n = name[:-len('.recurring')] if name.endswith('.recurring') else name
    if n.startswith('SG.WP.'):
        r = n[6:]
        return r if (r in PREVENT_RULES or r in KIT_INDICATORS) else None
    if n.startswith('SG.Learned.exact.'):
        return 'exact_hash' if n[len('SG.Learned.exact.'):] in KIT_FROM else None
    return None


def kit_config(path, data):
    """The kit rule a php.ini or .htaccess fires, or None."""
    if len(data) > KIT_CONFIG_MAX:
        return None
    if kit_config_name(path) == 'php.ini':
        return 'kit_php_ini' if kit_php_ini(data) is not None else None
    return kit_htaccess(data, path)


# Heuristics::fakeWellKnown(). A directory name alone is not evidence:
# Elementor 4.4.2 ships eleven PHP files in .../discovery/well-known/, and the
# path-only first version deleted all of them at high severity.
_KIT_DIR_CACHE = {}
_KIT_DIR_CACHE_MAX = 4096        # Heuristics::KIT_DIR_CACHE_MAX
WELL_KNOWN_CONFIG_DIRS = 12      # Heuristics::WELL_KNOWN_CONFIG_DIRS
_PHP_NAME = re.compile(r'\.(?:php[0-9]{0,2}|pht|phtml|phps|phar)\Z', re.I)    # Heuristics::PHP_NAME
_OPEN_TAG = re.compile(rb'<\?(?:php|=|\s)', re.I)
_RAND7 = re.compile(r'^[a-z0-9]{7}$')


def _mixed(d):
    return bool(re.search(r'[a-z]', d)) and bool(re.search(r'[0-9]', d))


def dir_holds_kit_config(d):
    """Is the kit's php.ini or .htaccess in this directory? Cached, bounded."""
    if d in _KIT_DIR_CACHE:
        return _KIT_DIR_CACHE[d]
    if len(_KIT_DIR_CACHE) >= _KIT_DIR_CACHE_MAX:
        _KIT_DIR_CACHE.clear()
    found = False
    for name in ('php.ini', '.htaccess'):
        f = os.path.join(d, name)
        try:
            st = os.stat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > KIT_CONFIG_MAX:
                continue
            with account_open(f) as fh:
                c = fh.read(KIT_CONFIG_MAX)
        except OSError:
            continue
        if (kit_php_ini(c) is not None) if name == 'php.ini' else (kit_htaccess(c) is not None):
            found = True
            break
    _KIT_DIR_CACHE[d] = found
    return found


def fake_well_known(path, data):
    """PHP in a 'well-known' (no dot) directory that also carries the kit's marks."""
    if not _PHP_NAME.search(path):
        return False
    parts = path.replace('\\', '/').split('/')[:-1]
    w = None
    for i, d in enumerate(parts):
        if d == 'well-known':
            w = i
    if w is None or w < 1 or not _OPEN_TAG.search(data):
        return False
    for i in range(w):
        if parts[i] in ('vendor', 'node_modules'):
            return False
        if (parts[i] == 'wp-content' and i + 1 < w
                and parts[i + 1] in ('plugins', 'themes', 'mu-plugins')):
            return False
    below = parts[w + 1:]
    for k, d in enumerate(below):
        if (d in ('acme-challenge', 'pki-validation') and k + 2 < len(below)
                and len(below[k + 1]) == 1 and len(below[k + 2]) == 1):
            return True
    for k in range(len(below) - 1):
        a, b = below[k], below[k + 1]
        if _RAND7.match(a) and _RAND7.match(b) and (_mixed(a) or _mixed(b)):
            return True
    n = len(parts)
    for i in range(n - 1, max(w - 1, n - WELL_KNOWN_CONFIG_DIRS) - 1, -1):
        if dir_holds_kit_config('/'.join(parts[:i + 1]) or '/'):
            return True
    return learned_exact(data) is not None


# -- Learned fingerprints ---------------------------------------------------
#
# Read from the file LearnedSignatures.php writes. The shape function must stay
# equivalent to LearnedSignatures::shape(); tests/test_learned_signatures.py
# checks the two agree. The monitor only matches: learning happens in PHP,
# through apply-policy, when a finding is confirmed critical.
LEARNED_FILE = os.environ.get('SG_LEARNED_FILE', os.path.join(SG_ROOT, 'database', 'learned-signatures.json'))
LEARNED_MIN_SHAPE = 80   # LearnedSignatures::MIN_SHAPE
_learned = {'mtime': -1, 'exact': {}, 'variant': {}, 'ioc': {}}
# To the closing quote, or, when there is none, to the end of the file: tried
# again from every later quote, 100 KB of "\ took a minute.
_SH_SQ  = re.compile(rb"'[^'\\]*(?:\\.[^'\\]*)*(?:(')|\\?\Z)", re.S)
_SH_DQ  = re.compile(rb'"[^"\\]*(?:\\.[^"\\]*)*(?:(")|\\?\Z)', re.S)
_SH_VAR = re.compile(rb'\$[A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*')
_SH_NUM = re.compile(rb'\b[0-9]+\b')
_SH_WS  = re.compile(rb'\s+')


LEARNED_MAX_INPUT = 524288   # LearnedSignatures::MAX_SHAPE_INPUT
_SH_BIN = re.compile(rb'[^\x09\x0a\x0d\x20-\x7e]')


def _binary_after(d, at):
    chunk = d[at:at + 512]
    if not chunk:
        return False
    return len(_SH_BIN.findall(chunk)) * 10 >= len(chunk) * 3


def _sh_closed(m):
    return b'S' if m.group(1) else m.group(0)


def learned_shape(data):
    if len(data) > LEARNED_MAX_INPUT:
        return b''
    d = data
    i, n = d.find(b'?>'), 0
    while i != -1 and n < 4096:                 # LearnedSignatures::MAX_TAGS
        n += 1
        if _binary_after(d, i + 2):
            d = d[:i]
            break
        i = d.find(b'?>', i + 2)
    d = _SH_SQ.sub(_sh_closed, d)
    d = _SH_DQ.sub(_sh_closed, d)
    d = _SH_VAR.sub(b'$', d)
    d = _SH_NUM.sub(b'N', d)
    d = _SH_WS.sub(b'', d)
    return d


LEARNED_ADDRESS = 'SG.Learned.ioc.'      # LearnedSignatures::ADDRESS
_TWO_PART = ('co', 'com', 'org', 'net', 'gov', 'ac', 'edu')


def _common_hosts():
    """The list LearnedSignatures::common() reads, or None."""
    f = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'common-hosts.json')
    try:
        with open(f) as fh:
            j = json.load(fh)
        return frozenset(j['hosts']), frozenset(j['placeholders'])
    except (OSError, ValueError, KeyError, TypeError) as e:
        log.error('common-hosts.json: %s; no web address is matched', e)
        return None


_COMMON = _common_hosts()


def common_host(host):
    """LearnedSignatures::common(): everybody's address, or a placeholder."""
    if _COMMON is None:
        return True
    p = host.strip('. ').lower().split('.')
    n = len(p)
    if any('.'.join(p[i:]) in _COMMON[0] for i in range(n)):
        return True
    at = n - 3 if n >= 3 and len(p[-1]) == 2 and p[-2] in _TWO_PART else n - 2
    return p[max(0, at)] in _COMMON[1]


LEARNED_SEED = os.environ.get('SG_LEARNED_SEED', os.path.join(SG_ROOT, 'backend', 'data', 'learned-seed.json'))


def _read_json_list(path):
    try:
        rows = json.load(open(path))
        return rows if isinstance(rows, list) else []
    except (OSError, ValueError):
        return []


def _load_learned():
    """This server's learned file plus the shipped seed, minus anything an
    operator marked not-malware. Same rules as LearnedSignatures::all()."""
    def mt(p):
        try:
            return os.path.getmtime(p)
        except OSError:
            return 0
    key = (mt(LEARNED_FILE), mt(LEARNED_SEED))
    if key == _learned['mtime']:
        return
    dead_src, dead_val, dead_shape, have = set(), set(), set(), set()
    new = {'mtime': key, 'exact': {}, 'variant': {}, 'ioc': {}}

    def add(r, own=False):
        k = r.get('kind')
        # LearnedSignatures::weakRow(): learned from a weak finding, never matched.
        if own and str(r.get('why', '')) != 'taught by an operator' and weak_name(str(r.get('from', ''))):
            return
        v = str(r.get('value', ''))
        if k == 'ioc' and common_host(v):
            return
        new[k][v.lower() if k == 'ioc' else v] = r
        have.add('%s:%s' % (k, v))

    for r in _read_json_list(LEARNED_FILE):
        if r.get('kind') == 'forgotten':
            if r.get('source_sha256'):
                dead_src.add(r['source_sha256'])
            if r.get('value'):
                dead_val.add(r['value'])
            if r.get('source_shape'):
                dead_shape.add(r['source_shape'])
        elif r.get('kind') in ('exact', 'variant', 'ioc'):
            add(r, True)
    for r in _read_json_list(LEARNED_SEED):
        if r.get('kind') not in ('exact', 'variant', 'ioc'):
            continue
        k = '%s:%s' % (r['kind'], r.get('value', ''))
        if (k in have or k in dead_val or r.get('source_sha256', '') in dead_src
                or (r.get('source_shape') and r['source_shape'] in dead_shape)):
            continue
        add(r)
    _learned.update(new)


def learned_exact(data):
    """learned_match() for exact (sha256) rows only: php.ini and .htaccess."""
    _load_learned()
    sha = hashlib.sha256(data).hexdigest()
    r = _learned['exact'].get(sha)
    if r is None or genuine_known(sha):
        return None
    base = re.sub(r'[^A-Za-z0-9_.-]', '_', str(r.get('from', 'unknown')))
    return ('SG.Learned.exact.%s' % base, 'medium')


def official_fingerprint(data):
    """learned_exact() on an official file: never a fingerprint this server
    learned from its own heuristic finding (Scanner::officialFingerprint())."""
    r = learned_exact(data)
    return None if r and r[0].startswith('SG.Learned.exact.SG.') else r


def learned_match(data):
    """('SG.Learned.<kind>.<from>', 'medium') or None."""
    _load_learned()
    if not (_learned['exact'] or _learned['variant'] or _learned['ioc']):
        return None
    hit = None
    sha = hashlib.sha256(data).hexdigest()
    # Learned from a product's own file (GenuineFiles): never these bytes.
    if genuine_known(sha):
        return None
    if sha in _learned['exact']:
        hit = ('exact', _learned['exact'][sha])
    else:
        data = code_only(data)
        shp = learned_shape(data)
        if len(shp) >= LEARNED_MIN_SHAPE:
            k = hashlib.sha256(shp).hexdigest()
            if k in _learned['variant']:
                hit = ('variant', _learned['variant'][k])
        if hit is None:
            low = data.lower()
            for host, r in _learned['ioc'].items():
                hb = host.encode()
                if hb in low and re.search(rb'[\'"/.]' + re.escape(hb) + rb'[\'"/:]', low):
                    hit = ('ioc', r)
                    break
    if hit is None:
        return None
    base = re.sub(r'[^A-Za-z0-9_.-]', '_', str(hit[1].get('from', 'unknown')))
    return ('SG.Learned.%s.%s' % (hit[0], base), 'medium')



# -- Official wordpress.org files (OfficialChecksums.php) ---------------------
# A production dry run found 1,392 high/critical heuristic hits on plugin files
# byte-identical to wordpress.org's releases. The monitor shares the
# scanner's cache (same files, same .miss marker, same one-day miss TTL) and,
# like OfficialChecksums::pluginList(), fetches a list it does not have.
#
# SERV-46 retest R1: it used to read the cache only, and remembered a miss for
# the life of the process. On production the monitor sees every plugin update
# before any scan, so it saw every new version without a list and deleted
# official files (8 per twelve-plugin copy in docker), then learned them.
PLUGIN_SUMS_DIR = os.environ.get('SG_PLUGIN_SUMS_CACHE', os.path.join(SG_ROOT, 'cache', 'plugin-checksums'))
CORE_SUMS_DIR = os.environ.get('SG_CORE_CACHE', os.path.join(SG_ROOT, 'cache', 'wp-core'))
# OfficialChecksums::PLUGIN_FILE: an update's own copies too (SERV-77).
_P_PLUGIN = re.compile(r'^(.*/wp-content/(?:plugins/|upgrade-temp-backup/plugins/|upgrade/[^/]+/))([A-Za-z0-9._-]+)/(.+)$')
_P_PACKAGE = re.compile(r'^(.*/wp-content/upgrade/[^/]+/wordpress)/(.+)$')
_P_SOFTWARE = re.compile(r'/wp-content/(?:plugins|themes|upgrade|upgrade-temp-backup)/')    # WeakPatterns::SOFTWARE
_P_UPDATE = re.compile(r'/wp-content/(?:upgrade-temp-backup/(?:plugins|themes)|upgrade)/')
_P_HDR_NAME = re.compile(rb'^[ \t/*#@]*Plugin Name:', re.M | re.I)
_P_HDR_VER = re.compile(rb'^[ \t/*#@]*Version:\s*([0-9A-Za-z._-]{1,32})\s*$', re.M | re.I)
_P_WPVER = re.compile(rb'\$wp_version\s*=\s*[\'"]([^\'"]+)[\'"]')
_P_WPLOC = re.compile(rb'\$wp_local_package\s*=\s*[\'"]([A-Za-z_]{2,12})[\'"]')
_off_ver = {}
_off_list = {}
OFF_VER_TTL = 30          # seconds a plugin's version is believed: an update changes it
OFF_VER_NONE_TTL = 3      # main file not unpacked yet: ask again almost at once
OFF_LIST_MISS_TTL = 60    # in-process memory of "no list" before the disk is read again
OFF_MISS_FILE_TTL = 86400 # OfficialChecksums::MISS_TTL
OFF_REQ_PER_DAY = 1000    # OfficialChecksums::REQ_PER_DAY, counted in this process
OFF_FETCH_TIMEOUT = 10
_off_req = {'day': '', 'n': 0}


def _read_head(path, n=8192):
    try:
        with account_open(path) as fh:
            return fh.read(n)
    except OSError:
        return None


def _plugin_version(d, slug):
    c = _off_ver.get(d)
    if c is not None and time.time() - c[1] < (OFF_VER_TTL if c[0] else OFF_VER_NONE_TTL):
        return c[0]
    if len(_off_ver) > 4096:
        _off_ver.clear()
    files = []
    if os.path.isfile(d + '/' + slug + '.php'):
        files.append(d + '/' + slug + '.php')
    try:
        for n in sorted(os.listdir(d)):
            if len(files) >= 40:
                break
            f = d + '/' + n
            if n.endswith('.php') and f not in files and os.path.isfile(f):
                files.append(f)
    except OSError:
        pass
    v = None
    for f in files:
        if os.path.islink(f):
            continue
        h = _read_head(f)
        if h is None or not _P_HDR_NAME.search(h):
            continue
        m = _P_HDR_VER.search(h)
        if m:
            v = m.group(1).decode('ascii', 'replace')
        break
    _off_ver[d] = (v, time.time())
    return v


def _fetch_text(url):
    """Body of url, or (None, http_status_or_0). Bounded: timeout, size, daily count."""
    import urllib.request
    import urllib.error
    day = time.strftime('%Y-%m-%d')
    if _off_req['day'] != day:
        _off_req['day'], _off_req['n'] = day, 0
    if _off_req['n'] >= OFF_REQ_PER_DAY:
        return None, 0
    _off_req['n'] += 1
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'ServerScrub-monitor'})
        with urllib.request.urlopen(req, timeout=OFF_FETCH_TIMEOUT) as r:
            return r.read(8 * 1024 * 1024).decode('utf-8', 'replace'), 200
    except urllib.error.HTTPError as e:
        return None, e.code
    except Exception:
        return None, 0


def _vkey(v):
    return tuple(int(x) for x in re.findall(r'\d+', v)[:6])


def in_earlier_cached(p):
    """SERV-133, OfficialChecksums::inEarlierPackage() without asking: an older
    version whose cached official list has p, or None. Up to 40 cached lists."""
    m = _P_PLUGIN.match(p)
    if not m or '/../' in p:
        return None
    inst = _plugin_version(m.group(1) + m.group(2), m.group(2))
    if not inst:
        return None
    try:
        names = sorted(os.listdir(os.path.join(PLUGIN_SUMS_DIR, m.group(2))))[:200]
    except OSError:
        return None
    n = 0
    for f in names:
        if not f.endswith('.json'):
            continue
        v = f[:-5]
        if v == inst or not _vkey(v) or _vkey(v) >= _vkey(inst):
            continue
        n += 1
        if n > 40:
            break
        lst = _plugin_list(m.group(2), v)
        if lst is not None and m.group(3) in lst:
            return v
    return None


def _plugin_list(slug, version):
    """rel -> [sha256] for slug@version, or None. OfficialChecksums::pluginList()."""
    key = slug + '@' + version
    c = _off_list.get(key)
    if c is not None and (c[0] is not None or time.time() - c[1] < OFF_LIST_MISS_TTL):
        return c[0]
    if len(_off_list) > 512:
        _off_list.clear()
    d = os.path.join(PLUGIN_SUMS_DIR, slug)
    f = os.path.join(d, version + '.json')
    miss = f + '.miss'
    lst = None
    try:
        with open(f, encoding='utf-8') as fh:
            j = json.load(fh)
        lst = j if isinstance(j, dict) and j else None
    except (OSError, ValueError):
        lst = None
    if lst is None:
        try:
            fresh_miss = time.time() - os.path.getmtime(miss) < OFF_MISS_FILE_TTL
        except OSError:
            fresh_miss = False
        if not fresh_miss:
            base = os.environ.get('SG_WPORG_DL', 'https://downloads.wordpress.org').rstrip('/')
            import urllib.parse
            body, code = _fetch_text('%s/plugin-checksums/%s/%s.json'
                                     % (base, urllib.parse.quote(slug), urllib.parse.quote(version)))
            if body is not None:
                try:
                    j = json.loads(body)
                except ValueError:
                    j = None
                if isinstance(j, dict) and j.get('version') == version and isinstance(j.get('files'), dict):
                    out = {}
                    for rel, h in j['files'].items():
                        if not isinstance(rel, str) or not rel or '..' in rel or not isinstance(h, dict):
                            continue
                        v = h.get('sha256')
                        v = v if isinstance(v, list) else ([] if v is None else [v])
                        v = [x.lower() for x in v if isinstance(x, str) and re.match(r'^[0-9a-fA-F]{64}$', x)]
                        if v:
                            out[rel] = v
                    lst = out or None
            try:
                if lst is not None:
                    os.makedirs(d, 0o700, exist_ok=True)
                    tmp = f + '.tmp%d' % os.getpid()
                    with open(tmp, 'w', encoding='utf-8') as fh:
                        json.dump(lst, fh)
                    os.replace(tmp, f)
                    idx = os.path.join(PLUGIN_SUMS_DIR, 'known.idx')
                    if os.path.isfile(idx):           # OfficialChecksums::buildKnown() made it
                        with open(idx, 'ab') as fh:
                            fh.write(b''.join(bytes.fromhex(x) for v in lst.values() for x in v))
                elif body is not None or code == 404:
                    os.makedirs(d, 0o700, exist_ok=True)
                    with open(miss, 'a'):
                        pass
                    os.utime(miss, None)
            except OSError:
                pass
    _off_list[key] = (lst, time.time())
    return lst


_off_core = {}


def _json_cached(path):
    """A cached core list; a miss is re-read after OFF_LIST_MISS_TTL, never kept for good."""
    c = _off_core.get(path)
    if c is not None and (c[0] is not None or time.time() - c[1] < OFF_LIST_MISS_TTL):
        return c[0]
    if len(_off_core) > 512:
        _off_core.clear()
    j = None
    try:
        with open(path, encoding='utf-8') as fh:
            j = json.load(fh)
    except (OSError, ValueError):
        j = None
    _off_core[path] = (j if isinstance(j, dict) else None, time.time())
    return _off_core[path][0]


# -- A package that is still being unpacked (SERV-77) ------------------------
#
# A plugin's version is in its main file, and that file may be written last.
# Until then its own files cannot be told from planted ones: 4.40.2 took one of
# WooCommerce's away in the middle of an installation, and the plugin was lost.
# So a finding inside a package waits until the package is quiet and says what
# it is. Scanner::hold() does the same for a scan.
PKG_QUIET = 30             # OfficialChecksums::$wait
PKG_MAX = 600              # WAIT_MAX
PKG_PLUGIN = 120           # WAIT_PLUGIN: a new folder in plugins/ runs already
PKG_FILES = 2000           # waiting files per site; the rest are only reported
_P_PKG = re.compile(r'^(.*/wp-content/(?:upgrade-temp-backup/(?:plugins|themes)|upgrade/[^/]+)/([^/]+))/.', re.S)
_P_PKG_PLUGIN = re.compile(r'^(.*/wp-content/plugins/([A-Za-z0-9._-]+))/.', re.S)
_P_STYLE_VER = re.compile(rb'^[ \t/*#@]*Version:\s*\S', re.M | re.I)
_pkg = {}                  # package folder -> {'slug', 'max', 'first', 'last', 'files': {path: None}}


def package(path):
    """(folder, slug, seconds it may be waited for), or None. OfficialChecksums::package()."""
    p = path.replace('\\', '/')
    m = _P_PKG.match(p)
    if m:
        return m.group(1), m.group(2), PKG_MAX
    m = _P_PKG_PLUGIN.match(p)
    if m and _plugin_version(m.group(1), m.group(2)) is None:
        return m.group(1), m.group(2), PKG_PLUGIN
    return None


def package_named(d, slug):
    _off_ver.pop(d, None)                  # "cannot tell" from before is not believed
    return (_plugin_version(d, slug) is not None
            or _P_STYLE_VER.search(_read_head(d + '/style.css') or b'') is not None
            or os.path.isfile(d + '/wp-includes/version.php'))


def package_hold(path, name, now=None):
    """'held', 'full' (no more can wait at this site), or None: judge it now."""
    if (name.startswith('SG.Learned.exact.') or kit_config_name(path)
            or name.split('.')[-1] in ('attack_toolkit_file', 'copied_site_config')):
        return None
    k = package(path)
    if k is None:
        return None
    now = time.time() if now is None else now
    w = _pkg.get(k[0])
    if w is None:
        w = _pkg[k[0]] = {'slug': k[1], 'max': k[2], 'first': now, 'last': now, 'files': {}}
    if path not in w['files']:
        site = k[0].split('/wp-content/', 1)[0] + '/'
        if sum(len(v['files']) for d, v in _pkg.items() if d.startswith(site)) >= PKG_FILES:
            return 'full'
    w['files'][path] = None
    return 'held'


def package_touch(path, now=None):
    """Something in a package that is waited for was written: it is not quiet."""
    if not _pkg:
        return
    for d, w in _pkg.items():
        if path.startswith(d + '/'):
            w['last'] = time.time() if now is None else now
            return


def packages_due(conn, limits=None, now=None):
    """Judge the files of every package that is ready, as they are now."""
    now = time.time() if now is None else now
    for d in [d for d, w in _pkg.items() if now - w['last'] >= PKG_QUIET or now - w['first'] >= w['max']]:
        w = _pkg[d]
        if os.path.isdir(d) and now - w['first'] < w['max'] and not package_named(d, w['slug']):
            continue
        del _pkg[d]
        _off_ver.pop(d, None)
        for path in w['files']:
            if not os.path.isfile(path):
                continue                   # the package is installed, or gone: nothing to record
            hit = scan(path, limits['max_file_size'] if limits else None)
            if hit:
                judge(conn, path, hit)


# -- JetBackup is trusted (TrustedSoftware.php) --------------------------------
# Built in, not a setting. Trusted only on what an attacker cannot borrow
# (Shakaal 62): a file a JetBackup package owns that verifies unchanged
# (rpm -V / dpkg -V), a root process whose exe is such a file, and the folders
# JetBackup's own API lists (read by TrustedSoftware::dirs(), cached in a
# setting). A changed JetBackup package file is reported, never moved.
# Everything else in a JetBackup-looking place is judged like any file.
TRUSTED_PACKAGE = re.compile(r'^jet[a-z0-9]', re.I)
TRUSTED_NEVER_PACKAGED = re.compile(r'^/(?:home\d*|tmp|var/tmp|dev/shm|run/shm|proc)(?:/|$)')
TRUSTED_CACHE_KEY = 'trusted_jetbackup_dirs'   # written by TrustedSoftware::dirs(), read here
_trusted = {'at': 0.0, 'dirs': [], 'owner': {}, 'pkg': {}, 'pkg_at': 0.0}


def trusted_norm(p):
    p = (p or '').replace('\\', '/')
    if not p.startswith('/'):
        return ''
    out = []
    for s in p.split('/'):
        if s in ('', '.'):
            continue
        if s == '..':
            if out:
                out.pop()
            continue
        out.append(s)
    return '/' + '/'.join(out)


def _trusted_under(p, root):
    root = root.rstrip('/')
    return bool(root) and (p == root or p.startswith(root + '/'))


def _trusted_run(argv, timeout=60, errors=False):
    """(exit code, stdout, and stderr too with errors); 127 when the tool is not installed."""
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if errors else subprocess.DEVNULL,
                           timeout=timeout)
        return r.returncode, r.stdout.decode('utf-8', 'replace')
    except (OSError, ValueError):
        return 127, ''
    except subprocess.TimeoutExpired:
        return 124, ''


_TRUSTED_RUN = _trusted_run


def trusted_parse_verify(out):
    """TrustedSoftware::parseVerify(): files whose digest flag (third) is 5."""
    changed = set()
    for line in out.splitlines():
        m = re.match(r'^([SM5DLUGTPV.?]{8,9})\s+(?:[cdglr]\s+)?(/.*)$', line.rstrip())
        if m and m.group(1)[2] == '5':
            changed.add(trusted_norm(m.group(2)))
    return changed


def _trusted_package(p):
    """The JetBackup package owning p, or ''. Cached an hour."""
    if TRUSTED_NEVER_PACKAGED.match(p):
        return ''
    if time.time() - _trusted['pkg_at'] > 3600:
        _trusted['owner'], _trusted['pkg'], _trusted['pkg_at'] = {}, {}, time.time()
        _trusted_unknown.clear()
        _trusted_units.clear()
    if p in _trusted['owner']:
        return _trusted['owner'][p]
    pkg = ''
    rc, out = (_trusted_run(['rpm', '-qf', '--qf', '%{NAME}\n', p], 60, True) if _trusted_run is _TRUSTED_RUN
               else _trusted_run(['rpm', '-qf', '--qf', '%{NAME}\n', p]))
    if rc != 127 and _rpm_owned(rc, out) is None:
        _trusted_unknown.add(p)
        rc = -1
    if rc == 0:
        pkg = next((n.strip() for n in out.splitlines() if TRUSTED_PACKAGE.match(n.strip())), '')
    elif rc == 127:
        rc, out = _trusted_run(['dpkg', '-S', p])
        if rc not in (0, 1):
            _trusted_unknown.add(p)
        m = re.match(r'^([^:]+):\s', out) if rc == 0 else None
        if m:
            for n in re.split(r',\s*', m.group(1)):
                n = n.split(':')[0].strip()
                if TRUSTED_PACKAGE.match(n):
                    pkg = 'deb:' + n
                    break
    if len(_trusted['owner']) > 5000:
        _trusted['owner'] = {}
    _trusted['owner'][p] = pkg
    return pkg


_trusted_unknown = set()      # TrustedSoftware::$unknown: the package database could not answer
_trusted_units = {}           # TrustedSoftware::$units
TRUSTED_JETAPPS = '/usr/local/jetapps/'
TRUSTED_QUICK = 2
TRUSTED_UNITS_MAX = 50
TRUSTED_VENDOR_EXE = re.compile(r'^(?:/usr/local/jetapps/|/usr/local/cpanel/|/usr/local/csf/|/usr/sbin/(?:lfd|csf)$|/usr/bin/imunify[^/]*$|/opt/imunify[^/]*/|/usr/local/softaculous/)')
_RPM_ERROR = re.compile(r'^error:|\brpmdb\b|\bBDB\d|cannot open .*(?:database|index)', re.M | re.I)
_SERVICE_UNIT = re.compile(r'^[A-Za-z0-9@_.:-]{1,120}\.service$')
_CGROUP_UNIT = re.compile(r'/system\.slice/(?:[^/\n]+\.slice/)*([^/\n]+\.service)$', re.M)


def _trusted_quick(argv):
    """_trusted_run() with the vendor check's 2 s bound; a stand-in runner (tests) is used as it is."""
    if _trusted_run is _TRUSTED_RUN:
        return _trusted_run(argv, TRUSTED_QUICK, argv[:2] == ['rpm', '-qf'])
    return _trusted_run(argv)


def _rpm_owned(rc, out):
    """TrustedSoftware::rpmOwned(): True, False, or None for a database that failed."""
    if _RPM_ERROR.search(out):
        return None
    if rc == 0:
        return out.strip() != ''
    if rc == 1:                      # "is not owned by any package"
        return False
    return None


def trusted_packaged(path):
    """TrustedSoftware::packaged(): owned by any installed package; None when unknown."""
    p = trusted_norm(path)
    if not p:
        return False
    rc, out = _trusted_quick(['rpm', '-qf', '--qf', '%{NAME}\n', p])
    if rc != 127:
        return _rpm_owned(rc, out)
    rc, out = _trusted_quick(['dpkg', '-S', p])
    if rc == 0:
        return out.strip() != ''
    return False if rc == 1 else None


def trusted_service(unit):
    """TrustedSoftware::service(): {'pid', 'unit'} or None."""
    if not _SERVICE_UNIT.match(unit):
        return None
    if unit in _trusted_units:
        return _trusted_units[unit]
    if len(_trusted_units) >= TRUSTED_UNITS_MAX:
        return None
    rc, out = _trusted_quick(['systemctl', 'show', '-p', 'MainPID', '-p', 'FragmentPath', unit])
    a = re.search(r'^MainPID=(\d+)$', out, re.M) if rc == 0 else None
    b = re.search(r'^FragmentPath=(.*)$', out, re.M) if rc == 0 else None
    r = {'pid': int(a.group(1)), 'unit': b.group(1).strip()} if a and b else None
    _trusted_units[unit] = r
    return r


def vendor_service(root, pid, exe):
    """CronDaemon::vendorService() (SERV-205)."""
    if not exe or exe.endswith(' (deleted)') or not TRUSTED_VENDOR_EXE.match(exe):
        return False
    try:
        with open(root + '/proc/%s/cgroup' % pid, 'rb') as fh:
            cg = fh.read(4096).decode('utf-8', 'replace')
    except OSError:
        return False
    m = _CGROUP_UNIT.search(cg)
    s = trusted_service(m.group(1)) if m else None
    if s is None or s['pid'] != int(pid) or os.path.dirname(s['unit']) != '/usr/lib/systemd/system':
        return False
    return trusted_packaged(s['unit']) is True


def _trusted_changed(p, pkg):
    if pkg not in _trusted['pkg']:
        _, out = _trusted_run(['dpkg', '-V', pkg[4:]] if pkg.startswith('deb:') else ['rpm', '-V', pkg])
        _trusted['pkg'][pkg] = trusted_parse_verify(out)
    return p in _trusted['pkg'][pkg]


def _trusted_dirs(conn):
    if conn is not None and time.time() - _trusted['at'] > 300:
        _trusted['at'] = time.time()
        try:
            raw = json.loads(db_get(conn, TRUSTED_CACHE_KEY, '') or '{}')
            _trusted['dirs'] = [trusted_norm(d) for d in (raw.get('dirs') or []) if isinstance(d, str)][:64]
        except (ValueError, AttributeError, TypeError):
            pass
    return _trusted['dirs']


def trusted_covers(conn, path):
    """TrustedSoftware::covers(): why this path is real JetBackup, or None."""
    p = trusted_norm(path)
    if not p:
        return None
    for d in _trusted_dirs(conn):
        if d and _trusted_under(p, d):
            return 'a folder JetBackup lists as a local backup, workspace or download folder (%s)' % d
    pkg = _trusted_package(p)
    if pkg and not _trusted_changed(p, pkg):
        return "a file of JetBackup's package %s, unchanged" % pkg.replace('deb:', '')
    return None


def trusted_modified(path):
    """TrustedSoftware::modified(): a JetBackup package file whose content changed."""
    p = trusted_norm(path)
    pkg = _trusted_package(p) if p else ''
    return bool(pkg) and _trusted_changed(p, pkg)


def trusted_silent(conn, path):
    return trusted_covers(conn, path) is not None


def trusted_keep(conn, path):
    """TrustedSoftware::keep(): never moved -- real JetBackup, or a changed JetBackup package file."""
    why = trusted_covers(conn, path)
    if why is None and trusted_modified(path):
        why = "a file of JetBackup's package that no longer matches the package; reported, never moved"
    return why


def trusted_process(uid, exe):
    """TrustedSoftware::trustedProcess(): root running a verified JetBackup package binary."""
    if uid != 0 or exe.endswith(' (deleted)'):
        return False
    e = trusted_norm(exe)
    pkg = _trusted_package(e) if e else ''
    if not pkg and e in _trusted_unknown and e.startswith(TRUSTED_JETAPPS):
        # SERV-205: a package database that failed is "unknown", not "unowned".
        # SERV-211: the binary must then match JetBackup's files as last recorded.
        k = trusted_known_match(e)
        if k is True:
            return True
        if k is False:
            log.warning("JetBackup process %s: the package check failed and the file does not match JetBackup's recorded files; not trusted", e)
            return False
        log.warning("JetBackup process %s: the package check failed (package database) and no record of JetBackup's files exists yet; not flagged", e)
        return True
    return bool(pkg) and not _trusted_changed(e, pkg)


# SERV-211: TrustedSoftware::knownMatch(), the list scheduler.php writes daily
# while the package database answers.
TRUSTED_KNOWN_HEADER = '# serverscrub jetbackup known-good v1'
TRUSTED_KNOWN_MAX = 20000
TRUSTED_KNOWN_FILE_MAX = 268435456
TRUSTED_KNOWN_FILE = os.path.join(os.path.dirname(SG_DB), 'jetbackup-known.sha256')
_trusted_known = {'stamp': None, 'list': None, 'sha': {}}


def _trusted_known_list():
    try:
        st = os.stat(TRUSTED_KNOWN_FILE)
    except OSError:
        return None
    # Written by root, readable by root only: a list anybody else could edit proves nothing.
    if os.name == 'posix' and (st.st_uid != 0 or st.st_mode & 0o022):
        return None
    stamp = (st.st_size, st.st_mtime, st.st_ino)
    if _trusted_known['stamp'] == stamp:
        return _trusted_known['list']
    try:
        with open(TRUSTED_KNOWN_FILE, encoding='utf-8', errors='replace') as fh:
            lines = fh.read(16777216).splitlines()
    except OSError:
        return None
    if not lines or not lines[0].startswith(TRUSTED_KNOWN_HEADER):
        return None
    k = {'complete': ' complete=1' in lines[0], 'sha': {}}
    for line in lines[1:TRUSTED_KNOWN_MAX + 1]:
        m = re.match(r'^([0-9a-f]{64})  (/.+)$', line)
        if m:
            k['sha'][m.group(2)] = m.group(1)
    _trusted_known['stamp'], _trusted_known['list'] = stamp, k
    return k


def _trusted_file_sha(p):
    try:
        st = os.stat(p)
        if st.st_size > TRUSTED_KNOWN_FILE_MAX:
            return ''
        key = (p, st.st_size, st.st_mtime, st.st_ino)
        if key not in _trusted_known['sha']:
            if len(_trusted_known['sha']) > 2000:
                _trusted_known['sha'] = {}
            h = hashlib.sha256()
            with open(p, 'rb') as fh:
                for chunk in iter(lambda: fh.read(1048576), b''):
                    h.update(chunk)
            _trusted_known['sha'][key] = h.hexdigest()
        return _trusted_known['sha'][key]
    except OSError:
        return ''


def trusted_known_match(path):
    """True: same hash as recorded; False: different, or absent from a complete list; None: cannot tell."""
    p = trusted_norm(path)
    k = _trusted_known_list()
    if not p or k is None:
        return None
    if p not in k['sha']:
        return False if k['complete'] else None
    sha = _trusted_file_sha(p)
    return bool(sha) and sha == k['sha'][p]


# -- Our own files (ProductFiles.php) ------------------------------------------
PRODUCT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PRODUCT_LIST = os.path.join(PRODUCT_ROOT, 'backend', 'data', 'package-files.sha256')
_product = {}


def _product_list():
    if not _product:
        _product.update({'sha': {}, 'all': set(), 'names': set()})
        try:
            with open(PRODUCT_LIST, encoding='utf-8') as fh:
                for line in fh:
                    sha, _, rel = line.rstrip('\r\n').partition('  ')
                    if len(sha) == 64 and rel:
                        _product['sha'][rel] = sha
                        _product['all'].add(sha)
                        _product['names'].add(rel.rsplit('/', 1)[-1])
        except (OSError, ValueError):
            pass                        # a checkout: nothing is recognised
    return _product


def product_file(path, data):
    """A file of ServerScrub, byte for byte, wherever it lies. ProductFiles::is()."""
    ls = _product_list()
    return os.path.basename(path) in ls['names'] and hashlib.sha256(data).hexdigest() in ls['all']


def product_changed(path, data):
    """A file of the running installation, not as shipped. ProductFiles::changed()."""
    root = PRODUCT_ROOT.replace('\\', '/') + '/'
    p = path.replace('\\', '/')
    want = _product_list()['sha'].get(p[len(root):]) if p.startswith(root) else None
    return want is not None and hashlib.sha256(data).hexdigest() != want


def known_official(data):
    """OfficialChecksums::known(): wordpress.org's own content, wherever it lies."""
    if not data:
        return False
    core_release('', b'')
    md = hashlib.md5(data).hexdigest() + ':'
    if any(md in line for line in _core_rel['f'].values()):
        return True
    sha = hashlib.sha256(data).digest()
    try:
        with open(os.path.join(PLUGIN_SUMS_DIR, 'known.idx'), 'rb') as fh:
            b = fh.read(268435456)
    except OSError:
        return False
    i = b.find(sha)
    while i >= 0 and i % 32:
        i = b.find(sha, i + 1)
    return i >= 0


def official_file(path, data):
    """'plugin <slug> <v>' / 'core <v>' when data is wordpress.org's file at path."""
    if product_file(path, data):
        return 'ServerScrub'
    p = path.replace('\\', '/')
    m = _P_PACKAGE.match(p)
    if m:
        v = core_release(m.group(2), data)
        return ('core ' + v) if v else _core_official(m.group(1), m.group(2), data)
    m = _P_PLUGIN.match(p)
    if m:
        d = m.group(1) + m.group(2)
        v = _plugin_version(d, m.group(2))
        if not v:
            return None
        lst = _plugin_list(m.group(2), v)
        want = (lst or {}).get(m.group(3))
        if not want:
            return None
        return 'plugin %s %s' % (m.group(2), v) if hashlib.sha256(data).hexdigest() in want else None
    root = wp_root_of(p)
    if not root or not p.startswith(root + '/'):
        return None
    rel = p[len(root) + 1:]
    r = _core_official(root, rel, data)
    if r:
        return r
    v = core_release(rel, data)
    return ('core ' + v) if v else None


# -- WordPress's own files of any release (SERV-84): CoreReleases.php ---------
CORE_RELEASES = os.environ.get('SG_CORE_RELEASES',
                               os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'wp-core-releases.json'))
_core_rel = {}
_P_LOCALE_LINE = re.compile(rb"\n\$wp_local_package = '[A-Za-z_]{2,12}';\n\Z")


def core_release(rel, data):
    """The newest release that ships this content at this path, or None. CoreReleases::ofContent()."""
    if not _core_rel:
        try:
            with open(CORE_RELEASES, encoding='utf-8') as fh:
                _core_rel.update(json.load(fh))
        except Exception as e:
            log.error('the list of WordPress releases could not be read: %s', e)
            _core_rel.update({'v': [], 's': [], 'f': {}})
    line = _core_rel['f'].get(rel)
    if not line:
        return None
    at = line.find(hashlib.md5(data).hexdigest() + ':')
    if at < 0 and rel == 'wp-includes/version.php':
        at = line.find(hashlib.md5(_P_LOCALE_LINE.sub(b'', data)).hexdigest() + ':')
    if at < 0:
        return None
    return _core_rel['v'][_core_rel['s'][int(line[at + 33:].split(' ', 1)[0])][-1]]


def _core_official(root, rel, data):
    """'core <v>' when wordpress.org's cached list of this install's own release has it."""
    h = _read_head(root + '/wp-includes/version.php', 65536)
    mv = _P_WPVER.search(h or b'')
    if not mv:
        return None
    ml = _P_WPLOC.search(h)
    v = mv.group(1).decode('ascii', 'replace')
    loc = ml.group(1).decode('ascii') if ml else 'en_US'
    sums = _json_cached(os.path.join(CORE_SUMS_DIR, 'checksums-%s-%s.json' % (v, loc)))
    want = (sums or {}).get(rel)
    return ('core ' + v) if want and hashlib.md5(data).hexdigest() == want else None

# -- Site inventory (SERV-137): the PHP SiteInventory's cache, read here --
# Accounts, sites, domains and document roots come from one place: cPanel's
# files or, on plain Linux, the web server's vhosts. PHP builds it into
# database/site-inventory.json (scheduler, every 10 minutes); this reads that
# file and asks the CLI to rebuild it when it is missing or old. Tests set
# SG_CPUSERS_DIR / SG_USERDATA_DIR to read fixture directories directly.
SITE_INVENTORY = os.environ.get('SG_SITE_INVENTORY', os.path.join(SG_ROOT, 'database', 'site-inventory.json'))
CPUSERS_DIR = os.environ.get('SG_CPUSERS_DIR', '')
INVENTORY_MAX_AGE = 1200
_inv = {'at': 0.0, 'data': None, 'asked': 0.0}


def site_inventory():
    """The inventory dict ({'accounts':{}, 'sites':[]}), re-read at most once a minute."""
    now = time.time()
    if _inv['data'] is not None and now - _inv['at'] < 60:
        return _inv['data']
    data = {'accounts': {}, 'sites': []}
    try:
        if os.path.getsize(SITE_INVENTORY) <= 64 * 1048576:
            with open(SITE_INVENTORY, 'r') as fh:
                j = json.load(fh)
            if isinstance(j, dict) and isinstance(j.get('accounts'), dict) and isinstance(j.get('sites'), list):
                data = j
    except (OSError, ValueError):
        pass
    _inv.update(at=now, data=data)
    return data


def inventory_tick(now, php, cli):
    """From the main loop: ask PHP to rebuild the inventory when its file is
    missing or older than INVENTORY_MAX_AGE (the scheduler normally keeps it
    current). At most every 10 minutes, 60 s each."""
    if now - _inv['asked'] < 600:
        return
    try:
        age = now - os.path.getmtime(SITE_INVENTORY)
    except OSError:
        age = None
    if age is not None and age <= INVENTORY_MAX_AGE:
        return
    _inv['asked'] = now
    if php and os.path.isfile(cli):
        try:
            subprocess.run([php, cli, 'site-inventory', '--refresh', '--quiet'],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=60)
            _inv['at'] = 0.0
        except (OSError, subprocess.SubprocessError):
            pass


def inventory_site_for_path(path):
    """SiteInventory::siteForPath(): the site whose document root holds path, deepest first."""
    p = path.replace('\\', '/').rstrip('/') + '/'
    best = None
    for s in site_inventory().get('sites', []):
        d = str(s.get('docroot') or '').rstrip('/') + '/'
        if d != '/' and p.startswith(d) and (best is None or len(d) > len(str(best['docroot']).rstrip('/') + '/')):
            best = s
    return best


# -- PHP owned by another customer account (SERV-69): Scanner::foreignOwner() --
HOME_ROOTS = ('/home', '/home2', '/home3')
FOREIGN_MAX = 25            # findings per pair of accounts per day
_foreign = {'at': 0.0, 'homes': {}, 'seen': {}}


def _home_uids():
    """uid -> home of the customer account it owns, '' when two claim it."""
    now = time.time()
    if now - _foreign['at'] < 600 and _foreign['at']:
        return _foreign['homes']
    names = []
    if CPUSERS_DIR:
        try:
            names = [n for n in os.listdir(CPUSERS_DIR)
                     if n != 'root' and os.path.isfile(CPUSERS_DIR + '/' + n)]
        except OSError:
            pass
    else:
        names = [n for n in site_inventory().get('accounts', {}) if n != 'root']
    homes = {}
    for root in HOME_ROOTS:
        try:
            have = os.listdir(root)
        except OSError:
            continue
        for n in (set(names) & set(have) if names else [x for x in have if not x.startswith('.')]):
            h = root + '/' + n
            try:
                st = os.lstat(h)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode) or st.st_uid < 500 or st.st_uid >= 65534:
                continue
            homes[st.st_uid] = '' if st.st_uid in homes else h
    _foreign.update(at=now, homes=homes)
    return homes


def foreign_owner(path):
    """Name of the OTHER customer account that owns this file, or None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if st.st_uid == 0 or not stat.S_ISREG(st.st_mode):
        return None
    homes = _home_uids()
    own = homes.get(st.st_uid)
    if not own or path.startswith(own + '/'):
        return None
    for u, h in homes.items():
        if h and u != st.st_uid and path.startswith(h + '/'):
            k = (own, h, int(time.time() // 86400))
            if len(_foreign['seen']) > 4096:
                _foreign['seen'].clear()
            n = _foreign['seen'][k] = _foreign['seen'].get(k, 0) + 1
            return own.rsplit('/', 1)[-1] if n <= FOREIGN_MAX else None
    return None


# PEAR's installer as a file writer (3 Dec 2026): "/?+config-create+/<?=...?>
# +/home/<acct>/public_html/x.php" wrote a web shell at the path named in the
# request. A new PHP file is tied to such a request in the account's Apache
# domain logs: config-create and this file's path, not refused (403), logged
# 0-5 s before the file's mtime. Bounded: files written in the last minute,
# at most 20 domains x 4 logs per folder, the last 256 KB of each. Python 3.6.
# SERV-185: and ea-nginx's /var/log/nginx/domains. Since 18 Dec 279 of the
# 386 production sites log only there, and this check was blind on them.
# Same line format (nginx's cp_combined starts like Apache's combined).
DOMLOG_DIRS = [d for d in os.environ.get('SG_DOMLOG_DIRS', '/usr/local/apache/domlogs:/etc/apache2/logs/domlogs:/var/log/nginx/domains').split(':') if d]


# The site inventory (SiteInventory.php, SERV-137) as the PHP side caches it:
# each site's own access log, for servers without cPanel's domain logs
# (SERV-138). Read again only when the file changes; at most 8 MB.
SITE_INVENTORY = os.environ.get('SG_SITE_INVENTORY', os.path.join(SG_ROOT, 'database', 'site-inventory.json'))
_inv_cache = {'mtime': None, 'logs': {}}


def inventory_logs(user):
    """Absolute access-log paths of the sites this account owns, from the inventory cache; [] when unknown."""
    try:
        st = os.stat(SITE_INVENTORY)
    except OSError:
        return []
    if _inv_cache['mtime'] != st.st_mtime:
        logs = {}
        try:
            if st.st_size <= 8 * 1048576:
                with open(SITE_INVENTORY, 'r', encoding='utf-8') as fh:
                    inv = json.load(fh)
                for s in inv.get('sites', []) if isinstance(inv, dict) else []:
                    lg, owner = s.get('log'), s.get('owner')
                    if isinstance(lg, str) and lg.startswith('/') and isinstance(owner, str):
                        logs.setdefault(owner, [])
                        if lg not in logs[owner]:
                            logs[owner].append(lg)
        except (OSError, ValueError, AttributeError, TypeError):
            logs = {}
        _inv_cache['mtime'], _inv_cache['logs'] = st.st_mtime, logs
    return list(_inv_cache['logs'].get(user, []))

_PEAR_RECENT = 60
_PEAR_WINDOW = (-1, 5)
_PEAR_TAIL = 262144
_PEAR_LINE = re.compile(r'\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "\S+ (\S+)[^"]*" (\d{3})')


def pear_written(path, mtime=None):
    """('pear_installer_write', 'critical') when a PEAR config-create request wrote this file, else None."""
    from urllib.parse import unquote_plus
    p = str(path).replace('\\', '/')
    if not _PHP_NAME.search(p.lower()):
        return None
    m = re.match(r'^/home\d*/([a-z0-9][a-z0-9_.-]{0,31})/(.+)$', p)
    if not m:
        return None
    user, rel = m.group(1), m.group(2)
    try:
        if mtime is None:
            mtime = os.stat(p).st_mtime
    except OSError:
        return None
    if time.time() - mtime > _PEAR_RECENT:
        return None
    logs = []
    seen_real = set()
    for d in (account_domains(p) or [])[:20]:
        for base in DOMLOG_DIRS:
            # One domlogs path links to the other on cPanel Ubuntu: read each real folder once.
            rb = os.path.realpath(base)
            if (rb, d) in seen_real:
                continue
            seen_real.add((rb, d))
            for f in (base + '/' + d, base + '/' + d + '-ssl_log', base + '/' + user + '/' + d, base + '/' + user + '/' + d + '-ssl_log'):
                if f not in logs and os.path.isfile(f) and not os.path.islink(f):
                    logs.append(f)
    # Without cPanel's domain logs, the account's sites' own logs (SERV-138).
    for f in inventory_logs(user)[:20]:
        if f not in logs and os.path.isfile(f) and not os.path.islink(f):
            logs.append(f)
    for f in logs:
        try:
            with open(f, 'rb') as fh:
                fh.seek(0, 2)
                size = fh.tell()
                fh.seek(max(0, size - _PEAR_TAIL))
                tail = fh.read(_PEAR_TAIL)
        except OSError:
            continue
        for raw in tail.split(b'\n'):
            low = raw.lower()
            if b'config' not in low and b'%63' not in low and b'%43' not in low:
                continue
            lm = _PEAR_LINE.search(raw.decode('latin-1'))
            if not lm or lm.group(3) == '403':
                continue
            url = lm.group(2)
            for _ in range(3):
                nxt = unquote_plus(url)
                if nxt == url:
                    break
                url = nxt
            if not re.search(r'(?:^|[\s?&])config-create\s+/', url, re.I) or rel not in url:
                continue
            try:
                t = datetime.datetime.strptime(lm.group(1), '%d/%b/%Y:%H:%M:%S %z').timestamp()
            except ValueError:
                continue
            if _PEAR_WINDOW[0] <= mtime - t <= _PEAR_WINDOW[1]:
                return ('pear_installer_write', 'critical')
    return None


# -- The "vault" kit (VaultKit.php), 16 Dec 2026 ------------------------------
_VK_DOTDIR = re.compile(r'^(.*/wp-content/uploads)/(\.[^/]+)/.+$')
# Anywhere, not only uploads: a second site (17 Dec 2026) kept it in
# var/cache/, runtime/cache/ and cache/ (VaultKit.php).
_VK_HEXNEST = re.compile(r'(?:/\.[0-9a-f]{6}){2,}/', re.I)
_VK_DOTFONT = re.compile(r'/\.[^/]*\.(?:ttc|ttf|otf|woff2?)$', re.I)
_VK_JSON_ASK = 20
_vk_blobs = {}
_VK_SNAPSHOT = re.compile(r'/(?:pre_sed|post_sed|full_snapshot)_[0-9][0-9_-]{5,}_[0-9a-f]{6,64}\.zip$', re.I)
_VK_ROLES = {'index', 'ttc_dashicons', 'pseudo_php', 'wp_lifecycle_load', 'wp_lifecycle_plugin'}
_VK_FONT = (b'ttcf', b'\x00\x01\x00\x00', b'OTTO', b'true', b'typ1', b'wOFF', b'wOF2')
_VK_MANIFEST_MAX = 262144
_vk_vaults = {}


def vault_kit_place(p):
    """A name check only (no syscall): could this path be part of the kit?"""
    return bool(p in _vk_blobs or _VK_HEXNEST.search(p) or _VK_DOTFONT.search(p)
                or (p.lower().endswith('.json') and '/.' in p.rsplit('/', 1)[0]) or _vk_in_vault_name(p))


def _vk_in_vault_name(p):
    """A dot-folder up to 4 levels above p is a known vault (cache only, no syscall)."""
    parts = p.split('/')[:-1]
    for i in range(len(parts) - 1, max(len(parts) - 5, 0), -1):
        if parts[i].startswith('.') and _vk_vaults.get('/'.join(parts[:i + 1]), (False,))[0]:
            return True
    return False


def _vk_is_vault(d):
    """VaultKit::isVault(): a .json manifest in d or d/history (at most 20 asked), 60 s cache."""
    now = time.time()
    c = _vk_vaults.get(d)
    if c is None or now - c[1] > 60:
        hit, n = False, 0
        for dd in (d, d + '/history'):
            try:
                names = sorted(os.listdir(dd))
            except OSError:
                continue
            for e in names:
                if hit or n >= _VK_JSON_ASK:
                    break
                if e.lower().endswith('.json'):
                    n += 1
                    if vault_manifest(dd + '/' + e):
                        hit = True
                        _vk_register(dd + '/' + e)
        c = (hit, now)
        if len(_vk_vaults) > 1000:
            _vk_vaults.clear()
        _vk_vaults[d] = c
    return c[0]


def _vk_register(manifest):
    """VaultKit::register(): the backup blobs a manifest names, inside its account home."""
    try:
        with account_open(manifest) as fh:
            j = json.loads(fh.read(_VK_MANIFEST_MAX + 1).decode('utf-8', 'replace'))
    except Exception:
        return
    rel = j.get('vault_relpath').strip('/') if isinstance(j.get('vault_relpath'), str) else ''
    w = re.match(r'^(.*?)/wp-content/', manifest)
    md = os.path.dirname(manifest)
    if rel and '/../' not in '/' + rel + '/' and md.endswith('/' + rel):
        site = md[:-len('/' + rel)]
    else:
        site = w.group(1) if w else os.path.dirname(os.path.dirname(os.path.dirname(manifest)))
    m = re.match(r'^(/home\d*/[^/]+)/', manifest)
    home = m.group(1) if m else site
    bases = [b for b in ((j.get('vault_abs') or '').rstrip('/') if isinstance(j.get('vault_abs'), str) else '',
                         os.path.dirname(manifest),
                         site + '/' + j['vault_relpath'].strip('/') if isinstance(j.get('vault_relpath'), str) else '') if b]
    for f in (j.get('files') or [])[:500]:
        b = f.get('backup_blob') if isinstance(f, dict) else None
        if not isinstance(b, str) or not b or '/../' in '/' + b + '/':
            continue
        for a in ([b] if b.startswith('/') or re.match(r'^[A-Za-z]:/', b) else [x + '/' + b.lstrip('/') for x in bases]):
            if a.startswith(home + '/') and not os.path.islink(a) and os.path.isfile(a):
                _vk_blobs[a] = manifest
                break
    if len(_vk_blobs) > 5000:
        _vk_blobs.clear()


def vault_manifest(path):
    """VaultKit::isManifest(): by structure, up to 256 KB."""
    if not path.lower().endswith('.json') or os.path.islink(path) or not os.path.isfile(path):
        return False
    try:
        if not 0 < os.path.getsize(path) <= _VK_MANIFEST_MAX:
            return False
        with account_open(path) as fh:
            j = json.loads(fh.read().decode('utf-8', 'replace'))
    except Exception:
        return False
    if not isinstance(j, dict) or not ('vault_relpath' in j or 'vault_abs' in j) or not isinstance(j.get('files'), list):
        return False
    for f in j['files'][:500]:
        if isinstance(f, dict) and f.get('role') in _VK_ROLES and ('pre_md5' in f or 'post_md5' in f or 'backup_blob' in f):
            return True
    return False


_er_planted = {}
_ER_HEAD = 4096
_ER_PHP = re.compile(r'\.(?:php\d?|phtml|phar|inc)$', re.I)


def vault_kit_maybe(path):
    """VaultKit::mayBeKit(): name only, no syscall."""
    p = path.replace('\\', '/')
    return '/.' in p or p in _er_planted or p.lower().endswith('.json')


def entry_registry(path):
    """VaultKit::registry(): version, and entries[] with slot, action, url and a path."""
    if not path.lower().endswith('.json') or os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        sz = os.path.getsize(path)
        if not 0 < sz <= _VK_MANIFEST_MAX:
            return None
        with account_open(path) as fh:
            raw = fh.read(_ER_HEAD)
            if b'"entries"' not in raw:
                return None
            raw += fh.read(_VK_MANIFEST_MAX)
    except Exception:
        return None
    try:
        j = json.loads(raw.decode('utf-8', 'replace'))
    except Exception:
        return None
    if not isinstance(j, dict) or 'version' not in j or not isinstance(j.get('entries'), list):
        return None
    for e in j['entries'][:500]:
        if isinstance(e, dict) and all(e.get(k) is not None for k in ('slot', 'action', 'url')) \
                and (isinstance(e.get('path'), str) or isinstance(e.get('rel_path'), str)):
            return j
    return None


def _er_site(p):
    """VaultKit::siteOf() without a manifest."""
    m = re.match(r'^(.*?)/wp-content/', p)
    if m:
        return m.group(1)
    d = os.path.dirname(p)
    for _ in range(8):
        if len(d) <= 1:
            break
        if os.path.isdir(d + '/wp-includes'):
            return d
        d = os.path.dirname(d)
    m = re.match(r'^(/home\d*/[^/]+/public_html)/', p)
    return m.group(1) if m else os.path.dirname(os.path.dirname(os.path.dirname(p)))


def _er_register(reg, j):
    """VaultKit::registryFiles(): note the shells a registry lists as created."""
    site = _er_site(reg)
    m = re.match(r'^(/home\d*/[^/]+)/', reg)
    home = m.group(1) if m else site
    for e in j['entries'][:500]:
        if not isinstance(e, dict):
            continue
        cand = []
        if isinstance(e.get('path'), str) and e['path']:
            cand.append(e['path'].replace('\\', '/'))
        if isinstance(e.get('rel_path'), str) and e['rel_path']:
            for b in dict.fromkeys((site, os.path.dirname(os.path.dirname(reg)))):
                cand.append(b + '/' + e['rel_path'].replace('\\', '/').lstrip('/'))
        for c in cand:
            if not (c.startswith('/') or re.match(r'^[A-Za-z]:/', c)) or '/../' in '/' + c + '/':
                continue
            if not c.startswith(home + '/') or os.path.islink(c) or not os.path.isfile(c):
                continue
            in_root = os.path.dirname(c) == site or re.search(r'/wp-(?:admin|includes)/', c[len(site):])
            if e.get('action') == 'created' and _ER_PHP.search(c) and not in_root:
                _er_planted[c] = reg
            break
    if len(_er_planted) > 5000:
        _er_planted.clear()


_VK_AD_MAX = 1048576
_VK_AD_CODE = re.compile(br'<\?(?:php|=|\s)', re.I)


def appledouble_bytes(b):
    """VaultKit::appleDoubleBytes(): a valid AppleDouble header and no PHP anywhere (SERV-149)."""
    n_len = len(b)
    if n_len < 26 or b[:8] != b'\x00\x05\x16\x07\x00\x02\x00\x00':
        return False
    n = struct.unpack('>H', b[24:26])[0]
    if n < 1 or n > 64 or 26 + 12 * n > n_len:
        return False
    for i in range(n):
        eid, off, ln = struct.unpack('>III', b[26 + 12 * i:38 + 12 * i])
        if eid == 0 or off < 26 + 12 * n or off + ln > n_len:
            return False
    return not _VK_AD_CODE.search(b)


def _vk_appledouble(p):
    """macOS metadata (__MACOSX/._x.woff2), by content only, never by name: VaultKit::appleDoubleWithoutCode()."""
    try:
        sz = os.path.getsize(p)
        if sz < 26 or sz > _VK_AD_MAX:
            return False
        with account_open(p) as fh:
            b = fh.read(_VK_AD_MAX + 1)
    except Exception:
        return False
    return len(b) == sz and appledouble_bytes(b)


def vault_kit(path):
    """VaultKit::judge(): (rule, severity) for a kit file, or None."""
    p = path.replace('\\', '/')
    if p in _er_planted and not os.path.islink(p) and os.path.isfile(p):
        return ('entry_registry_shell', 'critical')
    if p.lower().endswith('.json'):
        j = entry_registry(p)
        if j is not None:
            _er_register(p, j)
            return ('entry_registry', 'critical')
    if '/.' not in p or os.path.islink(p) or not os.path.isfile(p):
        return None
    if p in _vk_blobs:
        return ('vault_kit_file', 'critical')
    if _VK_HEXNEST.search(p):
        return ('vault_kit_snapshot', 'high') if _VK_SNAPSHOT.search(p) else ('vault_kit_file', 'critical')
    if _VK_DOTFONT.search(p):
        try:
            with account_open(p) as fh:
                head = fh.read(4)
        except Exception:
            head = b''
        if head not in _VK_FONT and not _vk_appledouble(p):
            return ('vault_kit_payload', 'critical')
    parts = p.split('/')[:-1]
    if p.lower().endswith('.json') and any(x.startswith('.') for x in parts) and vault_manifest(p):
        _vk_register(p)
        return ('vault_kit_manifest', 'critical')
    for i in range(len(parts) - 1, max(len(parts) - 5, 0), -1):
        if parts[i].startswith('.') and _vk_is_vault('/'.join(parts[:i + 1])):
            return ('vault_kit_file', 'critical')
    return None


def scan(path, max_size=None):
    try:
        vk = vault_kit(path) if vault_kit_maybe(path) else None
        if vk:
            return ('SG.WP.' + vk[0], vk[1])
        if CRON_HEXDOT.match(os.path.basename(path.replace('\\', '/'))):
            cd = cron_daemon_file(path)
            if cd:
                return ('SG.WP.' + cd[0], cd[1])
        # A .json is asked for the registry only, as before this rule (and
        # in a dot-folder, the vault manifest above).
        if path.lower().endswith('.json') and '/.' not in path.replace('\\', '/'):
            return None
        sz = os.path.getsize(path)
        limit = MAX_SZ if max_size is None else max_size
        # Reading a 40MB file to regex it costs far more than the detection is
        # worth; the size ceiling is a user-visible resource control now.
        if sz == 0 or os.path.islink(path): return None      # a link is judged by link_note()
        if disguise_name(path):
            # Whatever its size: at most 1 MiB is read, and only of PHP.
            data = disguised_php(path)
            if data is None: return None
            if official_file(path, data):
                return official_fingerprint(data)
            h = heuristic(path, data)
            if h and acts(h[0]): return ('SG.WP.' + h[0], h[1])
            return learned_exact(data) or (('SG.WP.' + h[0], h[1]) if h else None)
        if sz > limit: return None
        if kit_config_name(path):
            # A php.ini or .htaccess: the kit rules and the learned exact
            # match, nothing else, as Scanner::runPatternScan(). Never above
            # KIT_CONFIG_MAX, whatever the profile allows.
            if sz > KIT_CONFIG_MAX: return None
            with account_open(path) as fh:
                data = fh.read()
            # A plugin's own .htaccess, byte for byte: never a finding
            # (Scanner::kitInspect() checks OfficialChecksums first too).
            if official_file(path, data):
                return official_fingerprint(data)
            k = kit_config(path, data)
            if k: return ('SG.WP.' + k, 'high')
            away = site_redirect_away(path, data)
            if away: return ('SG.WP.site_redirect_away', away)
            # Known bytes first: this rule only reports.
            return learned_exact(data) or (('SG.WP.htaccess_opens_scripts', 'high') if path.endswith('/.htaccess') and opens_scripts(data, path) else None)
        if exact_only_name(path, sz) or ('.' not in path.rsplit('/', 1)[-1] and not EXTLESS.search(path)):
            # Extensionless: the learned exact match alone (SERV-45 R1.1).
            if sz > KIT_CONFIG_MAX: return None
            with account_open(path) as fh:
                data = fh.read()
            return learned_exact(data)
        with account_open(path) as fh:
            data = fh.read()
        if _PHAR_NAME.search(path):
            # SERV-226: a .phar is judged by its stub from here on, as a .php;
            # a match inside a real archive is reported, never moved.
            ph = phar_read(data)
            if ph['kind'] != 'text':
                if not ph['complete']:
                    log.warning('NOT FULLY CHECKED %s: %s', path, ph['why'])
                data = ph['stub']
                if ph['entries']:
                    first = scan_text(path, data)
                    if first:
                        return first
                    inner = phar_inside(path, ph['entries'])
                    if inner:
                        _PHAR_INSIDE[path] = True
                        if len(_PHAR_INSIDE) > 4096:
                            _PHAR_INSIDE.clear()
                            _PHAR_INSIDE[path] = True
                        log.warning('PHAR %s: %s inside the archive; reported, not moved', path, inner[0])
                    return inner
        return scan_text(path, data)
    except MemoryError:
        log.warning('NOT FULLY CHECKED %s: too large to judge within the memory cap', path)
    except (PermissionError, OSError): pass
    return None


def scan_text(path, data):
    """scan(): every rule over bytes already read, as for a .php file."""
    try:
        # wordpress.org's own file for the installed version: fingerprints
        # only, as Scanner::runPatternScan() (OfficialChecksums).
        if official_file(path, data):
            return official_fingerprint(data)
        if product_changed(path, data):
            return ('SG.WP.product_file_changed', 'high')
        pw = pear_written(path)
        if pw:
            return ('SG.WP.' + pw[0], pw[1])
        # Conjunction rules first. When both fire, the heuristic names
        # something the operator can act on ("an authenticated upload shell")
        # where the flat pattern says "long_b64".
        h = heuristic(path, data)
        if h and acts(h[0]):
            return ('SG.WP.' + h[0], h[1])
        # A report-only match (injected SEO) must not hide a backdoor in the
        # same file: check the fingerprints and patterns first, and report
        # the SEO match only if nothing actionable is found.
        lm = learned_match(data)
        if lm and not lm[0].startswith(LEARNED_ADDRESS): return lm
        data = code_only(data)
        for n, p in PATTERNS:
            if n not in WEAK and p.search(data): return ('SG.RT.' + n, SEV.get(n, 'medium'))
        if h: return ('SG.WP.' + h[0], h[1])
        # Last: "it is encoded" says less than any of the above (SERV-85).
        blob = None
        for n, p in PATTERNS:
            if n in WEAK and p.search(data):
                # SERV-209: JSON data in a file that cannot run code is no finding.
                if n in ENCODED:
                    blob = encoded_blob(data) if blob is None else blob
                    if blob:
                        continue
                return ('SG.RT.' + n, 'medium')
        # A web address alone only reports: it must not hide the patterns above.
        if lm: return lm
        if _PHP_NAME.search(path) and foreign_owner(path):
            return ('SG.WP.foreign_owner_php', 'medium')
    except MemoryError:
        log.warning('NOT FULLY CHECKED %s: too large to judge within the memory cap', path)
    except (PermissionError, OSError): pass
    return None

_chk = 0; _thr = 0

def handle(conn, path, limits=None, limiter=None, debouncer=None):
    global _chk

    # An upload folder writes thousands of real images. They cost one open and
    # 512 bytes, and none of the budget the PHP files share. Not debounced:
    # the first event comes before the first byte is written. Not in the vault
    # kit's folders: its blobs are judged by where they are, not by their bytes.
    if disguise_name(path) and not ('/.' in path and vault_kit_place(path)):
        try:
            if disguised_php(path) is None:
                return
        except OSError:
            return
    if debouncer is not None and debouncer.should_skip(path):
        return
    if limiter is not None:
        limiter.take()

    _chk += 1
    hit = scan(path, limits['max_file_size'] if limits else None)
    package_touch(path)

    # A sentinel position changed. Reported whether or not anything matched,
    # because the detection IS the change: a mu-plugin or a drop-in appearing
    # is worth a look even when the file is clean, and the worst backdoor found
    # on this server in October 2026 was clean by every test we had.
    #
    # Never auto-quarantined. Redis object caches and theme edits land here
    # too, and deleting a customer's object-cache.php because it was written to
    # is worse than the thing this is watching for.
    why = sentinel(path)
    if why and not _seen_before(path):
        db_event(conn, 'wp_sentinel', '%s: %s' % (path, why))
        log.warning('SENTINEL %s -- %s', path, why)
    # SERV-45: a wp-config.php write is checked for code after wp-settings
    # within a minute (R4.4); a core write queues a targeted core check five
    # minutes after the first one (R3.9, SERV-84).
    prevent_note_write(path)

    if hit:
        held = package_hold(path, hit[0])
        if held != 'held':
            judge(conn, path, hit, full=held == 'full')


def judge(conn, path, hit, full=False):
    """Record a finding and hand it to the policy. full: only report it."""
    global _thr
    t, sev = hit
    _thr += 1
    # SERV-226: a match inside a .phar archive reports, as SERV-56 archives do.
    if _PHAR_INSIDE.pop(path, False):
        full = True

    # Has this exact path been dealt with before? If so the file has COME BACK,
    # and that is a different and worse finding: something else on the site
    # rebuilt it. On this server a mu-plugin was deleted and returned twice,
    # because wp-config.php and two drop-ins were each able to recreate it, and
    # each round of deletion was reported as a success.
    # Not so for a weak finding: an honest program writes its own encoded data
    # again and again. It keeps its name and severity, and the policy leaves the
    # file after two rounds (SERV-85).
    # Nor for a web address learned from malware, which never acts at all: a
    # genuine plugin file with "site.com" in it was deleted as ".recurring".
    # A product's own file, byte for byte at its own place (GenuineFiles):
    # 'none' is not a finding of that rule, 'report' is left in place. Asked
    # of learned names too: 4.40.3 learned WP Toolkit's sign-in.
    genuine = genuine_excuse(t, path)
    if genuine == 'none':
        return
    genuine = genuine == 'report'
    weak = weak_name(t)
    address = t.startswith(LEARNED_ADDRESS)
    # SERV-204: a sign-on file is reported once, never as a return.
    signon = t.endswith('softaculous_signon_review')
    if (weak or address or signon) and _already_left(conn, path, t):
        return
    if not weak and not address and not signon and _seen_before(path):
        sev = 'critical'
        if not t.endswith('.recurring'):
            t = t + '.recurring'
        log.error('RECURRENCE %s -- previously removed and has returned; '
                  'an executor elsewhere on this site is rebuilding it', path)
        db_event(conn, 'wp_recurrence',
                 '%s was removed before and has returned. Deleting it again '
                 'will not help: find what recreated it -- check wp-config.php, '
                 'wp-content/db.php, object-cache.php and advanced-cache.php.'
                 % path)

    tid = db_threat(conn, path, t, sev)

    # 0 means an operator has already read these exact bytes and cleared them.
    # Return BEFORE the warning, the event and the quarantine: a suppressed
    # finding that still logged "THREAT ... (id=0)" and wrote to the security
    # timeline would make marking something not-malware look like it had done
    # nothing at all, which is the complaint this feature exists to fix.
    #
    # The file was still read and still matched. Only the report is suppressed,
    # and only while the bytes are unchanged.
    if not tid:
        return

    log.warning('THREAT %s -> %s (id=%s sev=%s)', path, t, tid, sev)
    db_event(conn, 'realtime_threat', '%s in %s' % (t, path))
    rr = t.replace('.recurring', '').split('.')[-1]
    if t.split('.')[-1] in REPORT_ONLY:
        # Content rules (injected SEO): alert only, same as the scanner.
        # eval_decoded_payload is also a TwoSigns rule: apply-policy decides.
        if rr not in TWO_SIGN_RULES:
            log.warning('THREAT id=%s LEFT IN PLACE at %s: report-only rule, review it', tid, path)
            return
    if rr in TWO_SIGN_RULES and not (full or address or genuine):
        # SERV-86: TwoSigns.php decides, in apply-policy, for every engine:
        # two independent signs act, one reports.
        apply_policy(conn, path, tid, sev)
        return
    if rr in PREVENT_REPORT:
        # SERV-45 name-or-folder-only rules: the name is not proof (R1.4).
        log.warning('THREAT id=%s LEFT IN PLACE at %s: report-only rule, review it', tid, path)
        prevent_record(conn, 'quarantine', path, rr, 'left in place', 'report',
                       'report-only rule: left for review', tid)
        return
    if (rr in MONITOR_REPORT or full or address or genuine
            or (weak and _WFLOGS.search(path.replace('\\', '/')))):
        # Recorded on the row as well: the rule acts in a scan without ClamAV,
        # so its name alone would not keep contain-active off this file.
        log.warning('THREAT id=%s LEFT IN PLACE at %s: this rule only reports here, review it', tid, path)
        try:
            conn.execute('UPDATE threats SET action_taken=? WHERE id=?', (FLAGGED_ONLY, tid))
            conn.commit()
        except sqlite3.Error as e:
            log.warning('flag id=%s: %s', tid, e)
        return
    if rr in REPORT_RULES:
        # The SERV-61 review rules, and any report-only rule on a file that
        # came back: '.recurring' hid the rule's name from the check above, so
        # a returning page went to the policy.
        log.warning('THREAT id=%s LEFT IN PLACE at %s: report-only rule, review it', tid, path)
        return
    if indicator_rule(t):
        # December indicators go to the policy in bursts: one PHP start for
        # up to PREVENT_BATCH of them (R1.13), flushed within a second.
        if not _prevent_pending:
            _prevent_first[0] = time.time()
        _prevent_pending.append((tid, path, sev))
        if len(_prevent_pending) >= PREVENT_BATCH:
            prevent_flush(conn)
        return
    apply_policy(conn, path, tid, sev)


def _already_left(conn, path, name):
    """Is this weak finding already on the list, left in place? Then it is not listed again."""
    try:
        return conn.execute("SELECT 1 FROM threats WHERE file_path=? AND threat_name=? AND status='active' "
                            "AND action_taken LIKE ? LIMIT 1", (path, name, FLAGGED_ONLY + '%')).fetchone() is not None
    except Exception:
        return False


def _seen_before(path):
    """Was a threat already recorded at this exact path and acted on?

    Opens its own short-lived connection rather than taking one as an
    argument, so the call sites stay readable; the query is indexed and runs
    only when something has already matched or a sentinel fired, not on every
    event.
    """
    try:
        c = db_connect()
        if c is None:
            return False
        row = c.execute(
            "SELECT 1 FROM threats WHERE file_path = ? "
            "AND status IN ('quarantined','deleted','resolved') LIMIT 1",
            (path,)).fetchone()
        c.close()
        return row is not None
    except Exception:
        # A failed lookup must not be read as "never seen". Treating it as
        # not-seen only loses the escalation; treating it as seen would mark
        # every first detection a recurrence.
        return False

def _php_binary():
    """A PHP CLI that exists, or None.

    The daemon runs from cron/systemd with a minimal PATH, so `php` alone is
    not safe to rely on. cPanel's own build is checked first because it is the
    one the rest of the product runs under.
    """
    import glob
    # SERV-140: plain Linux names its PHP by version (Debian /usr/bin/php8.2)
    # or under remi (/opt/remi/php83/root/usr/bin/php); newest first.
    extra = sorted(glob.glob('/usr/bin/php[0-9]*'), reverse=True) \
        + sorted(glob.glob('/opt/remi/php*/root/usr/bin/php'), reverse=True)
    for p in ['/usr/local/cpanel/3rdparty/bin/php', '/usr/bin/php',
              '/usr/local/bin/php', '/opt/cpanel/ea-php82/root/usr/bin/php',
              '/opt/cpanel/ea-php81/root/usr/bin/php'] + extra:
        if re.search(r'(?:cgi|fpm)$', p):
            continue
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def apply_policy(conn, path, tid, sev):
    """Contain a real-time detection using the SAME policy as the scanner.

    THE BUG THIS FIXES
    ------------------
    Real-time detection recorded the threat, logged it, raised an event --
    and then did this, and only this:

        if db_get(conn, 'auto_quarantine') == '1':
            quarantine(conn, path, tid)

    Two things were wrong with it.

      1. It was a plain move, with no notion of severity. The scanner deletes
         anything critical or high (policy_high_action defaults to 'delete')
         and quarantines the rest with an expiry. Real time never deleted
         anything, so the two engines treated the same file differently
         depending on which one happened to find it.

      2. When the gate read anything other than '1' it did NOTHING AT ALL --
         no quarantine, no disable, no flag. The monitor identified live
         malware, wrote a row about it, and left the file executable on the
         server. That is the whole complaint: a real-time detector that does
         not contain anything is an alarm, not a defence.

    It also skipped the mass-detection bound, report-only feeds, the
    disable-before-acting step, and the owner/mode capture a restore needs.
    All of those live in Scanner::applyThreatPolicy.

    So this does not reimplement the policy; it CALLS it. One set of rules in
    one language. A second copy in Python would have drifted from the first
    the next time either changed.

    Returns the action taken, as a string.
    """
    php = _php_binary()
    cli = os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php')

    if php and os.path.isfile(cli):
        try:
            # stdout=PIPE/universal_newlines rather than capture_output/text:
            # cPanel hosts run RHEL-family Python 3.6, where neither keyword
            # exists. scripts/check-python-compat.py pins this.
            r = subprocess.run([php, cli, 'apply-policy', str(tid)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=120)
            out = (r.stdout or '').strip().splitlines()
            payload = {}
            if out:
                try:
                    payload = json.loads(out[-1])
                except ValueError:
                    payload = {}
            action = str(payload.get('action', '') or '')
            reason = str(payload.get('reason', '') or '')

            if r.returncode == 0 and action:
                if action == 'none':
                    log.warning('THREAT id=%s LEFT IN PLACE: %s', tid, reason or 'policy declined')
                else:
                    log.info('Policy applied to id=%s: %s%s', tid, action,
                             (' (%s)' % reason) if reason else '')
                return action

            log.error('apply-policy failed for id=%s (rc=%s): %s',
                      tid, r.returncode, (r.stderr or '').strip()[:200])
        except subprocess.TimeoutExpired:
            log.error('apply-policy timed out for id=%s', tid)
        except Exception as e:
            log.error('apply-policy could not run for id=%s: %s', tid, e)
    else:
        log.error('apply-policy unavailable (php=%s cli=%s)', php, os.path.isfile(cli))

    if is_htaccess(path):
        quarantine(conn, path, tid)     # declines, and says so
        return 'flagged'
    if archive_left(conn, path, tid):
        return 'flagged'

    # Without the policy nobody weighs the signs (Scanner::packageStop()), so
    # in an update's folder, and for wordpress.org's own content, it stays.
    data = b''
    try:
        with account_open(path) as fh:
            data = fh.read(MAX_SZ)
        own = known_official(data)
    except OSError:
        own = False
    name = _threat_name(conn, tid)
    # SERV-214: with the policy out of reach the monitor weighs the second sign
    # itself: a file that could run what it decodes (encoded_sink) goes on to
    # the containment below, as in 4.42.3. Anything else is only an encoded string.
    if encoded_rule(name) and not (data and encoded_sink(code_only(data))):
        # SERV-209: an encoded string alone never moves a file.
        log.warning('THREAT id=%s LEFT IN PLACE at %s: the policy could not be reached, and all that was seen is an encoded string', tid, path)
        return 'none'
    if own or ((weak_name(name) or _single_name(name)) and (_P_SOFTWARE.search(path.replace('\\', '/')) or _P_COREFILE.search(path))) or (_P_UPDATE.search(path.replace('\\', '/')) and not _threat_name(conn, tid).startswith('SG.Learned.exact.')):
        log.warning('THREAT id=%s LEFT IN PLACE at %s: the policy could not be reached, and the file is %s', tid, path,
                    "wordpress.org's own" if own else 'part of a plugin, a theme or an update')
        return 'none'
    if re.search(r'/wp-includes/(?:user|pluggable)\.php\Z', path):
        log.warning('THREAT id=%s LEFT IN PLACE at %s: the policy could not be reached, and no page of the site loads without it', tid, path)
        return 'none'

    # A December indicator with "Stop reinfection automatically" on: the
    # policy could not be reached, so quarantine it here -- never delete --
    # and say so where the operator looks (SERV-45 failure behaviour).
    rule = indicator_rule(_threat_name(conn, tid))
    if rule:
        on = prevent_enabled(conn)
        if on:
            ok = quarantine(conn, path, tid)
            prevent_record(conn, 'quarantine', path, rule,
                           'quarantined' if ok else 'left in place', 'done' if ok else 'failed',
                           'quarantined by the monitor: the PHP policy could not be reached' if ok
                           else 'the PHP policy could not be reached and the move failed', tid)
            return 'quarantined' if ok else 'failed'
        prevent_record(conn, 'quarantine', path, rule, 'left in place',
                       'skipped' if on is None else 'report',
                       'the auto_prevent setting could not be read' if on is None
                       else 'Stop reinfection automatically is off', tid)

    # FALLBACK. The policy could not be consulted, so fall back to the
    # containment this code has always had rather than leave a known-malicious
    # file untouched. The operator's switch is still honoured -- quarantining
    # against an explicit "off" would be acting without consent -- but when it
    # is off we now say so in the log instead of silently doing nothing.
    if db_get(conn, 'auto_quarantine') == '1':
        log.warning('Falling back to plain quarantine for id=%s', tid)
        quarantine(conn, path, tid)
        return 'quarantined'

    log.warning('THREAT id=%s LEFT IN PLACE at %s: auto_quarantine is off and the '
                'policy could not be reached', tid, path)
    return 'none'


def is_htaccess(path):
    """True when the last path component is .htaccess, in any case.

    The same test as HtaccessGuard::covers(). The fallback below never moves
    such a file: taking it away breaks the site it configures.
    """
    return path.rsplit('/', 1)[-1].lower() == '.htaccess'


_pathguard = None


def guard():
    """daemon/pathguard.py: the one way a file is changed for a finding. Loaded by
    its path, so it works however this file was started or imported."""
    global _pathguard
    if _pathguard is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            'sg_pathguard', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pathguard.py'))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _pathguard = mod
    return _pathguard


def note_identity(conn, path, tid):
    """Owner, group and mode, for the restore, while the file still has them.

    0000 is the policy's own doing, when it disabled the file and then failed:
    the mode it recorded before that is kept.
    """
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return
        conn.execute('UPDATE threats SET orig_uid=?, orig_gid=?, prev_mode=COALESCE(?, prev_mode) WHERE id=?',
                     (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode) or None, tid))
        # Not held open: the move that follows can be a long copy.
        conn.commit()
    except (OSError, sqlite3.OperationalError) as e:
        # A database no newer PHP has opened yet has no such columns.
        log.warning('Owner and mode of %s were not recorded: %s', path, e)


def real_path(path):
    """Where the file is when a link leads to it, or None if that is another file."""
    try:
        real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
        a, b = os.lstat(real), os.lstat(path)
        return real if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) else None
    except OSError:
        return None


def note_taken(conn, dest, real, tid):
    """The hash of the bytes in quarantine, and where they came from. The
    finding's own hash is from the detection; the file may have changed since."""
    try:
        h = hashlib.sha256()
        with open(dest, 'rb') as fh:
            for b in iter(lambda: fh.read(1 << 20), b''):
                h.update(b)
        got = h.hexdigest()
    except OSError:
        got = None
    try:
        conn.execute('UPDATE threats SET quarantine_hash=?, orig_real=?, restore_refused=NULL WHERE id=?', (got, real, tid))
        conn.commit()
    except (sqlite3.Error, ValueError) as e:
        log.warning('The hash of %s was not recorded: %s', dest, e)


# Scanner::ARCHIVE_RX and Scanner::archiveLeftInPlace().
_ARCHIVE = re.compile(r'\.(?:tar|tgz|tbz2?|txz|gz|bz2|xz|zst|lz4|lzma|zip|7z|rar|jpa|wpress|daf)'
                      r'(?:\.(?:bak|old|orig|copy|save|part|\d{1,3}))?\Z', re.I)


def archive_left(conn, path, tid):
    """An archive is reported, never moved, whichever rule hit (SERV-56).

    True when it was left; the finding then says so. A PHP script that only
    has an archive's name is not one.
    """
    if not _ARCHIVE.search(path):
        return False
    if _threat_name(conn, tid).startswith('SG.'):
        try:
            with account_open(path) as fh:
                if fh.read(64).lstrip(b'\xef\xbb\xbf \t\r\n').startswith(b'<?'):
                    return False
        except OSError:
            pass
    log.warning('THREAT id=%s REPORTED, NOT MOVED at %s: an archive is only reported', tid, path)
    try:
        conn.execute("UPDATE threats SET action_taken='flagged: report only' WHERE id=?", (tid,))
        conn.execute("UPDATE threats SET detail=? WHERE id=? AND COALESCE(detail,'') NOT LIKE 'Reported, not moved%'",
                     ('Reported, not moved: an archive (%s) with a match inside it. Nothing in an archive runs from '
                      'where it is, and it may be a whole backup: look inside it and decide'
                      % os.path.basename(path), tid))
        conn.commit()
    except (sqlite3.Error, ValueError) as e:
        log.warning('id=%s: the finding does not say that it was only reported: %s', tid, e)
    return True


def nginx_cache_note(path):
    """Have the account's ea-nginx cache emptied: NginxCache::note(). Never holds the monitor up."""
    if not os.path.isdir('/etc/nginx/ea-nginx'):
        return
    php = _php_binary()
    cli = os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php')
    if not php or not os.path.isfile(cli):
        log.warning('The web cache was not cleared after %s was taken away: no PHP to do it with', path)
        return
    try:
        subprocess.run([php, cli, 'nginx-cache', '--note', path],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    except Exception as e:
        log.warning('The web cache was not cleared after %s was taken away: %s', path, e)


def quarantine(conn, path, tid):
    if archive_left(conn, path, tid):
        return False
    why = trusted_keep(conn, path)
    if why:
        log.warning('THREAT id=%s LEFT IN PLACE at %s: JetBackup is trusted (%s); never moved', tid, path, why)
        return False
    if is_htaccess(path):
        log.warning('THREAT id=%s LEFT IN PLACE at %s: .htaccess is not moved '
                    'automatically; review it and act on it individually', tid, path)
        return False
    day  = datetime.date.today().strftime('%Y-%m-%d')
    base = db_get(conn,'quarantine_dir') or os.path.join(SG_ROOT,'quarantine')
    qd   = os.path.join(base, day)
    try:
        os.makedirs(qd, 0o700, exist_ok=True)
        name = os.path.basename(path) + f'_{tid}.quarantine'
        dest = os.path.join(qd, name)
        # A move overwrites. The same finding quarantined twice in a day would
        # destroy the first copy.
        if os.path.lexists(dest):
            os.rename(dest, os.path.join(
                qd, '%s_%s.earlier-%s.quarantine' % (os.path.basename(path), tid, os.urandom(4).hex())))
        # Opened without a link, in the account it belongs to, and moved as
        # opened. A refusal leaves the file and the finding as they are.
        g = guard().run('stat', path)
        if not g.get('ok') or not g.get('exists'):
            log.warning('THREAT id=%s LEFT IN PLACE at %s: %s', tid, path, g.get('error', 'gone'))
            return False
        note_identity(conn, path, tid)
        real = g.get('real') or None
        m = guard().run('move', path, dest=dest, disable=False)
        if not m.get('ok'):
            log.warning('THREAT id=%s LEFT IN PLACE at %s: %s', tid, path, m.get('error'))
            return False
        nginx_cache_note(path)
        # The deadline is not set here; Quarantine::reconcile() sets it from
        # this time with the PHP policy.
        try:
            conn.execute("UPDATE threats SET status='quarantined',action_taken='quarantine',"
                         "resolved_at=strftime('%s','now'),"
                         "quarantined_at=CAST(strftime('%s','now') AS INTEGER),"
                         "quarantine_path=?,quarantine_expires_at=NULL,"
                         "quarantine_state=NULL,quarantine_note=NULL WHERE id=?", (dest, tid))
        except sqlite3.OperationalError:
            # A database no newer PHP has opened yet has no such columns.
            conn.execute("UPDATE threats SET status='quarantined',action_taken='quarantine',"
                         "resolved_at=strftime('%s','now') WHERE id=?", (tid,))
        conn.commit()
        note_taken(conn, dest, real, tid)
        log.info('Quarantined %s (id=%s) to %s', path, tid, dest)
        return True
    except Exception as e:
        log.warning('Quarantine failed %s: %s', path, e)
        return False

# -- SERV-45: stop reinfection automatically ---------------------------------
#
# The policy itself stays in PHP (Scanner::applyPreventPolicy). What lives here
# is what only a watcher can do: hand bursts of December indicators over in
# batches, notice a burst of 555/444 permission locks, and notice writes to
# wp-config.php and to WordPress core.
PREVENT_BATCH = 50          # ids per apply-policy call
PREVENT_WAIT = 1.0          # seconds a queued indicator may wait for company
PERM_BURST = 20             # mode locks in one account ...
PERM_WINDOW = 60            # ... within this many seconds is a burst (R2.2a)
PERM_CAP = 5000             # mode repairs per account per day (R2.6)
PERM_NEVER = {'wp-config.php', '.htaccess', '.user.ini', 'php.ini'}
CORE_AFTER = 300            # seconds from the first core write to the check (CoreIntegrity::DUE_AFTER)
WPCFG_DELAY = 5             # let the writer finish before reading wp-config.php
CORE_ROOT_FILES = WP_ROOT_CORE | {'index.php', 'xmlrpc.php'}
_prevent_pending = []       # (tid, path, sev)
_prevent_first = [0.0]
_perm = {}                  # account -> state
_wp_roots = {}              # dir -> WordPress root or ''
_core_q = {}                # install -> [first write, set(rel)]
_wpcfg_q = {}               # path -> first seen
_toolkit_q = {}             # toolkit folder -> [first seen, last write]
TOOLKIT_QUIET = 10          # seconds without a write before it is judged
TOOLKIT_WAIT = 60           # and at most this long after the first one
# ToolkitFolder::DIR.
_TOOLKIT_DIR = re.compile(r'^(.*?/(?:ALF[A]_DATA(?:__[0-9A-Fa-f]+)?|RIMURU))(?:/|\Z)')
_CGI_ON = re.compile(rb'^\s*(?:(?:Add|Set)Handler\s+[^\n]*cgi-script|Options\s[^\n]*(?<!-)ExecCGI)', re.M | re.I)
_link_q = {}                # links that appeared -> when (SERV-88)
LINK_MAX = 10000            # waiting; LinkWatch::MAX_LINKS
LINK_BATCH = 200            # per call of the scanner's own code
_LINK_HOME = re.compile(r'^(/(?:usr/)?home\d*/[^/]+)/(.+)\Z', re.S)


def link_note(path, now=None):
    """A link appeared. True when the path is a link: it is then never opened.

    Most links stay in their account (npm, releases): those are passed over
    here, from what the link says. The rest are judged by the scanner's own
    code, LinkWatch::judge(), so there is one verdict.
    """
    try:
        text = os.readlink(path)
    except (OSError, ValueError):
        return False
    m = _LINK_HOME.match(path)
    if m:
        to = os.path.normpath(os.path.join(os.path.dirname(path), text))
        inside = to.startswith(m.group(1) + '/') and not re.search(r'(?:^|/)(?!\.\.?/)[^/]+/+\.\.', text)
        at = m.group(1)
        for s in to[len(at) + 1:].split('/') if inside else ():
            at += '/' + s
            if os.path.islink(at):
                inside = False
                break
        if not inside:
            if len(_link_q) < LINK_MAX:
                _link_q.setdefault(path, time.time() if now is None else now)
            elif not _link_full[0]:
                _link_full[0] = True
                log.warning('NOT FULLY CHECKED: more than %d links appeared at once; the next scan reads the rest', LINK_MAX)
    return True


_link_full = [False]


def link_tick(now, php, cli):
    if not _link_q or now - min(_link_q.values()) < 2:
        return
    batch = list(_link_q)[:LINK_BATCH]
    for p in batch:
        del _link_q[p]
    if not _link_q:
        _link_full[0] = False
    if not php or not os.path.isfile(cli):
        log.error('link-check unavailable: %d link(s) not checked', len(batch))
        return
    try:
        r = subprocess.run([php, cli, 'link-check'] + batch, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           universal_newlines=True, timeout=300)
        log.info('links: %s', ((r.stdout or '').strip() or (r.stderr or '').strip())[:200])
    except Exception as e:
        log.error('link-check could not run: %s', e)


_cgi_dirs = {}


def _runs_cgi(d):
    """Does this folder's .htaccess have the server run scripts? One stat per event; read again when it changes."""
    try:
        st = os.lstat(d + '/.htaccess')
    except OSError:
        return False
    key = (st.st_mtime, st.st_size, st.st_ino)
    c = _cgi_dirs.get(d)
    if c is None or c[0] != key:
        if len(_cgi_dirs) >= 4096:
            _cgi_dirs.clear()
        c = _cgi_dirs[d] = (key, stat.S_ISREG(st.st_mode) and bool(_CGI_ON.search(_read_head(d + '/.htaccess') or b'')))
    return c[1]


def toolkit_note(path, now=None):
    """Something appeared in a hacker toolkit's folder (SERV-76).

    The folder is judged whole, by the scanner's own code, once its writing
    stops: one finding for it and one alert, not one per file. A name check
    only, on every event.
    """
    d = None
    if 'ALFA' '_DATA' in path or 'RIMURU' in path:
        m = _TOOLKIT_DIR.match(path.replace('\\', '/'))
        d = m.group(1) if m else None
    else:
        # Scripts may be run in this folder: are there any (SERV-88)? Asked
        # for every file in it, since the .htaccess may be there first.
        d = path.rsplit('/', 1)[0]
        if d.lower().endswith('/cgi-bin') or not _runs_cgi(d):
            d = None
    if not d or _excluded(d + '/'):
        return
    now = now if now is not None else time.time()
    if len(_toolkit_q) < 1000 or d in _toolkit_q:
        _toolkit_q.setdefault(d, [now, now])[1] = now


def toolkit_tick(now, php, cli):
    for d, (first, last) in list(_toolkit_q.items()):
        if now - last < TOOLKIT_QUIET and now - first < TOOLKIT_WAIT:
            continue
        del _toolkit_q[d]
        if os.path.islink(d) or not os.path.isdir(d) or not php or not os.path.isfile(cli):
            continue
        try:
            r = subprocess.run([php, cli, 'toolkit-check', d], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=300)
            log.warning('TOOLKIT folder %s: %s', d, ((r.stdout or '').strip() or (r.stderr or '').strip())[:200])
        except Exception as e:
            log.error('toolkit-check could not run for %s: %s', d, e)
        return      # one per tick: each may take a while, and events wait


_prevent_tick = [0.0, 0.0]  # last core flush, last heartbeat
_core_proc = [None]


def prevent_enabled(conn):
    """auto_prevent as set: True/False, or None when it could not be read."""
    try:
        row = conn.execute("SELECT value FROM settings WHERE key='auto_prevent'").fetchone()
    except Exception:
        return None
    if row is None:
        return None
    return str(row[0]).strip() == '1'


def _threat_name(conn, tid):
    try:
        row = conn.execute('SELECT threat_name FROM threats WHERE id=?', (tid,)).fetchone()
        return str(row[0]) if row else ''
    except Exception:
        return ''


def _account(path):
    m = re.match(r'^/(?:usr/)?home\d*/([^/]+)/', path)
    return m.group(1) if m else ''


def prevent_record(conn, kind, path, rule, action, status, detail, tid=None,
                   old_mode=None, new_mode=None):
    """One prevent_actions row (Prevent::record). Never raises."""
    try:
        conn.execute('INSERT INTO prevent_actions(at,kind,path,cpanel_user,rule,action,status,'
                     'detail,threat_id,old_mode,new_mode) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                     (int(time.time()), kind, path, _account(path), rule, action, status,
                      (detail or '')[:2000], tid, old_mode, new_mode))
        conn.commit()
    except Exception as e:
        log.error('prevent: could not record %s on %s: %s', kind, path, e)


def wp_root_of(path):
    """Prevent::wpRoot(): the dir holding wp-load.php and wp-includes/, or None."""
    d = path.rstrip('/')
    if not os.path.isdir(d) or os.path.islink(d):
        d = os.path.dirname(d)
    seen = []
    for _ in range(12):
        if not d or d == '/' or d == '.':
            break
        if d in _wp_roots:
            r = _wp_roots[d]
            for x in seen:
                _wp_roots[x] = r
            return r or None
        seen.append(d)
        if os.path.isfile(d + '/wp-load.php') and os.path.isdir(d + '/wp-includes'):
            if len(_wp_roots) > 8192:
                _wp_roots.clear()
            for x in seen:
                _wp_roots[x] = d
            return d
        if re.match(r'^/home\d*/[^/]+$', d):
            break
        d = os.path.dirname(d)
    for x in seen:
        _wp_roots[x] = ''
    return None


def prevent_flush(conn, force=True):
    """Hand queued December indicators to the PHP policy, in one call."""
    if not _prevent_pending:
        return
    if not force and time.time() - _prevent_first[0] < PREVENT_WAIT:
        return
    batch = _prevent_pending[:PREVENT_BATCH]
    del _prevent_pending[:PREVENT_BATCH]
    _prevent_first[0] = time.time()
    php = _php_binary()
    cli = os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php')
    done = set()
    if php and os.path.isfile(cli):
        try:
            r = subprocess.run([php, cli, 'apply-policy'] + [str(b[0]) for b in batch],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               universal_newlines=True, timeout=300)
            for line in (r.stdout or '').splitlines():
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                done.add(int(o.get('id', 0)))
                log.info('Policy applied to id=%s: %s%s', o.get('id'), o.get('action'),
                         (' (%s)' % o['reason']) if o.get('reason') else '')
        except Exception as e:
            log.error('apply-policy batch could not run: %s', e)
    for tid, path, sev in batch:
        if tid not in done:
            apply_policy(conn, path, tid, sev)     # one at a time, with its fallback
    if _prevent_pending:
        prevent_flush(conn)


def perm_event(conn, path, now=None):
    """An ATTRIB event: count 0555 dirs / 0444 files; repair in a burst (R2).

    A stat and nothing else -- the file is never opened for this.
    """
    now = now if now is not None else time.time()
    try:
        st = os.lstat(path)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    isdir = stat.S_ISDIR(st.st_mode)
    mode = st.st_mode & 0o777
    if (isdir and mode != 0o555) or (not isdir and (mode != 0o444 or not stat.S_ISREG(st.st_mode))):
        return
    base = path.rsplit('/', 1)[-1]
    if base.lower() in PERM_NEVER or base in PERM_NEVER:
        return
    acct = _account(path)
    if not acct or wp_root_of(path) is None:
        return
    day = time.strftime('%Y-%m-%d', time.localtime(now))
    s = _perm.get(acct)
    if s is None or s['day'] != day:
        s = _perm[acct] = {'day': day, 'count': 0, 'capped': False, 'events': [], 'burst_until': 0.0}
    s['events'] = [e for e in s['events'] if now - e[0] <= PERM_WINDOW]
    s['events'].append((now, path))
    if now >= s['burst_until'] and len(s['events']) < PERM_BURST:
        return
    s['burst_until'] = now + PERM_WINDOW
    pending, s['events'] = s['events'], []
    on = prevent_enabled(conn)
    if not on:
        prevent_record(conn, 'permission', pending[-1][1], 'permission_burst', 'left in place',
                       'skipped' if on is None else 'report',
                       '%d permission lock(s) in account %s left in place: %s'
                       % (len(pending), acct, 'the auto_prevent setting could not be read' if on is None
                          else 'Stop reinfection automatically is off'))
        return
    for _, p in pending:
        if s['count'] >= PERM_CAP:
            if not s['capped']:
                s['capped'] = True
                db_event(conn, 'prevent_perm_cap',
                         'Permission repair stopped for account %s: %d changes today, the daily cap. '
                         'Something is still locking files; look at this account by hand.'
                         % (acct, PERM_CAP), 'critical')
                prevent_record(conn, 'permission', p, 'permission_burst', 'stopped', 'skipped',
                               'daily cap of %d mode repairs reached for this account' % PERM_CAP)
            return
        try:
            st = os.lstat(p)
        except OSError:
            continue
        isdir = stat.S_ISDIR(st.st_mode)
        old = st.st_mode & 0o777
        want = 0o755 if isdir else 0o644
        if old != (0o555 if isdir else 0o444):
            continue
        try:
            r = guard().run('chmod', p, mode=want, **{'from': old})
            if not r.get('changed'):
                prevent_record(conn, 'permission', p, 'permission_burst', 'mode %o -> %o' % (old, want),
                               'failed', 'not done: %s' % r.get('error', 'the mode changed in the meantime'))
                continue
            s['count'] += 1
            prevent_record(conn, 'permission', p, 'permission_burst', 'mode %o -> %o' % (old, want),
                           'done', 'part of a burst of permission locks in account %s' % acct,
                           None, old, want)
        except OSError as e:
            prevent_record(conn, 'permission', p, 'permission_burst', 'mode %o -> %o' % (old, want),
                           'failed', 'chmod failed: %s' % e)


def prevent_note_write(path):
    """Note a wp-config.php or core write for the periodic checks."""
    p = path.replace('\\', '/')
    base = p.rsplit('/', 1)[-1]
    now = time.time()
    if base == 'wp-config.php':
        _wpcfg_q.setdefault(p, now)
        return
    root = None
    for seg in ('/wp-admin/', '/wp-includes/'):
        i = p.find(seg)
        if i > 0:
            root = p[:i]
            break
    if root is None and base in CORE_ROOT_FILES:
        root = p.rsplit('/', 1)[0]
    if root is None or wp_root_of(root + '/wp-load.php') != root:
        return
    # From the FIRST write: a check that waited for quiet could be put off for
    # ever by whoever kept writing (SERV-84).
    q = _core_q.setdefault(root, [now, set()])
    if len(q[1]) < 2000:
        q[1].add(p[len(root) + 1:])


def prevent_tick(conn, now=None):
    """Called from the event loop: flush batches, run due checks, heartbeat."""
    now = now if now is not None else time.time()
    prevent_flush(conn, force=False)
    php = _php_binary()
    cli = os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php')
    toolkit_tick(now, php, cli)
    link_tick(now, php, cli)
    inventory_tick(now, php, cli)
    for p, t in list(_wpcfg_q.items()):
        if now - t < WPCFG_DELAY:
            continue
        del _wpcfg_q[p]
        if php and os.path.isfile(cli):
            try:
                subprocess.run([php, cli, 'wpconfig-check', p], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=50)
            except Exception as e:
                log.error('wpconfig-check could not run for %s: %s', p, e)
    if now - _prevent_tick[0] >= 30 and _core_q:
        _prevent_tick[0] = now
        for root, (t, rels) in list(_core_q.items()):
            try:
                row = conn.execute('SELECT paths, last_write FROM core_queue WHERE install_path=?', (root,)).fetchone()
                have = set(json.loads(row[0])) if row and row[0] else set()
                merged = sorted(have | rels)[:2000]
                conn.execute('INSERT OR REPLACE INTO core_queue(install_path,last_write,paths) VALUES(?,?,?)',
                             (root, min(int(t), row[1]) if row else int(t), json.dumps(merged)))
                conn.commit()
                del _core_q[root]
            except Exception as e:
                log.error('core queue write failed for %s: %s', root, e)
    if now - _prevent_tick[1] >= 60:
        _prevent_tick[1] = now
        db_set(conn, 'rt_heartbeat', str(int(now)))
        try:
            due = conn.execute('SELECT 1 FROM core_queue WHERE last_write <= ?'
                               ' UNION ALL SELECT 1 FROM core_pending WHERE next_at <= ?'
                               ' UNION ALL SELECT 1 FROM core_update WHERE next_at > 0 AND next_at <= ? LIMIT 1',
                               (int(now) - CORE_AFTER, int(now), int(now))).fetchone()
        except Exception:
            due = None
        running = _core_proc[0] is not None and _core_proc[0].poll() is None
        if due and not running and php and os.path.isfile(cli):
            try:
                _core_proc[0] = subprocess.Popen(['nice', '-n', '19', php, cli, 'core-check', '--due'],
                                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception as e:
                log.error('core-check --due could not start: %s', e)


def publish_accounts(conn, wds, paths):
    """How many accounts have no watched directory at all (R1.14)."""
    accts = set()
    for base in paths:
        try:
            for n in os.listdir(base):
                if os.path.isdir(os.path.join(base, n, 'public_html')):
                    accts.add(os.path.join(base, n))
        except OSError:
            continue
    watched = set()
    for d in wds.values():
        for a in accts:
            if d == a or d.startswith(a + '/'):
                watched.add(a)
                break
    db_set(conn, 'rt_accounts_total', str(len(accts)))
    db_set(conn, 'rt_accounts_unwatched', str(len(accts - watched)))


# -- System sweep ----------------------------------------------------------
#
# A file scanner never sees malware that has deleted its own program. The
# December 2026 compromise ran miners from /dev/shm and ~/.local, deleted the
# binaries, hid them behind a bind mount over /proc/<pid>, and restarted them
# from a hidden /etc/cron.d dotfile, encoded crontab lines and a systemd unit.
# Looked for once a minute; reading a few small files and /proc links only.
_last_sweep = 0
_last_cron_sweep = 0
_swept = set()
SWEEP_EXE = re.compile(r'^(?:/dev/shm/|/tmp/|/var/tmp/|/usr/lib/\.)')
# A customer's own ~/.local holds real programs, and upgrading one in place
# leaves it running from a deleted file. Reported, never paused.
SWEEP_LOCAL = re.compile(r'^/home/[^/]+/\.local/.* \(deleted\)$')
SWEEP_CRON = re.compile(rb'base64\s+-d\s*\|\s*(?:ba)?sh|/dev/shm/', re.I)
SWEEP_UNIT = re.compile(rb'mount\s+--bind\s+/proc/', re.I)

# SERV-126 (CronDaemon.php): a php daemon that a user crontab restarts every
# minute from a hidden hex-named file in a home, /tmp or /var/tmp.
CRON_HEXDOT = re.compile(r'^\.[0-9a-f]{16,}$', re.I)
CRON_PLACE = re.compile(r'^(?:/home\d*/[^/]+/|/tmp/|/var/tmp/|/dev/shm/|/run/shm/)(?:[^/]+/)*\.[0-9a-f]{16,}$', re.I)
CRON_LINE = re.compile(r'\bphp(?:-cli)?[\d.]*\b[^\n]*?[\'"]?((?:/[^\s\'"/]+)*/\.[0-9a-f]{16,})[\'"]?', re.I)
CRON_REL = re.compile(r'(?:\bcd\s+[\'"]?([^\s\'";&|]+)[\'"]?\s*(?:&&|;)[^\n]*?)?\bphp(?:-cli)?[\d.]*\b[^\n]*?(?<=\s)[\'"]?((?:[^\s\'"/]+/)*\.[0-9a-f]{16,})[\'"]?(?=\s|$|;|&|>|\|)', re.I)
CRON_PLACE_DIR = re.compile(r'^(?:/home\d*/[^/]+|/tmp|/var/tmp|/dev/shm|/run/shm)(?:/.*)?$')
CRON_CWD_LIST_MAX = 5000


def cron_hex_home(d):
    """A home/tmp/shm folder holding a hidden hex-named file, or a crontab target's folder (SERV-165)."""
    d = d.rstrip('/')
    if not CRON_PLACE_DIR.match(d):
        return False
    if any(os.path.dirname(t) == d for t in list(_cron_targets)):
        return True
    try:
        it = os.scandir(d)
    except OSError:
        return False
    try:
        for n, e in enumerate(it):
            if n >= CRON_CWD_LIST_MAX:
                break
            if CRON_HEXDOT.match(e.name) and e.is_file(follow_symlinks=False):
                return True
    finally:
        try:
            it.close()
        except AttributeError:
            pass
    return False


CRON_JETBACKUP_TITLE = re.compile(r'^jetbackup\d*d(?:-[a-z]+)?(?:\s|$)')


def cron_jetbackup_process(uid, cwd, exe, title):
    """CronDaemon::jetBackupProcess(): JetBackup's title, root, verified package binary, not the family's place."""
    return (bool(CRON_JETBACKUP_TITLE.match(title)) and not cwd.endswith(' (deleted)')
            and not cron_hex_home(cwd.rstrip('/')) and trusted_process(uid, exe))


def cron_renamed_suspect(uid, cwd, exe):
    """Mirror of CronDaemon::renamedSuspect() (Shakaal 59)."""
    if uid != 0:
        return True
    if cwd.endswith(' (deleted)'):
        return True
    c = cwd[:-10] if cwd.endswith(' (deleted)') else cwd
    c = c.rstrip('/')
    if c and CRON_PLACE_DIR.match(c):
        return True
    e = exe[:-10] if exe.endswith(' (deleted)') else exe
    if e and (exe.endswith(' (deleted)') or CRON_PLACE_DIR.match(os.path.dirname(e))):
        return True
    return bool(c) and cron_hex_home(c)


CRON_PHP_EXE = re.compile(r'^(?:php|php-cli|php\d[\d.]*|ea-php\d+|lsphp)$', re.I)
CRON_SHAPE_MIN = 51200      # CronDaemon::SHAPE_MIN
CRON_SHAPE_LINES = 50       # CronDaemon::SHAPE_LINES
_cron_targets = {}


def cron_daemon_shape(c):
    """CronDaemon::shape(): a few lines of PHP over 50 KB with fork, setsid and a command runner."""
    if len(c) < CRON_SHAPE_MIN or b'<?' not in c or c.rstrip(b'\r\n').count(b'\n') > CRON_SHAPE_LINES:
        return False
    low = c.lower()
    return b'pcntl_fork' in low and b'posix_setsid' in low and (b'proc_open' in low or b'shell_exec' in low)


def cron_daemon_file(path):
    """CronDaemon::judge() for a hidden hex-named file: (rule, severity) or None."""
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        if os.path.getsize(path) < CRON_SHAPE_MIN:
            return None
        with account_open(path) as fh:
            c = fh.read(1048576)
    except Exception:
        return None
    return ('cron_php_daemon', 'critical') if cron_daemon_shape(c) else None


def cron_daemon_sweep(root=''):
    """CronDaemon::crontabs() and ::processes(): [(kind, what)]; ('not_checked', where) when unreadable."""
    out = []
    # No spool at all is no crontab to find; one that cannot be listed is not checked.
    # Both layouts (SERV-162): RHEL /var/spool/cron/<user>, Debian and Ubuntu
    # /var/spool/cron/crontabs/<user>. Only the first was read. 1,000 files in all.
    crontabs = []
    for layout in ('/var/spool/cron', '/var/spool/cron/crontabs'):
        if not os.path.exists(root + layout):
            continue
        try:
            names = sorted(os.listdir(root + layout))
        except OSError:
            out.append(('not_checked', layout))
            continue
        for n in names:
            f = root + layout + '/' + n
            if os.path.islink(f) or not os.path.isfile(f):
                continue
            crontabs.append((layout, n, f))
    if len(crontabs) > 1000:
        out.append(('not_checked', '/var/spool/cron: more than 1000 crontabs'))
        crontabs = crontabs[:1000]
    for layout, n, f in crontabs:
        try:
            with open(f, 'rb') as fh:
                txt = fh.read(65536).decode('utf-8', 'replace')
        except OSError:
            out.append(('not_checked', layout + '/' + n))
            continue
        for line in txt.splitlines():
            t = line.strip()
            if not t or t.startswith('#'):
                continue
            m = CRON_LINE.search(t)
            target = ''
            if m and CRON_PLACE.match(m.group(1)):
                target = m.group(1)
            else:
                r = CRON_REL.search(t)
                if r:
                    home = '/home/' + n
                    d = r.group(1) or '~'
                    d = home if d in ('~', '$HOME') else (home + d[1:] if d.startswith('~/') else (d if d.startswith('/') else home + '/' + d))
                    cand = d.rstrip('/') + '/' + r.group(2)
                    if CRON_PLACE.match(cand):
                        target = cand
            if target:
                _cron_targets[target] = t[:300]
                out.append(('cron_php_daemon_cron', '%s/%s: %s' % (layout, n, t[:300])))
    try:
        pids = [d for d in os.listdir(root + '/proc') if d.isdigit()] if os.path.exists(root + '/proc') else []
    except OSError:
        pids = []
        out.append(('not_checked', '/proc'))
    for d in pids:
        try:
            with open(root + '/proc/%s/cmdline' % d, 'rb') as fh:
                argv = fh.read(4096).rstrip(b'\0').split(b'\0')
            t = ''
            if len(argv) >= 2 and b'php' in os.path.basename(argv[0]).lower():
                t = next((a.decode('utf-8', 'replace') for a in argv[1:5] if CRON_PLACE.match(a.decode('utf-8', 'replace'))), '')
            elif b'php' not in os.path.basename(argv[0]).lower():
                # A changed process title hides the file; the binary still shows (Shakaal 27).
                try:
                    exe = os.path.basename(os.readlink(root + '/proc/%s/exe' % d))
                except OSError:
                    exe = ''
                if CRON_PHP_EXE.match(exe):
                    # SERV-165 / Shakaal 59: CronDaemon::renamedSuspect(), on what an
                    # attacker cannot fake; never on a vendor's name or unit.
                    try:
                        cwd = os.readlink(root + '/proc/%s/cwd' % d)
                    except OSError:
                        cwd = ''
                    try:
                        exep = os.readlink(root + '/proc/%s/exe' % d)
                    except OSError:
                        exep = ''
                    uid = -1
                    try:
                        with open(root + '/proc/%s/status' % d, 'rb') as fh:
                            mu = re.search(rb'^Uid:\s+(\d+)', fh.read(4096), re.M)
                        uid = int(mu.group(1)) if mu else -1
                    except OSError:
                        pass
                    title = argv[0].decode('utf-8', 'replace')
                    if cron_jetbackup_process(uid, cwd, exep, title):
                        continue
                    if cron_renamed_suspect(uid, cwd, exep):
                        t = 'a renamed PHP process in ' + (cwd[:-10] if cwd.endswith(' (deleted)') else cwd or '?')
            if not t:
                continue
            with open(root + '/proc/%s/stat' % d, 'rb') as fh:
                st = fh.read(1024)
            f = st[st.rfind(b')') + 1:].split()
            if len(f) < 2 or f[1] != b'1':
                continue
            try:
                vexe = os.readlink(root + '/proc/%s/exe' % d)
            except OSError:
                vexe = ''
            if vendor_service(root, d, vexe):
                continue
            out.append(('cron_php_daemon_process', 'PID %s runs %s' % (d, t)))
        except (OSError, ValueError):
            continue
    if len(_cron_targets) > 5000:
        _cron_targets.clear()
    return out


def system_sweep(conn, now=None, root=''):
    """Report signs of a compromise no file scan can see. Returns findings."""
    global _last_sweep
    now = now if now is not None else time.time()
    if now - _last_sweep < 60:
        return []
    _last_sweep = now
    found = []
    try:
        for line in open(root + '/proc/self/mounts'):
            mp = line.split()[1]
            if re.match(r'^/proc/\d+$', mp):
                found.append(('proc_hidden', mp, None, False))
    except OSError:
        pass
    try:
        pids = [d for d in os.listdir(root + '/proc') if d.isdigit()]
    except OSError:
        pids = []
    for d in pids:
        try:
            exe = os.readlink(root + '/proc/%s/exe' % d)
        except OSError:
            continue
        if SWEEP_EXE.match(exe):
            found.append(('proc_from_tmp', exe, int(d), exe.endswith(' (deleted)')))
        elif SWEEP_LOCAL.match(exe):
            found.append(('proc_from_home_local_deleted', exe, None, False))
    try:
        for n in os.listdir(root + '/etc/cron.d'):
            if n.startswith('.') and not trusted_silent(conn, '/etc/cron.d/' + n):
                found.append(('cron_hidden', '/etc/cron.d/' + n, None, False))
    except OSError:
        pass
    for base in ('/var/spool/cron', '/etc/systemd/system', '/usr/lib/systemd/system'):
        try:
            names = os.listdir(root + base)
        except OSError:
            continue
        unit = base != '/var/spool/cron'
        for n in names:
            if unit and not n.endswith('.service'):
                continue
            if trusted_silent(conn, base + '/' + n):
                continue
            try:
                with open(os.path.join(root + base, n), 'rb') as fh:
                    data = fh.read(65536)
            except OSError:
                continue
            if (SWEEP_UNIT if unit else SWEEP_CRON).search(data):
                found.append(('unit_hides_process' if unit else 'cron_decode_run',
                              base + '/' + n, None, False))
    # SERV-126, hourly: reported, never edited or killed.
    global _last_cron_sweep
    if now - _last_cron_sweep >= 3600:
        _last_cron_sweep = now
        for kind, what in cron_daemon_sweep(root):
            found.append((kind, what, None, False))
    for kind, what, pid, deleted in found:
        if (kind, what) in _swept:
            continue
        _swept.add((kind, what))
        if kind == 'not_checked':
            log.warning('SYSTEM SWEEP: %s not checked (unreadable)', what)
            continue
        log.critical('SYSTEM SWEEP %s: %s', kind, what)
        db_event(conn, 'system_compromise', '%s: %s' % (kind, what), 'critical')
        # Paused, never killed: a program that deleted itself and runs from a
        # temp folder is not something a real installer does, and SIGCONT
        # undoes it. Only with auto-quarantine on, as for files.
        if pid and deleted and db_get(conn, 'auto_quarantine') == '1':
            try:
                os.kill(pid, signal.SIGSTOP)
                log.warning('paused pid %s (%s); resume with: kill -CONT %s', pid, what, pid)
            except OSError:
                pass
    return found


def flush(conn):
    global _running
    db_set(conn,'rt_files_checked',str(_chk))
    db_set(conn,'rt_threats_found', str(_thr))
    db_set(conn,'rt_last_activity', str(int(time.time())))

    # Re-verify while running. Checking only at startup would let a licence that
    # lapses (or is revoked) keep the daemon alive indefinitely, since this
    # process can run for weeks.
    allowed, why = license_ok(conn)
    if not allowed:
        log.error('License no longer valid (%s) — stopping monitor', why)
        db_set(conn, 'rt_monitor_status', 'unlicensed')
        _running = False


# ── License gate ──────────────────────────────────────────────────────────────
# The daemon cannot validate a signed local key itself — that logic lives in
# PHP (License.php) and re-implementing the crypto here would mean two
# implementations to keep in sync and two chances to get it wrong. Instead PHP
# publishes its decision into the settings table and the daemon reads it.
#
# The staleness check matters: if PHP has not run for longer than FLAG_MAX_AGE
# the flag is treated as untrustworthy rather than as permission. Otherwise a
# customer could license once, delete the cron that refreshes the flag, and the
# daemon would keep running on a permission that is never re-verified.
FLAG_MAX_AGE = 3 * 86400          # 3 days — cron refreshes it hourly

def license_ok(conn):
    """(allowed, reason)"""
    ok    = db_get(conn, 'license_protection_ok', '')
    at    = db_get(conn, 'license_flag_at', '0')
    state = db_get(conn, 'license_status', 'Unknown')
    try:
        age = time.time() - int(at or 0)
    except ValueError:
        age = FLAG_MAX_AGE + 1

    if ok != '1':
        return False, f'license status: {state}'
    if age > FLAG_MAX_AGE:
        return False, (f'license flag is {int(age/86400)}d old — not re-verified. '
                       'Is the ServerScrub cron still installed?')
    return True, state

# -- Anomalous directory trees -----------------------------------------------
#
# Scanner::anomalyAdmits(), for os.walk. The kit of December 2026 left about
# 1,000,000 empty nested directories under one fake "well-known"; every walk
# here adds a watch per directory, so one such tree took the whole watch
# ceiling and every account walked after it went unwatched. A subtree is cut
# once ANOMALY_MIN_DIRS directories have been walked in it with fewer than one
# regular file per ANOMALY_MIN_FILES_PER of them. Same numbers as the scanner.
ANOMALY_MIN_DIRS = 10000
ANOMALY_MIN_FILES_PER = 100
ANOMALY_KEEP_FILES = 10
USERDATA_DIR = os.environ.get('SG_USERDATA_DIR', '')     # tests only; else the inventory (SERV-137)
_HOME_DIR = re.compile(r'^/(?:usr/)?home\d*/[^/]+$')
_docroots = None
_anomaly_logged = set()


def _docroot_set():
    """Every domain's documentroot from cPanel userdata, read once."""
    global _docroots
    if _docroots is not None:
        return _docroots
    out = set()
    if not USERDATA_DIR:
        for s in site_inventory().get('sites', []):
            d = str(s.get('docroot') or '').rstrip('/')
            if d:
                out.add(d)
        _docroots = out
        return out
    try:
        users = os.listdir(USERDATA_DIR)
    except OSError:
        users = []
    for u in users:
        try:
            names = os.listdir(os.path.join(USERDATA_DIR, u))
        except OSError:
            continue
        for n in names:
            f = os.path.join(USERDATA_DIR, u, n)
            if re.search(r'\.(?:cache|lock|json|db)$', n) or not os.path.isfile(f):
                continue
            try:
                if os.path.getsize(f) > 262144:
                    continue
                with open(f, 'rb') as fh:
                    m = re.search(rb'^\s*documentroot:\s*(.+)$', fh.read(), re.M)
            except OSError:
                continue
            if m:
                d = m.group(1).decode('utf-8', 'replace').strip().strip('"\'').rstrip('/')
                if d:
                    out.add(d)
    _docroots = out
    return out


_ANOMALY_CACHE = re.compile(r'[\\/](?:wp-content[\\/](?:cache|litespeed|wpo-cache|et-cache|w3tc-cache|'
                            r'uploads[\\/]cache)|lscache)$')   # Scanner::ANOMALY_CACHE_RE
_ANOMALY_WP = re.compile(r'[\\/]wp-content(?:[\\/](?:plugins|themes|uploads|mu-plugins))?$')
ANOMALY_PEEK_MAX = 2000          # Scanner::ANOMALY_PEEK_MAX
ANOMALY_SIBLINGS_MAX = 64        # Scanner::ANOMALY_SIBLINGS_MAX
ANOMALY_PROBE_MAX = 500          # Scanner::ANOMALY_PROBE_MAX
ANOMALY_JUNK_MIN = 100           # Scanner::ANOMALY_JUNK_MIN
_docroots_above = None


def _docroot_above_set():
    """Every docroot and every directory above one."""
    global _docroots_above
    if _docroots_above is not None:
        return _docroots_above
    out = set()
    for d in _docroot_set():
        p = d
        while p and p not in out:
            out.add(p)
            up = os.path.dirname(p)
            if up == p:
                break
            p = up
    _docroots_above = out
    return out


class AnomalyCut(object):
    """Counts one os.walk (top-down) and says where to stop descending.

    visit() is called for every (root, dirs, files) the walk yields, before
    anything else is done with it. It returns False for a directory inside a
    cut subtree (and empties `dirs`, so the walk goes no deeper), True
    otherwise. Memory is one frame per directory open on the current path.

    Same placement as Scanner::anomalyAdmits(): the TOPMOST sparse directory
    that may be cut -- never the root, a home, a directory directly in a home,
    a docroot or anything above one, public_html, wp-content or its plugins,
    themes, uploads and mu-plugins, nor one holding a non-empty file of its
    own. The first version cut the highest sparse directory that was not a
    home or docroot, which landed on wp-content, ~/tmp or ~/sites when the
    junk was walked first. Recognised page caches are walked, not counted.
    """

    def __init__(self, root, root_protected=True):
        self.root = root.rstrip(os.sep) or os.sep
        self.root_protected = root_protected
        self.stack = [[self.root, 0, 0]]
        self.cut = ''
        self.skip = ''
        self.cuts = []
        self.just_cut = False
        self._own = {}

    def _is_home(self, p):
        return bool(_HOME_DIR.match(p))

    def _has_own_file(self, d):
        """A non-empty regular file directly in d? One bounded read, cached."""
        if d in self._own:
            return self._own[d]
        if len(self._own) >= 4096:
            self._own.clear()
        has = False
        try:
            k = 0
            for e in os.scandir(d):
                k += 1
                if k > ANOMALY_PEEK_MAX:
                    has = True
                    break
                if e.is_file(follow_symlinks=False) and e.stat(follow_symlinks=False).st_size > 0:
                    has = True
                    break
        except OSError:
            has = True   # could not tell: do not cut what may hold content
        self._own[d] = has
        return has

    def _cuttable(self, i):
        p = self.stack[i][0]
        if (i == 0 or p == self.root) and self.root_protected:
            return False
        # A directory directly in a home may be cut: ~/well-known full of junk
        # took the whole watch cap when it could not. Real content beside the
        # junk is protected by _has_real_sibling() in _cut_at().
        if self._is_home(p):
            return False
        if os.path.basename(p) == 'public_html' or _ANOMALY_WP.search(p):
            return False
        if p in _docroot_above_set():
            return False
        return not self._has_own_file(p)

    def _subdirs(self, d):
        """Subdirectories of d (not symlinks), a sample of at most 65; None if unreadable."""
        key = ('subs', d)
        if key in self._own:
            return self._own[key]
        if len(self._own) >= 4096:
            self._own.clear()
        out = []
        try:
            k = 0
            for e in os.scandir(d):
                k += 1
                if k > ANOMALY_PEEK_MAX:
                    break     # a sample, as Scanner::anomalySubdirs()
                if e.is_dir(follow_symlinks=False):
                    out.append(e.path.rstrip(os.sep))
                    if len(out) > ANOMALY_SIBLINGS_MAX:
                        break
        except OSError:
            out = None
        self._own[key] = out
        return out

    def _junk_like(self, d):
        """No non-empty regular file in the first ANOMALY_PROBE_MAX entries, breadth first."""
        key = ('junk', d)
        if key in self._own:
            return self._own[key]
        if len(self._own) >= 4096:
            self._own.clear()
        queue, seen, junk = [d], 0, True
        try:
            while queue and seen < ANOMALY_PROBE_MAX and junk:
                for e in os.scandir(queue.pop(0)):
                    seen += 1
                    if seen >= ANOMALY_PROBE_MAX:
                        break
                    if e.is_symlink():
                        continue
                    if e.is_file(follow_symlinks=False):
                        if e.stat(follow_symlinks=False).st_size > 0:
                            junk = False
                            break
                    elif e.is_dir(follow_symlinks=False):
                        queue.append(e.path)
        except OSError:
            junk = False
        junk = junk and seen >= max(1, min(ANOMALY_JUNK_MIN, ANOMALY_MIN_DIRS // 100))
        self._own[key] = junk
        return junk

    def _has_real_sibling(self, subs, child):
        for x in subs:
            if x != child and not self._junk_like(x):
                return True
        return False

    def _cut_at(self, entering):
        n = len(self.stack)
        tot = [None] * n
        d = f = 0
        for i in range(n - 1, -1, -1):
            d += self.stack[i][1]
            f += self.stack[i][2]
            tot[i] = (d, f)
        if tot[0][0] < ANOMALY_MIN_DIRS:
            return -1
        def junky(i):
            return (tot[i][0] >= ANOMALY_MIN_DIRS and tot[i][1] * ANOMALY_MIN_FILES_PER < tot[i][0]
                    and self._cuttable(i))

        # Scanner::anomalyCutAt(): the first sparse directory that may be cut,
        # then down past any directory with a real subdirectory beside the
        # one being walked (assets/{css,js,well-known}), whatever readdir order.
        for i in range(n):
            if tot[i][0] < ANOMALY_MIN_DIRS:
                return -1
            if not junky(i):
                continue
            j = i
            while True:
                child = self.stack[j + 1][0] if j + 1 < n else entering
                down = j + 1 < n and junky(j + 1)
                subs = self._subdirs(self.stack[j][0])
                if subs is None or self._has_real_sibling(subs, child):
                    if down:
                        j += 1
                        continue
                    return -1
                return j
        return -1

    def visit(self, r, ds, fs):
        self.just_cut = False
        r = r.rstrip(os.sep) or os.sep
        if self.cut:
            if r.startswith(self.cut + os.sep):
                ds[:] = []
                return False
            self.cut = ''
        if self.skip:
            if r == self.skip or r.startswith(self.skip + os.sep):
                return True
            self.skip = ''
        if r == self.root:
            self.stack[0][2] = len(fs)
            return True
        if _ANOMALY_CACHE.search(r):
            self.skip = r
            return True
        parent = os.path.dirname(r)
        while len(self.stack) > 1 and self.stack[-1][0] != parent:
            done = self.stack.pop()
            self.stack[-1][1] += done[1]
            self.stack[-1][2] += done[2]
        self.stack[-1][1] += 1
        c = self._cut_at(r)
        if c < 0:
            self.stack.append([r, 0, len(fs)])
            return True
        at = self.stack[c][0]
        walked = sum(fr[1] for fr in self.stack[c:])
        del self.stack[c:]
        self.cut = at
        self.just_cut = True
        self.cuts.append((at, walked))
        if at not in _anomaly_logged:
            _anomaly_logged.add(at)
            log.warning('directory tree cut at %s after %d directories with almost no files: '
                        'not watched below there. Look at it; the December 2026 web-shell kit '
                        'left trees like this under a fake "well-known".', at, walked)
        ds[:] = []
        return False


def drop_watches_under(ino, wds, top):
    """Give back the watches a cut tree took, so the ceiling is not spent on it."""
    pre = top.rstrip(os.sep) + os.sep
    for wd, p in list(wds.items()):
        if p.startswith(pre):
            try:
                ino.rm_watch(wd)
            except Exception:
                pass
            del wds[wd]


EXTRA_ROOTS_MAX = 500


def inventory_extra_roots(paths):
    """Site document roots outside `paths`, to be watched as well. Plain
    Linux only (inventory source 'vhosts'): a site at /srv/site was in no
    watch root, so nothing written there was seen. Same rule as PHP's
    SiteInventory::extraRoots(): no top-level folder, nothing under /proc,
    /sys, /dev or /run, a root inside another once, at most 500."""
    inv = site_inventory()
    if inv.get('source') != 'vhosts':
        return []
    base = [p.rstrip('/') for p in paths if p]
    docs = sorted(set(str(x.get('docroot') or '') for x in (inv.get('sites') or []) if isinstance(x, dict)))
    out = []
    for d in docs:
        d = d.rstrip('/')
        if not d.startswith('/') or d.count('/') < 2:
            continue
        if d.startswith(('/proc/', '/sys/', '/dev/', '/run/')):
            continue
        if any(d == b or d.startswith(b + '/') for b in base + out):
            continue
        if not os.path.isdir(d):
            continue
        out.append(d)
        if len(out) >= EXTRA_ROOTS_MAX:
            break
    return out


def watch_paths(conn):
    raw = db_get(conn,'scan_paths','/home')
    paths = [p.strip() for p in raw.split(',') if p.strip() and os.path.isdir(p.strip())]
    return paths + inventory_extra_roots(paths)

SKIP = {'node_modules','.git','__pycache__','.svn'}

def add_watch_tree(conn, ino, wds, root, fl, limits, limiter, debouncer, enqueue=None):
    """Watch a directory that appeared after startup, and sweep what is in it.

    Returns the number of watches added.

    Bounded by the same rt_max_watches cap as the initial walk. Without the
    cap an attacker -- or a careless `git clone` -- could exhaust
    fs.inotify.max_user_watches by creating directories, and once that limit
    is hit the kernel refuses watches for the WHOLE tree, not just the new
    part. Declining to watch a new subtree loses that subtree; running out of
    watches loses the server.
    """
    if os.path.basename(root).startswith('.') and os.path.basename(root) not in ('.',):
        # Hidden directories are excluded from the initial walk, so including
        # them here would make coverage depend on whether a directory existed
        # when the daemon started. Kept consistent deliberately -- but the
        # FILES inside a hidden directory still reach handle() through the
        # parent's watch, and STASH in interesting() is what catches the
        # hex-named payload stash.
        return 0
    if os.path.basename(root) in limits['excludes']:
        return 0
    if BUILTIN_SKIP.search(root):
        return 0

    added = 0
    # The new directory is not a root anyone protected: if it is the junk
    # tree itself, it is the one cut.
    cutter = AnomalyCut(root, root_protected=False)
    for r, ds, fs in os.walk(root, followlinks=False):
        toolkit_note(r)
        if '.htaccess' in fs:
            toolkit_note(r + '/.htaccess')
        if not cutter.visit(r, ds, fs):
            if cutter.just_cut:
                drop_watches_under(ino, wds, cutter.cut)
            continue
        ds[:] = [d for d in ds
                 if d not in limits['excludes'] and not d.startswith('.')
                 and not BUILTIN_SKIP.search(os.path.join(r, d))]
        # A folder that appears while the server is running is the shape of
        # every December drop (wp-content/<hex>/, wp-includes/<hex>/), so the
        # new folder itself may go past the soft cap, up to what the kernel
        # and memory allow. Its subfolders may not: that is the git-clone case.
        lim = min(limits['max_watches'], _ceiling[0] or limits['max_watches'])
        if r == root:
            lim = max(lim, _ceiling[0])
        if len(wds) >= lim:
            log.warning('inotify: watch cap (%d) reached; not watching %s',
                        lim, r)
            record_watch_state(conn, len(wds), True, 'ceiling')
            break
        try:
            if not watch_in_tree(r):
                log.warning('inotify: not watching %s: it leads out of its tree through a link', r)
                continue
            wd = ino.add_watch(r, fl | IN_DONT_FOLLOW)
            wds[wd] = r
            added += 1
        except (PermissionError, FileNotFoundError):
            # A directory created and removed again between the event and now.
            continue
        except OSError as e:
            log.error('inotify: cannot watch %s (%s)', r, e)
            record_watch_state(conn, len(wds), True, 'kernel')
            break

        _cov['total'] += 1

        # Files already inside it. Their CREATE events were never delivered
        # -- there was no watch yet -- so this is the only chance to see them.
        # From the event loop they are queued like any event (enqueue), so a
        # plugin unpacking 3,000 files does not stop the loop reading the
        # kernel queue for minutes (SERV-46 finding 1).
        # os.walk lists a link to a folder among the folders.
        for f in ds + fs:
            link_note(os.path.join(r, f))
        for f in fs:
            fp = os.path.join(r, f)
            if interesting(fp) and not os.path.islink(fp):
                if enqueue is not None:
                    enqueue(fp)
                else:
                    handle(conn, fp, limits, limiter, debouncer)

    if added:
        log.info('inotify: watching %d new dir(s) under %s', added, root)
        db_set(conn, 'rt_watch_count', str(len(wds)))
    return added


def publish_watch_limit(conn, limits):
    """The watch limit in use, what decides it, and the figure behind that.

    rt_watch_ceiling_reason: setting | profile | autosize | kernel | memory |
    bound | unknown. rt_watch_ceiling_detail: 'max_user_watches N', 'RAM x GB'.
    """
    n, why, detail = limit_in_use(limits)
    db_set(conn, 'rt_effective_max_watches', str(n))
    db_set(conn, 'rt_watch_ceiling_reason', why)
    db_set(conn, 'rt_watch_ceiling_detail', detail)
    return n


def publish_effective(conn, limits):
    """Publish what is ACTUALLY in effect, so the panel reports enforcement.

    Called at startup and again on every reload that changes something. It
    used to be startup only, which meant that changing a limit and saving it
    left the panel reporting the value the daemon had booted with -- for ever,
    or until someone restarted the process. A card whose whole claim is "this
    is what is in force" cannot be written once and left.
    """
    db_set(conn, 'rt_effective_profile',       limits['profile'])
    db_set(conn, 'rt_effective_files_per_sec', str(limits['files_per_sec']))
    db_set(conn, 'rt_effective_poll_interval', str(limits['poll_interval']))
    db_set(conn, 'rt_effective_nice',          str(limits['nice']))
    publish_watch_limit(conn, limits)
    db_set(conn, 'rt_effective_max_file_mb',   str(limits['max_file_size'] // (1024*1024)))
    db_set(conn, 'rt_effective_debounce',      str(limits['debounce']))


def record_watch_state(conn, count, capped, reason=''):
    """One place that writes the watch counters, so they cannot disagree.

    `reason` separates the two ways coverage goes partial, because the remedy
    is different and telling them apart is the whole point:

      'ceiling' -- rt_max_watches, OUR setting. Raising it here is the fix.
      'kernel'  -- fs.inotify.max_user_watches, the HOST's. Raising ours
                   changes nothing; the sysctl has to go up.

    Conflating them is what makes an operator raise the ceiling, see the
    warning stay, and conclude the setting is broken.
    """
    db_set(conn, 'rt_watch_count', str(count))
    db_set(conn, 'rt_watch_capped', '1' if capped else '0')
    db_set(conn, 'rt_watch_cap_reason', reason if capped else '')


def rewatch_to_cap(conn, ino, wds, paths, fl, limits):
    """Take up the watches a previous, lower ceiling refused.

    THE BUG THIS FIXES
    ------------------
    The watch list is built by walking the tree once, at startup. Nothing
    re-ran that walk, so raising rt_max_watches had no effect until the
    process was restarted: the daemon kept exactly the watches it already
    had, rt_watch_count stayed at the old number, and rt_watch_capped stayed
    at 1. The panel then showed "watch limit reached" and a count against a
    ceiling that was no longer the binding one -- reported against the NEW
    ceiling, so it read as 20,000 / 100,000, which is not a state the kernel
    was actually in.

    Saving a setting and refreshing the page has to be enough. Restarting a
    security monitor to change a number is a gap in coverage taken for an
    edit, and nobody should trade one for the other.

    Returns (added, capped, reason).
    """
    have = set(wds.values())
    added = 0
    capped = False
    reason = ''
    # SERV-87: a raised setting is taken up only as far as the guard allows.
    lim, lwhy, _d = limit_in_use(limits)
    publish_watch_limit(conn, limits)

    for base in paths:
        cutter = AnomalyCut(base)
        for root, dirs, files in os.walk(base, followlinks=False):
            if not cutter.visit(root, dirs, files):
                if cutter.just_cut:
                    drop_watches_under(ino, wds, cutter.cut)
                continue
            dirs[:] = [d for d in dirs
                       if d not in limits['excludes'] and not d.startswith('.')
                       and not BUILTIN_SKIP.search(os.path.join(root, d))]
            if len(wds) >= lim:
                capped = True
                reason = 'ceiling' if lwhy in ('setting', 'profile', 'autosize') else lwhy
                break
            if added and added % 5000 == 0 and memory_low():
                log.error('inotify: less than %d%% of memory available; not adding more',
                          int(WATCH_LOW_MEM * 100))
                capped, reason = True, 'memory'
                break
            if root in have:
                continue
            if not watch_in_tree(root):
                log.warning('inotify: not watching %s: it leads out of its tree through a link', root)
                continue
            try:
                wd = ino.add_watch(root, fl | IN_DONT_FOLLOW)
                wds[wd] = root
                added += 1
            except (PermissionError, FileNotFoundError):
                continue
            except OSError as e:
                # The HOST refused, not our ceiling. Raising rt_max_watches
                # would do nothing here and saying so would send the operator
                # to the wrong knob.
                log.error('inotify: kernel refused a watch (%s) at %d dirs. '
                          'Raise fs.inotify.max_user_watches on the host.',
                          e, len(wds))
                capped = True
                reason = 'kernel'
                break
        if capped:
            break

    record_watch_state(conn, len(wds), capped, reason)
    log.info('inotify: re-walk added %d watch(es), now %d (cap %d)%s',
             added, len(wds), limits['max_watches'],
             ' - CAPPED by ' + reason if capped else '')
    return added, capped, reason



# -- Watch coverage: size and priority (SERV-46) ------------------------------
#
# On production 639,742 folders sit under /home/*/public_html and the cap was
# 100,000: about 84% of folders were only seen by the 900-second poll, and
# because the set-up walk simply stopped at the cap, whole accounts walked
# last had no watch at all. Now the cap is sized to the tree when the kernel
# and memory allow it, and when it still binds, the folders attackers write to
# are watched first, for every docroot, before any ordinary folder.

def _read_int(path, rx=None):
    try:
        with open(path) as fh:
            t = fh.read()
    except OSError:
        return None
    m = re.search(rx, t) if rx else re.match(r'\s*(\d+)', t)
    return int(m.group(1)) if m else None


PROC_ROOT = os.environ.get('SG_PROC_ROOT', '')


def watch_guard(root=None):
    """(most, reason, detail): what the kernel and memory allow, ALWAYS applied.

    SERV-87: the lowest of WATCH_BOUND; the kernel's max_user_watches less
    headroom for other root inotify users; and 10% of RAM at the kernel's
    ~1 KB plus the monitor's own WATCH_PY_BYTES a folder. A setting never
    lifts it (4.40.2 returned any setting above it as 'setting', which
    switched the memory guard off). Unreadable kernel or memory figure: at
    most WATCH_UNKNOWN_CAP, reason 'unknown'.
    """
    root = PROC_ROOT if root is None else root
    cands = [(WATCH_BOUND, 'bound', '')]
    k = _read_int(root + '/proc/sys/fs/inotify/max_user_watches')
    if k is not None:
        cands.append((max(WATCH_MIN, k - WATCH_KERNEL_HEADROOM), 'kernel', 'max_user_watches %d' % k))
    mem_kb = _read_int(root + '/proc/meminfo', r'MemTotal:\s+(\d+)\s*kB')
    if mem_kb is not None:
        cands.append((int(mem_kb * 1024 * WATCH_RAM_SHARE / (WATCH_BYTES + WATCH_PY_BYTES)), 'memory',
                      'RAM %.1f GB' % (mem_kb / 1048576.0)))
    if k is None or mem_kb is None:
        cands.append((WATCH_UNKNOWN_CAP, 'unknown',
                      ('kernel limit' if k is None else 'memory') + ' could not be read'))
    return min(cands, key=lambda c: c[0])


def watch_ceiling(limits, root=None):
    """(ceiling, reason): the most watches the walk may use, and what binds it.

    Auto-sizing on: the guard (the walk then sizes the cap to the tree).
    Off: the setting, unless the guard is lower. Either way the guard holds.
    """
    g, why, _d = watch_guard(root)
    if limits.get('autosize', True):
        return g, why
    if limits['max_watches'] <= g:
        return limits['max_watches'], limits.get('watch_src', 'setting')
    return g, why


def limit_in_use(limits, root=None):
    """(n, reason, detail): the watch limit actually applied, never above the guard."""
    g, why, detail = watch_guard(root)
    if limits['max_watches'] <= g:
        return limits['max_watches'], limits.get('watch_src', 'setting'), ''
    return g, why, detail


def memory_low(root=None):
    """True when less than WATCH_LOW_MEM of RAM is available: stop adding watches."""
    root = PROC_ROOT if root is None else root
    tot = _read_int(root + '/proc/meminfo', r'MemTotal:\s+(\d+)\s*kB')
    av = _read_int(root + '/proc/meminfo', r'MemAvailable:\s+(\d+)\s*kB')
    return bool(tot and av is not None and av < tot * WATCH_LOW_MEM)


def userdata_docroots(paths):
    """documentroot of every vhost under the watched paths (addon and
    subdomain roots outside public_html), from the reader the anomaly cut
    already uses."""
    out = []
    for d in sorted(_docroot_set()):
        if any(d == p.rstrip('/') or d.startswith(p.rstrip('/') + '/') for p in paths):
            out.append(d)
    return out


HIGH_RISK_WP = ('', 'wp-content', 'wp-content/mu-plugins', 'wp-content/uploads', 'wp-content/plugins',
                'wp-content/themes', 'wp-includes', 'wp-admin', '.well-known')
HIGH_RISK_CHILDREN = 500    # top-level folders read per docroot, at most


def high_risk_dirs(paths, excludes=()):
    """The folders to watch before any other, in order.

    Every docroot first, so none is ever skipped entirely; then each docroot's
    top-level folders and its .well-known; then, for every WordPress root,
    wp-content, mu-plugins, uploads (and this month's folder), plugins, themes,
    wp-includes and wp-admin with their first-level folders. That is where
    every December file landed: site roots, wp-content/<hex>/,
    wp-includes/<hex>/, mu-plugins, .well-known, and the lock files in
    wp-includes' own folders.
    """
    out, seen = [], set()

    def add(d):
        if d in seen:
            return
        if os.path.isdir(d) and not os.path.islink(d):
            seen.add(d)
            out.append(d)

    docroots = []
    for base in paths:
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        found = False
        for n in names:
            pr = os.path.join(base, n, 'public_html')
            if os.path.isdir(pr) and not os.path.islink(pr):
                docroots.append(pr)
                found = True
        if not found:
            docroots.append(base)
    docroots += userdata_docroots(paths)
    for d in docroots:
        add(d)
    tops = []
    for d in docroots:
        try:
            kids = sorted(os.listdir(d))[:HIGH_RISK_CHILDREN]
        except OSError:
            continue
        for k in kids:
            if k in excludes or (k.startswith('.') and k != '.well-known'):
                continue
            c = os.path.join(d, k)
            add(c)
            tops.append(c)
    ym = time.strftime('%Y/%m')
    for root in docroots + tops:
        if not os.path.isfile(os.path.join(root, 'wp-load.php')):
            continue
        for rel in HIGH_RISK_WP:
            add(os.path.join(root, *rel.split('/')) if rel else root)
        add(os.path.join(root, 'wp-content', 'uploads', ym.split('/')[0]))
        add(os.path.join(root, 'wp-content', 'uploads', *ym.split('/')))
        for top in ('wp-includes', 'wp-admin'):
            try:
                for k in sorted(os.listdir(os.path.join(root, top)))[:HIGH_RISK_CHILDREN]:
                    add(os.path.join(root, top, k))
            except OSError:
                continue
    return out


def plan_and_watch(conn, ino, wds, paths, fl, limits):
    """The set-up walk: high-risk folders first, then the rest, up to the cap.

    Keeps counting after the cap so coverage can be stated as a percentage,
    and sizes the cap to the folder count plus 20% when auto-sizing is on.
    Returns (capped, reason).
    """
    ceiling, why = watch_ceiling(limits)
    _ceiling[0] = watch_guard()[0]
    cap = ceiling
    capped, reason = False, ''
    have = set(wds.values())
    tick = [0]

    def watch(d):
        if not watch_in_tree(d):
            log.warning('inotify: not watching %s: it leads out of its tree through a link', d)
            return ''
        # SERV-87: the monitor must never be the cause of an out-of-memory
        # kill. Below 5% of RAM available, stop adding and keep running.
        tick[0] += 1
        if tick[0] % 5000 == 0 and memory_low():
            log.error('inotify: less than %d%% of memory available at %d watches; '
                      'not adding more', int(WATCH_LOW_MEM * 100), len(wds))
            return 'memory'
        try:
            wd = ino.add_watch(d, fl | IN_DONT_FOLLOW)
            wds[wd] = d
            have.add(d)
            return ''
        except (PermissionError, FileNotFoundError):
            return ''
        except OSError as e:
            log.error('inotify: kernel refused a watch (%s) at %d dirs. Raise '
                      'fs.inotify.max_user_watches on the host.', e, len(wds))
            return 'kernel'

    hr = high_risk_dirs(paths, limits['excludes'])
    hr_ok = 0
    for d in hr:
        if len(wds) >= cap:
            capped, reason = True, ('ceiling' if why in ('setting', 'profile', 'autosize') else why)
            break
        r = watch(d)
        if r:
            capped, reason = True, r
            break
        if d in have:
            hr_ok += 1

    # .well-known is high-risk but hidden, so the walk below skips it; the
    # tally adds the high-risk folders the walk does not reach.
    hr_set = set(hr)
    hr_walked = 0
    total = 0
    for base in paths:
        cutter = AnomalyCut(base)
        for root, dirs, files in os.walk(base, followlinks=False):
            if not cutter.visit(root, dirs, files):
                if cutter.just_cut:
                    drop_watches_under(ino, wds, cutter.cut)
                continue
            dirs[:] = [d for d in dirs
                       if d not in limits['excludes'] and not d.startswith('.')
                       and not BUILTIN_SKIP.search(os.path.join(root, d))]
            total += 1
            if total >= WATCH_COUNT_MAX:
                break
            if root in hr_set:
                hr_walked += 1
            if capped or root in have:
                continue
            if len(wds) >= cap:
                capped, reason = True, ('ceiling' if why in ('setting', 'profile', 'autosize') else why)
                continue
            r = watch(root)
            if r:
                capped, reason = True, r
        if total >= WATCH_COUNT_MAX:
            break
    total = max(total + len(hr) - hr_walked, len(wds))

    if limits.get('autosize', True):
        # Inside the guard, always (SERV-87): a setting above it no longer
        # lifts the cap past what the kernel and memory allow.
        sized = min(_ceiling[0], max(limits['max_watches'], int(total * 1.2)))
        if sized > limits['max_watches']:
            limits['watch_src'] = 'autosize'
        _autosize[0] = sized
        limits['max_watches'] = sized
    _cov['total'] = total
    db_set(conn, 'rt_watch_total_dirs', str(total))
    db_set(conn, 'rt_watch_total_more', '1' if total >= WATCH_COUNT_MAX else '0')
    db_set(conn, 'rt_watch_highrisk', '%d/%d' % (hr_ok, len(hr)))
    publish_watch_limit(conn, limits)
    log.info('inotify: %d of %d folders watched (%d/%d high-risk), cap %d (bound by %s)%s',
             len(wds), total, hr_ok, len(hr), limits['max_watches'], why,
             ' - CAPPED by ' + reason if capped else '')
    return capped, reason


# -- Event queue, lost events, released watches (SERV-46 findings 1-3) -------
#
# Shakaal, 2026-12-11: after seven plugin updates and a core update the
# monitor took 1,914 s to go idle, and a burst written during that backlog
# lost 1,031 of 3,600 files (and 223 of 600 in the next) with no warning,
# while the coverage line said 100%. The loop handled each event, at 25 files
# a second, before reading the next batch, so the kernel's queue (16,384
# events) overflowed; IN_Q_OVERFLOW was never looked at. And deleted folders
# kept their watch in the count for ever: every plugin update deletes one.
#
# Now the loop drains the kernel queue at least every SLICE_SECONDS into a
# deduplicated queue in this process, files in a plugin, theme or upgrade
# folder that is mid-update go behind everything else, an overflow (the
# kernel's or ours) is logged, raised as an event, shown on the coverage line
# and followed by a rescan of every watched folder for files changed since
# the last clean read, and IN_IGNORED releases a deleted folder's watch.

QUEUE_MAX = 200000          # paths waiting in this process, at most
SLICE_SECONDS = 0.5         # longest gap between kernel reads while busy
BULK_WINDOW = 60            # a plugin/theme folder with more than ...
BULK_EVENTS = 50            # ... this many events in BULK_WINDOW is updating
RESCAN_DIRS_PER_STEP = 400  # folders listed per loop pass during a rescan
LOST_SHOWN = 86400          # the coverage line names a loss for a day
_P_BULK = re.compile(r'^(.*/wp-content/(?:plugins|themes|upgrade[^/]*|languages)/[^/]+)/')
# SERV-50: a core update writes wp-includes/ and wp-admin/ (about 3,000
# files), which were never "bulk" and so filled the fast lane ahead of a
# dropper: AC3 measured 34 s against 10 s.
_P_BULK_CORE = re.compile(r'^(.*/wp-(?:includes|admin))/')


class EventQueue(object):
    """Paths waiting to be scanned: two FIFO lanes, deduplicated.

    'high' is everything except files in a plugin, theme, upgrade or
    languages folder that is receiving a bulk write; those go to 'low'. A
    dropper written into the site root or uploads during an update is
    scanned next, not after the update's 3,000 files.
    """

    def __init__(self, cap=QUEUE_MAX):
        import collections
        self.cap = cap
        self.high = collections.OrderedDict()
        self.low = collections.OrderedDict()
        self.bulk = {}
        self.early = {}         # key -> paths queued high before the folder turned bulk
        self.newest_next = False
        self.dropped = 0
        self.first_drop = 0.0

    def __len__(self):
        return len(self.high) + len(self.low)

    def _key(self, path):
        p = path.replace('\\', '/')
        m = _P_BULK.match(p) or _P_BULK_CORE.match(p)
        return m.group(1) if m else None

    def _is_bulk(self, path, now):
        k = self._key(path)
        if k is None:
            return False
        w = self.bulk.get(k)
        if w is None or now - w[0] > BULK_WINDOW:
            if len(self.bulk) > 5000:
                self.bulk = dict((a, b) for a, b in self.bulk.items() if now - b[0] <= BULK_WINDOW)
                self.early = dict((a, b) for a, b in self.early.items() if a in self.bulk)
            w = self.bulk[k] = [now, 0]
            self.early.pop(k, None)
        w[1] += 1
        if w[1] <= BULK_EVENTS:
            self.early.setdefault(k, []).append(path)
            return False
        # SERV-50: the moment a folder turns out to be updating, the files it
        # put in the fast lane before that go behind everything else too.
        # They were queued first, so they go to the front of the slow lane.
        for p in reversed(self.early.pop(k, ())):
            t = self.high.pop(p, None)
            if t is not None:
                self.low[p] = t
                self.low.move_to_end(p, last=False)
        return True

    def add(self, path, now=None):
        """False when the queue is full and the path was dropped."""
        if path in self.high or path in self.low:
            return True
        now = time.time() if now is None else now
        if len(self) >= self.cap:
            if not self.dropped:
                self.first_drop = now
            self.dropped += 1
            return False
        try:
            bulk = self._is_bulk(path, now)
        except Exception:
            bulk = False    # classification failed: read it early, not late
        (self.low if bulk else self.high)[path] = now
        return True

    def pop(self):
        if self.high:
            return self.high.popitem(last=False)[0]
        if self.low:
            # SERV-50: newest and oldest in turn. A dropper written into an
            # updating folder after the update's own files is among the
            # newest; the oldest keep the backlog moving, so every file is
            # still read once.
            self.newest_next = not self.newest_next
            return self.low.popitem(last=self.newest_next)[0]
        return None

    def oldest(self):
        """When the longest-waiting path was queued, or 0 when empty. Counters only."""
        t = [next(iter(l.values())) for l in (self.high, self.low) if l]
        return min(t) if t else 0.0


class Rescan(object):
    """After lost events: list every watched folder, queue what changed since,
    and hand back every folder found that has no watch.

    SERV-46 retest #1: 104 files in uploads/k and 44 in br<hex> folders were
    never contained. They were written in the second the kernel queue
    overflowed, into folders created in that second: the folders' own CREATE
    events were among those lost, so nothing watched them, and the rescan
    listed only folders that were already watched. A folder found here
    without a watch is new by definition; the run loop watches it and queues
    everything in it, whatever the file times say (add_watch_tree).
    """

    def __init__(self):
        self.dirs = []
        self.since = 0.0
        self.total = 0
        self.queued = 0
        self.watched = set()
        self.new_dirs = []

    def start(self, wds, since):
        self.since = min(self.since, since) if self.dirs else since
        self.watched = set(wds.values())
        self.dirs = sorted(self.watched, reverse=True)
        self.total = len(self.dirs)
        self.queued = 0

    def running(self):
        return bool(self.dirs)

    def step(self, queue, n=RESCAN_DIRS_PER_STEP):
        """List up to n folders; returns True when the rescan has finished."""
        for _ in range(min(n, len(self.dirs))):
            d = self.dirs.pop()
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            p = e.path.replace('\\', '/')
                            if p not in self.watched and not e.name.startswith('.'):
                                self.watched.add(p)
                                self.new_dirs.append(p)
                            continue
                        if not e.is_file(follow_symlinks=False):
                            continue
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    # ctime too: a move or chmod changes it, not the mtime.
                    if max(st.st_mtime, st.st_ctime) >= self.since and interesting(e.path):
                        if queue.add(e.path):
                            self.queued += 1
        return not self.dirs


def events_lost(conn, why, since, rescan, wds):
    """Say it, and start (or widen) the rescan."""
    now = int(time.time())
    log.warning('inotify: events were lost (%s); rescanning %d watched folders for files changed '
                'since %s', why, len(wds), time.strftime('%H:%M:%S', time.localtime(since)))
    db_event(conn, 'monitor_events_lost',
             'Live monitor lost file events (%s). Every watched folder is being rescanned for files '
             'changed since %s; until it finishes, recent files may not have been checked.'
             % (why, time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(since))), 'high')
    db_set(conn, 'rt_events_lost_at', str(now))
    db_set(conn, 'rt_events_lost_why', why)
    db_set(conn, 'rt_events_lost_count', str(int(db_get(conn, 'rt_events_lost_count', '0') or 0) + 1))
    db_set(conn, 'rt_rescan_state', 'running')
    rescan.start(wds, since - 5)


def publish_watch_count(conn, wds, capped, reason):
    """Watch count and folder total after releases and additions."""
    _cov['total'] = max(_cov['total'], len(wds))
    record_watch_state(conn, len(wds), capped, reason)
    db_set(conn, 'rt_watch_total_dirs', str(_cov['total']))

QUIET_WAIT = 2.0


def quiet_check(quiet, queue, until):
    """Look at the files named as images, scripts or fonts whose wait is over (SERV-75).

    One open and 512 bytes each. The rare one that holds PHP goes to the queue
    like any file. One still being written comes back with its next event.
    """
    while quiet and time.time() < until:
        p = next(iter(quiet))
        if time.time() - quiet[p] < QUIET_WAIT:
            return
        del quiet[p]
        try:
            if disguised_php(p) is not None and interesting(p):
                queue.add(p)
        except OSError:
            pass


def import_inotify():
    """inotify_simple as installed on the server, else the copy shipped in vendor/.

    It used to be fetched with pip as root at install time. A fresh AlmaLinux
    or Debian server has no pip, so the monitor fell back to polling every
    few seconds instead of hearing about each file as it was written.
    """
    try:
        import inotify_simple  # noqa: F401
    except ImportError:
        sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vendor'))
        import inotify_simple  # noqa: F401


def run_inotify(conn, paths, limits):
    import inotify_simple
    # ATTRIB (SERV-45 R2): a chmod 555/444 lock is otherwise invisible. Those
    # events cost a stat each and never open the file.
    fl = (inotify_simple.flags.CREATE | inotify_simple.flags.MODIFY | inotify_simple.flags.MOVED_TO
          | inotify_simple.flags.ATTRIB)
    ATTRIB = inotify_simple.flags.ATTRIB
    CONTENT = inotify_simple.flags.CREATE | inotify_simple.flags.MODIFY | inotify_simple.flags.MOVED_TO
    ISDIR = inotify_simple.flags.ISDIR
    ino = inotify_simple.INotify()
    wds = {}
    capped = False
    cap_reason = ''

    capped, cap_reason = plan_and_watch(conn, ino, wds, paths, fl, limits)

    log.info('inotify: %d dirs (cap %d)%s', len(wds), limits['max_watches'],
             ' - CAPPED by ' + cap_reason if capped else '')
    record_watch_state(conn, len(wds), capped, cap_reason)
    publish_accounts(conn, wds, paths)

    limiter   = RateLimiter(limits['files_per_sec'])
    debouncer = Debouncer(limits['debounce'])
    backups   = BackupActivityDetector(conn)

    tick = 0
    last_reload = time.time()
    last_roots = time.time()
    queue = EventQueue()
    quiet = collections.OrderedDict()   # path -> first event
    rescan = Rescan()
    Q_OVERFLOW = inotify_simple.flags.Q_OVERFLOW
    IGNORED = inotify_simple.flags.IGNORED
    last_clean = time.time()        # the last read that lost nothing
    last_pub = 0.0
    watches_changed = False
    suspended = False

    while _running:
        busy = (len(queue) > 0 or rescan.running()) and not suspended
        try: evts = ino.read(timeout=0 if busy else 2000)
        except Exception as e:
            if _running: log.warning('inotify err: %s', e)
            break
        read_at = time.time()

        # Events are still READ while suspended, and then dropped.
        #
        # Not reading them would leave the kernel queue to overflow, and an
        # overflowed queue does not resume cleanly: inotify reports IN_Q_OVERFLOW
        # and the watches are no longer trustworthy. Draining costs almost
        # nothing; it is scanning each file that costs, and that is what stops.
        suspended = backups.poll(conn)
        if suspended:
            if tick:
                flush(conn)
                tick = 0
            continue

        # Settings must take effect without a restart: an administrator whose
        # server is under load should not have to restart the monitor to calm
        # it down.
        system_sweep(conn)
        prevent_tick(conn)
        if time.time() - last_reload >= 60:
            fresh = load_profile(conn)
            if fresh != limits:
                prev_max = limits['max_watches']
                limits = fresh
                limiter.update(limits['files_per_sec'])
                debouncer.update(limits['debounce'])
                apply_cpu_priority_nice(limits['nice'])
                # Re-publish, or the panel keeps reporting the values this
                # process booted with and the "in effect" row becomes a lie
                # the moment anything is changed.
                publish_effective(conn, limits)
                # A ceiling that moved has to be acted on, not just recorded.
                # Up: take the watches the old ceiling refused. Down: the
                # count is recomputed against the new ceiling so the flag
                # stops describing a limit nobody is under any more.
                if limits['max_watches'] != prev_max:
                    rewatch_to_cap(conn, ino, wds, paths, fl, limits)
                log.info('resource profile reloaded: %s', limits['profile'])
            backups.reload(conn)
            load_exclusions(conn)
            last_reload = time.time()

        lost = False
        for ev in evts:
            if ev.mask & Q_OVERFLOW:
                lost = True
                continue
            if ev.mask & IGNORED:
                # The folder was deleted (or unmounted): its watch is gone.
                # Watches we removed ourselves are already out of wds.
                if wds.pop(ev.wd, None) is not None:
                    _cov['total'] = max(0, _cov['total'] - 1)
                    watches_changed = True
                continue
            if not ev.name: continue
            dp = wds.get(ev.wd,'')
            if not dp: continue
            fp = os.path.join(dp, ev.name)

            # A mode change: counted for the permission-lock burst, and
            # nothing else unless the content changed too.
            if ev.mask & ATTRIB:
                perm_event(conn, fp)
                if not ev.mask & CONTENT:
                    continue
            if ev.mask & CONTENT and not ev.mask & ISDIR and link_note(fp):
                continue
            toolkit_note(fp)

            # A DIRECTORY THAT APPEARS AFTER STARTUP MUST BE WATCHED.
            #
            # The watch list was built once, by walking the tree at startup.
            # inotify watches are per-directory and do not recurse, so a
            # directory created later had no watch -- and every file created
            # inside it was invisible for the lifetime of the daemon. Creating
            # a directory and dropping the payload inside it is not an exotic
            # case, it is the ordinary shape of a web-shell drop, and it was a
            # blind spot that a restart was the only thing that closed.
            #
            # The walk matters as much as the watch: between the directory
            # being created and the watch being added, files can already have
            # landed, and those events are gone. So the new tree is also swept
            # once, through the same rate limiter as everything else.
            if ev.mask & ISDIR:
                if add_watch_tree(conn, ino, wds, fp, fl, limits,
                                  limiter, debouncer, enqueue=queue.add):
                    watches_changed = True
                continue

            # An image is written in several events and is honest nearly
            # always: opened once, QUIET_WAIT seconds after the first of them.
            if disguise_name(fp):
                if fp not in quiet and len(quiet) >= QUEUE_MAX:
                    if not queue.dropped:
                        queue.first_drop = read_at
                    queue.dropped += 1
                else:
                    quiet.setdefault(fp, read_at)
                continue

            # interesting() replaces the bare suffix check: drop-ins and the
            # hidden hex-named payload stash have to get through it.
            if not interesting(fp): continue
            queue.add(fp, read_at)

        if lost:
            events_lost(conn, 'the kernel event queue overflowed', last_clean, rescan, wds)
        elif queue.dropped:
            events_lost(conn, 'the monitor\'s own queue was full (%d paths dropped)' % queue.dropped,
                        queue.first_drop, rescan, wds)
            queue.dropped = 0
        else:
            last_clean = read_at

        rescan_done = rescan.running() and rescan.step(queue)
        while rescan.new_dirs:
            nd = rescan.new_dirs.pop()
            if add_watch_tree(conn, ino, wds, nd, fl, limits, limiter, debouncer, enqueue=queue.add):
                watches_changed = True
        # A site added since start, outside the watch roots (plain Linux).
        if time.time() - last_roots >= 60:
            last_roots = time.time()
            for nd in inventory_extra_roots(paths):
                log.info('inotify: watching a site root outside the scan paths: %s', nd)
                paths.append(nd)
                if add_watch_tree(conn, ino, wds, nd, fl, limits, limiter, debouncer, enqueue=queue.add):
                    watches_changed = True
        if rescan_done:
            log.info('inotify: rescan finished, %d changed file(s) of %d folders queued',
                     rescan.queued, rescan.total)
            db_set(conn, 'rt_rescan_state', 'done %d %d %d' % (int(time.time()), rescan.total, rescan.queued))

        # Scan for at most SLICE_SECONDS, then read the kernel again.
        until = time.time() + SLICE_SECONDS
        quiet_check(quiet, queue, until)
        while len(queue) and time.time() < until and _running:
            handle(conn, queue.pop(), limits, limiter, debouncer)
            tick += 1
            if tick >= 50: flush(conn); tick = 0

        if time.time() - last_pub >= 5:
            if watches_changed:
                publish_watch_count(conn, wds, capped, cap_reason)
                watches_changed = False
            # SERV-50: depth and the oldest wait, for "behind by N s".
            db_set(conn, 'rt_queue_depth', str(len(queue)))
            db_set(conn, 'rt_queue_oldest_at', str(int(queue.oldest())))
            db_set(conn, 'rt_queue_published_at', str(int(time.time())))
            last_pub = time.time()
        prevent_flush(conn, force=False)
        packages_due(conn, limits)
    prevent_flush(conn)
    ino.close()

def run_polling(conn, paths, limits):
    """Fallback when inotify is unavailable.

    This is where the load came from. The previous implementation walked every
    watched path and stat()ed every file on each pass, holding a path->mtime
    dict for the entire tree and a second copy while diffing. Against /home on a
    shared host that is millions of stat calls per interval, permanently.

    Three changes: only files we would ever scan are tracked (a PHP monitor has
    no use for the mtime of a JPEG), the tracked set is bounded and says so when
    it fills, and the walk yields between directories so it cannot monopolise a
    core.
    """
    interval = limits['poll_interval']
    log.info('polling: %s every %ds (tracking PHP files only)', paths, interval)

    max_tracked = 200000
    # Images, scripts and the like (SERV-75) have a share of their own: there
    # are far more of them, and they must not push PHP out of the list.
    max_quiet = 100000

    def snap(lim):
        out = {}
        truncated = False
        quiet = 0
        for b in paths:
            cutter = AnomalyCut(b)
            for r, ds, fs in os.walk(b, followlinks=False):
                if not cutter.visit(r, ds, fs):
                    continue
                ds[:] = [d for d in ds
                         if d not in lim['excludes'] and not d.startswith('.')
                         and not BUILTIN_SKIP.search(os.path.join(r, d))]
                for f in fs:
                    # Filter BEFORE stat(): the extension check is a string
                    # comparison, the stat is a syscall. The old order paid the
                    # syscall for every file on the server.
                    if not interesting(os.path.join(r, f)):
                        continue
                    if disguise_name(f) and not _PHP_NAME.search(f):
                        if quiet >= max_quiet:
                            continue
                        quiet += 1
                    elif len(out) - quiet >= max_tracked:
                        truncated = True
                        break
                    fp = os.path.join(r, f)
                    try: out[fp] = os.path.getmtime(fp)
                    except OSError: pass
                if truncated:
                    break
                # Yield to the rest of the system between directories.
                time.sleep(0)
            if truncated:
                break
        if truncated:
            log.warning('polling: tracking capped at %d files. Narrow scan_paths '
                        'or install inotify_simple for event-driven monitoring.',
                        max_tracked)
        return out

    prev = snap(limits)
    last_fl = time.time()
    limiter   = RateLimiter(limits['files_per_sec'])
    debouncer = Debouncer(limits['debounce'])
    backups   = BackupActivityDetector(conn)

    while _running:
        slept = 0
        while slept < interval and _running:
            time.sleep(min(5, interval - slept)); slept += 5
        if not _running: break

        fresh = load_profile(conn)
        if fresh != limits:
            limits = fresh
            interval = limits['poll_interval']
            limiter.update(limits['files_per_sec'])
            debouncer.update(limits['debounce'])
            apply_cpu_priority_nice(limits['nice'])
            # Same reason as the inotify path: published once at startup, the
            # "in effect" row describes the settings this process booted with
            # and nothing else, however many times they are changed after.
            # Polling has no watch list, so there is nothing to re-walk here.
            publish_effective(conn, limits)
            log.info('resource profile reloaded: %s', limits['profile'])
        backups.reload(conn)

        # Polling is the heavier of the two modes -- a full walk of every
        # watched path -- so running one alongside a backup is the worst case
        # this whole feature exists to avoid.
        #
        # prev is deliberately NOT refreshed while suspended. Refreshing it
        # would silently adopt every change the backup window made as the new
        # baseline, so a file planted during the pause would never be reported.
        # Leaving it stale means the first pass after resuming compares against
        # the state from before the backup and picks those changes up.
        if backups.poll(conn):
            continue

        curr = snap(limits)
        for fp, mt in curr.items():
            if fp not in prev or prev[fp] < mt:
                toolkit_note(fp)
                link_note(fp)
                handle(conn, fp, limits, limiter, debouncer)
        prev = curr
        packages_due(conn, limits)
        if time.time() - last_fl >= 30: flush(conn); last_fl = time.time()
        system_sweep(conn)
        toolkit_tick(time.time(), _php_binary(), os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php'))
        link_tick(time.time(), _php_binary(), os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php'))
        inventory_tick(time.time(), _php_binary(), os.path.join(SG_ROOT, 'backend', 'cli', 'serverscrub.php'))

def main():
    global _SCAN_SLEEP
    write_pid()
    # The VERSION is logged because "which code is this process running?" had
    # no answer. On 20 Nov an update installed a containment fix and left the
    # daemon stopped; what came back was the old process, and the only way to
    # tell was that a log line the new code writes never appeared. A version on
    # every start makes that a one-line grep instead of an inference.
    _ver = 'unknown'
    try:
        with open(os.path.join(SG_ROOT, 'VERSION')) as _vf:
            _ver = _vf.read().strip() or 'unknown'
    except Exception:
        pass
    log.info('ServerScrub RT Monitor starting v%s PID=%d SG_ROOT=%s',
             _ver, os.getpid(), SG_ROOT)
    conn = None
    try:
        conn = db_connect()

        # Clear any suspension left over from a previous life.
        #
        # The suspend flags live in the database and only this daemon writes
        # them. A daemon that is killed or restarted while suspended never
        # reaches its resume path, so the flags stay set for ever -- and the
        # new daemon starts with suspended=False in memory, so it never clears
        # them either. The dashboard then shows "Paused" indefinitely over a
        # monitor that is scanning perfectly well.
        #
        # A daemon that has just started is not suspended, by definition. The
        # first detector poll re-establishes the truth within seconds.
        if db_get(conn, 'rt_suspended', '0') == '1':
            log.info('clearing stale suspension flag left by a previous run')
            db_set(conn, 'rt_suspended', '0')
            db_set(conn, 'rt_suspend_reason', '')
            db_set(conn, 'rt_suspend_evidence', '')

        allowed, why = license_ok(conn)
        if not allowed:
            log.error('Real-time monitoring requires a valid license (%s)', why)
            db_set(conn, 'rt_monitor_status', 'unlicensed')
            db_set(conn, 'rt_engine', 'disabled')
            return

        db_set(conn,'rt_monitor_status','running')

        limits = load_profile(conn)
        apply_cpu_priority_nice(limits['nice'])
        apply_io_priority()
        apply_memory_cap(conn)
        log.info('profile=%s nice=%d files/s=%d max_file=%dMB poll=%ds watches=%d debounce=%ds',
                 limits['profile'], limits['nice'], limits['files_per_sec'],
                 limits['max_file_size'] // (1024*1024), limits['poll_interval'],
                 limits['max_watches'], limits['debounce'])

        publish_effective(conn, limits)

        paths = watch_paths(conn)
        if not paths:
            paths = [p for p in ['/home','/var/www'] if os.path.isdir(p)] or ['/']
        log.info('Watch paths: %s', paths)
        try:
            import_inotify()
            db_set(conn,'rt_engine','inotify')
            log.info('Engine: inotify_simple')
            run_inotify(conn, paths, limits)
        except ImportError:
            db_set(conn,'rt_engine','polling')
            log.info('Engine: polling interval=%ds', limits['poll_interval'])
            run_polling(conn, paths, limits)
    except Exception as e:
        log.error('Fatal: %s', e, exc_info=True)
    finally:
        if conn:
            try: flush(conn); db_set(conn,'rt_monitor_status','stopped'); conn.close()
            except: pass
        remove_pid()
        log.info('Monitor stopped')

if __name__ == '__main__':
    main()
