# -*- coding: utf-8 -*-
"""JSON persistence, split along the privilege boundary.

Two processes touch storage and they never write the same file:

* the **web** process runs as the unprivileged package user and owns
  ``var/web/labels.json`` (port renames, notes, accepted flags, app aliases,
  settings);
* the **scanner** runs as root (mapping a socket to its owning process needs
  ``/proc/<pid>/fd``) and owns ``var/scan/`` (snapshot, event log, scan state).

The scanner reads labels straight out of ``var/web/labels.json``; root can read
anything, so there is no shared-writable file and therefore no cross-user lock
to get wrong. The previous single SQLite file (``var/portguard.db``) is migrated
once during upgrade and then left in place as ``portguard.db.legacy``.

Everything here is deliberately plain JSON plus atomic ``tmp`` + ``os.replace``
writes: a half-written snapshot must never be observable by the other process.
"""

import json
import os
import time

LABELS_FILE = "labels.json"
SNAPSHOT_FILE = "scan.json"
STATUS_FILE = "status.json"
EVENTS_FILE = "events.jsonl"
STATE_FILE = "state.json"
CTL_DIR = "ctl"
REFRESH_FLAG = "refresh"

MAX_EVENTS = 3000
EVENT_KEEP_DAYS = 90


def _dir(path):
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        pass
    return path


def _write_json(path, payload, mode=0o600):
    """Atomic write with an explicit file mode (umask must not decide
    whether the other process can read it).

    Directory permissions are deliberately NOT touched here: a store mixes
    private files (state.json 0600) with published ones (scan.json 0644) in the
    same folder, so deriving the folder mode from the last file written would
    lock the web process out of the very directory it reads from. Each store
    sets its own directory mode once, in __init__.
    """
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return default
    return data if isinstance(data, dict) else default


# --------------------------------------------------------------------------


class WebStore(object):
    """Read/write store for the unprivileged web process (labels and settings)."""

    def __init__(self, data_dir):
        self.dir = _dir(os.path.join(data_dir, "web"))
        try:
            os.chmod(self.dir, 0o700)      # private to the package user
        except OSError:
            pass
        self.path = os.path.join(self.dir, LABELS_FILE)
        self.data = _read_json(self.path, {
            "labels": {},
            "app_aliases": {},
            "settings": {},
        })
        self.data.setdefault("labels", {})
        self.data.setdefault("app_aliases", {})
        self.data.setdefault("settings", {})

    # --- port labels -------------------------------------------------
    def labels(self):
        """Return {(port, proto): {note, accepted, alias}}."""
        out = {}
        for key, item in self.data["labels"].items():
            try:
                port_s, proto = key.rsplit(":", 1)
                port = int(port_s)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            out[(port, proto)] = {
                "note": item.get("note", "") or "",
                "accepted": bool(item.get("accepted")),
                "alias": item.get("alias", "") or "",
            }
        return out

    def set_label(self, port, proto, note="", accepted=False, alias=""):
        port = int(port)
        key = "%d:%s" % (port, proto)
        if note or alias or accepted:
            self.data["labels"][key] = {
                "note": note or "",
                "accepted": bool(accepted),
                "alias": alias or "",
            }
        else:
            self.data["labels"].pop(key, None)
        self._flush()

    # --- app aliases -------------------------------------------------
    def app_aliases(self):
        return {k: (v or "") for k, v in self.data["app_aliases"].items()}

    def set_app_alias(self, key, name=""):
        key = (key or "").strip()
        if not key:
            return
        if name:
            self.data["app_aliases"][key] = name
        else:
            self.data["app_aliases"].pop(key, None)
        self._flush()

    # --- settings ----------------------------------------------------
    def get_setting(self, key, default=""):
        return self.data["settings"].get(key, default)

    def set_setting(self, key, value=""):
        if value:
            self.data["settings"][key] = value
        else:
            self.data["settings"].pop(key, None)
        self._flush()

    def _flush(self):
        _write_json(self.path, self.data, mode=0o600)


class ScanStore(object):
    """Write-side store for the privileged scanner, readable by the web user."""

    def __init__(self, data_dir):
        self.dir = _dir(os.path.join(data_dir, "scan"))
        try:
            # 0755, not 0700: the unprivileged web process has to be able to
            # enter this directory to read the published snapshot.
            os.chmod(self.dir, 0o755)
        except OSError:
            pass
        self.snapshot_path = os.path.join(self.dir, SNAPSHOT_FILE)
        self.status_path = os.path.join(self.dir, STATUS_FILE)
        self.events_path = os.path.join(self.dir, EVENTS_FILE)
        self.state_path = os.path.join(self.dir, STATE_FILE)
        self.state = _read_json(self.state_path, {})
        self.state.setdefault("prev", {})
        self.state.setdefault("first_seen", {})

    # --- snapshot ----------------------------------------------------
    def write_snapshot(self, payload):
        """Publish the full scan result for the web process to read."""
        _write_json(self.snapshot_path, payload, mode=0o644)

    def write_status(self, payload):
        """Liveness and last scan error of the privileged scanner."""
        _write_json(self.status_path, payload, mode=0o644)

    def read_status(self):
        return _read_json(self.status_path, {})

    def diff_events(self, records, ts):
        """Compare against the previous scan and return change events.

        ``prev`` maps ``port:proto`` to ``[state, risk_level]``; ``first_seen``
        keeps the original observation time across restarts.
        """
        prev = self.state.get("prev", {})
        first_seen = self.state.get("first_seen", {})
        now = int(ts)
        events = []
        current = {}

        for rec in records:
            key = "%d:%s" % (rec["port"], rec["proto"])
            current[key] = [rec["state"], rec["risk_level"]]
            if key not in first_seen:
                first_seen[key] = now

            if key not in prev:
                events.append({
                    "ts": now, "port": rec["port"], "proto": rec["proto"],
                    "kind": "OPEN",
                    "detail": "%s %s 开始监听（%s）" % (
                        str(rec["proto"]).upper(), rec["port"], rec.get("service", "")),
                })
                continue

            old_state, old_risk = (list(prev[key]) + ["", ""])[:2]
            if old_state != rec["state"]:
                events.append({
                    "ts": now, "port": rec["port"], "proto": rec["proto"],
                    "kind": "STATE", "detail": "%s → %s" % (old_state, rec["state"]),
                })
            if old_risk != rec["risk_level"]:
                events.append({
                    "ts": now, "port": rec["port"], "proto": rec["proto"],
                    "kind": "RISK",
                    "detail": "风险 %s → %s" % (old_risk or "未知", rec["risk_level"]),
                })

        for key in prev:
            if key not in current:
                try:
                    port_s, proto = key.rsplit(":", 1)
                    port, proto = int(port_s), proto
                except ValueError:
                    continue
                events.append({
                    "ts": now, "port": port, "proto": proto,
                    "kind": "CLOSE", "detail": "端口不再监听",
                })
                first_seen.pop(key, None)

        self.state["prev"] = current
        self.state["first_seen"] = first_seen
        self.state["ts"] = now
        self._save_state()
        if events:
            self.append_events(events)
        return events

    def add_event(self, port, proto, kind, detail, ts=None):
        self.append_events([{
            "ts": int(ts or time.time()), "port": int(port), "proto": proto,
            "kind": kind, "detail": detail,
        }])

    # --- event log ---------------------------------------------------
    def append_events(self, events):
        if not events:
            return
        keep = self.read_events(MAX_EVENTS)
        keep.extend(events)
        if len(keep) > MAX_EVENTS:
            keep = keep[-MAX_EVENTS:]
        tmp = "%s.tmp.%d" % (self.events_path, os.getpid())
        with open(tmp, "w", encoding="utf-8") as fh:
            for item in keep:
                fh.write(json.dumps(item, ensure_ascii=False))
                fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, self.events_path)

    def read_events(self, limit=120):
        try:
            with open(self.events_path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()
        except OSError:
            return []
        out = []
        for line in lines[-max(int(limit), 1) * 4:]:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                out.append(item)
        return out[-int(limit):]

    def prune(self, retention_days=90):
        cutoff = int(time.time()) - int(retention_days) * 86400
        keep = [e for e in self.read_events(MAX_EVENTS) if e.get("ts", 0) >= cutoff]
        if len(keep) < MAX_EVENTS:
            tmp = "%s.tmp.%d" % (self.events_path, os.getpid())
            with open(tmp, "w", encoding="utf-8") as fh:
                for item in keep:
                    fh.write(json.dumps(item, ensure_ascii=False))
                    fh.write("\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.events_path)
        first_seen = self.state.get("first_seen", {})
        stale = [k for k, v in first_seen.items() if v < cutoff]
        for key in stale:
            first_seen.pop(key, None)
            self.state.get("prev", {}).pop(key, None)
        if stale:
            self._save_state()

    def _save_state(self):
        _write_json(self.state_path, self.state, mode=0o600)


def read_labels(data_dir):
    """Labels for the scanner: same file, read-only, never created here."""
    path = os.path.join(data_dir, "web", LABELS_FILE)
    data = _read_json(path, {})
    out = {}
    for key, item in (data.get("labels") or {}).items():
        try:
            port_s, proto = key.rsplit(":", 1)
            out[(int(port_s), proto)] = {
                "note": item.get("note", "") or "",
                "accepted": bool(item.get("accepted")),
                "alias": item.get("alias", "") or "",
            }
        except (ValueError, AttributeError):
            continue
    return out, (data.get("app_aliases") or {}), (data.get("settings") or {})


# ---------------------------------------------------------------- read side
# The web process consumes the scanner's output through these helpers only.
# They never create a path, because var/scan/ belongs to root.

def scan_dir(data_dir):
    return os.path.join(data_dir, "scan")


def read_snapshot(data_dir):
    """Latest published scan, or an empty state when the scanner has not run."""
    data = _read_json(os.path.join(scan_dir(data_dir), SNAPSHOT_FILE), {})
    return {
        "overview": data.get("overview") or {},
        "ports": data.get("ports") or [],
        "conflicts": data.get("conflicts") or [],
    }


def read_status(data_dir):
    return _read_json(os.path.join(scan_dir(data_dir), STATUS_FILE), {})


def read_events(data_dir, limit=120):
    path = os.path.join(scan_dir(data_dir), EVENTS_FILE)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return []
    out = []
    for line in lines[-max(int(limit), 1) * 4:]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            out.append(item)
    out.reverse()                       # newest first, matching the old SQL query
    return out[:int(limit)]


def request_refresh(data_dir):
    """Ask the privileged scanner for an immediate pass (touch a flag file)."""
    path = os.path.join(data_dir, CTL_DIR, REFRESH_FLAG)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(str(int(time.time())))
        os.chmod(path, 0o660)
        return True
    except OSError:
        return False


def migrate_legacy_db(data_dir):
    """One-shot move from the pre-1.7.0 SQLite file to var/web/labels.json.

    Runs as root during install/upgrade, so it can read the old database
    whatever its owner; the JSON it writes is chowned to the package user when
    TRIM_USERNAME is available.
    """
    import sqlite3

    legacy = os.path.join(data_dir, "portguard.db")
    target = os.path.join(data_dir, "web", LABELS_FILE)
    if not os.path.isfile(legacy) or os.path.isfile(target):
        return {"migrated": False, "reason": "nothing to do"}
    try:
        db = sqlite3.connect("file:%s?mode=ro" % legacy.replace("?", "%3f"), uri=True)
        db.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        return {"migrated": False, "reason": str(exc)[:120]}

    payload = {"labels": {}, "app_aliases": {}, "settings": {}}
    try:
        for row in db.execute("SELECT port,proto,note,accepted,alias FROM label"):
            payload["labels"]["%d:%s" % (row["port"], row["proto"])] = {
                "note": row["note"] or "",
                "accepted": bool(row["accepted"]),
                "alias": (row["alias"] or "") if "alias" in row.keys() else "",
            }
    except sqlite3.Error:
        pass
    try:
        for row in db.execute("SELECT key,name FROM app_alias"):
            if row["name"]:
                payload["app_aliases"][row["key"]] = row["name"]
    except sqlite3.Error:
        pass
    try:
        for row in db.execute("SELECT key,value FROM setting"):
            if row["value"]:
                payload["settings"][row["key"]] = row["value"]
    except sqlite3.Error:
        pass
    db.close()

    _dir(os.path.join(data_dir, "web"))
    _write_json(target, payload, mode=0o600)

    counts = {k: len(v) for k, v in payload.items()}
    try:
        owner = os.environ.get("TRIM_USERNAME", "").strip()
        group = os.environ.get("TRIM_GROUPNAME", "").strip()
        if owner:
            os.chown(os.path.join(data_dir, "web"),
                     -1, gid_of(group) if group else -1)
            os.chown(target, uid_of(owner), gid_of(group) if group else -1)
    except (OSError, AttributeError, ImportError):
        pass                      # non-root or non-POSIX: JSON content is what matters
    try:
        os.replace(legacy, os.path.join(data_dir, "portguard.db.legacy"))
    except OSError:
        pass
    return {"migrated": True, "counts": counts}


def uid_of(name):
    import pwd
    try:
        return pwd.getpwnam(name).pw_uid
    except (KeyError, OSError, ImportError):
        return -1


def gid_of(name):
    import grp
    try:
        return grp.getgrnam(name).gr_gid
    except (KeyError, OSError, ImportError):
        return -1


def own_group(path, group_name, mode=None):
    """Give a directory to the package group so the web process can use it.

    The scanner creates the shared directories itself when they are missing
    (after a manual cleanup, for instance). Left to the default it would own
    them ``root:root``, and then the unprivileged web process could not write
    the refresh marker — a silent loss of the "refresh now" button. Only
    effective when actually running as root.
    """
    try:
        if mode is not None:
            os.chmod(path, mode)
        group = (group_name or os.environ.get("TRIM_GROUPNAME", "")).strip()
        if group and hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(path, 0, gid_of(group))
        return True
    except (OSError, AttributeError, ImportError):
        return False
