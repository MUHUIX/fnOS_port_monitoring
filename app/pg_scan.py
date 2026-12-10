# -*- coding: utf-8 -*-
"""Privileged, read-only port scanner.

Why this process exists separately
----------------------------------
Mapping a listening socket back to the process that owns it means reading
``/proc/<pid>/fd/``, and Linux restricts that to ptrace-capable callers
(``pg_collect.scan_fds``). Reading the nftables DNAT counters needs
``CAP_NET_ADMIN``, and entering a container's network namespace needs
``CAP_SYS_ADMIN``. A web service must not hold any of that, so the privileged
work lives here and the HTTP layer never runs as root.

What this module deliberately never does
----------------------------------------
* it binds no socket and opens no listening port, on any address family;
* it serves no HTTP and accepts no request;
* it runs no mutating command: the only subprocesses it ever triggers are
  read-only collectors inside ``pg_collect`` / ``pg_net`` / ``pg_apps``
  (``nft list``, ``docker ps``, ``docker inspect``, ``docker network inspect``,
  ``appcenter-cli list``, ``nsenter … ss``, ``nsenter … cat /proc/net/tcp``);
* ``pg_sites`` opens plain text files, and only inside the directories that the
  reverse-proxy container's own mount table and 1Panel's bind mount point at:
  no hard-coded volume path, no traversal beyond those roots, 256 KB per file,
  400 files, 1.5 s overall. It parses ``listen`` / ``server_name`` /
  ``proxy_pass`` as data and never evaluates or executes anything it reads.
  That is why it lives here and not in the web process: the panel's config tree
  belongs to root, and the request-handling process must not gain a new
  filesystem reach just to label a card.
* it writes only inside ``var/scan/`` (root-owned, world-readable snapshots)
  and reads labels out of ``var/web/labels.json`` written by the web process.

The web process consumes ``var/scan/scan.json`` plus ``var/scan/events.jsonl``.
That hand-off is one-directional: this process cannot be asked to do anything
by a request, so there is no path from an HTTP client to a privileged action.

Run as root, or accept the degraded result: without privilege the collectors
silently return empty fd maps and the attribution collapses to "unknown", which
``overview.degraded`` reports to the UI.
"""

import os
import threading
import time

import pg_analyze
import pg_apps
import pg_collect
import pg_config
import pg_net
import pg_store

CTL_DIR = pg_store.CTL_DIR
REFRESH_FLAG = pg_store.REFRESH_FLAG
PRUNE_INTERVAL = 3600
TICK = 1.0


def log(*args):
    import sys
    sys.stdout.write("%s [portguard-scan] %s\n" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), " ".join(str(a) for a in args)))
    sys.stdout.flush()


class Scanner(object):
    def __init__(self, app_dir, data_dir, cfg, version=""):
        self.app_dir = app_dir
        self.data_dir = data_dir
        self.cfg = cfg
        self.version = version
        self.usage = pg_analyze.Usage(window=int(cfg.get("window", 300)))
        self.kb = pg_analyze.load_kb(os.path.join(app_dir, "kb_ports.json"))
        self.degraded = hasattr(os, "geteuid") and os.geteuid() != 0
        self.store = pg_store.ScanStore(data_dir)
        self.ctl_dir = os.path.join(data_dir, CTL_DIR)
        self.flag_path = os.path.join(self.ctl_dir, REFRESH_FLAG)
        self._flag_seen = 0.0
        self._last_error = ""
        self._scan_lock = threading.Lock()
        try:
            os.makedirs(self.ctl_dir, exist_ok=True)
        except OSError:
            pass
        # ctl/ has to stay group-writable, otherwise the web process silently
        # loses its only way to ask for an immediate rescan.
        pg_store.own_group(self.ctl_dir, None, mode=0o770)

    # ------------------------------------------------------------------ scan
    def _read_request(self):
        """True when the web process touched the refresh flag since last scan."""
        try:
            mtime = os.stat(self.flag_path).st_mtime
        except OSError:
            return False
        if mtime > self._flag_seen:
            self._flag_seen = mtime
            return True
        return False

    def _clear_request(self):
        try:
            os.unlink(self.flag_path)
        except OSError:
            pass

    def scan_once(self):
        with self._scan_lock:
            try:
                snap = pg_collect.snapshot()
                meta = pg_apps.refresh()
                dnat = pg_net.read_dnat()
                # 容器子网决定"这条连接算容器还是算内网"，必须每次采集都带上
                self.usage.update(snap["ts"],
                                  pg_collect.established(meta.get("nets")),
                                  dnat.get("rules", []))
                records, overview, conflicts = pg_analyze.analyze(snap, self.usage, meta, dnat)

                labels, app_aliases, settings = pg_store.read_labels(self.data_dir)
                for rec in records:
                    item = labels.get((rec["port"], rec["proto"]))
                    if item:
                        rec["note"] = item["note"]
                        rec["accepted"] = item["accepted"]
                        rec["alias"] = item.get("alias", "")
                    else:
                        rec["alias"] = ""
                    rec["display_name"] = rec["alias"] or rec["service"]
                    rec["has_alias"] = bool(rec["alias"])
                    rec["app_alias"] = app_aliases.get(rec.get("app_key", ""), "")
                    rec["app_display"] = rec["app_alias"] or rec["app_label"]

                overview["degraded"] = self.degraded
                overview["interval"] = int(self.cfg.get("interval", 10))
                overview["version"] = self.version
                overview["app_title"] = settings.get("app_title", "")
                overview["pid"] = os.getpid()

                self.store.diff_events(records, snap["ts"])
                self.store.write_snapshot({
                    "overview": overview,
                    "ports": records,
                    "conflicts": conflicts,
                })
                self._last_error = ""
                self._write_status()
                return True
            except Exception as exc:            # a bad scan must never kill the loop
                self._last_error = "%s: %s" % (type(exc).__name__, exc)
                log("scan failed:", self._last_error)
                self._write_status()
                return False

    def _write_status(self):
        """Liveness plus the last scan error, for the web layer to surface."""
        self.store.write_status({
            "ts": int(time.time()),
            "pid": os.getpid(),
            "error": self._last_error,
            "degraded": self.degraded,
            "interval": int(self.cfg.get("interval", 10)),
            "version": self.version,
        })

    # ------------------------------------------------------------------ loop
    def loop(self, stop_event):
        """Poll the kernel state every interval, or immediately on request.

        The tick is one second only so a manual refresh shows up quickly; the
        actual work still happens every ``interval`` seconds (minimum 5).
        """
        last_prune = 0.0
        log("scanner ready, euid=%s, degraded=%s" % (
            os.geteuid() if hasattr(os, "geteuid") else "?", self.degraded))
        self.scan_once()
        while not stop_event.is_set():
            interval = max(5, int(self.cfg.get("interval", 10)))
            deadline = time.time() + interval
            while time.time() < deadline and not stop_event.is_set():
                stop_event.wait(TICK)
                if self._read_request():
                    break
            if stop_event.is_set():
                break
            self._clear_request()
            # config may have changed through the wizard
            try:
                fresh = pg_config.load(self.data_dir)
                if fresh.get("interval") != self.cfg.get("interval"):
                    self.cfg["interval"] = fresh.get("interval", self.cfg.get("interval"))
                if fresh.get("window") != self.cfg.get("window"):
                    self.cfg["window"] = fresh.get("window", self.cfg.get("window"))
                    self.usage = pg_analyze.Usage(window=int(self.cfg["window"]))
            except Exception as exc:
                log("config reload skipped:", exc)
            self.scan_once()
            if time.time() - last_prune > PRUNE_INTERVAL:
                try:
                    self.store.prune(int(self.cfg.get("retention_days", 90)))
                except Exception as exc:
                    log("prune failed:", exc)
                last_prune = time.time()
