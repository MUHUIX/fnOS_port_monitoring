# -*- coding: utf-8 -*-
"""Smoke tests: address parsing, state machine, conflicts, access model, storage.

Run:  python3 tests/smoke.py
Pure-Python parts work on any OS; the HTTP part needs AF_UNIX, because since
1.7.0 the app only ever listens on the fnOS gateway Unix socket.
"""

import http.cookiejar
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "app")
sys.path.insert(0, APP)

import pg_analyze          # noqa: E402
import pg_apps             # noqa: E402
import pg_collect          # noqa: E402
import pg_config           # noqa: E402
import pg_server           # noqa: E402
import pg_store            # noqa: E402


class TestAddr(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(pg_collect._hex_to_ip("0100007F"), "127.0.0.1")
        self.assertEqual(pg_collect._hex_to_ip("00000000"), "0.0.0.0")
        self.assertEqual(pg_collect._hex_to_ip("0D1F1FAC"), "172.31.31.13")

    def test_ipv6(self):
        self.assertEqual(pg_collect._hex_to_ip("0" * 32), "::")
        self.assertEqual(
            pg_collect._hex_to_ip("00000000000000000000000001000000"), "::1")

    def test_classify(self):
        self.assertEqual(pg_collect.classify_addr("127.0.0.1"), "loopback")
        self.assertEqual(pg_collect.classify_addr("0.0.0.0"), "any")
        self.assertEqual(pg_collect.classify_addr("::"), "any")
        self.assertEqual(pg_collect.classify_addr("192.168.1.2"), "private")
        self.assertEqual(pg_collect.classify_addr("172.20.0.3"), "private")
        self.assertEqual(pg_collect.classify_addr("172.32.0.3"), "public")
        self.assertEqual(pg_collect.classify_addr("240e:345::1"), "public")

    def test_exposure(self):
        self.assertEqual(pg_collect.exposure_of(["127.0.0.1"], True)["score"], 0)
        self.assertEqual(pg_collect.exposure_of(["0.0.0.0", "::"], True)["level"], "public_v6")
        self.assertEqual(pg_collect.exposure_of(["0.0.0.0"], False)["score"], 32)
        self.assertEqual(pg_collect.exposure_of(["192.168.1.5"], False)["score"], 20)

    def test_password(self):
        hashed = pg_config.hash_password("s3cret-pass")
        self.assertTrue(pg_config.verify_password("s3cret-pass", hashed))
        self.assertFalse(pg_config.verify_password("wrong", hashed))
        self.assertFalse(pg_config.verify_password("s3cret-pass", ""))


def sock(port, proto, ip, inode, pid=0, comm="", exe="", cgroup="", unit="",
         container="", uptime=99999):
    return {"port": port, "proto": proto, "ip": ip, "inode": inode, "pid": pid,
            "comm": comm, "exe": exe, "cmdline": exe, "cgroup": cgroup,
            "unit": unit, "container": container, "uptime": uptime, "uid": 0}


class TestAnalyze(unittest.TestCase):
    def setUp(self):
        self.snap = {
            "ts": int(time.time()), "elapsed_ms": 12, "pid_count": 10,
            "has_global_v6": False, "uptime": 1000,
            "sockets": [
                sock(3306, "tcp", "0.0.0.0", 1, 100, "docker-proxy",
                     "/usr/bin/docker-proxy", "system.slice/docker-abc.scope",
                     container="abc"),
                sock(3306, "tcp", "::", 2, 100, "docker-proxy",
                     "/usr/bin/docker-proxy", "system.slice/docker-abc.scope",
                     container="abc"),
                sock(5432, "tcp", "127.0.0.1", 3, 200, "postgres",
                     "/usr/lib/postgresql/15/bin/postgres",
                     "system.slice/postgresql@15-main.service",
                     "postgresql@15-main"),
                sock(2049, "tcp", "0.0.0.0", 4),
                sock(41750, "tcp", "0.0.0.0", 5),
                sock(5353, "udp", "0.0.0.0", 6, 300, "avahi-daemon", "/usr/sbin/avahi-daemon"),
                sock(5353, "udp", "0.0.0.0", 7, 301, "trim-media", "/usr/local/apps/@appcenter/trim.media/trim-media"),
                sock(30019, "tcp", "0.0.0.0", 8, 400, "nginx", "/usr/sbin/nginx",
                     "system.slice/trim_nginx.service", "trim_nginx"),
                sock(30019, "udp", "0.0.0.0", 9, 401, "pxy", "/usr/bin/pxy",
                     "system.slice/trim_connect.service", "trim_connect"),
            ],
        }
        self.meta = {
            "apps": {"trim.media": {"appname": "trim.media", "display_name": "影视"},
                     "portguard_dummy": {"appname": "portguard_dummy",
                                         "display_name": "Dummy", "service_port": "18110"}},
            "docker": {"by_id": {"abc": {"id": "abc", "name": "mysql",
                                          "image": "mysql:latest", "ips": ["172.17.0.3"]}},
                       "by_ip": {"172.17.0.3": {"id": "abc", "name": "mysql",
                                                 "image": "mysql:latest", "ips": ["172.17.0.3"]}},
                       "by_name": {}},
            "fw": {8000},
        }
        self.dnat = {"tool": "nft", "error": "", "rules": [
            {"proto": "tcp", "host_port": 3306, "packets": 120, "bytes": 900,
             "dest_ip": "172.17.0.3", "dest_port": 3306, "duplicate": False},
            {"proto": "tcp", "host_port": 9999, "packets": 0, "bytes": 0,
             "dest_ip": "172.17.0.9", "dest_port": 80, "duplicate": False},
        ]}

    def build(self):
        usage = pg_analyze.Usage(window=300)
        usage.update(self.snap["ts"], {
            (3306, "tcp"): {"in": 0, "out": 6},
            (5432, "tcp"): {"in": 0, "out": 0},
        }, self.dnat["rules"])
        return pg_analyze.analyze(self.snap, usage, self.meta, self.dnat)

    def test_states(self):
        records, overview, conflicts = self.build()
        by = {(r["port"], r["proto"]): r for r in records}
        self.assertEqual(by[(3306, "tcp")]["state"], "ACTIVE")
        self.assertEqual(by[(3306, "tcp")]["app"], "mysql")
        self.assertEqual(by[(3306, "tcp")]["risk_level"], "high")
        self.assertEqual(by[(5432, "tcp")]["state"], "IDLE")
        self.assertEqual(by[(2049, "tcp")]["state"], "KERNEL")
        self.assertEqual(by[(41750, "tcp")]["state"], "ORPHAN")
        self.assertEqual(by[(8000, "tcp")]["state"], "GHOST_SOFT")
        self.assertEqual(by[(9999, "tcp")]["state"], "GHOST")

    def test_conflicts(self):
        records, _, _ = self.build()
        by = {(r["port"], r["proto"]): r for r in records}
        codes = lambda rec: {c["code"] for c in rec["conflicts"]}
        self.assertIn("SHARED", codes(by[(5353, "udp")]))
        self.assertIn("DUAL_PROTO", codes(by[(30019, "tcp")]))
        self.assertIn("DUAL_PROTO", codes(by[(30019, "udp")]))

    def test_owner_path(self):
        records, _, _ = self.build()
        by = {(r["port"], r["proto"]): r for r in records}
        # 5353 的持有者是 /usr/local/apps/@appcenter/trim.media/... → 应用路径归因
        self.assertEqual(by[(5353, "udp")]["app"], "影视")
        self.assertEqual(by[(5353, "udp")]["app_kind"], "fnos")
        # 30019 UDP 的 pxy 属于 trim_connect.service → systemd 归因
        self.assertEqual(by[(30019, "udp")]["app"], "fnOS 连接服务")
        self.assertEqual(by[(30019, "udp")]["app_kind"], "system")

    def test_overview(self):
        _, ov, conflicts = self.build()
        self.assertGreaterEqual(ov["total"], 8)
        self.assertGreaterEqual(ov["high"], 1)
        self.assertGreaterEqual(ov["abnormal"], 2)
        self.assertTrue(any(c["code"] == "SHARED" for c in conflicts))


class TestContainerParsers(unittest.TestCase):
    def test_ss(self):
        text = ('tcp   LISTEN 0 4096 *:3306 *:*    users:(("mysqld",pid=1,fd=28))\n'
                'udp   UNCONN 0 0     *:5353 *:*    users:(("avahi-daemon",pid=9,fd=12))\n')
        ports, procs = pg_apps._parse_ss(text)
        self.assertEqual(ports, {3306, 5353})
        self.assertEqual(procs[3306], "mysqld")

    def test_procnet(self):
        text = ("  sl  local_address rem_address   st ...\n"
                "   5: 00000000:A316 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10519\n")
        self.assertEqual(pg_apps._parse_procnet(text), {41750})


class TestAccess(unittest.TestCase):
    """1.7.0 的访问模型：网关身份是必需项，应用口令是附加项。"""

    def hdr(self, userid="", username="", isadmin=None):
        table = {}
        if userid:
            table["X-Trim-Userid"] = userid
        if username:
            table["X-Trim-Username"] = username
        if isadmin is not None:
            table["X-Trim-Isadmin"] = isadmin
        return table.get

    def test_no_gateway_identity_is_refused(self):
        out = pg_server.evaluate_access(self.hdr(), False, False)
        self.assertFalse(out["authed"])
        self.assertEqual(out["reason"], "no_gateway_identity")

    def test_admin_through_gateway_passes(self):
        out = pg_server.evaluate_access(self.hdr("1000", "admin", "true"), False, False)
        self.assertTrue(out["authed"])
        self.assertEqual(out["username"], "admin")

    def test_plain_user_is_refused(self):
        out = pg_server.evaluate_access(self.hdr("1001", "guest", "false"), False, False)
        self.assertFalse(out["authed"])
        self.assertEqual(out["reason"], "not_admin")

    def test_missing_admin_header_is_refused(self):
        # 只带 UID 不带 Isadmin 不算管理员：宁可拒绝，不做乐观放行
        out = pg_server.evaluate_access(self.hdr("1000", "admin"), False, False)
        self.assertFalse(out["authed"])
        self.assertEqual(out["reason"], "not_admin")

    def test_password_is_second_factor(self):
        out = pg_server.evaluate_access(self.hdr("1000", "admin", "true"), True, False)
        self.assertFalse(out["authed"])
        self.assertEqual(out["reason"], "password_required")
        out = pg_server.evaluate_access(self.hdr("1000", "admin", "true"), True, True)
        self.assertTrue(out["authed"])

    def test_password_alone_is_not_enough(self):
        # 有会话 Cookie 但没有网关身份，仍然必须拒绝
        out = pg_server.evaluate_access(self.hdr(), True, True)
        self.assertFalse(out["authed"])
        self.assertEqual(out["reason"], "no_gateway_identity")


class TestStore(unittest.TestCase):
    """改名归 Web 进程，扫描产出归 root 进程，两边只通过 JSON 交接。"""

    def tmpdir(self, name):
        return tempfile.mkdtemp(prefix="pg-%s-" % name)

    def test_alias_roundtrip(self):
        tmp = self.tmpdir("alias")
        store = pg_store.WebStore(tmp)
        store.set_label(8080, "tcp", "自己写的服务", False, "我的博客 API")
        got = store.labels()[(8080, "tcp")]
        self.assertEqual(got["alias"], "我的博客 API")
        self.assertEqual(got["note"], "自己写的服务")
        again = pg_store.WebStore(tmp)
        self.assertEqual(again.labels()[(8080, "tcp")]["alias"], "我的博客 API")
        again.set_label(8080, "tcp", "", False, "")
        self.assertNotIn((8080, "tcp"), again.labels())

    def test_app_alias_and_setting(self):
        tmp = self.tmpdir("alias2")
        store = pg_store.WebStore(tmp)
        store.set_app_alias("docker:abc", "我的数据库")
        store.set_setting("app_title", "机房面板")
        again = pg_store.WebStore(tmp)
        self.assertEqual(again.app_aliases()["docker:abc"], "我的数据库")
        self.assertEqual(again.get_setting("app_title"), "机房面板")
        again.set_app_alias("docker:abc", "")
        self.assertNotIn("docker:abc", again.app_aliases())

    def test_labels_are_visible_to_the_scanner(self):
        # root 侧走 read_labels；文件不存在时必须是空而不是抛异常
        tmp = self.tmpdir("handoff")
        pg_store.WebStore(tmp).set_label(3306, "tcp", "", True, "MySQL 主")
        labels, aliases, settings = pg_store.read_labels(tmp)
        self.assertTrue(labels[(3306, "tcp")]["accepted"])
        self.assertEqual(labels[(3306, "tcp")]["alias"], "MySQL 主")
        self.assertEqual(pg_store.read_labels(self.tmpdir("empty")), ({}, {}, {}))

    def test_snapshot_roundtrip(self):
        tmp = self.tmpdir("snap")
        scans = pg_store.ScanStore(tmp)
        scans.write_snapshot({"overview": {"ts": 111, "total": 2},
                              "ports": [{"port": 22}], "conflicts": []})
        got = pg_store.read_snapshot(tmp)
        self.assertEqual(got["overview"]["ts"], 111)
        self.assertEqual(got["ports"], [{"port": 22}])
        self.assertEqual(pg_store.read_snapshot(self.tmpdir("nosnap"))["ports"], [])

    def test_diff_events_open_state_close(self):
        tmp = self.tmpdir("events")
        scans = pg_store.ScanStore(tmp)
        mysql = {"port": 3306, "proto": "tcp", "state": "ACTIVE",
                 "risk_level": "high", "service": "MySQL"}
        web = {"port": 8080, "proto": "tcp", "state": "IDLE",
               "risk_level": "low", "service": "http"}
        self.assertEqual([e["kind"] for e in scans.diff_events([mysql, web], 1000)],
                         ["OPEN", "OPEN"])
        web_active = dict(web, state="ACTIVE")
        kinds = [(e["kind"], e["port"]) for e in scans.diff_events([mysql, web_active], 1010)]
        self.assertIn(("STATE", 8080), kinds)
        kinds = [(e["kind"], e["port"]) for e in scans.diff_events([mysql], 1020)]
        self.assertIn(("CLOSE", 8080), kinds)
        events = pg_store.read_events(tmp, 50)
        self.assertGreaterEqual(events[0]["ts"], events[-1]["ts"])   # newest first

    def test_legacy_sqlite_migration(self):
        import sqlite3
        tmp = self.tmpdir("migrate")
        db = sqlite3.connect(os.path.join(tmp, "portguard.db"))
        db.executescript("""
            CREATE TABLE label(port INTEGER, proto TEXT, note TEXT,
                               accepted INTEGER DEFAULT 0, alias TEXT DEFAULT '');
            CREATE TABLE app_alias(key TEXT PRIMARY KEY, name TEXT DEFAULT '');
            CREATE TABLE setting(key TEXT PRIMARY KEY, value TEXT DEFAULT '');
        """)
        db.execute("INSERT INTO label VALUES(3306,'tcp','备注',1,'MySQL 主')")
        db.execute("INSERT INTO app_alias VALUES('docker:abc','数据库容器')")
        db.execute("INSERT INTO setting VALUES('app_title','端口台')")
        db.commit()
        db.close()

        result = pg_store.migrate_legacy_db(tmp)
        self.assertTrue(result["migrated"])
        labels, aliases, settings = pg_store.read_labels(tmp)
        self.assertEqual(labels[(3306, "tcp")]["alias"], "MySQL 主")
        self.assertTrue(labels[(3306, "tcp")]["accepted"])
        self.assertEqual(aliases["docker:abc"], "数据库容器")
        self.assertEqual(settings["app_title"], "端口台")
        self.assertFalse(os.path.exists(os.path.join(tmp, "portguard.db")))

    @unittest.skipUnless(os.name == "posix", "Windows 的 os.chmod 只影响写位，断言无意义")
    def test_scan_dir_stays_readable_after_private_write(self):
        # var/scan/state.json 是 root 私有 0600，但它绝不能把目录一起拽成 0700，
        # 否则无特权的 Web 进程连门都进不去，页面会静默空白。
        tmp = self.tmpdir("scanmode")
        scans = pg_store.ScanStore(tmp)
        scans.write_snapshot({"overview": {"ts": 1}, "ports": [], "conflicts": []})
        scans.diff_events([{"port": 80, "proto": "tcp", "state": "ACTIVE",
                            "risk_level": "low", "service": "nginx"}], 1000)
        scans.write_status({"ts": 1, "error": ""})
        scan_dir = os.path.join(tmp, "scan")
        mode = stat.S_IMODE(os.stat(scan_dir).st_mode)
        self.assertTrue(mode & stat.S_IRUSR and mode & stat.S_IXOTH, oct(mode))
        self.assertTrue(os.path.isfile(os.path.join(scan_dir, "state.json")))
        priv = stat.S_IMODE(os.stat(os.path.join(scan_dir, "state.json")).st_mode)
        self.assertFalse(priv & 0o077, oct(priv))

    @unittest.skipUnless(os.name == "posix", "Windows 的 os.chmod 只影响写位，断言无意义")
    def test_web_dir_is_private_to_the_package_user(self):
        tmp = self.tmpdir("webmode")
        pg_store.WebStore(tmp).set_label(9000, "tcp", "只给自己看", False, "")
        mode = stat.S_IMODE(os.stat(os.path.join(tmp, "web")).st_mode)
        self.assertFalse(mode & 0o077, oct(mode))

    def test_refresh_request_needs_writable_dir(self):
        self.assertFalse(pg_store.request_refresh(self.tmpdir("noctl")))
        tmp = self.tmpdir("ctl")
        os.makedirs(os.path.join(tmp, pg_store.CTL_DIR), exist_ok=True)
        self.assertTrue(pg_store.request_refresh(tmp))


def gateway_headers():
    return {"X-Trim-Userid": "1000", "X-Trim-Username": "admin",
            "X-Trim-Isadmin": "true"}


class UnixClient(object):
    """最小 HTTP 客户端：urllib 走不了 AF_UNIX，这里手搓一次请求一次响应。"""

    def __init__(self, path):
        self.path = path
        self.cookie = ""

    def request(self, method, target, payload=None, headers=None):
        lines = ["%s %s HTTP/1.1" % (method, target), "Host: localhost",
                 "Connection: close"]
        if self.cookie:
            lines.append("Cookie: pg_session=%s" % self.cookie)
        for key, value in (headers or {}).items():
            lines.append("%s: %s" % (key, value))
        body = b""
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            lines.append("Content-Type: application/json")
            lines.append("Content-Length: %d" % len(body))
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect(self.path)
        try:
            sock.sendall(raw)
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        finally:
            sock.close()

        blob = b"".join(chunks)
        head, _, rest = blob.partition(b"\r\n\r\n")
        head_lines = head.split(b"\r\n")
        status = int(head_lines[1].split(b" ")[1]) if len(head_lines) > 1 else 0
        for line in head_lines[1:]:
            low = line.lower()
            if not low.startswith(b"set-cookie") or b"pg_session=" not in low:
                continue
            value = line.split(b"pg_session=", 1)[1].split(b";")[0]
            self.cookie = value.decode()
        try:
            return status, json.loads(rest.decode("utf-8"))
        except ValueError:
            return status, {"raw": rest.decode("utf-8", "replace")}


class FakeCore(object):
    """代替 WebCore：只读已发布的快照，自己不采集、不控制。"""

    def __init__(self, data_dir):
        self.app_dir = APP
        self.version = "test"
        self.cfg = dict(pg_config.DEFAULTS)
        self.cfg["password"] = ""
        self.sessions = pg_server.Sessions()
        self.store = pg_store.WebStore(data_dir)
        self.kb = {}
        self._state = {"overview": {"total": 0, "ts": int(time.time())},
                       "ports": [], "conflicts": []}

    def get_state(self, fresh=False):
        return self._state

    def timeline(self, limit=120):
        return []

    def refresh(self, force=True):
        return False


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "需要 Unix socket（Linux / macOS）")
class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="pgsrv-")
        cls.sock_path = os.path.join(cls.tmp, "app.sock")
        cls.core = FakeCore(cls.tmp)
        cls.httpd = pg_server.serve_gateway(cls.core, cls.sock_path)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def setUp(self):
        self.core.cfg["password"] = ""
        self.core.sessions = pg_server.Sessions()
        self.client = UnixClient(self.sock_path)

    def test_no_identity_is_refused(self):
        # 没有网关身份就没有任何访问权，哪怕根本没设口令
        status, data = self.client.request("GET", "/api/session")
        self.assertEqual(status, 200)
        self.assertFalse(data["authed"])
        self.assertEqual(data["deny_reason"], "no_gateway_identity")
        status, _ = self.client.request("GET", "/api/ports")
        self.assertEqual(status, 401)

    def test_admin_identity_flows(self):
        hdrs = gateway_headers()
        status, data = self.client.request("GET", "/api/session", headers=hdrs)
        self.assertEqual(status, 200)
        self.assertTrue(data["authed"])
        self.assertTrue(data["gateway"])
        self.assertFalse(data["password_configured"])
        status, data = self.client.request("GET", "/api/ports", headers=hdrs)
        self.assertEqual(status, 200)
        self.assertIn("ports", data)

    def test_non_admin_is_refused(self):
        hdrs = {"X-Trim-Userid": "1001", "X-Trim-Username": "guest",
                "X-Trim-Isadmin": "false"}
        status, data = self.client.request("GET", "/api/session", headers=hdrs)
        self.assertFalse(data["authed"])
        self.assertEqual(data["deny_reason"], "not_admin")
        status, _ = self.client.request("GET", "/api/ports", headers=hdrs)
        self.assertEqual(status, 401)

    def test_password_still_gates_after_identity(self):
        self.core.cfg["password"] = pg_config.hash_password("good-pass-123")
        hdrs = gateway_headers()
        status, data = self.client.request("GET", "/api/session", headers=hdrs)
        self.assertTrue(data["wants_password"])
        status, _ = self.client.request("GET", "/api/ports", headers=hdrs)
        self.assertEqual(status, 401)
        status, _ = self.client.request("POST", "/api/login", {"password": "***"}, hdrs)
        self.assertEqual(status, 401)
        status, _ = self.client.request("POST", "/api/login", {"password": "***"}, hdrs)
        self.assertEqual(status, 200)
        status, data = self.client.request("GET", "/api/ports", headers=hdrs)
        self.assertEqual(status, 200)
        # 健康检查保持免鉴权：网关与监控要能探活
        status, data = self.client.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])

    def test_privileged_routes_are_gone(self):
        # 端口控制与页内自我更新必须 404，而不是 403 让人确认它们存在
        hdrs = gateway_headers()
        cases = (("/api/action", {"port": 3306, "proto": "tcp",
                                  "action": "stop", "confirm": "stop"}),
                 ("/api/update/apply", {}))
        for path, payload in cases:
            headers = dict(hdrs)
            headers["X-Requested-With"] = "portguard"
            status, _ = self.client.request("POST", path, payload, headers)
            self.assertEqual(status, 404, path)

    def test_setup_route_stays_closed(self):
        status, _ = self.client.request("POST", "/api/setup", {"password": "***"},
                                        gateway_headers())
        self.assertEqual(status, 403)

    def test_gateway_prefix_is_stripped(self):
        hdrs = gateway_headers()
        status, data = self.client.request("GET", "/app/portguard/api/session", headers=hdrs)
        self.assertEqual(status, 200)
        self.assertTrue(data["authed"])
        status, data = self.client.request("GET", "/app/portguard/api/ports", headers=hdrs)
        self.assertEqual(status, 200)
        self.assertIn("ports", data)


class TestPrivilegeSurface(unittest.TestCase):
    """结构约束：这些不该再出现在代码里，出现了就是审核点名的东西回来了。"""

    def test_no_tcp_listener_factory(self):
        self.assertFalse(hasattr(pg_server, "serve"))
        self.assertTrue(hasattr(pg_server, "serve_gateway"))

    def test_no_control_module(self):
        self.assertFalse(os.path.exists(os.path.join(APP, "pg_action.py")))

    def test_no_self_update_primitives(self):
        import pg_update
        for name in ("apply_async", "_apply", "UPDATE_FILES"):
            self.assertFalse(hasattr(pg_update, name), name)

    def test_store_split(self):
        self.assertTrue(hasattr(pg_store, "WebStore"))
        self.assertTrue(hasattr(pg_store, "ScanStore"))
        self.assertFalse(hasattr(pg_store, "Store"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
