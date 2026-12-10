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
import types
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
import pg_sites            # noqa: E402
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
            (3306, "tcp"): {"lo": 0, "lan": 2, "ctr": 4, "pub": 6},
            (5432, "tcp"): {"lo": 0, "lan": 0, "ctr": 0, "pub": 0},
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


class TestPeerScope(unittest.TestCase):
    """「内 0 / 外 0」里的每个数字到底数的是哪种连接。"""

    def test_scopes(self):
        self.assertEqual(pg_collect.peer_scope("127.0.0.1"), "lo")
        self.assertEqual(pg_collect.peer_scope("::1"), "lo")
        self.assertEqual(pg_collect.peer_scope("192.168.1.7"), "lan")
        self.assertEqual(pg_collect.peer_scope("169.254.1.1"), "lan")
        self.assertEqual(pg_collect.peer_scope("172.17.0.9"), "ctr")   # 默认 bridge
        self.assertEqual(pg_collect.peer_scope("8.8.8.8"), "pub")
        self.assertEqual(pg_collect.peer_scope("240e:1::2"), "pub")

    def test_declared_container_nets_win(self):
        """compose 自定义网段（10.244/16 这类）必须靠真实网络表判成容器。"""
        import ipaddress
        nets = [ipaddress.ip_network("10.244.0.0/16")]
        self.assertEqual(pg_collect.peer_scope("10.244.1.5", nets), "ctr")
        self.assertEqual(pg_collect.peer_scope("192.168.1.7", nets), "lan")

    def test_established_splits_four_scopes(self):
        rows = [{"port": 8800, "proto": "tcp", "rip": "127.0.0.1"},
                {"port": 8800, "proto": "tcp", "rip": "192.168.1.9"},
                {"port": 8800, "proto": "tcp", "rip": "172.18.0.4"},
                {"port": 8800, "proto": "tcp", "rip": "203.0.113.5"}]
        saved = pg_collect._parse_net
        pg_collect._parse_net = lambda path, proto, want: (
            list(rows) if path == "/proc/net/tcp" else [])
        try:
            counters = pg_collect.established()
        finally:
            pg_collect._parse_net = saved
        slot = counters[(8800, "tcp")]
        self.assertEqual((slot["lo"], slot["lan"], slot["ctr"], slot["pub"]), (1, 1, 1, 1))
        self.assertEqual((slot["in"], slot["out"]), (3, 1))    # 旧字段仍成立


CID = "7b9530b914072cd46cbfcaa6290668f5ec1206591b24bd309a33db74c41418d3"


class TestSites(unittest.TestCase):
    """面板反代的站点拆分：一个 OpenResty 容器 = 多张卡片，而不是一张。"""

    CONF = """# 由 1Panel 生成
server {
    listen 40006;
    server_name qinglv.example.com;
    location / {
        proxy_pass http://172.18.0.7:3000;
    }
}
server {
    listen 40007;
    server_name m.qinglv.example.com;
    location / {
        proxy_pass http://qinglv-h5:8080;
    }
}
server {
    listen 80;
    server_name _;
    return 444;
}
"""

    def setUp(self):
        pg_sites.reset()
        self.docker = {"by_id": {}, "by_ip": {}, "by_name": {}}
        app = {"id": "aaaaaaaaaaaa", "name": "qinglv-app", "image": "node:20",
               "project": "qinglv", "ips": ["172.18.0.7"]}
        h5 = {"id": "bbbbbbbbbbbb", "name": "qinglv-h5", "image": "nginx",
              "project": "qinglv", "ips": []}
        for info in (app, h5):
            self.docker["by_id"][info["id"]] = info
            self.docker["by_name"][info["name"]] = info
        self.docker["by_ip"]["172.18.0.7"] = app

    def test_parse_conf(self):
        hits = pg_sites.parse_conf(self.CONF, "/x/conf/apps/qinglv.conf", self.docker)
        by = dict(hits)
        self.assertEqual(sorted(by), [80, 40006, 40007])
        site = by[40006]
        self.assertEqual(site["name"], "qinglv")             # 文件名即站点别名
        self.assertEqual(site["domain"], "qinglv.example.com")
        self.assertEqual(site["upstream"], "172.18.0.7:3000")
        self.assertEqual(site["upstream_container"], "qinglv-app")
        self.assertEqual(site["upstream_project"], "qinglv")
        # 没有 IP 但有服务名（compose DNS 别名）也要认得出容器
        self.assertEqual(by[40007]["upstream_container"], "qinglv-h5")

    def test_parse_conf_inline_form(self):
        """`location / { proxy_pass …; }` 挤在一行也是合法 nginx，不能漏掉上游。"""
        conf = 'server { listen 44006 ssl; server_name a.example.com;' \
               ' location / { proxy_pass https://10.244.0.9:8443; } }'
        site = dict(pg_sites.parse_conf(conf, "/x/apps/a.conf", self.docker))[44006]
        self.assertEqual(site["upstream"], "10.244.0.9:8443")
        self.assertTrue(site["tls"])
        self.assertEqual(site["name"], "a")

    def test_discover_groups_shared_ports(self):
        root = tempfile.mkdtemp()
        apps = os.path.join(root, "conf", "apps")
        os.makedirs(apps)
        with open(os.path.join(apps, "qinglv.conf"), "w", encoding="utf-8") as fh:
            fh.write(self.CONF)
        with open(os.path.join(apps, "sub2api.conf"), "w", encoding="utf-8") as fh:
            fh.write("server { listen 80; server_name sub.example.com; }")
        docker = {"by_id": {"c1": {"id": "c1", "full_id": "c1", "name": "openresty",
                                   "image": "1panel/openresty:1.27", "status": "running",
                                   "mounts": [{"source": root,
                                               "dest": "/usr/local/openresty/nginx/conf"}]},
                            "c2": {"id": "c2", "full_id": "c2", "name": "1Panel",
                                   "image": "1panel/1panel:v2", "status": "running",
                                   "mounts": [{"source": root, "dest": "/opt/1panel"}]}},
                  "by_ip": {}, "by_name": {}}
        sites = pg_sites.discover(docker, force=True)
        self.assertIn(40006, sites)
        self.assertEqual(sites[40006]["name"], "qinglv")
        self.assertEqual(sites[80]["shared_n"], 2)        # 80 上挂着两个站点
        self.assertIn("sub2api", sites[80]["also"])

    def test_site_card_attribution_and_fallback(self):
        """站点端口独立成卡；容器查不到时也不许退回 systemd 单元名。"""
        snap = {"ts": int(time.time()), "elapsed_ms": 5, "pid_count": 20,
                "has_global_v6": False, "uptime": 500,
                "sockets": [
                    sock(40006, "tcp", "0.0.0.0", 40, 900, "openresty",
                         "/usr/local/openresty/nginx/sbin/nginx",
                         "system.slice/docker-%s.scope" % CID,
                         unit="docker-" + CID, container=CID),
                    sock(40010, "tcp", "0.0.0.0", 41, 900, "openresty",
                         "/usr/local/openresty/nginx/sbin/nginx",
                         "system.slice/docker-%s.scope" % CID,
                         unit="docker-" + CID, container=CID),
                ]}
        meta = {"apps": {}, "docker": {"by_id": {}, "by_ip": {}, "by_name": {}},
                "fw": set(), "projects": {}, "sites": {
                    40006: {"name": "qinglv", "domain": "qinglv.example.com",
                            "conf": "/x/apps/qinglv.conf", "upstream": "172.18.0.7:3000",
                            "upstream_container": "qinglv-app"}}}
        usage = pg_analyze.Usage(window=300)
        usage.update(snap["ts"], {(40006, "tcp"): {"lo": 1, "lan": 0, "ctr": 2, "pub": 0}}, [])
        records, ov, _ = pg_analyze.analyze(snap, usage, meta,
                                            {"tool": "nft", "error": "", "rules": []})
        by = {r["port"]: r for r in records}
        self.assertEqual(ov["sites"], 1)
        # 站点：独立卡 + 站点名做卡标题，且服务名不再是"自建项目端口"
        self.assertTrue(by[40006]["app_solo"])
        self.assertEqual(by[40006]["app_key"], "site:%s:40006" % CID[:12])
        self.assertEqual(by[40006]["app_display"], "qinglv")
        self.assertEqual(by[40006]["service"], "qinglv")
        self.assertEqual(by[40006]["category"], "web")
        # 同容器的另一个端口没有站点信息：仍按容器聚合，但归类似 docker 不是系统服务
        self.assertEqual(by[40010]["app_kind"], "docker")
        self.assertNotEqual(by[40010]["app_key"], by[40006]["app_key"])
        self.assertTrue(by[40010]["attribution_note"])
        self.assertNotIn("系统服务", by[40010]["app_label"])
        # 四档连接数各归各的
        rec = by[40006]
        self.assertEqual((rec["conns_lo"], rec["conns_lan"], rec["conns_ctr"],
                          rec["conns_pub"]), (1, 0, 2, 0))
        self.assertEqual((rec["conns_in"], rec["conns_out"]), (3, 0))
        self.assertFalse(rec["dnat"])


class TestDockerBin(unittest.TestCase):
    """docker CLI 查不到时必须给出原因，而不是让归属静默塌掉。"""

    def test_unavailable_reports_reason_and_short_circuits(self):
        saved = dict(pg_apps._DOCKER_BIN)
        try:
            pg_apps._DOCKER_BIN.update({"tried": True, "path": "",
                                        "error": "找不到 docker 可执行文件（PATH=/usr/bin）"})
            self.assertEqual(pg_apps.docker_error(), "找不到 docker 可执行文件（PATH=/usr/bin）")
            code, out = pg_apps._docker(["ps", "-q"])
            self.assertEqual((code, out), (127, ""))   # 不会去 exec 一个不存在的 "docker"
        finally:
            pg_apps._DOCKER_BIN.clear()
            pg_apps._DOCKER_BIN.update(saved)

    def test_available_binary_leaves_no_error(self):
        saved = dict(pg_apps._DOCKER_BIN)
        try:
            pg_apps._DOCKER_BIN.update({"tried": True, "path": "/usr/bin/docker", "error": ""})
            self.assertEqual(pg_apps.docker_error(), "")
            self.assertEqual(pg_apps.docker_bin(), "/usr/bin/docker")
        finally:
            pg_apps._DOCKER_BIN.clear()
            pg_apps._DOCKER_BIN.update(saved)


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

    def test_deny_reason_prefers_identity_over_password(self):
        """非管理员且设了口令时，原因必须是 not_admin，不能是 password_required。

        UI 按 deny_reason 决定给不给口令输入框。若这里回成 password_required，
        普通用户会看到一个口令框，口令输对了也进不去，随后被弹回同一张卡片 ——
        表现为「反复要口令却永远登录不了」，而真实原因（不是管理员）从没说过。
        """
        out = pg_server.evaluate_access(self.hdr("1001", "guest", "false"), True, False)
        self.assertFalse(out["authed"])
        self.assertEqual(out["reason"], "not_admin")


def stub_handler(path="/", headers=None, addr="", cfg=None):
    """造一个够 Handler 那几个纯判定方法用的 self，不碰 socket。

    网关前缀解析、限流分桶、cookie 组装都只读 cfg 与 headers，本来就不该被
    AF_UNIX 的存在与否绑住；给它们一条跨平台的路，Windows 上也能验到。
    """
    h = types.SimpleNamespace()
    h.path = path
    table = dict(pg_config.DEFAULTS)
    table.update(cfg or {})
    h.core = types.SimpleNamespace(cfg=table)
    hdrs = headers or {}
    h.headers = types.SimpleNamespace(get=lambda k, d=None: hdrs.get(k, d))
    h.client_address = addr
    return h


class TestGatewayRouting(unittest.TestCase):
    """网关前缀解析与登录限流分桶：发生在 socket 之前，任何系统都该跑得到。

    页面里的请求全是相对地址（api/ports、images/…），只有 URL 以 "/" 结尾才解析
    得到；少了斜杠会全部发到上一级去 404，看上去跟「登录坏了」一模一样。限流若只
    按对端地址分桶，Unix socket 上每个对端都长成同一个地址，一个人输错 8 次口令就
    会把别的管理员一起锁在门外。这两件事都不需要真的 socket 就能判定。
    """
    PREFIX = "/app/portguard"

    def handler(self, path, headers=None, addr=""):
        return stub_handler(path, headers, addr, {"gateway_prefix": self.PREFIX})

    def test_prefix_is_stripped(self):
        for raw, want in ((self.PREFIX + "/", "/"),
                          (self.PREFIX, "/"),
                          (self.PREFIX + "/api/ports", "/api/ports"),
                          (self.PREFIX + "/api/session?x=1", "/api/session")):
            self.assertEqual(pg_server.Handler._path(self.handler(raw)), want, raw)

    def test_lookalike_prefix_is_not_stripped(self):
        # /app/portguardx 不是本应用前缀，不能被剥成 "x/api/ports" 混进路由树
        raw = self.PREFIX + "x/api/ports"
        self.assertEqual(pg_server.Handler._path(self.handler(raw)), raw)

    def test_bare_prefix_is_detected(self):
        self.assertEqual(pg_server.Handler._bare_prefix(self.handler(self.PREFIX)),
                         self.PREFIX)
        for raw in (self.PREFIX + "/", self.PREFIX + "/api/ports", "/",
                    self.PREFIX + "x"):
            self.assertEqual(pg_server.Handler._bare_prefix(self.handler(raw)), "", raw)

    def test_throttle_key_prefers_gateway_uid(self):
        key = pg_server.Handler._client_key
        self.assertEqual(key(self.handler("/x", {"X-Trim-Userid": "1000"})), "uid:1000")
        # Unix socket 的对端地址是空串而非 tuple，必须退到本机地址而不是抛异常
        self.assertEqual(key(self.handler("/x", {}, "")), "ip:127.0.0.1")
        self.assertEqual(key(self.handler("/x", {}, ("10.0.0.5", 9))), "ip:10.0.0.5")

    def test_one_locked_admin_does_not_lock_others(self):
        s = pg_server.Sessions()
        for _ in range(8):
            self.assertTrue(s.throttle("uid:1000"))
        self.assertFalse(s.throttle("uid:1000"))
        self.assertTrue(s.throttle("uid:1001"), "同机另一个管理员被连坐锁死")

    def test_session_cookie_path_scoped_to_prefix(self):
        """口令会话凭证只能发给本应用自己，不能发给同源的其它应用。

        Path=/ 时浏览器会把 pg_session 一并带到 /app/ 下的第三方应用与飞牛面板，
        谁收到都能原样重放读出端口清单，等于把口令这层保护送给了别人。
        另外 1.6.x 发的就是 Path=/，老浏览器里那份宽域同名 cookie 必须顺带清掉，
        否则它会和新 cookie 同时上行，被服务端取到哪一条没有保证。
        """
        raw = pg_server.Handler._session_cookie(self.handler("/x"), "tok123", 60)
        self.assertEqual(len(raw), 2, "窄域新 cookie + 清除历史宽域同名 cookie")
        self.assertIn("Path=%s/;" % self.PREFIX, raw[0])
        self.assertNotIn("Path=/;", raw[0])
        for flag in ("HttpOnly", "SameSite=Strict", "Max-Age=60"):
            self.assertIn(flag, raw[0])
        self.assertIn("Path=/;", raw[1])
        self.assertIn("Max-Age=0", raw[1])

        # 没配前缀时退回站点根，且只需一条；Path 不能为空，否则 cookie 不生效
        h = self.handler("/x")
        h.core.cfg["gateway_prefix"] = ""
        single = pg_server.Handler._session_cookie(h, "t", 0)
        self.assertIsInstance(single, str)
        self.assertIn("Path=/;", single)

    def test_extra_headers_can_repeat(self):
        """两条 Set-Cookie 必须真的都写进响应，被 dict 合并掉就只剩一条。"""
        sent = []
        h = self.handler("/x")
        h.send_response = lambda status: sent.append(("status", status))
        h.send_header = lambda k, v: sent.append((k, v))
        h.end_headers = lambda: sent.append(("end", None))
        h.wfile = types.SimpleNamespace(write=lambda b: None)
        pg_server.Handler._send(h, 200, "ok", extra={"Set-Cookie": ["a=1", "b=2"]})
        self.assertEqual([v for k, v in sent if k == "Set-Cookie"], ["a=1", "b=2"])


class TestSessionCookieRoundTrip(unittest.TestCase):
    """服务端组装的头，测试客户端能不能还原成正确的 token。

    这两段代码原本要到 Linux/macOS 的 AF_UNIX 集成用例里才第一次真正对接：一个
    是被测方，另一个是同样被 skip 掉的调用方，在 Windows 上谁也没见过谁。这里当场
    把它们接起来跑一遍，窄域新 cookie 不能被那条删除指令顶掉。
    """

    def head_lines(self, cookies):
        lines = [b"HTTP/1.1 200 OK"]
        lines += [("Set-Cookie: %s" % c).encode("utf-8") for c in cookies]
        return lines

    def test_login_pair_yields_token_not_revoke(self):
        issued = pg_server.Handler._session_cookie(stub_handler(), "tok-abc", 600)
        self.assertEqual(len(issued), 2)
        self.assertEqual(extract_session_cookie(self.head_lines(issued)), "tok-abc")

    def test_logout_revokes_local_copy(self):
        revoked = pg_server.Handler._session_cookie(stub_handler(), "", 0)
        self.assertEqual(extract_session_cookie(self.head_lines(revoked)), "")

    def test_response_without_cookie_leaves_value_alone(self):
        self.assertIsNone(extract_session_cookie(self.head_lines(["lang=zh; Path=/"])))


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


def extract_session_cookie(head_lines):
    """取响应里的 pg_session；None 表示这条响应根本没提这个 cookie。

    一次登录可能同时下发两条同名 Set-Cookie：一条是本应用 Path=<网关前缀>/ 的新
    会话，一条是撤销 1.6.x 遗留 Path=/ 宽域 cookie 的删除指令。真实浏览器按
    (name, domain, path) 三元组分别保存，两者互不干扰；这个手搓客户端只跟一个值，
    照单全收就会把刚拿到的 token 覆盖成空串，后面每个请求都变 401 —— 而这串代码在
    Windows 上根本跑不到（整类被 skipUnless(AF_UNIX) 跳过），所以必须抽出来单测。
    """
    found = None
    saw_revoke = False
    for line in head_lines[1:]:
        low = line.lower()
        if not low.startswith(b"set-cookie") or b"pg_session=" not in low:
            continue
        value = line.split(b"pg_session=", 1)[1].split(b";")[0]
        if not value or b"max-age=0" in low:
            saw_revoke = True
            continue
        found = value.decode()
    if found is not None:
        return found
    return "" if saw_revoke else None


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
        got = extract_session_cookie(head_lines)
        if got is not None:
            self.cookie = got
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
