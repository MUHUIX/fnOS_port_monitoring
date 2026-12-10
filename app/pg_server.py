# -*- coding: utf-8 -*-
"""Embedded HTTP server: JSON API + single-page UI + session auth."""

import csv
import io
import json
import os
import secrets
import socket
import threading
import time
from collections import deque
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import pg_config
import pg_update

SESSION_TTL = 12 * 3600
MAX_BODY = 64 * 1024


class Sessions(object):
    def __init__(self):
        self._tokens = {}
        self._lock = threading.Lock()
        self._attempts = {}

    def _prune(self, now):
        for token, exp in list(self._tokens.items()):
            if exp < now:
                self._tokens.pop(token, None)
        if len(self._attempts) > 512:
            for key, bucket in list(self._attempts.items()):
                if not bucket or now - bucket[-1] > 600:
                    self._attempts.pop(key, None)

    def issue(self):
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._prune(now)
            self._tokens[token] = now + SESSION_TTL
        return token

    def valid(self, token):
        if not token:
            return False
        with self._lock:
            exp = self._tokens.get(token)
            if not exp:
                return False
            if exp < time.time():
                self._tokens.pop(token, None)
                return False
            return True

    def drop(self, token):
        with self._lock:
            self._tokens.pop(token, None)

    def throttle(self, key):
        now = time.time()
        with self._lock:
            bucket = self._attempts.setdefault(key, deque())
            while bucket and now - bucket[0] > 300:
                bucket.popleft()
            if len(bucket) >= 8:
                return False
            bucket.append(now)
            return True


def evaluate_access(header, has_password, session_valid):
    """Access decision for one request, kept free of socket state so it can be
    unit-tested on any machine.

    The rule since 1.7.0, in order:

    1. the request must carry the identity the fnOS gateway injects after it
       validated the NAS session — there is no other way in, because no TCP
       port is open;
    2. that identity must be an administrator (this is an admin console and the
       desktop entry is already ``allUsers=false``; re-checking here means a
       stripped header cannot reach the data);
    3. if an app password was configured in the wizard, it is required on top.

    The pre-1.7 behaviour was "no password means open access", which is exactly
    what the review called out; there is deliberately no open mode anymore.
    Every rejection carries a reason so a gateway that failed to inject headers
    is diagnosable from ``/api/session`` instead of looking like a bad password.
    """
    uid = (header("X-Trim-Userid") or "").strip()
    name = (header("X-Trim-Username") or "").strip()
    gateway = bool(uid or name)
    admin = (header("X-Trim-Isadmin") or "").strip().lower() == "true"
    out = {"gateway": gateway, "admin": admin,
           "username": name[:64], "uid": uid[:32]}
    if not gateway:
        out.update(authed=False, reason="no_gateway_identity")
        return out
    if not admin:
        out.update(authed=False, reason="not_admin")
        return out
    if has_password and not session_valid:
        out.update(authed=False, reason="password_required")
        return out
    out.update(authed=True, reason="")
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "PortGuard"
    sys_version = ""

    # ------------------------------------------------------------------ utils
    @property
    def core(self):
        return self.server.core

    def log_message(self, fmt, *args):
        pass

    def _cookies(self):
        raw = self.headers.get("Cookie", "")
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return {}
        return {k: v.value for k, v in jar.items()}

    def _access(self):
        """Current request's access verdict (gateway identity plus app password)."""
        return evaluate_access(
            self.headers.get,
            bool(self.core.cfg.get("password")),
            self.core.sessions.valid(self._cookies().get("pg_session", "")),
        )

    def _authed(self):
        return self._access()["authed"]

    def _path(self):
        """Strip the fnOS gateway prefix so one handler serves both entry points."""
        path = urlparse(self.path).path
        prefix = (self.core.cfg.get("gateway_prefix") or "").rstrip("/")
        if prefix and path.startswith(prefix):
            rest = path[len(prefix):]
            # 只有前缀后紧跟 "/" 或到此结束才算命中，否则 /app/portguardx 会被
            # 误剥成 "x"，与真正的子路由混进同一棵路由树。
            if rest == "" or rest == "/" or rest.startswith("/"):
                path = rest or "/"
        return path or "/"

    def _bare_prefix(self):
        """请求打在没带尾斜杠的裸前缀上时返回该前缀，否则返回空串。

        页面里所有请求都是相对地址（``api/ports``、``images/...``），它们只在
        URL 以 "/" 结尾时才解析到前缀目录下。少了那个斜杠，浏览器会把它们发到
        ``/app/api/ports`` 这种上一级路径去，全部 404 —— 前端就表现为「登录不了、
        哪儿都不对」，而原因跟口令毫无关系。桌面图标的入口 URL 带斜杠，正常情况
        碰不到；手输地址或别的入口拼漏了才会，所以在这里补上那个斜杠。
        """
        prefix = (self.core.cfg.get("gateway_prefix") or "").rstrip("/")
        return prefix if prefix and urlparse(self.path).path == prefix else ""

    def _client_key(self):
        """Login-throttling bucket key.

        经网关进来时每个对端在 Unix socket 上都长成同一个地址，只按 IP 分桶会让
        一个输错 8 次的人把所有别的管理员一起锁在门外。X-Trim-Userid 由网关在校
        验过 NAS 会话后注入，且除了网关没人能连上这个 socket，因此可以当作不可伪
        造的身份来分桶；拿不到时才退回按地址分。
        """
        uid = (self.headers.get("X-Trim-Userid") or "").strip()
        if uid:
            return "uid:" + uid[:32]
        ip = self.client_address[0] if isinstance(self.client_address, tuple) else "127.0.0.1"
        return "ip:" + str(ip)

    def _send(self, status, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "connect-src 'self'; frame-ancestors 'self'",
        )
        for key, value in (extra or {}).items():
            # 同名响应头允许出现多次（Set-Cookie 最典型），传列表就逐条下发。
            for one in (value if isinstance(value, (list, tuple)) else (value,)):
                self.send_header(key, one)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, status=200, extra=None):
        self._send(status, json.dumps(obj, ensure_ascii=False), extra=extra)

    def _body_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > MAX_BODY:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    def _session_cookie(self, token, max_age):
        """pg_session 的 Set-Cookie 值，Path 收窄到网关前缀而不是整站。

        本应用与同一台 NAS 上的其它页面同源。Path=/ 会让浏览器把这份口令会话凭证
        同时发给 /app/ 下的其它第三方应用乃至飞牛面板本身，谁拿到都能原样重放、
        直接读到端口清单 —— 那等于把「设了口令」这层保护发给了别人。前缀本来就是
        本应用唯一可达的路径，收窄它不影响任何正常请求。

        收窄 Path 还捎带一个必须显式处理的后果：1.6.x 时代发的就是 Path=/，老用户
        浏览器里那份宽域同名 cookie 不会自己消失，会和新 cookie 一起发上来。两者
        谁被服务端取到没有保证，取到那条早已失效的，症状就是「口令输对了却仍然
        进不去」。所以下发新 cookie 的同时补一条删除指令，把历史遗留那份清掉。
        """
        prefix = (self.core.cfg.get("gateway_prefix") or "").rstrip("/")
        path = (prefix + "/") if prefix else "/"
        cookie = "pg_session=%s; Path=%s; HttpOnly; SameSite=Strict; Max-Age=%d" % (
            token, path, max_age)
        if prefix:
            return [cookie,
                    "pg_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"]
        return cookie

    def _static(self, relpath):
        ui_dir = os.path.abspath(os.path.join(self.core.app_dir, "ui"))
        safe = os.path.normpath(relpath).lstrip("/\\")
        full = os.path.abspath(os.path.join(ui_dir, safe))
        try:
            inside = os.path.commonpath([ui_dir, full]) == ui_dir
        except ValueError:
            inside = False
        if not inside:
            return self._send(403, "forbidden", "text/plain; charset=utf-8")
        if not os.path.isfile(full):
            return self._send(404, "not found", "text/plain; charset=utf-8")
        ctype = "application/octet-stream"
        if full.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif full.endswith(".png"):
            ctype = "image/png"
        elif full.endswith(".svg"):
            ctype = "image/svg+xml"
        elif full.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif full.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        with open(full, "rb") as fh:
            data = fh.read()
        self._send(200, data, ctype)

    # ------------------------------------------------------------------ routes
    def do_GET(self):
        try:
            self._handle_get()
        except Exception as exc:  # never leak a traceback to the client
            self._json({"error": "internal error", "detail": str(exc)[:200]}, 500)

    def do_POST(self):
        try:
            self._handle_post()
        except Exception as exc:
            self._json({"error": "internal error", "detail": str(exc)[:200]}, 500)

    def _handle_get(self):
        parsed = urlparse(self.path)
        bare = self._bare_prefix()
        if bare:
            # query 要一起带过去：?port= / ?view= / ?app= 是深链定位用的，丢了就打不开
            location = bare + "/" + (("?%s" % parsed.query) if parsed.query else "")
            return self._send(302, "redirect", "text/plain; charset=utf-8",
                              {"Location": location})
        path = self._path()
        query = parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            return self._static("index.html")
        if path.startswith("/images/") or path in ("/favicon.ico",):
            return self._static(path.lstrip("/") if path != "/favicon.ico" else "images/icon_64.png")

        if path == "/api/health":
            return self._json({"ok": True, "ts": int(time.time())})

        if path == "/api/session":
            cfg = self.core.cfg
            acc = self._access()
            authed = acc["authed"]
            return self._json({
                "authed": authed,
                "needs_setup": False,
                "version": self.core.version,
                "app": "portguard",
                "gateway": acc["gateway"],
                "username": acc["username"],
                "is_admin": acc["admin"],
                "deny_reason": acc["reason"] if not authed else "",
                "password_configured": bool(cfg.get("password")),
                "wants_password": bool(cfg.get("password")) and not authed,
            })

        if path == "/api/export":
            if not self._authed():
                return self._json({"error": "unauthorized"}, 401)
            fmt = (query.get("format") or ["md"])[0]
            return self._export(fmt)

        if path.startswith("/api/"):
            if not self._authed():
                return self._json({"error": "unauthorized"}, 401)
            if path == "/api/overview":
                state = self.core.get_state()
                return self._json({"overview": state["overview"],
                                   "conflicts": state["conflicts"],
                                   "ts": state["overview"]["ts"]})
            if path == "/api/ports":
                state = self.core.get_state()
                return self._json(state)
            if path == "/api/settings":
                return self._json({"title": self.core.store.get_setting("app_title")})
            if path == "/api/update/status":
                info = pg_update.snapshot()
                info["version"] = self.core.version
                return self._json(info)
            if path == "/api/timeline":
                try:
                    limit = int((query.get("limit") or ["120"])[0])
                except (TypeError, ValueError):
                    limit = 120
                limit = max(1, min(limit, 1000))
                return self._json({"events": self.core.timeline(limit)})
            if path == "/api/kb":
                return self._json({"kb": self.core.kb})
            return self._json({"error": "not found"}, 404)

        return self._send(404, "not found", "text/plain; charset=utf-8")

    def _handle_post(self):
        path = self._path()

        if path == "/api/login":
            if not self.core.cfg.get("password"):
                return self._json({"ok": True})
            if not self.core.sessions.throttle(self._client_key()):
                return self._json({"error": "尝试过于频繁，请稍后再试"}, 429)
            data = self._body_json()
            if pg_config.verify_password(data.get("password", ""), self.core.cfg.get("password", "")):
                token = self.core.sessions.issue()
                return self._json({"ok": True}, extra={
                    "Set-Cookie": self._session_cookie(token, SESSION_TTL)
                })
            time.sleep(0.4)
            return self._json({"error": "口令错误"}, 401)

        if path == "/api/setup":
            # Password is configured through the install/config wizard only.
            return self._json({"error": "请在应用中心「设置」中修改口令"}, 403)

        if not self._authed():
            return self._json({"error": "unauthorized"}, 401)

        if path == "/api/logout":
            self.core.sessions.drop(self._cookies().get("pg_session", ""))
            return self._json({"ok": True}, extra={
                "Set-Cookie": self._session_cookie("", 0)
            })

        if path == "/api/refresh":
            # This only asks the privileged scanner for a pass; the web process
            # cannot read /proc/<pid>/fd itself, so "refresh" is a request, not a
            # synchronous scan.
            return self._json({"ok": True, "queued": bool(self.core.refresh(True))})

        # No /api/action since 1.7.0. Stopping and starting services behind a
        # port is a root-only write operation; keeping it would have meant
        # giving the request-handling process a privileged path, which is the
        # one thing the app review objected to. Attribution is read-only now.

        if path == "/api/label":
            data = self._body_json()
            try:
                port = int(data.get("port"))
            except (TypeError, ValueError):
                return self._json({"error": "bad port"}, 400)
            proto = data.get("proto") or "tcp"
            if proto not in ("tcp", "udp"):
                return self._json({"error": "bad proto"}, 400)
            alias = (data.get("alias") or "").strip()[:60]
            note = (data.get("note") or "").strip()[:200]
            self.core.store.set_label(port, proto, note,
                                      bool(data.get("accepted")), alias)
            self.core.refresh(force=True)
            return self._json({"ok": True, "alias": alias})

        if path == "/api/app-label":
            data = self._body_json()
            key = (data.get("key") or "").strip()[:120]
            name = (data.get("name") or "").strip()[:60]
            if not key:
                return self._json({"error": "bad key"}, 400)
            self.core.store.set_app_alias(key, name)
            self.core.refresh(force=True)
            return self._json({"ok": True, "key": key, "name": name})

        if path == "/api/settings":
            data = self._body_json()
            title = (data.get("title") or "").strip()[:40]
            self.core.store.set_setting("app_title", title)
            self.core.refresh(force=True)
            return self._json({"ok": True, "title": title})

        if path == "/api/update/check":
            try:
                info = pg_update.check(self.core.cfg, self.core.version)
                return self._json(info)
            except Exception as exc:
                return self._json({"error": str(exc)[:200] or "检查失败"}, 400)

        # No /api/update/apply since 1.7.0: an app that downloads code and
        # replaces itself at runtime is a remote-execution path, and it is the
        # unprivileged web process that would be doing it. Updates belong to the
        # app center. Checking for a newer version is still allowed and read-only.
        return self._json({"error": "not found"}, 404)

    # ------------------------------------------------------------------ export
    def _export(self, fmt):
        state = self.core.get_state()
        records = state["ports"]
        ov = state["overview"]
        if fmt == "json":
            body = json.dumps(state, ensure_ascii=False, indent=2)
            return self._send(200, body, "application/json; charset=utf-8", {
                "Content-Disposition": 'attachment; filename="portguard.json"'
            })
        if fmt == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["端口", "协议", "状态", "服务", "站点", "归属", "绑定",
                             "连接(本机/内网/容器/公网)", "外部连接",
                             "外部流量(包)", "风险", "等级"])
            for r in records:
                site = r.get("site") or {}
                writer.writerow([r["port"], r["proto"], r["state_label"], r["service"],
                                 site.get("domain") or site.get("name") or "",
                                 r["app_label"], ",".join(r["addrs"]) or "-",
                                 "%d/%d/%d/%d" % (r.get("conns_lo", 0), r.get("conns_lan", 0),
                                                  r.get("conns_ctr", 0), r.get("conns_pub", 0)),
                                 r["conns_out"],
                                 r["ext_packets"], r["risk"], r["risk_level"]])
            return self._send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8", {
                "Content-Disposition": 'attachment; filename="portguard.csv"'
            })
        # markdown
        lines = ["# 端口态势报告", "",
                 "- 生成时间：%s" % time.strftime("%Y-%m-%d %H:%M:%S"),
                 "- 监听端口：%d，高风险：%d，闲置：%d，异常：%d" %
                 (ov.get("listening", 0), ov.get("high", 0), ov.get("idle", 0),
                  ov.get("abnormal", 0)),
                 "- 连接数口径：统计窗口内 ESTABLISHED 峰值，按对端分本机 / 内网 / 容器 / 公网",
                 "",
                 "| 端口 | 协议 | 状态 | 服务 | 站点 | 归属 | 绑定 | 连接(本/内/容/公) | 风险 |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for r in records:
            site = r.get("site") or {}
            lines.append("| %d | %s | %s | %s | %s | %s | %s | %d/%d/%d/%d | %d |" % (
                r["port"], r["proto"].upper(), r["state_label"], r["service"],
                site.get("domain") or site.get("name") or "-",
                r["app_label"], ",".join(r["addrs"]) or "-",
                r.get("conns_lo", 0), r.get("conns_lan", 0),
                r.get("conns_ctr", 0), r.get("conns_pub", 0), r["risk"]))
        body = "\n".join(lines) + "\n"
        return self._send(200, body, "text/markdown; charset=utf-8", {
            "Content-Disposition": 'attachment; filename="portguard.md"'
        })


class UnixHTTPServer(ThreadingHTTPServer):
    """HTTP over a unix socket, used by the fnOS gateway (same-origin iframe)."""

    address_family = getattr(socket, "AF_UNIX", socket.AF_INET)
    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        try:
            if os.path.exists(self.server_address):
                os.unlink(self.server_address)
        except OSError:
            pass
        self.socket.bind(self.server_address)
        self.server_name = "localhost"
        self.server_port = 0
        try:
            os.chmod(self.server_address, 0o666)
        except OSError:
            pass


def serve_gateway(core, path):
    """Only entry point since 1.7.0: HTTP over the fnOS gateway Unix socket.

    There is deliberately no TCP listener. The app used to bind 0.0.0.0 as a
    direct-access convenience, which is exactly what the app review flagged:
    a long-lived network listener is the attack surface worth removing. The
    gateway already authenticates the NAS session and forwards user headers.
    """
    if not hasattr(socket, "AF_UNIX"):
        raise OSError("当前系统不支持 Unix socket")
    httpd = UnixHTTPServer(path, Handler)
    httpd.core = core
    httpd.entry = "gateway"
    return httpd
