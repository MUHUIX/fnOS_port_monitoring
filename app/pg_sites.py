# -*- coding: utf-8 -*-
"""Reverse-lookup which *site* a listening port belongs to.

Why this module exists
----------------------
1Panel (and any nginx-style panel) puts a whole fleet of websites behind **one**
container: OpenResty runs with ``network_mode: host`` and simply ``listen``s on
every site's port. Kernel-side that is one process, one cgroup, so the port
attribution in ``pg_analyze`` can only ever say "container 7b9530b…" and the UI
collapses seven unrelated projects into one card. The information that separates
them is not in /proc at all — it is in the server blocks:

    server {
        listen 40006;
        server_name qinglv.example.com;
        location / { proxy_pass http://172.18.0.7:3000; }
    }

So we read those files. Everything here is read-only text parsing of
configuration already on disk, done inside the **privileged scanner** (the
1Panel tree belongs to root): it never imports the web layer, never writes, and
runs under a small time budget so a huge config tree cannot slow a scan pass.

The result is a ``port -> site`` map that turns "one card per container" into
"one card per website", which is what the user is actually reasoning about.
"""

import os
import re
import time

_TTL = 300
_BUDGET_S = 1.5
_MAX_FILES = 400
_MAX_FILE_BYTES = 256 * 1024

# A container only counts as a reverse proxy when it really is one of these.
# Anything else gets no site attribution — a stray "nginx" in an unrelated image
# name would invent sites out of thin air.
PROXY_HINTS = ("openresty", "nginx", "tengine", "caddy", "httpd", "apache2", "traefik")

_COMMENT_RE = re.compile(r"(?m)^\s*#.*$")
_BLOCK_HEAD_RE = re.compile(r"(?m)^\s*(server|upstream)\s+([^\s{]*)\s*\{")
# nginx 允许 `location / { proxy_pass http://x; }` 写在一行里，所以这些指令不能
# 锚定行首；用 (?<![\w_]) 挡住 listen_/server_name 这类同前缀的别的标识符。
_LISTEN_RE = re.compile(r"(?mi)(?<![\w_])listen\s+(\d+)((?:\s+[a-z0-9_]+)*)\s*;")
_NAME_RE = re.compile(r"(?mi)(?<![\w_])server_name\s+([^;]+);")
_PROXY_RE = re.compile(r"(?mi)(?<![\w_])proxy_pass\s+(\S+?)\s*;")
_UPSTREAM_SERVER_RE = re.compile(r"(?mi)^\s*server\s+([^\s;]+)")

_CACHE = {"ts": 0.0, "data": {}, "files": 0, "roots": []}


def _strip_comments(text: str) -> str:
    return _COMMENT_RE.sub("", text)


def _blocks(text: str, kind: str):
    """Yield (name, body) for every ``kind [name] { … }`` block, brace-balanced."""
    for match in _BLOCK_HEAD_RE.finditer(text):
        if match.group(1).lower() != kind:
            continue
        head = match.end() - 1                     # index of the opening brace
        depth = 0
        for i in range(head, len(text)):
            ch = text[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    yield (match.group(2) or "").strip(), text[head + 1:i]
                    break


def _first(pattern, text):
    match = pattern.search(text)
    return match.group(1) if match else ""


def _clean_names(blob: str):
    """server_name values minus placeholders, wildcards and regex matches."""
    out = []
    for token in (blob or "").split():
        token = token.strip().rstrip(";")
        if not token or token == "_" or token.startswith("*") or token.startswith("~"):
            continue
        out.append(token)
    return out


def _host_of(target: str) -> str:
    """'http://172.18.0.7:3000/api' -> '172.18.0.7'."""
    text = (target or "").split("://", 1)[-1]
    text = text.split("/", 1)[0]
    if text.startswith("["):                       # IPv6 literal
        return text.split("]")[0].lstrip("[")
    return text.split(":")[0]


def _upstream_targets(text: str) -> dict:
    """{'backend': '172.18.0.7:3000'} for every ``upstream`` block."""
    table = {}
    for name, body in _blocks(text, "upstream"):
        host = _first(_UPSTREAM_SERVER_RE, body)
        if name and host:
            table[name] = host
    return table


def _resolve_target(raw: str, upstreams: dict, docker: dict):
    """Turn a proxy_pass value into (host, container name, compose project)."""
    host = _host_of(raw)
    if not host:
        return "", "", ""
    host = upstreams.get(host, host)
    if host.count(":") == 1 and ":" in host and "." not in host.split(":")[0]:
        host = host.split(":")[0]                  # host:port, not an IPv6 literal
    by_ip = (docker or {}).get("by_ip", {})
    by_name = (docker or {}).get("by_name", {})
    info = by_ip.get(host) or by_name.get(host) or {}
    return host, info.get("name", ""), info.get("project", "")


def parse_conf(text: str, filename: str, docker: dict):
    """[(port, site)] for one config file."""
    body = _strip_comments(text)
    upstreams = _upstream_targets(body)
    stem = os.path.splitext(os.path.basename(filename))[0]
    # 1Panel names the file after the site alias; "default" or a bare number says
    # nothing, in which case the domain name is the better label.
    file_label = "" if (not stem or stem.lower() in ("default", "www") or stem.isdigit()) \
        else stem

    out = []
    for _, block in _blocks(body, "server"):
        # 一个 server 块可能有多条 listen（80 与 443 ssl 并存在同一块里很常见），
        # TLS 要按端口算，否则同一份站点会把 http 的 80 也标成 https。
        heard = {}
        for match in _LISTEN_RE.finditer(block):
            port = int(match.group(1))
            if not 0 < port < 65536:
                continue
            flags = (match.group(2) or "").lower()
            heard[port] = heard.get(port, False) or ("ssl" in flags or "http2" in flags)
        if not heard:
            continue
        names = _clean_names(_first(_NAME_RE, block))
        proxy = _first(_PROXY_RE, block)
        host, container, project = _resolve_target(proxy, upstreams, docker) if proxy \
            else ("", "", "")
        domain = names[0] if names else ""
        name = file_label or domain or container
        if not name:
            continue
        block_tls = bool(re.search(r"(?mi)(?<![\w_])ssl\s+on\b", block))
        base_site = {
            "name": name[:60],
            "domain": domain[:120],
            "domains": names[:6],
            "upstream": (proxy.split("://", 1)[-1] if proxy else "")[:120],
            "upstream_host": host[:60],
            "upstream_container": container[:60],
            "upstream_project": project[:60],
            "conf": filename,
            # 面板种类只从文件路径判断：配置树里带 1panel 才算 1Panel，
            # 自己手写的 nginx 不能被冒充成面板站点。
            "panel": "1panel" if "1panel" in filename.lower() else "",
        }
        for port in sorted(heard):
            site = dict(base_site)
            site["tls"] = block_tls or heard[port]
            site["secure"] = bool(re.match(r"(?i)https://", proxy or ""))
            out.append((port, site))
    return out


def proxy_containers(docker: dict) -> list:
    """Running containers that look like a web reverse proxy."""
    seen, out = set(), []
    for info in (docker or {}).get("by_id", {}).values():
        fid = info.get("full_id") or info.get("id")
        if not fid or fid in seen:
            continue
        seen.add(fid)
        if info.get("status") not in ("", "running"):
            continue
        hay = " ".join([info.get("name", ""), info.get("image", ""),
                        info.get("hostname", "")]).lower()
        if any(h in hay for h in PROXY_HINTS):
            out.append(info)
    return out


def panel_root(docker: dict) -> str:
    """Host path behind which 1Panel keeps its data (read from its own bind mount).

    1Panel mounts its data at ``/opt/1panel`` inside the container, but the real
    host directory depends on which volume it was installed to
    (``/vol1/1panel``, ``/vol2/1panel_data`` …). The mount table decides, so this
    never has to guess or hard-code an fnOS layout.
    """
    for info in (docker or {}).get("by_id", {}).values():
        hay = "%s %s" % (info.get("name", ""), info.get("image", ""))
        if "1panel" not in hay.lower():
            continue
        for mount in info.get("mounts", []):
            dest = (mount.get("dest") or "").rstrip("/")
            if dest in ("/opt/1panel", "/usr/local/bin/1panel", "/1panel"):
                src = (mount.get("source") or "").rstrip("/")
                if src:
                    return src
    return ""


def _is_under(path: str, parent: str) -> bool:
    """Is ``path`` inside ``parent``? (both already normalized, no trailing sep)"""
    if not parent:
        return False
    return path == parent or path.startswith(parent + os.sep)


def conf_roots(docker: dict) -> list:
    """Host directories that may hold site server blocks, most specific first.

    Nested candidates are collapsed to the outermost one: walking ``…/conf`` and
    then walking ``…/conf/apps`` again would read every file twice and count one
    site as two sharing the same port.
    """
    roots = []

    def add(path):
        path = (path or "").rstrip("/")
        if not path or not os.path.isdir(path):
            return
        for existing in roots:
            if _is_under(path, existing):
                return                      # 上层已经覆盖，别再扫一遍
        roots[:] = [r for r in roots if not _is_under(r, path)]
        roots.append(path)

    for info in proxy_containers(docker):
        for mount in info.get("mounts", []):
            dest = (mount.get("dest") or "").lower()
            source = mount.get("source") or ""
            if not source or "conf" not in dest:
                continue
            add(source)
            add(os.path.join(source, "apps"))
            add(os.path.join(source, "conf.d"))
            add(os.path.join(source, "conf", "apps"))
    root = panel_root(docker)
    if root:
        base = os.path.join(root, "apps")
        try:
            for app in sorted(os.listdir(base)):
                sub = os.path.join(base, app, app, "conf")
                add(os.path.join(sub, "apps"))
                add(os.path.join(sub, "conf.d"))
                add(sub)
        except OSError:
            pass
    return roots


def discover(docker: dict, force=False) -> dict:
    """{port: site} for every ``listen`` we can attribute to a server block.

    Several server blocks can share one port — that is exactly what a virtual
    host is: 80/443 with N domains. A collision is therefore recorded as
    ``shared_n`` plus the extra names in ``also``, never as a silent overwrite of
    the first site.
    """
    now = time.time()
    if not force and _CACHE["data"] and now - _CACHE["ts"] < _TTL:
        return _CACHE["data"]

    started = time.time()
    per_port = {}
    files = 0
    out_of_budget = False
    roots = conf_roots(docker)
    for directory in roots:
        for root, dirs, names in os.walk(directory):
            rel = root[len(directory):]
            if rel.count(os.sep) > 2:
                dirs[:] = []
            else:
                dirs[:] = [d for d in dirs if not d.startswith(".")][:16]
            for name in sorted(names):
                if not name.lower().endswith((".conf", ".cnf")):
                    continue
                if files >= _MAX_FILES or time.time() - started > _BUDGET_S:
                    out_of_budget = True
                    break
                path = os.path.join(root, name)
                try:
                    if os.path.getsize(path) > _MAX_FILE_BYTES:
                        continue
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError:
                    continue
                files += 1
                for port, site in parse_conf(text, path, docker):
                    per_port.setdefault(port, []).append(site)
            if out_of_budget:
                break
        if out_of_budget:
            break

    found = {}
    for port, hits in per_port.items():
        site = dict(hits[0])
        if len(hits) > 1:
            site["shared_n"] = len(hits)
            site["also"] = [(h.get("name") or h.get("domain") or "?") for h in hits[1:6]]
        found[port] = site

    if found or not out_of_budget:
        _CACHE["ts"] = now
        _CACHE["data"] = found
    _CACHE["files"] = files
    _CACHE["roots"] = roots
    _CACHE["budget_hit"] = out_of_budget
    return found


def stats() -> dict:
    """What the last pass read — separates 'no sites configured' from 'no access'."""
    return {"ts": _CACHE["ts"], "files": _CACHE.get("files", 0),
            "sites": len(_CACHE["data"]), "roots": list(_CACHE.get("roots", [])),
            "budget_hit": _CACHE.get("budget_hit", False)}


def reset():
    _CACHE["ts"] = 0.0
    _CACHE["data"] = {}
    _CACHE["files"] = 0
    _CACHE["roots"] = []
    _CACHE["budget_hit"] = False
