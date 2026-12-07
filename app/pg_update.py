# -*- coding: utf-8 -*-
"""Update *notification* only: compare the local version with the published one.

Since 1.7.0 this module deliberately cannot fetch code, replace files or
restart the service. It answers one question — "is there a newer version?" —
so the UI can tell the user to upgrade through the fnOS app center, which owns
installation, signing checks and restarts.

The previous build also downloaded `app/*` from GitHub and swapped it in with
``os.execv``. Even with the staged-files-and-verify approach that is a
runtime code-execution path held by the process facing users, so it is gone.
"""

import re
import threading
import time
import urllib.request

DEFAULT_REPO = "MUHUIX/fnOS_port_monitoring"
DEFAULT_REF = "main"

STATE = {"phase": "idle", "local": "", "remote": "", "available": False,
         "error": "", "ts": 0}
_LOCK = threading.Lock()


def _set(**kw):
    with _LOCK:
        STATE.update(kw)
        STATE["ts"] = time.time()


def snapshot():
    with _LOCK:
        return dict(STATE)


def _cmp(a, b):
    ka = [int(x) for x in re.findall(r"\d+", a or "0")]
    kb = [int(x) for x in re.findall(r"\d+", b or "0")]
    n = max(len(ka), len(kb))
    ka += [0] * (n - len(ka))
    kb += [0] * (n - len(kb))
    return (ka > kb) - (ka < kb)


# 国内直连 raw.githubusercontent.com 经常 SSL 握手超时。按优先级生成候选源依次尝试：
# 自定义镜像 -> jsDelivr/fastly CDN -> GitHub 加速代理 -> 官方 raw 兜底。
def _candidates(cfg, rel):
    repo = (cfg.get("update_repo") or DEFAULT_REPO).strip().strip("/")
    ref = (cfg.get("update_ref") or DEFAULT_REF).strip()
    path = "app/" + rel
    urls = []
    mirror = (cfg.get("update_mirror") or "").strip().rstrip("/")
    if mirror:
        if "{path}" in mirror:
            urls.append(mirror.replace("{repo}", repo).replace("{ref}", ref).replace("{path}", path))
        else:
            urls.append("%s/%s/%s/%s" % (mirror, repo, ref, path))
    for cdn in ("https://fastly.jsdelivr.net/gh", "https://cdn.jsdelivr.net/gh"):
        urls.append("%s/%s@%s/%s" % (cdn, repo, ref, path))
    for gx in ("https://ghfast.top", "https://gh-proxy.com", "https://mirror.ghproxy.com"):
        urls.append("%s/https://raw.githubusercontent.com/%s/%s/%s" % (gx, repo, ref, path))
    for raw in ("https://raw.githubusercontent.com", "https://raw.gitmirror.com"):
        urls.append("%s/%s/%s/%s" % (raw, repo, ref, path))
    seen = set()
    out = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            out.append(url)
    return out


def _get(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "PortGuard-Updater"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _get_any(cfg, rel, timeout=20):
    last = None
    for url in _candidates(cfg, rel):
        try:
            return _get(url, timeout=timeout), url
        except Exception as exc:
            last = exc
    raise last or RuntimeError("无可用更新源")


def check(cfg, local_version):
    """Read only the version constant out of the published entry point."""
    _set(phase="checking", error="", local=local_version)
    try:
        data, used = _get_any(cfg, "portguardd", timeout=8)
        text = data.decode("utf-8", "replace")
        match = re.search(r'VERSION\s*=\s*["\']([\d.]+)["\']', text)
        if not match:
            raise ValueError("远端未找到版本号")
        remote = match.group(1)
        available = _cmp(remote, local_version) > 0
        _set(phase="idle", local=local_version, remote=remote, available=available)
        return {"local": local_version, "remote": remote, "available": available,
                "source": used, "self_update": False}
    except Exception as exc:
        _set(phase="idle", error=str(exc)[:200])
        raise
