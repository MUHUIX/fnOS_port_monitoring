# -*- coding: utf-8 -*-
"""fnOS application manifests, docker metadata and firewall declarations."""

import json
import os
import re
import subprocess
import time

import pg_sites

_SHOT = {"ts": 0, "apps_ts": 0, "docker_ts": 0,
         "apps": {}, "docker": {}, "fw": set(), "projects": {},
         "sites": {}, "nets": [], "net_labels": [], "docker_error": ""}
_TTL_APPS = 60
_TTL_DOCKER = 300

_APP_PATH_RE = re.compile(
    r"/(?:@appcenter|@appdata|@appconf|@apphome|@appmeta|@apptemp|@appshare)"
    r"/([^/\s]+)"
)


def _run(cmd, timeout=4):
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, check=False,
        )
        return proc.returncode, proc.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return 127, ""


# ------------------------------------------------------------------ docker CLI
_DOCKER_BIN = {"tried": False, "path": "", "error": ""}
DOCKER_CANDIDATES = ("/usr/bin/docker", "/usr/local/bin/docker",
                     "/usr/libexec/docker", "/snap/bin/docker")


def docker_bin() -> str:
    """Absolute path to the docker CLI, or "" when there is none.

    The scanner is started by systemd with a minimal PATH; on machines where
    docker lives outside it, ``subprocess.run(["docker", …])`` fails with ENOENT
    and every container on the box silently degrades. Resolving once and
    remembering the reason is the difference between "attribution is wrong" and
    "attribution is wrong, and here is why".
    """
    if _DOCKER_BIN["tried"]:
        return _DOCKER_BIN["path"]
    _DOCKER_BIN["tried"] = True
    found = None
    try:
        found = __import__("shutil").which("docker")
    except Exception:
        found = None
    if not found:
        for cand in DOCKER_CANDIDATES:
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                found = cand
                break
    if not found:
        _DOCKER_BIN["error"] = "找不到 docker 可执行文件（PATH=%s）" % os.environ.get("PATH", "")[:160]
        return ""
    code, out = _run([found, "--version"], timeout=4)
    if code != 0:
        _DOCKER_BIN["error"] = "docker --version 返回 %d" % code
        return ""
    _DOCKER_BIN["path"] = found
    return found


def docker_error() -> str:
    """Why the container table is empty, for the UI to explain itself."""
    if _DOCKER_BIN["tried"] and not _DOCKER_BIN["path"]:
        return _DOCKER_BIN["error"] or "docker 不可用"
    return ""


def _docker(cmd_tail, timeout=6):
    """Run one docker command through the resolved binary."""
    exe = docker_bin()
    if not exe:
        return 127, ""
    return _run([exe] + cmd_tail, timeout=timeout)


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def parse_manifest(path: str) -> dict:
    data = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                data[key.strip()] = _unquote(value.strip())
    except OSError:
        return {}
    return data


def load_apps() -> dict:
    """appname -> manifest dict, with resolved target path."""
    apps = {}
    base = "/var/apps"
    try:
        entries = sorted(os.listdir(base))
    except OSError:
        return apps
    for name in entries:
        mpath = os.path.join(base, name, "manifest")
        if not os.path.isfile(mpath):
            continue
        manifest = parse_manifest(mpath)
        if not manifest:
            continue
        target = os.path.join(base, name, "target")
        try:
            manifest["_target"] = os.path.realpath(target)
        except OSError:
            manifest["_target"] = target
        manifest["_dir"] = os.path.join(base, name)
        label = manifest.get("display_name") or ""
        if "${" in label:
            # 部分 manifest 带未解析的模板变量（如 ${common.display_name}），回退到应用名
            manifest["display_name"] = manifest.get("appname") or name
        apps[manifest.get("appname") or name] = manifest
    return apps


def _parse_ports(blob):
    ports = set()
    if isinstance(blob, dict):
        for key, value in blob.items():
            if key == "ports" and isinstance(value, list):
                ports.update(int(p) for p in value if isinstance(p, int))
            else:
                ports |= _parse_ports(value)
    elif isinstance(blob, list):
        for item in blob:
            ports |= _parse_ports(item)
    return ports


def load_fw_ports() -> set:
    """Ports declared by the fnOS firewall config (declaration, not kernel truth)."""
    path = "/usr/trim/etc/fw.conf"
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return set()
    return _parse_ports(data)


def load_projects() -> dict:
    """docker compose project name -> folder (from fnOS dockermgr config)."""
    path = "/usr/trim/etc/dockermgr.conf"
    out = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return out
    for item in data.get("projects", []) or []:
        name = (item or {}).get("name")
        folder = (item or {}).get("folder")
        if name and folder:
            out[name] = folder
    return out


def load_docker() -> dict:
    """{'by_id': {...}, 'by_ip': {...}, 'by_name': {...}} via a single inspect."""
    code, out = _docker(["ps", "-q"], timeout=4)
    if code != 0 or not out.strip():
        return {"by_id": {}, "by_ip": {}, "by_name": {}}
    ids = out.split()
    fmt = ("{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.State.Status}}|{{.State.Pid}}|"
           "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}};{{end}}|"
           "{{.HostConfig.NetworkMode}}|{{.Config.Hostname}}|"
           '{{index .Config.Labels "com.docker.compose.project"}}|'
           '{{index .Config.Labels "com.docker.compose.service"}}|'
           "{{range .Mounts}}{{.Source}}>>{{.Destination}};{{end}}")
    code, out = _docker(["inspect", "--format", fmt] + ids, timeout=6)
    by_id, by_ip, by_name = {}, {}, {}
    if code != 0:
        return {"by_id": {}, "by_ip": {}, "by_name": {}}
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) < 6:
            continue
        cid, name, image, status, pid, nets = parts[:6]
        mode = parts[6] if len(parts) > 6 else ""
        hostname = parts[7] if len(parts) > 7 else ""
        project = parts[8] if len(parts) > 8 else ""
        service = parts[9] if len(parts) > 9 else ""
        mounts = _parse_mounts(parts[10] if len(parts) > 10 else "")
        ips = []
        for chunk in nets.split(";"):
            if "=" in chunk:
                ip = chunk.split("=", 1)[1].strip()
                if ip:
                    ips.append(ip)
        try:
            pid = int(pid)
        except ValueError:
            pid = 0
        info = {"id": cid[:12], "name": name.lstrip("/"), "image": image,
                "status": status, "ips": ips, "pid": pid,
                "full_id": cid, "netmode": mode, "hostname": hostname,
                "project": project, "service": service, "mounts": mounts}
        # cgroup scope 里是 64 位全 ID，docker ps -q 是 12 位短 ID，两种都要能查
        by_id[cid] = info
        by_id[cid[:12]] = info
        by_name[info["name"]] = info
        for ip in ips:
            by_ip[ip] = info
    return {"by_id": by_id, "by_ip": by_ip, "by_name": by_name}


def _parse_mounts(blob: str) -> list:
    """'src>>dst;src2>>dst2;' -> [{'source','dest'}] (paths may contain spaces)."""
    out = []
    for chunk in blob.split(";"):
        if ">>" not in chunk:
            continue
        src, _, dst = chunk.partition(">>")
        if src.strip():
            out.append({"source": src.strip(), "dest": dst.strip()})
    return out


# ---------------------------------------------------------------- docker networks
_NETS = {"ts": 0.0, "nets": [], "labels": []}
_NETS_TTL = 300


def load_networks(force=False) -> list:
    """CIDR objects of every docker network, for container-vs-LAN attribution.

    Docker's default bridge is 172.17.0.0/16, but compose creates 172.18…/20
    and users move them around, so guessing the range is not enough: one
    ``docker network inspect`` gives the real answer, cached for 5 minutes.
    """
    import ipaddress

    now = time.time()
    if not force and _NETS["nets"] and now - _NETS["ts"] < _NETS_TTL:
        return _NETS["nets"]
    code, out = _docker(["network", "ls", "-q"], timeout=4)
    if code != 0 or not out.strip():
        return _NETS["nets"]
    nets = []
    labels = []
    code, out = _docker(["network", "inspect", "--format",
                         "{{range .IPAM.Config}}{{.Subnet}} {{end}}"] + out.split(),
                        timeout=6)
    if code == 0:
        for line in out.splitlines():
            for token in line.split():
                try:
                    net = ipaddress.ip_network(token, strict=False)
                except ValueError:
                    continue
                if net.version == 4:
                    nets.append(net)
                    labels.append(token)
    _NETS["ts"] = now
    _NETS["nets"] = nets
    _NETS["labels"] = labels
    return nets


def network_labels() -> list:
    """Printable CIDRs of the docker networks (for the UI to explain '容器')."""
    load_networks()
    return list(_NETS["labels"])


def refresh(force=False) -> dict:
    """Refresh the shared lookup tables, each on its own clock.

    The two timestamps used to be one field that this function always rewrote,
    so ``now - ts`` was ~0 on every call and neither branch ever expired: a
    scanner that started before the docker daemon was ready kept an empty
    container table for the rest of its life, which is exactly how a container
    ends up labelled "系统服务 · docker-7b9530b…". Each table now carries its own
    last-success time and retries on its own TTL.
    """
    now = time.time()
    if force or now - _SHOT["apps_ts"] > _TTL_APPS:
        _SHOT["apps"] = load_apps()
        _SHOT["fw"] = load_fw_ports()
        _SHOT["projects"] = load_projects()
        _SHOT["apps_ts"] = now
    if force or now - _SHOT["docker_ts"] > _TTL_DOCKER:
        docker = load_docker()
        if docker.get("by_id"):
            _SHOT["docker"] = docker
            _SHOT["docker_ts"] = now
        else:
            # 空表通常是 dockerd 尚未就绪或权限不足，不是真的没有容器：保留上一次
            # 成功的视图（换成空表会让整机容器集体塌成 systemd 单元名），30 秒后重试。
            _SHOT["docker_ts"] = now - _TTL_DOCKER + 30
        # 站点与容器子网都建立在容器表之上，跟着它一起重扫，配置目录才不被反复读
        _SHOT["sites"] = pg_sites.discover(_SHOT["docker"], force=True)
        nets = load_networks(force=True)
        _SHOT["nets"] = nets
        _SHOT["net_labels"] = [str(n) for n in nets]
        _SHOT["docker_error"] = "" if _SHOT["docker"].get("by_id") else docker_error()
    _SHOT["ts"] = now
    return _SHOT


def app_from_path(text: str, apps: dict):
    if not text:
        return None
    for match in _APP_PATH_RE.finditer(text):
        name = match.group(1)
        if name in apps:
            return name
    return None


def proxy_target(cmdline: str):
    """docker-proxy 命令行里的容器 IP 与端口。

    发布端口的宿主 socket 由 docker-proxy 代持监听（cgroup 挂在 docker.service），
    命令行自带 -container-ip / -container-port，是反查容器最可靠的一条路。
    """
    ip, cport = "", 0
    parts = (cmdline or "").split()
    for i, tok in enumerate(parts):
        if tok == "-container-ip" and i + 1 < len(parts):
            ip = parts[i + 1]
        elif tok == "-container-port" and i + 1 < len(parts):
            try:
                cport = int(parts[i + 1])
            except ValueError:
                pass
    return ip, cport


# ------------------------------------------------------------------ netns peek
_INNER = {"ts": {}, "data": {}}
_INNER_TTL = 180


def _parse_ss(text):
    procs = {}
    ports = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        local = fields[4] if fields[0] in ("tcp", "udp") else fields[3]
        if ":" not in local:
            continue
        try:
            port = int(local.rsplit(":", 1)[1])
        except ValueError:
            continue
        ports.add(port)
        match = re.search(r'\("([^"]+)",pid=', line)
        if match:
            procs.setdefault(port, match.group(1))
    return ports, procs


def _parse_procnet(text):
    ports = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 3 and fields[3] in ("0A", "07"):
            try:
                ports.add(int(fields[1].rsplit(":", 1)[1], 16))
            except (ValueError, IndexError):
                continue
    return ports


def container_listeners(pid):
    """Listening ports inside a container netns. Read-only, 2s timeout, cached."""
    if not pid or pid <= 0:
        return {"ports": set(), "procs": {}}
    now = time.time()
    cached = _INNER["ts"].get(pid)
    if cached and now - cached < _INNER_TTL:
        return _INNER["data"].get(pid, {"ports": set(), "procs": {}})

    result = {"ports": set(), "procs": {}}
    code, out = _run(["nsenter", "-t", str(pid), "-n", "ss", "-tulnH"], timeout=2)
    if code == 0 and out:
        ports, procs = _parse_ss(out)
        result = {"ports": ports, "procs": procs}
    else:
        code, out = _run(["nsenter", "-t", str(pid), "-n", "cat",
                          "/proc/net/tcp", "/proc/net/tcp6",
                          "/proc/net/udp", "/proc/net/udp6"], timeout=2)
        if code == 0 and out:
            result = {"ports": _parse_procnet(out), "procs": {}}

    _INNER["ts"][pid] = now
    _INNER["data"][pid] = result
    return result
