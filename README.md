# PortGuard

飞牛 NAS 的端口态势感知应用，打包成 `.fpk`，从应用中心安装。

飞牛上关于端口的信息其实都在本机：`/proc/net/*` 里有 socket 表，`/proc/<pid>/cgroup` 能追到服务归属，`nft list ruleset` 里有容器映射和流量计数，面板的站点配置里还写着"这个端口是哪个网站"。`ss` 只是把第一层显示出来，后面几层要靠人自己拼。PortGuard 把这五层拼起来给出判断；全程只读，不动系统配置，也不启停服务。

## 它解决什么问题

`ss -tulnp` 会告诉你 `3306` 在监听、持有者是 `docker-proxy`。但它不会告诉你：

- 这个端口背后是哪个容器、哪个飞牛应用；
- 它到底有没有人用。开着不等于在用，而在用的端口也不等于对外在用；
- 它该不该开在这个地址上。绑 `127.0.0.1` 和绑 `[::]` 是两件事，后者在有公网 IPv6 的机器上可以直接被扫到。

举两个实测里的典型情况。

某台机器上 `6379` 有 137 条 ESTABLISHED，看上去很忙。但 nftables 的 DNAT 计数器是 0 包——这 137 条全是容器之间的调用，外部一次都没进来过。只看连接数会判断成"高频使用"，只看端口又会判断成"暴露面很大"，都不对。现在这 137 条会被分到「容」那一档，「公」是 0，一眼就能看出它只是内部依赖。

另一个是 `41750`，TCP 和 UDP 都在监听，但 `/proc/*/fd` 里找不到任何持有者，`ss -e` 显示 `cgroup:unreachable`。这是容器退出后没回收的 socket，会一直占着端口，也不会出现在任何进程列表里。

这类情况靠肉眼扫 `ss` 很难发现，所以做了这个工具。

## 界面

浅色毛玻璃。打开先是**应用视图**，端口矩阵在第二个标签。滚到列表中部时，视图切换、搜索、筛选、排序这行工具栏会固定在顶栏下方，随时可用；切到别的视图会从新视图顶部看起。

按应用聚合，卡片名过长会省略，鼠标悬停看全名；点卡片弹出该应用的端口清单，里面每个端口都有四档连接数（本机 / 内网 / 容器 / 公网）和风险分。面板反代里的每个网站各自成卡：

![应用视图](assets/screenshot-apps.png)

端口矩阵，按风险排序：

![端口矩阵](assets/screenshot-matrix.png)

点任意一行或卡片里的端口，弹出详情：使用情况、判定依据、归属路径、快捷入口、改名与备注。

![端口详情](assets/screenshot-detail.png)

右上角有版本号、作者沐晖和 GitHub 项目主页入口。

### 一个容器里的一堆网站，分开成卡

1Panel（以及任何 nginx / OpenResty 反代面板）常见这么部署：面板把 N 个网站都塞进同一个 OpenResty 容器，用 host 网络，于是一个进程同时 `listen` 着 40006、40007、40010……从内核看只有一个 cgroup：`docker-7b9530b914…scope`。只看 `/proc` 永远分不开它们，PortGuard 早期版本就把这 7 个端口聚成一张卡，标题还是那串 64 位 ID。

能分开它们的信息不在内核里，在配置里。所以 1.8.0 起，采集器（root、只读）会去读反代容器的站点配置：

```nginx
server {
    listen 40006;
    server_name qinglv.example.com;
    location / { proxy_pass http://172.18.0.21:3000; }
}
```

于是得到 `40006 → 站点 qinglv / 域名 qinglv.example.com / 上游容器 qinglv-app`，一张卡一个站点。要点：

- 配置目录从 **容器的 mount 表**与 1Panel 自己的绑定挂载推导，不硬编码 `/opt/1panel`——装在 `/vol1` 还是 `/vol2` 都不用改代码；
- 只读纯文本解析（`listen` / `server_name` / `proxy_pass` / `upstream`），单文件 256 KB、最多 400 个文件、整体 1.5 秒预算，配置树再大也拖不慢一轮扫描；
- 上游无论是容器 IP（`172.18.0.21:3000`）还是 compose 服务名（`qinglv-h5:8080`），都会对上真实容器与 compose project；
- 同一端口上挂多个域名（80/443 虚拟主机的常态）算作共享，卡片会写"该端口上共 N 个站点"，不会覆盖掉别的；
- 解析不到站点的端口照旧按容器聚合，识别不了就退回去，不瞎猜。

### 「内 0 / 外 0」的四档含义

以前只有"内 / 外"两个数，而"内"把三种截然不同的东西算在了一起，在一台跑满容器的 NAS 上几乎没有信息量。1.8.0 起按对端地址拆成四档，详情里逐档写明含义：

| 档位 | 判据 | 通常是什么 |
|---|---|---|
| 本 | 对端 `127.0.0.1` / `::1` | 同机进程互调：反代打给上游、面板调本机 API |
| 内 | 私网与链路本地（10/192.168/172.16-31 中非容器段、169.254） | 家里或公司另一台设备在访问 |
| 容 | 命中 `docker network inspect` 返回的真实子网 | 别的容器发起的连接（容器网段不再靠猜 172.17） |
| 公 | 其余地址，含公网 IPv6 | 真的从外面连进来 |

两个必须说清的口径，否则这些数字会骗人：

- 四档都是 **`ESTABLISHED` 连接数在统计窗口（默认 5 分钟）内的峰值**，不是访问次数。网站是短连接，来一个客人挂不住连接时这里就是 0，0 ≠ 没人访问。
- **外部流量（包）只在端口是 DNAT 映射进容器时才有计数**。面板用 host 网络直接监听的端口不走 DNAT，这一项就是"不适用"——页面上会直接写明，不再显示一个误导人的 0。

### 自定义名称

自己的项目不想只靠一个端口号认，可以在详情里给它改名，比如把 8787 叫「我的博客 API」。名称、备注和「已接受」标记存在 `var/web/labels.json`（1.7.0 起不再是 SQLite，旧库在升级时自动迁移），重启、升级都不会丢；列表里有「已改名」筛选，卡片和矩阵里也会带上标记。清除名称就恢复识别出的服务名（面板站点恢复成站点名，其它端口恢复成知识库里的服务名）。

Web 类服务会自动生成快捷入口；**识别成站点的端口优先用配置里的域名**（`http://qinglv.example.com:40006`，80/443 不带端口，非标准端口才补 `:端口`），拿不到域名才退回 `http(s)://当前主机:端口`。在卡片详情里点站点端口行就直接在新标签打开这个网站，行尾的「详情」按钮仍可查判定证据链。

## 判定方式

状态分七种，不是简单的"监听/未监听"：

| 状态 | 判据 |
|---|---|
| 活跃 | 窗口内连接峰值 ≥ 5，或外部流量 ≥ 100 包 |
| 低频 | 有连接，但低于上面阈值 |
| 闲置 | 窗口内 0 连接、0 流量，进程存活超过 30 分钟 |
| 刚启动 | 进程存活不足 30 分钟，先不下结论 |
| 僵尸 | 有监听但找不到持有进程，或 socket 所属 cgroup 已销毁 |
| 内核态 | 内核直接持有，用户态查不到（比如 NFS 的 2049） |
| 幽灵 | 有 DNAT 映射或防火墙声明，但没有监听 |

冲突分六类，但只有一部分是真问题：

- `DUAL_PROTO`：同一端口号 TCP/UDP 都在用。`30019` 就是这样，一个是 nginx，一个是 pxy，正常。
- `SHARED`：多个进程共享同一端口（SO_REUSEPORT）。`5353` 被 avahi 和影视服务共用，也正常。
- `MAP_CONFLICT`：两条 DNAT 指向同一个宿主端口，后写的不会生效。这个是真冲突。
- `DECL_MISMATCH`：manifest 声明 `service_port` 是 8000，实际监听在 8080。
- `HIJACK`：3306 上跑的不是 mysqld。
- `GHOST_*`：映射还在，服务没了。

前两类只提示、不报警。误报多了，工具就没人看了。

风险分是三个维度相加：暴露面、服务敏感度、鉴权情况。这里有个坑——如果直接按"绑 0.0.0.0 就加满分"算，SSH、SMB、飞牛网关、面板全是 82 分，高危就没有意义了。所以对"本来就应该监听全网卡"的服务（nginx、SMB、网关这类）只计 60% 的暴露分。用实测数据跑，分布落在 85/77/77/72/62/49/45/31 这个区间：数据库和外露面板在顶部，系统常规服务在中段，本机监听在底部。

## 权限模型

1.7.0 按审核意见重做，两个进程两种身份，职责互不重叠：

| 进程 | 身份 | 做 | 不做 |
|---|---|---|---|
| `portguardd scan` | root | 读 `/proc`、`nft`、docker 与面板站点配置，写 `var/scan/*.json` | **不监听任何 socket**、不处理请求、不执行变更 |
| `portguardd serve` | 包用户 `portguard` | 读 `var/scan/`，写自己的 `var/web/labels.json`，在网关 Unix socket 上出页面 | 不采集、不启停服务、**不开 TCP 端口** |

为什么还留一个 root 进程：把端口对应到进程要读 `/proc/<pid>/fd/`，Linux 只允许对该进程可 ptrace 的调用者读。这一步没有非 root 的等价通路——`/proc/net/tcp` 全局可读，所以"有哪些端口在听"谁都能看到；"是谁在听"必须特权。

两个容易踩空的设计点：

- **目录按写入者划分**：`var/scan/`（root 写、0644）、`var/web/`（包用户独占、0700）、`var/ctl/`（`root:portguard` 0770）。两个用户从不交叉写同一个文件，于是不需要跨用户锁，也不会读到半写的快照（写入一律 tmp + `os.replace`）。Web 请求"立刻重扫"的方式是在 `var/ctl/` 里 touch 一个标记文件，采集器轮询它——这是唯一的跨权限通道，且它不能表达任何别的意图。
- **root 不跑 `target/` 里的代码**：Web 必须能在 `target/` 下创建 `app.sock`，所以那个目录属主只能交给包用户。若 root 也从这里加载代码，包用户改一个 `.py` 就等于让 root 执行任意代码。安装时把采集器复制一份到 root 独占的 `/var/apps/portguard/helper/`，root 只执行那份副本。

## 端口控制（1.7.0 起移除）

详情抽屉里以前有"停止服务 / 启动服务"。停掉端口背后的容器或 systemd unit 是**需要特权的写操作**，要保留它就必须给处理 HTTP 请求的进程开一条到 root 的通道——这正是审核不接受的形态，所以本版本直接删掉了整个 `pg_action` 模块，连同 API 路由（现在返回 404）。

端口本身照样能停：应用中心停 PortGuard，`systemctl stop` 停你自己部署的服务。这个工具退回它该在的位置——只读观测，不动手。

## 安装

从 Releases 下载 `portguard-<版本>.fpk`，应用中心右上角"手动安装"选中即可。也可以用命令行：

```bash
sudo appcenter-cli manual-install enable
sudo appcenter-cli install-fpk portguard-<版本>.fpk
```

安装向导只剩两项：**额外访问口令**（可留空）和**采样间隔**。**服务端口那一项已经没有了**——不再监听 TCP，也就没有端口可填、没有占用可检查。

装完点桌面图标，界面在飞牛窗口里打开，走统一网关（`/app/portguard/`）转发到本地 Unix socket。不新开浏览器标签页、不占端口，HTTP / HTTPS 访问面板都不会撞混合内容。

## 访问方式

| 入口 | 地址 | 鉴权 |
|---|---|---|
| 桌面图标 | 飞牛窗口内 `/app/portguard/` | 网关校验 NAS 登录 + 必须是管理员；设了口令再要一次口令 |

只有这一个入口。`http://<NAS>:18110` 那种直连在 1.7.0 取消了：它正是审核点名的"Web 进程监听 0.0.0.0"，而且一个列着全部监听端口的管理台本来也不该有免鉴权模式。

口令的语义也跟着变了：以前是"留空 = 能开面板的人都能看"，现在是"留空 = 管理员身份即可"；设了口令则是在管理员身份**之上**再加一层，不是可以绕开身份的替代通道。

忘了口令，重跑配置向导（应用中心 → 设置），或者命令行：

```bash
VAR=$(readlink -f /var/apps/portguard/var)
sudo /var/apps/portguard/target/portguardd --init --data "$VAR" --password '新口令'
sudo chown "root:portguard" "$VAR/config.json" && sudo chmod 640 "$VAR/config.json"
sudo /var/apps/portguard/cmd/main stop && sudo /var/apps/portguard/cmd/main start
```

改完必须重启：Web 进程只在启动时读一次 `config.json`。

## 自己打包

需要 fnpack **1.3.4 及以上**（1.2.x 不支持签名，产出的包提交上架会被拒）。飞牛系统自带（`/usr/local/bin/fnpack`），也可以在本地装一份：

```bash
curl -L -o tools/fnpack "https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64"
chmod +x tools/fnpack
```

打包前先导入一次开发者证书（`developer.key` + 平台签发的 `developer.crt`，之后 `fnpack build` 默认使用）：

```bash
fnpack cert import -key ./developer.key -crt ./developer.crt
fnpack cert status
```

私钥和证书不要放进仓库，本仓库是公开的。`.gitignore` 已挡住 `*.key / *.crt / *.csr / *.pem / *.p12 / *.pfx`；签名包里的 `META-INF/developer.crt` 只是公钥证书，可以放心分发。

```bash
python3 scripts/build.py
# 产物 portguard-<manifest 版本>.fpk
# 内含 META-INF/signature.json、META-INF/checksums.json、META-INF/developer.crt（RSA-SHA256）
```

只想本地调试、不上架时用 `fnpack build --nosign`。

### 包名与上传

开发者中心「创建应用」里填的**注册包名，必须和 `manifest` 的 `appname` 完全一致**——本应用是 `portguard`。不一致时上传会报「安装文件不属于当前应用，请上传包名一致的文件」。manifest 里没有第二个包名字段，`appname` 就是唯一的包名来源。

带点形式（`io.github.muhuix.portguard` 这种反向域名）fnpack 是接受的，但要一起改四处，改一处漏一处就打不出包：

| 位置 | 现值 |
|---|---|
| `manifest` → `appname` | `portguard` |
| `manifest` → `desktop_applaunchname` | `portguard.Application` |
| `app/ui/config` 的入口 ID、`gatewayPrefix`、`url` | `portguard.Application`、`/app/portguard` |
| `cmd/main`、`cmd/install_callback` 的 `APPNAME` | `portguard` |

`appname` 换了以后飞牛会当成另一个应用：旧实例不会被升级，`/var/apps/portguard/var/` 下的改名、备注与数据库要手动迁到新目录。所以包名一旦定下就别再动。

提交审核前自查签名（包内应有 `META-INF/signature.json`，其中 `certificate_sha256` 与 `fnpack cert status` 的指纹一致）：

```bash
tar -tzf portguard-<version>.fpk | grep META-INF
```

`config/privilege` 目前是 `run-as: root`。按官方 FAQ，长期以 root 运行的 Web 服务不允许上架，这一条是提交审核前必须先解决的硬门槛。

`scripts/build.py` 会先清掉 `__pycache__` 再打包，并按 manifest 里的版本给产物加后缀，所以每次发版的包名都带版本号，不会互相覆盖。

manifest 里写的是 `platform = all`。fnpack 1.3.4 接受这个值；如果你用的版本报错，把 `platform` 改成 `x86` 或 `arm` 分开构建。代码是纯 Python，没有二进制依赖。

## 关于 root

归因要读 `/proc/<pid>/fd`、`/proc/<pid>/cgroup`、`nft list ruleset`，还要 `nsenter` 进容器网络命名空间，这些只有 root 能读全。但 root 只能待在采集进程里：**对外提供页面的 Web 进程由 `cmd/main` 用 `runuser` 降到包用户运行**，而且只绑 Unix socket，不监听任何 TCP 端口。这是 1.7.0 的核心改动，也是审核意见的直接回应。

采集进程不监听、不接请求，因此没有任何外部输入能触达特权代码。它执行的代码来自 `/var/apps/portguard/helper/`（root 独占可写），不是包用户可写的 `target/`。

整条链路可以自己在设备上验：

```bash
# 1) 谁在监听：只应该看到包用户的 unix socket，没有 tcp、没有 root
sudo ss -lxp | grep portguard
sudo ss -ltnp | grep portguard || echo "OK: 没有 TCP 监听"

# 2) 两个进程的身份
ps -o pid,user,args -p "$(cat /var/apps/portguard/var/run/scan.pid)"   # root，只读采集
ps -o pid,user,args -p "$(cat /var/apps/portguard/var/run/web.pid)"    # portguard，Web

# 3) 采集进程是只读的：过滤掉它自己数据目录，应当只剩读操作
sudo strace -f -p "$(cat /var/apps/portguard/var/run/scan.pid)" \
  -e trace=openat,unlink,rename,execve,socket -qq 2>&1 \
  | grep -v '/var/apps/portguard'
```

第 3 条里 `execve` 也一并在看：采集器只会 `nft list`、`docker ps/inspect`、`appcenter-cli list`、`nsenter … ss` 这类查询命令，没有任何 stop/start 类的写命令（`pg_action` 模块已随控制功能一起删除）。

只要不点控制按钮，除了应用自己的数据目录（`TRIM_PKGVAR`，放改名、配置、快照和日志），不应该出现任何写操作。

## 兼容性

- fnOS 1.1.3100 及以上（统一网关的最低要求）。更低的系统版本连不上网关入口。
- x86_64 和 ARM64 都能跑，纯 Python。
- 没有 Docker 也能用，容器相关字段显示为空。
- 采集进程若拿不到 root（手工跑、或被平台强制降权）会降级：只能看到当前用户的进程，端口列表仍在但归属大面积变空，页面顶部状态点转黄、`degraded` 会体现在概览里。
- 不依赖 `ss`。采集以 `/proc` 为主；容器穿透时优先用 `ss`，读不到就退回读容器内的 `/proc/net/tcp`。
- 系统缺 `runuser` 时 `cmd/main` 依次回退 `setpriv`、`su`；三者都没有则拒绝启动 Web（宁可起不来，也不让 Web 以 root 跑）。

## 已知不足

- 入口只剩统一网关。如果图标点了没反应（网关 socket 没连上、或网关未注入 `X-Trim-*` 头），没有备用地址可退，只能看 `logs/`。这是取消 TCP 直连的代价。
- 容器内进程名依赖 `nsenter`。distroless 之类的镜像读不到进程名，只能确认端口在监听。
- 不再有端口控制（1.7.0 移除），要停服务请去应用中心或 `systemctl`。
- 不再有页内自动更新（1.7.0 移除），升级走应用中心；页面里的"更新"只告诉你有没有新版本。
- 时间线只记录端口开合与状态、风险变化，趋势图还没做。
- 毛玻璃依赖 `backdrop-filter`，老浏览器会退化成普通半透明面板，功能不受影响。
- ARM 没在实机上验证过。

## 开发

```bash
python3 tests/smoke.py      # 地址解析、状态机、冲突、归因、访问模型真值表、存储交接、网关前缀鉴权
python3 tests/fpk_check.py  # 包结构、manifest 与 ui/config 一致性、权限模型约束（无 TCP 工厂、无特权控制模块）
```

`tests/smoke.py` 里与 Unix socket 相关的用例需要 Linux/macOS，Windows 上会自动跳过。

目录：

```
app/           安装后成为 target/
  portguardd   入口，分发 scan / serve 两种模式
  pg_scan      特权只读采集器（不监听、不变更）
  pg_collect   /proc 采集
  pg_analyze   状态机、冲突、评分
  pg_apps      应用清单、容器元数据、netns 穿透
  pg_net       nftables DNAT 与流量计数
  pg_store     JSON 存储（web 侧改名 / scan 侧快照与事件）
  pg_server    HTTP API、访问判定与会话
  pg_update    仅检查新版本，不下载不替换
  kb_ports.json
  ui/
cmd/           生命周期脚本
config/        权限与资源声明
wizard/        安装、配置向导
scripts/       构建脚本
tests/
```

端口知识库是纯 JSON，加条目不用改代码。

## 许可

MIT。和飞牛官方没有关系，第三方项目。
