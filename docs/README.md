# KMSTOGO

`KMSTOGO` 是一个用纯 Go 实现的 KMS（Key Management Service）激活服务器，并内置了一套蓝白主题的 Web 管理控制台。它把 `vlmcsd` 的 KMS 协议移植到 Go，除纯 Go SQLite 驱动（`modernc.org/sqlite`）外无其他第三方依赖，编译为单个可执行文件部署，支持 KMS v4 / v5 / v6 协议，可直接为 Windows 与 Office 的批量授权客户端提供激活与续期服务。

项目同时提供：

- **公开激活码一览**：无需登录即可按名称、分类或激活码搜索各系统与软件的 GVLK 安装密钥，一键复制并查看激活命令。
- **管理后台**：操作员登录后可查看运行时长、激活统计、客户端、活动日志、产品列表，并在线调整服务器配置。
- **操作员安全**：单操作员账号、首次登录强制改密、可主动开启强制改密、离线无痕人机验证（PoW）以及 TOTP 两步验证。

> 本项目采用 Apache License 2.0，详见根目录 `LICENSE`。

---

## 目录

1. [功能特性](#功能特性)
2. [系统要求](#系统要求)
3. [快速开始](#快速开始)
4. [命令行参数](#命令行参数)
5. [配置说明](#配置说明)
6. [Web 界面使用指南](#web-界面使用指南)
7. [客户端激活指南](#客户端激活指南)
8. [部署与安全建议](#部署与安全建议)
9. [常见问题与排障](#常见问题与排障)
10. [项目结构](#项目结构)
11. [开发说明](#开发说明)
12. [HTTP API 概览](#http-api-概览)
13. [原理文档索引](#原理文档索引)

---

## 功能特性

### KMS 服务

- 纯 Go 实现，标准库之外无任何第三方依赖，编译后为单个可执行文件。
- 支持 KMS v4 / v5 / v6 请求与响应；v5 使用 128 位 Rijndael 密钥，v6 使用 160 位密钥并附带 HMAC-SHA256。
- 内置现代 KMS 产品数据库（内嵌到二进制中，无需外部数据文件），包含 3 个应用、36 个 KMS 组、254 个 SKU、14 个 HostBuild 条目。
- 覆盖 Windows 10 / 11、Windows Server 2016 / 2019 / 2022 / 2025、Office 2019 / 2021 / 2024 等现代产品。
- 支持 ePID 随机化（固定 / 启动时随机 / 每次请求随机）、LCID 与 HostBuild 自定义、白名单策略、客户端时间校验、激活与续期周期配置。
- 统计请求总数、激活数、拒绝数、产品分布、客户端列表与最近活动日志，并持久化保存到本地 SQLite 数据库 `kmstogo.db`，重启服务后记录不丢失；设置页可一键清除全部记录。

### Web 控制台

- 基于 Vue 3 + Element Plus，所有前端依赖（Vue、Element Plus、图标、二维码库）都内嵌在本地 `vendor/` 目录，**不依赖任何外网 CDN**，可在纯内网/离线环境运行。
- 公开首页展示 216 条 GVLK 激活码，支持：
  - 按分类筛选（全部 / Windows / Windows Server / Office）；
  - 按名称、英文名、分类、激活码即时搜索（不展示、不搜索 GUID）；
  - 分页与一键复制；
  - 可折叠的 Windows / Office 激活命令说明。
- 登录后进入管理后台，包含概览、产品列表、客户端、活动日志、服务器设置、安全设置六个页面。

### 认证与安全

- 单操作员后台，默认账号 `admin`，初始密码 `Admin@123456`，首次登录强制修改密码。
- 密码使用 PBKDF2-HMAC-SHA256（210,000 次迭代 + 16 字节随机盐）存储，不保存明文。
- 无痕人机验证采用本地工作量证明（PoW）：不依赖第三方服务、不需要外网，内网可运行且强度不降；挑战令牌带 HMAC 签名、绑定客户端 IP、180 秒过期、一次性使用。
- 会话 Cookie 为 `HttpOnly` + `SameSite=Strict`，管理 API 写操作校验 CSRF Token，会话有效期 12 小时，修改密码后旧会话全部失效。
- 支持 TOTP 两步验证（RFC 6238，SHA1 / 6 位 / 30 秒），带时间步防重放。
- 登录限流与账号锁定：单 IP 5 分钟内最多 20 次尝试；连续失败 5 次锁定 3 分钟并指数延长，最长 30 分钟。
- 支持后台主动开启「强制修改密码」，开启后当前及后续所有登录都必须先改密才能访问管理功能。

---

## 系统要求

- **构建环境**：Go 1.26 或更高版本（`go.mod` 声明 `go 1.26.0`，SQLite 驱动要求）。
- **运行环境**：Windows x64、Linux x64 等 Go 支持的平台；无需安装额外运行时。
- **客户端**：Windows 10 / 11、Windows Server 2016 及以上、Office 2019 / 2021 / 2024 等支持 KMS 批量授权的版本。
- **网络端口**：
  - KMS 服务默认 TCP `1688`；
  - Web 管理默认 TCP `8081`（HTTP，可通过 `-p` 修改）。

如果本机 `go` 未加入 `PATH`，可先临时加入（以 Windows 下 Git Bash 为例）：

```bash
export PATH="/c/Users/Administrator/sdk/go1.26.2/bin:$PATH"
```

---

## 快速开始

### 1. 获取或构建程序

```bash
cd /d/Projects/KMSGO

# 直接运行（开发模式）
go run ./cmd/kmsd

# 构建可执行文件
go build -o kmsd.exe ./cmd/kmsd
```

仓库也提供 GitHub Actions（`.github/workflows/build.yml`）：推送到 `main` 分支时自动构建 Linux amd64 与 Windows amd64 产物，并根据 `cmd/kmsd/main.go` 中的 `Version` 常量创建 Release。

### 2. 启动服务

```bash
# Windows（Git Bash / PowerShell / CMD 均可）
./kmsd.exe

# Linux
./kmsd
```

启动成功时日志类似：

```text
[kmsd] 2026/12/23 16:00:00 loaded KMS data: 3 apps, 36 kms, 254 sku, 14 builds
[kmsd] 2026/12/23 16:00:00 initialized operator account "admin" with default password "Admin@123456" (must change on first login); auth file: ...
[kmsd] 2026/12/23 16:00:00 Web management UI listening on http://:8081
[kmsd] 2026/12/23 16:00:00 KMS server listening on :1688
```

- 首次启动若认证文件 `kmsd-auth.json` 不存在，会自动创建默认操作员账号，并在日志中打印初始密码。
- 若配置文件 `kmsd.json` 不存在，服务会使用默认配置继续启动，不会报错。

### 3. 打开 Web 控制台

在浏览器访问：

```text
http://127.0.0.1:8081
```

或使用服务器 IP：`http://<服务器IP>:8081`。

- 公开前台（`/`）为激活码一览，无需登录即可使用。
- 管理后台是独立页面 `/admin`（也可点击右上角「操作员登录」进入），使用 `admin` / `Admin@123456` 登录，首次登录会要求设置新密码。
- 新密码要求：10–128 位，不能与用户名相同，至少包含大写字母、小写字母、数字、特殊字符中的三类。

### 4. 让客户端使用本服务

在需要激活的 Windows 客户端上以管理员身份运行 PowerShell / CMD：

```powershell
# 1) 如尚未安装对应 GVLK（示例：Windows Server 2025 Datacenter）
slmgr /ipk D764K-2NDRG-47T6Q-P8T8W-YP6DF

# 2) 指定本 KMS 服务器
slmgr /skms <服务器IP>:1688

# 3) 发起激活
slmgr /ato

# 4) 查看激活详情
slmgr /dlv
```

Office 可使用 `ospp.vbs`（路径通常为 `C:\Program Files\Microsoft Office\Office16\ospp.vbs`）：

```cmd
cscript ospp.vbs /sethst:<服务器IP>
cscript ospp.vbs /setprt:1688
cscript ospp.vbs /act
```

对应各版本的具体 GVLK 可在 Web 公开首页直接搜索并复制。

---

## 命令行参数

```text
kmsd [-config <路径>] [-web <静态资源目录>] [-p <Web端口>]
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-config` | `kmsd.json` | JSON 配置文件路径。文件不存在时使用默认配置，不报错；在 Web 保存配置时会写入该文件。认证数据保存在同目录的 `kmsd-auth.json`。 |
| `-web` | 空 | 非空时从指定目录提供前端静态文件（开发时热更新使用）；为空时使用编译进二进制的内嵌前端资源。 |
| `-p` | `8081` | 指定 Web 管理端口号。启动时会保留配置文件中 `web_listen` 的主机部分，并用该端口覆盖端口部分；未指定时使用 `8081`。端口范围必须在 1–65535。 |

示例：

```bash
# 使用默认 Web 端口 8081
./kmsd.exe

# 将 Web 端口改为 9000
./kmsd.exe -p 9000

# 指定配置文件路径，并改用 18081 端口
./kmsd.exe -config ./conf/kmsd.json -p 18081

# 开发时使用本地前端目录
go run ./cmd/kmsd -web internal/server/web
```

> 说明：`-p` 总是覆盖配置中的 Web 端口（未传时为 8081）。如需让 Web 监听在特定网卡地址，可在 `kmsd.json` 中把 `web_listen` 设置为 `127.0.0.1:8081` 这类带主机的地址，主机部分会被保留，端口部分仍由 `-p` 决定。

---

## 配置说明

配置文件默认为当前目录的 `kmsd.json`，JSON 格式。字段不存在或为空时使用默认值。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `:1688` | KMS 服务监听地址，`host:port` 格式；`:1688` 表示监听所有网卡。 |
| `web_listen` | `:8081` | Web 管理监听地址。主机部分会被保留，端口由 `-p` 覆盖（默认 8081）。 |
| `randomization_level` | `1` | ePID 随机级别：`0` 固定、`1` 启动时随机、`2` 每次请求随机。 |
| `lcid` | `0` | ePID 中使用的语言 ID，`0` 表示随机。 |
| `host_build` | `0` | ePID 使用的 Windows Build 号（`uint16`），`0` 表示随机。 |
| `whitelisting_level` | `0` | 白名单位掩码：`0` 关闭、`1` 拒绝未知产品、`2` 同时拒绝零售/预览通道产品；可按位组合。 |
| `check_client_time` | `false` | 是否拒绝与服务器时间相差超过 4 小时的客户端请求。 |
| `vl_activation_interval` | `120` | 激活有效期（分钟），默认 2 小时。 |
| `vl_renewal_interval` | `10080` | 续期间隔（分钟），默认 7 天。 |
| `hwid` | `"3a1c049600b60076"` | v6 响应中 8 字节 HWID（十六进制，可带 `0x` 前缀）。 |

配置示例：

```json
{
  "listen": ":1688",
  "web_listen": ":8081",
  "randomization_level": 1,
  "lcid": 0,
  "host_build": 0,
  "whitelisting_level": 0,
  "check_client_time": false,
  "vl_activation_interval": 120,
  "vl_renewal_interval": 10080,
  "hwid": "3a1c049600b60076"
}
```

在 Web 后台「服务器设置」中修改并保存后，配置会写入 `kmsd.json` 并立即热重载；KMS 监听地址与 Web 监听端口的变更通常需要重启进程后生效。

### 认证数据文件

认证信息保存在配置文件同目录的 `kmsd-auth.json`（权限 `0600`），包括用户名、密码哈希与盐、强制改密标志、TOTP 密钥与状态、登录失败次数和锁定时间。该文件包含敏感信息，请勿提交到版本库或暴露到 Web 静态目录。

- 删除或移走 `kmsd-auth.json` 后重启服务，会重新初始化默认账号 `admin` / `Admin@123456` 并强制首次改密；请仅在确认可以重置操作员账号时操作。
- 会话、人机验证挑战和登录限流数据只保存在内存中，服务重启后需要重新登录。

统计数据保存在配置文件同目录的 SQLite 数据库 `kmstogo.db` 中，首次启动自动创建该文件及数据表，包含总请求数、已激活、已拒绝、产品分布、客户端记录与最近 500 条活动日志。每次请求后与清除记录时都会写入数据库，服务启动时自动加载；运行时长从本次进程启动时刻重新计算。可在 Web 后台「服务器设置 → 数据记录」中点击「清除全部记录」清空数据库中的全部记录。

---

## Web 界面使用指南

### 公开首页

- 顶部为品牌标识与「操作员登录」按钮。
- 标题下方是搜索框与分类标签，可按名称（如「Windows 11 专业版」「Office 2021」）或激活码搜索。
- 表格仅展示系统/软件、版本、激活码三列，不展示 GUID；支持一键复制激活码。
- 页面底部可展开「如何使用 GVLK 激活」，查看 Windows 与 Office 的命令示例。

### 登录与首次改密

- 登录页需要输入用户名、密码；若已绑定 TOTP，还会显示 6 位动态码输入框。
- 登录前浏览器会在本地完成一次工作量证明（无痕人机验证），不依赖外网，通常瞬间完成。
- 初始账号或后台开启「强制修改密码」后，登录成功会进入全屏改密页，只能修改密码或退出登录。

### 管理后台

后台顶栏与侧边栏固定，仅右侧主内容区滚动；顶栏每 5 秒自动刷新状态。

| 页面 | 用途 |
| --- | --- |
| 概览 | 运行时长、总请求数、已激活、已拒绝四张统计卡片，激活产品分布与最近活动时间线。 |
| 产品列表 | 展示 KMS 与 SKU 合并列表，显示名称、类型、GUID、ePID 索引、客户端阈值，支持搜索与分页。 |
| 客户端 | 按客户端机器标识（CMID）聚合的客户端列表与最近请求信息。 |
| 活动日志 | 最近的 KMS 请求记录，包含时间、客户端 IP、产品、是否被拒绝等。 |
| 服务器设置 | 在线编辑并保存 KMS 监听地址、Web 监听地址、随机化级别、LCID、HostBuild、白名单、时间校验、激活/续期周期、HWID 等配置；下方「数据记录」可清除全部统计与活动记录（不可恢复）。 |
| 安全设置 | 查看账号信息、修改密码、开启/关闭强制修改密码、绑定/解绑 TOTP 两步验证，以及登录保护说明。 |

### 绑定 TOTP 两步验证

1. 登录后台，进入「安全设置」。
2. 在 TOTP 区域点击绑定，页面会生成二维码与密钥（`otpauth://` 链接，发行方 `KMS TO GO`，账号为当前操作员）。
3. 使用支持 TOTP 的验证器（如 Microsoft Authenticator、Google Authenticator 等）扫描二维码。
4. 输入验证器生成的 6 位动态码并确认启用。
5. 启用后下次登录必须同时提供正确的动态码；如需关闭，需同时校验当前密码与动态码。

---

## 客户端激活指南

### 1. 放行防火墙

`kmsd` 不会自动创建防火墙规则。

Windows 服务端以管理员身份执行：

```powershell
netsh advfirewall firewall add rule name="KMS 1688" dir=in action=allow protocol=TCP localport=1688
```

如需远程访问 Web 管理，再按需放行 8081（或改用本机访问 / 远程桌面）。

检查端口监听：

```powershell
netstat -ano | findstr :1688
```

应看到 `0.0.0.0:1688 LISTENING`（如果配置为其他地址则以配置为准）。

### 2. 准备客户端

1. 确认客户端能访问服务端 IP，并且 TCP 1688 可达：

   ```powershell
   Test-NetConnection <服务器IP> -Port 1688
   ```

   期望 `TcpTestSucceeded : True`。

2. 在 Web 公开首页搜索并复制对应版本的 GVLK，如未安装则执行：

   ```powershell
   slmgr /ipk <GVLK>
   ```

3. 指定 KMS 服务器并激活：

   ```powershell
   slmgr /skms <服务器IP>:1688
   slmgr /ato
   slmgr /dlv
   ```

4. 成功后，服务端日志会出现类似 `KMS v6.x request from ... for ...` 的记录，Web 后台「活动日志」与「概览」中也能看到对应统计。

### 3. Office 激活

```cmd
cscript "C:\Program Files\Microsoft Office\Office16\ospp.vbs" /sethst:<服务器IP>
cscript "C:\Program Files\Microsoft Office\Office16\ospp.vbs" /setprt:1688
cscript "C:\Program Files\Microsoft Office\Office16\ospp.vbs" /act
```

---

## 部署与安全建议

- **修改初始密码**：首次启动后立即登录并修改 `admin` 的初始密码。
- **启用 TOTP**：在「安全设置」中绑定两步验证，提高后台安全性。
- **最小化暴露面**：如不需要远程管理 Web 控制台，可仅监听 `127.0.0.1`（修改 `kmsd.json` 中 `web_listen` 的主机部分）并通过本机或隧道访问；KMS 端口 1688 只需对需要激活的客户端网段开放。
- **保护认证文件**：妥善保管 `kmsd-auth.json` 与配置文件，不要上传到公开仓库；`kmsd-auth.json` 默认权限为 `0600`。
- **日志与监控**：服务日志输出到标准输出，可按部署环境重定向到文件或由系统服务管理器收集。
- **作为系统服务运行**：Windows 可使用 NSSM / 任务计划程序，Linux 可编写 systemd unit，将 `kmsd` 作为后台服务运行并设置自动重启。
- **Web 使用 HTTP**：程序本身提供 HTTP 服务。如需公网或跨不可信网络访问，建议置于反向代理（如 Nginx / Caddy）之后启用 HTTPS，并限制来源 IP。
- **网络时间**：如开启 `check_client_time`，请确保服务端与客户端系统时间同步，否则会返回 `0xC004F06C`。

---

## 常见问题与排障

### 客户端报 `0xC004F074`（无法联系 KMS）

含义是客户端没有收到 KMS 服务器的响应，按顺序排查：

1. **服务器地址填错**：`slmgr /skms` 指向的 IP 不是运行 `kmsd` 的主机；`ping` 通不代表 1688 端口可达。
2. **防火墙未放行**：Domain / Private / Public 多个配置文件都启用时，需确认 1688 入站规则在对应网络类型下生效，云服务器还需检查安全组。
3. **服务端未运行或监听地址不对**：检查 `kmsd.json` 的 `listen`、启动日志以及 `netstat` 结果。
4. **路由 / NAT / 多网卡问题**：确认客户端到服务器的网络路径以及端口映射。
5. **客户端状态确认**：`slmgr /dlv` 中“产品密钥通道”应为 KMS，“KMS 计算机名称”应显示 `服务器IP:1688`。

### 客户端报 `0xC004F042`

表示服务器拒绝了该产品，常见原因：

- 开启了白名单且客户端 KMSID 不在内置数据库中（未知产品）；
- 开启了更严格的白名单且客户端为 Retail / Preview 产品；
- 客户端 AppID 与产品条目不匹配。

可在 Web「服务器设置」中调整白名单级别，或确认内置产品数据是否覆盖该版本。

### 客户端报 `0xC004F06C`

客户端系统时间与服务器相差超过 4 小时，且服务端开启了 `check_client_time`。请同步时间或关闭该选项。

### 客户端报 `0x8007000D`

请求格式或解密失败，通常是客户端协议版本异常、传输被截断或被中间设备改写 TCP 流量。请确认没有代理或中间盒干预 1688 端口的 TCP 连接。

### 无法登录后台

- 确认使用的是启动日志中打印的初始账号 `admin` / `Admin@123456`（仅在首次创建认证文件时有效）。
- 连续输错密码可能触发临时锁定，等待锁定时间结束后重试。
- 确认浏览器可正常完成本地 PoW（纯 JS 计算，无需访问外网）；若网络被强制劫持静态资源，可能导致脚本无法运行。
- 如确实需要重置账号，可在停止服务后备份并移走 `kmsd-auth.json`，再重启服务重新初始化。

### 页面或接口更新后没有生效

前端资源通过 `//go:embed web/*` 编译进二进制。修改前端文件后需要重新构建并重启可执行文件；开发阶段可用 `-web internal/server/web` 直接读取本地静态文件。

---

## 项目结构

```text
KMSGO/
├── go.mod                         # module kmstogo，go 1.26，仅依赖纯 Go SQLite 驱动
├── cmd/kmsd/main.go               # 唯一可执行入口：flag 解析、加载配置与数据、启动服务
├── internal/
│   ├── kms/                       # KMS 协议核心（产品数据库、请求解析、ePID、v4/v5/v6 响应）
│   │   ├── kmsdata.go             # 内嵌现代 KMD v2 数据库数据
│   │   ├── data.go                # KMD v2 解析与数据结构
│   │   ├── products_2022.go       # 产品数据规范化与补充
│   │   ├── types.go               # 常量、GUID、请求解析、AES 密钥
│   │   ├── pid.go                 # ePID 生成
│   │   └── server.go              # 请求处理与响应生成
│   ├── rijndael/                  # Rijndael 分组密码（128/160 位密钥）
│   ├── rpc/                       # DCE/RPC over TCP 最小服务端实现
│   └── server/                    # 应用装配、配置、统计、HTTP API、认证与前端
│       ├── server.go              # App、路由、JSON 视图、withAuth
│       ├── auth.go                # 操作员认证、会话/CSRF、PoW 人机验证、TOTP
│       ├── keys.go / keys_data.go # 公开 GVLK 激活码查询与内置数据（216 条）
│       ├── config.go              # 配置默认值、加载、保存与校验
│       ├── stats.go               # 统计与最近活动
│       └── web/                   # 公开前台 index.html/public.* 与后台 admin.html/admin.*、logo.svg（go:embed）
│           └── vendor/            # 本地化的 Vue 3 / Element Plus / 图标 / qrcode.js
├── docs/                          # 原理与运维文档（本文件所在目录）
├── tools/gen_kmsdata.py           # 早期数据提取脚本（已被现代数据集取代）
├── .github/workflows/build.yml    # 自动构建与 Release 工作流
└── LICENSE                        # Apache License 2.0
```

---

## 开发说明

### 常用命令

```bash
# 语法检查与构建
node --check internal/server/web/public.js
node --check internal/server/web/admin.js
gofmt -l .
go vet ./...
go build ./...

# 发布构建（体积更小）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kmsd.exe ./cmd/kmsd

# 开发运行并使用本地前端目录（改前端无需重新编译）
go run ./cmd/kmsd -config kmsd.json -web internal/server/web
```

### 前端开发注意

- 前端没有构建步骤，且前后端页面已分离：公开前台为 `/`（`index.html` + `public.js` + `public.css`），管理后台为 `/admin`（`admin.html` + `admin.js` + `admin.css`，由服务端将 `/admin` 重写为 `/admin.html`）；两者各自是独立的 Vue 3 应用，均仅从本地 `/vendor/` 引入依赖。界面采用腾讯云控制台蓝白风格，页面背景保持白色。
- 所有第三方前端库均放在 `web/vendor/`，不得改为外网 CDN，以保证内网/离线可用。
- 新增 `web/` 下的静态文件会被 `//go:embed web/*` 自动打包，但需要重新编译二进制；开发时配合 `-web` 可立即生效。
- 公开首页不展示、不搜索 GUID；管理后台的「产品列表」仍会展示 GUID 便于核对产品。

### 产品数据注意

- 内嵌数据库来自现代数据集，**不要直接用旧版 `vlmcsd-master` 的数据重新生成 `kmsdata.go`**。
- 修改产品数据或规范化逻辑时，请先阅读 [02-product-data.md](02-product-data.md) 中的不变量说明。

### 版本发布

- 版本号定义在 `cmd/kmsd/main.go` 的 `Version` 常量中。
- 推送到 `main` 分支时，GitHub Actions 会读取该版本号，构建 Linux/Windows amd64 产物；若对应 Git tag 不存在则自动创建 Release。

---

## HTTP API 概览

所有接口均返回 JSON；错误格式统一为 `{"code":"...","error":"..."}`。

### 公开接口

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/keys` | 公开的 GVLK 激活码列表，可选 `?q=` 关键词与 `?category=` 分类；返回 `{total,count,items}`。 |
| `GET /api/auth/me` | 获取当前登录状态、是否必须改密、是否启用 TOTP，登录后还返回 `csrf_token`。 |
| `GET/POST /api/auth/challenge` | 获取登录用 PoW 挑战（含难度、算法、有效期）。 |
| `POST /api/auth/login` | 提交用户名、密码、PoW 答案以及可选 TOTP 动态码，成功后写入会话 Cookie。 |
| `POST /api/auth/logout` | 退出登录并销毁当前会话。 |

### 需登录接口（经 `withAuth` 保护）

- `GET /api/status`：获取当前配置与运行统计。
- `DELETE /api/stats`：清除全部统计、客户端与活动记录并持久化空状态。
- `GET /api/products`：获取 KMS 与 SKU 产品列表。
- `GET /api/config`、`PUT /api/config`：读取与保存服务器配置。
- `POST /api/auth/password`：修改密码（会使旧会话失效并签发新会话）。
- `POST /api/auth/force-change`：开启或关闭强制修改密码。
- `POST /api/auth/totp/setup`、`/api/auth/totp/enable`、`/api/auth/totp/disable`：TOTP 绑定、启用与关闭。

已登录的非 GET/HEAD 请求必须携带 `X-CSRF-Token` 请求头；强制改密状态下只允许改密与登出相关操作。更详细的字段与错误码见 [04-server-web.md](04-server-web.md) 与 [06-auth-and-keys.md](06-auth-and-keys.md)。

---

## 原理文档索引

本目录的 `00`–`06` 面向需要深入理解协议实现、数据格式或二次开发的读者，建议按顺序阅读：

| 文档 | 主题 |
| --- | --- |
| [00-overview.md](00-overview.md) | 项目定位、目录结构、运行与构建、核心不变量 |
| [01-kms-protocol.md](01-kms-protocol.md) | KMS v4/v5/v6 激活协议、加密算法、ePID、错误码 |
| [02-product-data.md](02-product-data.md) | KMD v2 数据库格式、现代产品数据来源与规范化规则 |
| [03-rpc-transport.md](03-rpc-transport.md) | DCE/RPC over TCP（MS-RPCE）分帧与 NDR 封装 |
| [04-server-web.md](04-server-web.md) | 服务装配、配置项、统计、HTTP API 与前端结构 |
| [05-activation-troubleshooting.md](05-activation-troubleshooting.md) | 客户端激活步骤、部署检查与常见故障排查 |
| [06-auth-and-keys.md](06-auth-and-keys.md) | 操作员登录鉴权、TOTP 2FA、离线无痕人机验证与公开激活码一览 |
