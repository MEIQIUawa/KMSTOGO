# 04 · 服务装配、配置、统计与 Web 控制台

对应代码：`internal/server/server.go`、`auth.go`、`keys.go`、`keys_data.go`、`config.go`、`stats.go`、`internal/server/web/*`。认证与激活码的细节另见 `06-auth-and-keys.md`。

## 1. App 装配

`server.New(data, cfg, configPath, webDir, logger)`：

- 调用 `NewStats(statsPath, logger)` 打开/创建 SQLite 数据库 `kmstogo.db`（失败时返回错误），创建 `App{data, stats, configPath, webDir, logf}`；`kmstogo.db` 与 `kmsd-auth.json` 同目录（配置文件所在目录，`configPath` 为空时为当前目录）；
- 初始化 `AuthManager`：路径为 `filepath.Join(filepath.Dir(configPath), "kmsd-auth.json")`（`configPath` 为空时取 `kmsd-auth.json`）；文件不存在时创建默认操作员 `admin` / `Admin@123456` 并强制首次登录改密。初始化失败返回 `init auth: ...` 错误。
- `Reload(cfg)`：`cfg.sanitize()` → `kms.NewServer(a.data, cfg.kmsOptions())` → 挂接 `Logf` / `OnRequest = stats.Record` → 通过 `atomic.Pointer` 存入 `a.kmsSrv` 与 `a.cfg`。
- 配置热更新：`PUT /api/config` 解析 JSON → `sanitize` → `Reload` → 若 `configPath` 非空则 `cfg.Save()` 写盘；重载期间 `atomic.Pointer` 保证 KMS 请求与 HTTP 并发安全。
- `Run()` 并行启动 `serveKMS()` 与 `serveHTTP()`，任一返回即结束进程。`serveKMS` 对每个 TCP 连接创建 goroutine 调 `rpc.Serve(c, ip, a.HandleKMS)`。

## 2. 配置（`config.go`）

默认配置 `DefaultConfig()`：

| JSON 字段 | 默认值 | 含义 |
| --- | --- | --- |
| `listen` | `:1688` | KMS 监听地址 |
| `web_listen` | `:8081` | Web 控制台监听地址（exe 的 `-p` 参数可覆盖端口） |
| `randomization_level` | `1` | ePID 随机级别：0 固定 / 1 启动时随机 / 2 每次请求随机 |
| `lcid` | `0` | ePID 语言 ID，0 随机 |
| `host_build` | `0` | ePID 使用的 Windows Build（`uint16`），0 随机 |
| `whitelisting_level` | `0` | 白名单位掩码，见 `01` |
| `check_client_time` | `false` | 是否拒绝客户端时间偏差 > 4 小时 |
| `vl_activation_interval` | `120` | 激活有效期（分钟） |
| `vl_renewal_interval` | `10080` | 续期间隔（分钟，7 天） |
| `hwid` | `"3a1c049600b60076"` | v6 响应 8 字节 HWID（hex，可带 `0x`） |

`sanitize()` 对空值/越界值回退默认；`hwid()` 解析失败回退 `kms.DefaultHwID`；`kmsOptions()` 把配置转换为 `kms.Options`（`HostBuild`、`LCID` 转 `uint16`）。

配置文件默认 `kmsd.json`，缺失时使用默认配置且不写盘；首次在 Web 保存时创建。

## 3. 统计（`stats.go`）

`Stats.Record(ev kms.RequestEvent)` 在互斥锁下更新：

- `TotalRequests`、`Accepted`、`Rejected`；
- `ProductCounts[产品名]++`（产品名为空时用 KMSID 字符串）；
- `ClientCounts[CMID]`：IP、产品、工作站、请求次数、最后出现时间（`LastSeen`）；
- `RecentActivity`：保留最近 500 条，含时间、IP、协议主版本、产品、工作站、ePID、是否拒绝、错误码。

`Snapshot()` 返回给 Web 的 JSON 结构：

```json
{
  "uptime_seconds": 0,
  "start_time": "2026-...",
  "total_requests": 0,
  "accepted": 0,
  "rejected": 0,
  "products": [{"name": "...", "count": 1}],   // 按 count 降序
  "clients": [{"cmid": "...", "ip": "...", "product": "...", "workstation": "...", "count": 1, "last_seen": "..."}], // 按 LastSeen 降序
  "activity": [{"time": "...", "ip": "...", "version": 6, "product": "...", "workstation": "...", "epid": "...", "rejected": false, "error": 0}]
}
```

统计持久化：使用纯 Go SQLite 驱动 `modernc.org/sqlite`，`NewStats` 自动在配置文件同目录创建/打开 `kmstogo.db` 并建表（`meta` 计数器、`product_counts` 产品分布、`clients` 客户端、`activity` 活动日志）；单连接串行写入避免 `SQLITE_BUSY`。每次 `Record` 在一个事务内 upsert 计数器/产品/客户端、插入活动并裁剪到最近 500 条；`Clear()` 在事务内清空四张表；启动时从数据库加载到内存镜像。`StartTime` 不持久化，因此重启后运行时长从 0 开始，`Clear()` 保留当前进程的 `StartTime`。

## 4. HTTP API（`server.go`）

公开接口：

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/keys` | 公开的 GVLK 激活码一览；可选 `?q=`（空白分词，每个词需命中 category/product/name/name_en/key；长度 ≥ 8 的词也匹配 GUID）与 `?category=`；返回 `{total,count,items}` |
| `GET/POST /api/auth/challenge` | 发放离线 PoW 人机验证挑战 `{challenge_token,difficulty,algorithm,expires_in}` |
| `GET /api/auth/me` | 已登录返回账号视图与 `csrf_token`；未登录返回 `{authenticated:false,totp_enabled}` |
| `POST /api/auth/login` | `{username,password,totp,challenge_token,nonce}`，成功设置 `kmsd_session` Cookie |
| `POST /api/auth/logout` | 需登录 + CSRF，清除会话与 Cookie |
| `POST /api/auth/password` | 需登录 + CSRF，校验当前密码与新密码强度；改密后清空全部会话并签发新会话 |
| `POST /api/auth/force-change` | 需登录 + CSRF，`{enabled:true}` 开启强制改密（当前已处于强制态时返回 403） |
| `POST /api/auth/totp/setup` | 生成待绑定 TOTP 密钥与 `otpauth_uri` |
| `POST /api/auth/totp/enable` | `{code}` 验证动态码后启用 TOTP |
| `POST /api/auth/totp/disable` | `{password,code}` 校验后关闭 TOTP |
| `GET /`、`GET /admin` 等 | 静态前端：`/` 提供公开前台 `index.html`，`/admin` 重写为 `admin.html` 提供后台控制台；`webDir` 非空时用 `http.FileServer(http.Dir(webDir))`，否则 `//go:embed web/*` |

受保护接口（全部经 `withAuth` 包装，未登录 401 `unauthorized`；非 GET/HEAD 需 `X-CSRF-Token` 否则 403 `invalid_csrf`；强制改密时返回 403 `password_change_required`；`/api/` 响应带 `Cache-Control: no-store`）：

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/status` | `{"config": Config, "stats": Stats.Snapshot()}` |
| `DELETE /api/stats` | 清除全部统计与活动记录并持久化空状态，返回 `{"ok":true,"stats":Stats.Snapshot()}` |
| `GET /api/config` | 返回当前 `Config` |
| `PUT /api/config` | 接收完整 `Config` JSON（请求体上限 64KB），`sanitize` → `Reload` → 可选 `Save`；返回生效后的配置 |
| `GET /api/products` | 返回 `apps`、`kms`、`sku`（`productView` 列表）、`hosts`、`csvlk` 视图 |

所有接口错误统一为 `{"code":"...","error":"..."}`；`productView` 字段：`guid`、`name`、`app_index`、`epid_index`、`n_count_policy`、`protocol_version`。前端“产品列表”合并 `kms` 与 `sku` 展示，可按名称/GUID 搜索、分页。响应附带 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。

## 5. 前端（`internal/server/web/`）

前后端页面已分离为两个独立入口，均只从本地 `/vendor/` 加载 Vue 3、Element Plus 与图标库，不依赖外网 CDN：

- **公开前台**（`index.html` + `public.js` + `public.css`，路由 `/`）：
  - `public.js`：独立 Vue 应用，负责激活码一览：分类标签、名称/激活码搜索、仅展示系统/软件、版本、激活码三列、分页、复制与可折叠的 GVLK 激活命令说明，不展示 GUID；右上角「操作员登录」跳转到 `/admin`。
  - `public.css`：腾讯云风格蓝白主题，页面背景为白色，含白底卡片与响应式样式。
- **管理后台**（`admin.html` + `admin.js` + `admin.css`，路由 `/admin`）：
  - `admin.js`：独立 Vue 应用，包含登录 / 强制改密 / 管理控制台三种状态（由 `authReady`、`auth.authenticated`、`auth.must_change_password` 决定）；登录前先用内置纯 JS SHA-256 求解 PoW 挑战，再提交账号密码与可选 TOTP 动态码；`must_change_password` 时显示全屏改密卡片；退出登录后跳回公开前台 `/`。
  - 管理控制台采用腾讯云控制台布局：顶部通栏（品牌 + 管理控制台 + 前台链接、刷新、运行状态、用户、退出），下方左侧导航与右侧主内容区；顶栏与侧边栏固定，仅主内容区滚动；左侧菜单包含：
    - **概览 dashboard**：运行时长、总请求/已激活/已拒绝卡片、产品分布进度条、最近活动时间线；
    - **产品列表 products**：KMS + SKU 合并表，显示名称、类型、GUID、ePID 索引、客户端阈值，支持搜索/分页；
    - **客户端 clients**：按 CMID 聚合的客户端表；
    - **活动日志 activity**：最近请求记录；
    - **服务器设置 settings**：编辑上述配置项并 `PUT /api/config`（含主机版本号、随机化级别、白名单、监听地址等）；下方「数据记录」卡片提供「清除全部记录」按钮（确认后 `DELETE /api/stats`）；
    - **安全设置 security**：账号信息、修改密码、强制修改密码开关、TOTP 绑定（二维码/密钥/URI/启用/关闭）。
  - 通用请求函数 `api()` 自动附带 Cookie 与 `X-CSRF-Token`，遇 401 或 `password_change_required` 时重新拉取 `/api/auth/me` 并切换界面；已登录且非强制改密时每 5 秒轮询 `/api/status`；`online` 标记决定页头“运行中/连接失败”。
  - `qrcode.js` 通过全局 `qrcode(0,'M')` 生成 SVG 二维码；复制使用 `navigator.clipboard`，内网 HTTP 非安全上下文回退到 `textarea + execCommand`。
  - `admin.css`：腾讯云控制台蓝白风格（主色 `#0052d9`、白色页面背景、白底卡片）、安全设置与响应式样式。
- `vendor/`：`vue.global.prod.js`、`element-plus.css`、`element-plus.full.min.js`、`icons-vue.iife.min.js`、`qrcode.js`，全部随 `//go:embed` 内嵌，内网离线可用。

前端修改后在嵌入模式下需重新 `go build`；开发时可用 `go run ./cmd/kmsd -web internal/server/web` 直接读磁盘文件。

## 6. 修改指引

- 新增配置项：同步改 `Config` 结构、`DefaultConfig`、`sanitize`、`kmsOptions`（若传递给协议层）、`admin.js` 表单字段与 `PUT` 提交对象。
- 新增 HTTP API：在 `serveHTTP` 注册路由，注意方法校验、`writeJSON`/`writeError` 输出；管理类接口必须用 `a.withAuth(...)` 包装。
- 新增产品展示字段：改 `productView`、`toProductViews` 及前端表格列。
- 新增公开激活码：编辑 `keys_data.go` 的 `builtinKeys`（字段 `id/category/product/name/name_en/key/guid`），无需改路由。
