# 04 · 服务装配、配置、统计与 Web 控制台

对应代码：`internal/server/server.go`、`config.go`、`stats.go`、`internal/server/web/*`。

## 1. App 装配

`server.New(data, cfg, configPath, webDir, logger)`：

- 创建 `App{data, stats: NewStats(), configPath, webDir, logf}`；
- `Reload(cfg)`：`cfg.sanitize()` → `kms.NewServer(a.data, cfg.kmsOptions())` → 挂接 `Logf` / `OnRequest = stats.Record` → 通过 `atomic.Pointer` 存入 `a.kmsSrv` 与 `a.cfg`。
- 配置热更新：`PUT /api/config` 解析 JSON → `sanitize` → `Reload` → 若 `configPath` 非空则 `cfg.Save()` 写盘；重载期间 `atomic.Pointer` 保证 KMS 请求与 HTTP 并发安全。
- `Run()` 并行启动 `serveKMS()` 与 `serveHTTP()`，任一返回即结束进程。`serveKMS` 对每个 TCP 连接创建 goroutine 调 `rpc.Serve(c, ip, a.HandleKMS)`。

## 2. 配置（`config.go`）

默认配置 `DefaultConfig()`：

| JSON 字段 | 默认值 | 含义 |
| --- | --- | --- |
| `listen` | `:1688` | KMS 监听地址 |
| `web_listen` | `:8080` | Web 控制台监听地址 |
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

统计仅内存保存，重启清零。

## 4. HTTP API（`server.go`）

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/status` | `{"config": Config, "stats": Stats.Snapshot()}` |
| `GET /api/config` | 返回当前 `Config` |
| `PUT /api/config` | 接收完整 `Config` JSON，`sanitize` → `Reload` → 可选 `Save`；返回生效后的配置 |
| `GET /api/products` | 返回 `apps`、`kms`、`sku`（`productView` 列表）、`hosts`、`csvlk` 视图 |
| `GET /` 等 | 静态前端：`webDir` 非空时用 `http.FileServer(http.Dir(webDir))`，否则 `//go:embed web/*` |

`productView` 字段：`guid`、`name`、`app_index`、`epid_index`、`n_count_policy`、`protocol_version`。前端“产品列表”合并 `kms` 与 `sku` 展示，可按名称/GUID 搜索、分页。

## 5. 前端（`internal/server/web/`）

- `index.html`：通过 CDN 引入 Vue 3.4、Element Plus 2.8 及图标库（需要外网访问 cdn.jsdelivr.net；离线部署可将资源本地化并改为相对路径）；加载 `/style.css`、`/app.js`。
- `app.js`：单文件 Vue 应用，无构建步骤；模板与逻辑使用 `Vue.createApp`。左侧菜单：
  - **概览 dashboard**：运行时长、总请求/已激活/已拒绝卡片、产品分布进度条、最近活动时间线；
  - **产品列表 products**：KMS + SKU 合并表，显示名称、类型、GUID、ePID 索引、客户端阈值，支持搜索/分页；
  - **客户端 clients**：按 CMID 聚合的客户端表；
  - **活动日志 activity**：最近请求记录；
  - **服务器设置 settings**：编辑上述配置项并 `PUT /api/config`（含主机版本号、随机化级别、白名单、监听地址等）。
  - 数据每 5 秒自动轮询 `/api/status`；`online` 标记决定页头“运行中/连接失败”。
- `style.css`：仿腾讯云蓝白主题（主色 `#0052d9`，白底卡片、浅灰背景）。

前端修改后在嵌入模式下需重新 `go build`；开发时可用 `go run ./cmd/kmsd -web internal/server/web` 直接读磁盘文件。

## 6. 修改指引

- 新增配置项：同步改 `Config` 结构、`DefaultConfig`、`sanitize`、`kmsOptions`（若传递给协议层）、`app.js` 表单字段与 `PUT` 提交对象。
- 新增 HTTP API：在 `serveHTTP` 注册路由，注意方法校验与 `writeJSON` 输出。
- 新增产品展示字段：改 `productView`、`toProductViews` 及前端表格列。
