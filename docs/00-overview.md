# 00 · 项目总览

## 1. 定位

`KMSTOGO` 是把 `vlmcsd` 的 KMS 激活协议移植到 Go 的实现，并增加了可视化管理界面。目标是在 Windows/Linux 上运行一个小体积、无外部依赖的 KMS 服务器，为 Windows 与 Office 的批量授权客户端提供激活与续期响。

## 2. 目录结构

```text
KMSGO/
├── go.mod                         # module kmstogo, go 1.26, 仅依赖纯 Go SQLite 驱动 modernc.org/sqlite
├── cmd/kmsd/main.go               # 唯一可执行入口
├── docs/                          # 本原理文档
├── internal/
│   ├── kms/                       # KMS 协议核心（纯数据 + 协议编解码）
│   │   ├── kmsdata.go             # 内嵌现代 KMD v2 数据库字节数组 defaultKmsData
│   │   ├── data.go                # KMD v2 解析、Data/Item/CsvlkData/HostBuild 类型
│   │   ├── products_2022.go       # 数据规范化、补充 SKU、额外 HostBuilds
│   │   ├── types.go               # 常量、GUID、Request 解析、AES 密钥
│   │   ├── pid.go                 # ePID 生成
│   │   └── server.go              # 请求处理、v4/v5/v6 响应、白名单/事件
│   ├── rijndael/                  # Rijndael 分组密码（支持 128/160 位密钥）
│   ├── rpc/                       # DCE/RPC over TCP 最小服务端实现
│   └── server/                    # 应用装配、配置、统计、HTTP API、前端
│       ├── server.go              # App、handleKMS、路由、JSON 视图、withAuth
│       ├── auth.go                # 操作员认证、会话/CSRF、PoW 人机验证、TOTP
│       ├── keys.go                # 公开 GVLK 激活码查询与搜索
│       ├── keys_data.go           # 内置 216 条 GVLK 激活码数据
│       ├── config.go              # Config、默认值、持久化
│       ├── stats.go               # Stats 统计与最近活动（持久化到 SQLite 数据库 kmstogo.db）
│       └── web/                   # 公开前台 index.html/public.* 与后台 admin.html/admin.*（go:embed）
│           └── vendor/            # 本地化的 Vue3 / Element Plus / 图标 / qrcode.js
└── tools/gen_kmsdata.py           # 早期提取脚本（指向旧 vlmcsd 数据，已被新数据集取代）
```

## 3. 运行与构建

```bash
cd /d/Projects/KMSGO
export PATH="/c/Users/Administrator/sdk/go1.26.2/bin:$PATH"   # 本机环境需要，若 go 已在 PATH 可省略
go run ./cmd/kmsd                                             # 开发运行
go run ./cmd/kmsd -config kmsd.json -web internal/server/web  # 指定配置、本地前端热用
go build -o kmsd.exe ./cmd/kmsd                               # 发布构建
go vet ./... && go build ./...
```

- `-config`：配置文件路径，默认当前目录 `kmsd.json`；文件不存在时使用默认配置，不报错；Web 保存配置时写入该文件。认证数据保存在配置文件同目录的 `kmsd-auth.json`，统计数据保存在同目录的 SQLite 数据库 `kmstogo.db`。
- `-web`：非空时从该目录提供前端静态文件，空时使用 `//go:embed web/*` 内嵌资源。
- `-p`：Web 端口号，覆盖配置中的 Web 端口（保留配置里的监听主机）；不设置时默认 `8081`。
- Web 控制台：`http://<host>:8081`；KMS 服务：`:1688`（端口可通过 `-p` 或 `kmsd.json` 修改）。
- 首次启动自动创建操作员账号 `admin` / `Admin@123456`（日志会打印初始密码），首次登录强制修改密码。

## 4. 启动时序

`main`（`cmd/kmsd/main.go`）：

1. 解析 flags，创建标准输出 logger（前缀 `[kmsd]`）。
2. `server.LoadConfig(configPath)` 加载配置；缺失则使用 `DefaultConfig()`。
3. `kms.LoadData(kms.DefaultData())` 解析内嵌数据库，打印 apps/kms/sku/builds 数量。
4. `server.New(data, cfg, configPath, webDir, logger)` 创建 `App` 并 `Reload(cfg)`：初始化 `AuthManager`（加载或创建 `kmsd-auth.json`）与持久化统计（打开或自动创建 SQLite 数据库 `kmstogo.db`），构造 `kms.NewServer(...)`，挂接 `OnRequest = stats.Record`。`AuthManager` 或统计数据库初始化失败时返回错误，`main` 打印 `failed to initialize server` 并退出。
5. `app.Run()` 并行启动：
   - `serveKMS()`：监听 `cfg.Listen`（默认 `:1688`），每个 TCP 连接一个 goroutine，调用 `rpc.Serve(conn, ip, a.HandleKMS)`。
   - `serveHTTP()`：监听 `cfg.WebListen`（默认 `:8081`，`-p` 可覆盖端口），提供公开的 `/api/keys`、`/api/auth/*` 与前端静态资源，以及经 `withAuth` 保护的 `/api/status`、`/api/config`、`/api/products`。

任一监听返回错误即整体退出。

## 5. 模块边界

| 层 | 包 | 职责 | 不涉及 |
| --- | --- | --- | --- |
| 传输 | `internal/rpc` | DCE/RPC Bind/AlterContext/Request 分帧，NDR32/NDR64 解包与回包 | KMS 业务语义 |
| 协议 | `internal/kms` | 解密/解析 KMS 请求、ePID 选择、白名单、响应加密、事件回调 | 网络监听、配置、UI |
| 密码 | `internal/rijndael` | AES/Rijndael 128/160 位密钥 CBC/CMAC 底层 | KMS 字段布局 |
| 应用 | `internal/server` | 配置、统计、HTTP API、静态资源、连接管理 | KMS 报文格式细节 |
| 前端 | `internal/server/web` | Vue3 + Element Plus 公开激活码一览、登录与后台界面（依赖已本地化到 `vendor/`） | 直接访问 KMS 端口 |

## 6. 核心不变量（改动时必须保持）

1. `internal/kms/kmsdata.go` 是 **现代数据集**（来源：`wmysh/vlmcsd` 的 `kmsdata-full.c` 内 KMD v2 blob），不是旧版 `vlmcsd-master` 数据；`products_2022.go` 的规范化逻辑依赖该数据集的布局（如 `Csvlk[0]` 为 Group 4919/Server 2025、`Csvlk` 末尾为 Group 206 最新条目）。
2. `Data.Csvlk` 中 GroupID 206 存在多条按 `ReleaseDate` 递增的记录；`defaultCsvlkIndex()` 选择 **ReleaseDate 最大的 GroupID 206 条目**作为 Windows 默认 ePID 组，不得退回硬编码下标 0。
3. `HostBuilds` 必须按 `BuildNumber` **降序**排列；`platformID()` 从前向后找首个 `BuildNumber <= hostBuild`，`releaseDate()` 从后向前找首个 `BuildNumber >= hostBuild`。
4. `productIndex()` 从列表末尾向前查找，重复 GUID 时后加入的条目生效。
5. v4 响应为明文 + AES-CMAC；v5 使用 128 位密钥 / v6 使用 160 位密钥的 Rijndael CBC（零 IV + PKCS#7），v6 额外带 HMAC-SHA256。
6. 未知 KMSID 或越界 `EPidIndex` 必须回退到 `defaultCsvlkIndex()`，避免误发 Server 2025（4919 组）ePID。
7. 前端资源经 `//go:embed web/*` 打包，新增静态文件无需改代码但需重新编译；开发时配合 `-web`。前端第三方库全部在 `web/vendor/` 本地加载，不得再引入外网 CDN。
8. 所有管理 API（`/api/status`、`/api/config`、`/api/products`）必须经 `withAuth` 包装；写操作必须校验 `X-CSRF-Token`；`must_change_password` 为真时只允许改密与登出。详见 [06-auth-and-keys.md](06-auth-and-keys.md)。

## 7. 相关文档

- 协议字段与加解密：[01-kms-protocol.md](01-kms-protocol.md)
- 数据库格式与版本覆盖：[02-product-data.md](02-product-data.md)
- RPC 分帧细节：[03-rpc-transport.md](03-rpc-transport.md)
- Web API 与前端：[04-server-web.md](04-server-web.md)
- 部署与排障：[05-activation-troubleshooting.md](05-activation-troubleshooting.md)
- 操作员认证、2FA、无痕人机验证与激活码一览：[06-auth-and-keys.md](06-auth-and-keys.md)
