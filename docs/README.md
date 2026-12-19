# KMSTOGO 原理文档索引

本目录面向后续接手的开发者与其他 AI 智能体，提供项目结构、协议原理、数据模型、运行时流程和排障方法。阅读顺序建议：`00` → `01` → `02` → `03` → `04` → `05` → `06`。

| 文档 | 主题 | 对应代码 |
| --- | --- | --- |
| [00-overview.md](00-overview.md) | 项目定位、目录结构、运行与构建、核心不变量 | `cmd/kmsd/main.go`、`go.mod` |
| [01-kms-protocol.md](01-kms-protocol.md) | KMS v4/v5/v6 激活协议、加密、ePID、错误码 | `internal/kms/*`、`internal/rijndael/*` |
| [02-product-data.md](02-product-data.md) | KMD v2 数据库格式、现代产品数据来源与规范化规则 | `internal/kms/kmsdata.go`、`data.go`、`products_2022.go` |
| [03-rpc-transport.md](03-rpc-transport.md) | DCE/RPC over TCP（MS-RPCE）分帧与 NDR 封装 | `internal/rpc/rpc.go` |
| [04-server-web.md](04-server-web.md) | 服务装配、配置、统计、HTTP API 与前端 | `internal/server/*`、`internal/server/web/*` |
| [05-activation-troubleshooting.md](05-activation-troubleshooting.md) | 客户端激活步骤与常见故障（0xC004F074 等） | 部署/运维 |
| [06-auth-and-keys.md](06-auth-and-keys.md) | 操作员登录鉴权、TOTP 2FA、离线无痕人机验证、公开激活码一览 | `internal/server/auth.go`、`keys.go`、`keys_data.go` |

## 项目一句话

`KMSTOGO` 是用纯 Go（零第三方依赖）实现的 KMS 激活服务器（KMS v4/v5/v6），内置现代 Windows/Office 产品数据库（覆盖 Windows 10/11、Windows Server 2016/2019/2022/2025、Office 2021/2024 等），附带基于 Vue 3 + Element Plus 的 Web 管理控制台，提供公开的 GVLK 激活码一览与单操作员登录鉴权。

## 智能体速查

- Go module：`kmstogo`，`go 1.21`；标准库之外无依赖。
- 入口：`cmd/kmsd/main.go`，编译产物 `kmsd.exe`。
- 默认监听：KMS `:1688`，Web 管理 `:8080`。
- 默认操作员：`admin` / `Admin@123456`（首次登录强制改密）；认证数据存于配置文件同目录 `kmsd-auth.json`，会话在内存，重启需重新登录。
- 公开页面：`/`（激活码一览，按名称/激活码搜索，不展示 GUID）；管理 API 需登录 + CSRF，登录走本地 PoW 无痕人机验证，支持 TOTP 2FA。
- 数据入口：`kms.LoadData(kms.DefaultData())`；`DefaultData()` 返回 `internal/kms/kmsdata.go` 中的 `defaultKmsData`。
- 一次激活的数据流：
  `TCP :1688 → rpc.Serve → kms.Server.Handle → createResponseV4/V6 → RequestEvent → stats.Record → Web /api/status`
- 修改产品数据时的关键约束见 [02-product-data.md](02-product-data.md) 的“不变量”一节；**不要直接用旧版 `vlmcsd-master` 数据重新生成 `kmsdata.go`**。
- 服务端与客户端排障优先看 [05-activation-troubleshooting.md](05-activation-troubleshooting.md)：`0xC004F074` 通常不是协议问题，而是 1688 端口未放行或客户端 `/skms` 地址错误。
