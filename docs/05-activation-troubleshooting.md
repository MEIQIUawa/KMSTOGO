# 05 · 部署、客户端激活与排障

## 1. 启动服务端

```bash
cd /d/Projects/KMSGO
export PATH="/c/Users/Administrator/sdk/go1.26.2/bin:$PATH"   # 若 go 已在 PATH 可省略
go build -o kmsd.exe ./cmd/kmsd
./kmsd.exe
```

默认：
- KMS 服务：`0.0.0.0:1688`
- Web 控制台：`http://<服务器IP>:8081`（可用 `-p <端口>` 修改）

启动日志应包含：

```text
[kmsd] loaded KMS data: 3 apps, 36 kms, 254 sku, 14 builds
[kmsd] KMS server listening on :1688
[kmsd] Web management UI listening on http://:8081
```

## 2. 放行防火墙

`kmsd` 不会自动创建防火墙规则。Windows 服务端以管理员执行：

```powershell
netsh advfirewall firewall add rule name="KMS 1688" dir=in action=allow protocol=TCP localport=1688
```

Web 管理如需远程访问再放行 `8081`（或仅本机访问，用 SSH/远程桌面）。

检查监听：`netstat -ano | findstr :1688` 应看到 `0.0.0.0:1688 LISTENING`。

## 3. 客户端激活步骤

1. 查询服务端真实 IP（`ipconfig`），确保客户端能 `ping` 通。
2. 测试 TCP 端口（PowerShell）：
   ```powershell
   Test-NetConnection <服务器IP> -Port 1688
   ```
   期望 `TcpTestSucceeded : True`。
3. 如未安装 GVLK，先安装对应版本的 KMS 客户端安装密钥，例如 Windows Server 2025 Datacenter：
   ```powershell
   slmgr /ipk D764K-2NDRG-47T6Q-P8T8W-YP6DF
   ```
   Windows 10/11、Server 2016/2019/2022、Office LTSC 2021/2024 使用各自的 GVLK；也可通过 Web“产品列表”查对应 GUID/KMS 条目。
4. 指定 KMS 主机并激活：
   ```powershell
   slmgr /skms <服务器IP>:1688
   slmgr /ato
   slmgr /dlv        # 查看激活详情与剩余续期
   ```
5. 服务端 Web“活动日志”应出现对应产品的请求记录；命令行日志应出现 `KMS v6.x request from ... for ...`。

## 4. 常见错误

### 4.1 `0xC004F074` 无法联系 KMS

含义：客户端未能收到 KMS 响应。按顺序排查：

1. **地址错误**：`slmgr /skms` 指向的 IP 并非运行 `kmsd` 的主机（例如服务端本机 IP 是 `172.16.0.10`，客户端却填了 `10.1.0.1`）。`ping` 通不代表 1688 通。
2. **防火墙未放行**：三个防火墙配置文件（Domain/Private/Public）都开启时，必须添加 1688 入站允许规则。
3. **服务端未运行或监听地址非 0.0.0.0**：检查 `kmsd.json` 的 `listen` 与 `netstat`。
4. **云安全组/NAT/多网卡**：确认客户端到服务端路由可达，安全组放行 TCP 1688。
5. **客户端显示版本与 KMSID**：`slmgr /dlv` 中“产品密钥通道”应为 KMS、“KMS 计算机名称”应显示 `服务器IP:1688`。

### 4.2 `0xC004F042`

表示 KMS 服务器拒绝了产品，常见于：

- 开启了白名单（`whitelisting_level & 1`）且客户端 KMSID 未在数据库中（未知产品）；
- `whitelisting_level & 2` 且客户端为 Retail/Preview 产品；
- `AppID` 与产品条目不匹配。

处理：在 Web“服务器设置”中调整白名单级别，或确认产品数据库包含对应 KMSID（见 `02`）。

### 4.3 `0xC004F06C`

客户端系统时间与服务器相差超过 4 小时，且开启了 `check_client_time`。同步时间或关闭该选项。

### 4.4 `0x8007000D`

请求格式/解密失败或 `NPolicy` 过大（> 1000 等效阈值）。通常是客户端协议版本异常或传输被截断；确认没有代理/中间设备改写 TCP 流量。

## 5. 快速分层定位

| 现象 | 层次 | 检查点 |
| --- | --- | --- |
| `Test-NetConnection` 失败 | 网络/防火墙 | 端口 1688、安全组、IP |
| 端口通但 `0xC004F074` 且服务端无连接日志 | RPC/防火墙/代理 | 是否同网段、是否被中间盒拦截 |
| 服务端有连接但立即断开 | RPC Bind | `internal/rpc` 接口/传输语法协商，抓包看 Bind/BindAck |
| `0xC004F042` / `0xC004F06C` | 协议校验 | 白名单配置、`AppID`、时间偏差、产品数据库 |
| 激活成功但 Web 无记录 | 统计/回调 | `App.Reload` 是否挂接 `OnRequest` |
