# 01 · KMS 激活协议原理

对应代码：`internal/kms/types.go`、`server.go`、`pid.go`、`internal/rijndael/rijndael.go`。

## 1. 交互流程

KMS 客户端（激活客户端）通过 TCP 1688 连接 KMS 主机，先完成 DCE/RPC Bind（见 `03-rpc-transport.md`），随后调用 `RequestActivation`（接口 UUID `51c82175-844e-4750-b0d8-ec255555bc06`），请求体为 KMS 结构；服务端返回加密响应。客户端按响应中的 `PID`、`ClientTime`、`Count`、间隔等完成/安排激活。

服务端不对客户端状态做持久化；每次请求独立计算响应。客户端记录 CMID 与激活状态，KMS 主机只返回“当前可激活计数”等授权信息。

## 2. 请求结构

请求原始结构 = `RequestHeader`（版本/VM/状态等）+ `Request`（236 字节，`RequestStructSize`）+ 版本后缀（v4 总长 252，v6 总长 260）。

`parseRequest()` 解析的 236 字节字段（小端）：

| 偏移 | 大小 | 字段 | 说明 |
| --- | --- | --- | --- |
| 0 | 4 | `Version` | 高 16 位主版本（4/5/6），低 16 位次版本 |
| 4 | 4 | `VMInfo` | 虚拟机信息 |
| 8 | 4 | `LicenseStatus` | 客户端授权状态 |
| 12 | 4 | `BindingExpiration` | 绑定过期 |
| 16 | 16 | `AppID` | 应用 GUID（Windows = `55c92734-d682-4d71-983e-d6ec3f16059f`；Office 2013+ = `0ff1ce15-...`） |
| 32 | 16 | `ActID` | 激活 ID（SKU 对应的产品激活 GUID） |
| 48 | 16 | `KMSID` | KMS 产品组 GUID（决定 ePID 所属产品/分组） |
| 64 | 16 | `CMID` | 客户端机器 ID，回显到响应并用于统计 |
| 80 | 4 | `NPolicy` | 客户端要求的最小激活数阈值策略 |
| 84 | 8 | `ClientTime` | Windows FILETIME（100ns since 1601） |
| 92 | 16 | `CMIDPrev` | 旧 CMID（忽略） |
| 108 | 128 | `WorkstationName` | 64 个 UTF-16LE 字符，末尾 NUL 结束 |

GUID 采用“线上字节序”：前 4/2/2 字节为小端字段（由 `parseGUID()` 把标准 UUID 字符串转为该布局），`GUID.String()` 反向格式化。

## 3. 版本与加解密

常量在 `types.go`：

- `aesKeyV4`：20 字节（v4 CMAC 用 160 位 Rijndael CMAC）。
- `aesKeyV5`：16 字节，AES-128。
- `aesKeyV6`：16 字节，Rijndael-160（160 位密钥，20 字节扩展密钥）。
- `internal/rijndael.NewCipher(key, v6)` 支持 128/160 位密钥，提供 `EncryptCBCZeroIV` / `DecryptCBCZeroIV`。

### v4（旧版，明文）

- 请求：`RequestV4Size = 252`，前 236 字节为上述请求，后 16 字节多余/保留；直接 `parseRequest(req[:236])`。
- 响应：
  ```text
  Version(4) | PIDSize(4) | PID(UTF-16LE, 含结尾 NUL) | CMID(16) | ClientTime(8)
  | Count(4) | VLActivationInterval(4) | VLRenewalInterval(4) | AES-CMAC(16)
  ```
  CMAC 密钥为 20 字节 `aesKeyV4`，计算范围是 CMAC 之前的全部响应字节。

### v5/v6（AES/Rijndael CBC，零 IV）

- 请求：`RequestV6Size = 260`。
  - `req[0:4]` 为版本号（明文）。
  - `req[4:4+256]` 用对应密钥做 CBC 解密（零 IV，PKCS#7 padding）。
  - 解密后：`[0:16]` 为请求 IV（v5 原样回传；v6 不使用该值直接回传），`[16:16+236]` 为 KMS `Request`。
- 响应：先生成明文 body，再整体 CBC 加密（零 IV + PKCS#7），前面追加 4 字节版本号。
  - 明文 body 起始为 16 字节响应 IV：v5 回显请求 IV；v6 随机生成。
  - 随后与 v4 相同的 `Version | PIDSize | PID | CMID | ClientTime | Count | VLA | VLR`。
  - 接着 16 字节随机 `salt`、16 字节 `salt XOR 请求IV`、`SHA256(salt)`、8 字节 `HWID`（仅 v6）、请求 IV（仅 v6）。
  - v6 额外在尾部附加 16 字节 HMAC-SHA256：时间槽 `timeSlot = ClientTime / timeC1 * timeC2 + timeC3`（常量见 `types.go`），密钥取 `SHA256(timeSlot LE bytes)[16:32]`，对 HMAC 之前的 body 计算后取摘要后 16 字节。
- 解密/解析失败返回 `eInvalidArg`（`0x8007000D`）。

## 4. ePID（增强产品 ID）

ePID 用于标识签发 KMS 主机与授权组，响应中 `PID` 字段即 ePID 的 UTF-16LE 形式。

- 选择逻辑（`createResponseBase`）：
  1. `index := productIndex(req.KMSID, s.Data.KmsItems)`（从末尾倒序匹配）。
  2. 默认 `ePidIndex = s.Data.defaultCsvlkIndex()`（最新 GroupID 206 条目）。
  3. 若命中 KMS 项，取 `KmsItems[index].EPidIndex`；越界则保留默认。
  4. 取 `s.Data.Csvlk[ePidIndex].EPid`。
- 三种随机化级别（配置 `randomization_level`，`Options.RandomizationLevel`）：
  - `0`：固定使用数据库中的 `Csvlk.EPid`。
  - `1`：服务启动时对每个 `Csvlk` 调用 `generateRandomPid()` 预生成一次。
  - `2`：每次请求实时 `generateRandomPid()`。
- `generateRandomPid(index, lang, hostBuild)`（`pid.go`）：
  - `hostBuild == 0` 时从 `Data.HostBuilds` 随机选一个 `BuildNumber`（因此 `HostBuilds` 必须非空且排序正确）。
  - 格式：`PlatformID(5)-GroupID(5)-KeyID/1e6(3)-KeyID%1e6(6)-03-LCID-Build.0000-YearDay(3)Year(4)`。
  - `PlatformID` 由 `platformID(hostBuild)` 取“不大于该构建的最新构建”的平台号；`KeyID` 在 `[MinKeyID, MaxKeyID)` 随机；时间戳在 `max(Csvlk.ReleaseDate, releaseDate(hostBuild))` 与当前时间之间随机（早于 2018-10-07 则钳到 `buildTime`），用于 `YearDay/Year`。

## 5. 响应公共字段计算

`createResponseBase()`：

- 激活计数阈值：`requiredClients = NPolicy*2`（`NPolicy==0` 时按 1）；若 `requiredClients > 2000` 拒绝（`eInvalidArg`）。
- `resp.Count = max(requiredClients, Csvlk[ePidIndex].MinActiveClients)`。由于现代数据 `MinActiveClients` 为 0，实际常用值为客户端请求的 2 倍策略值（如 50）。
- `resp.Version = req.Version`，`resp.CMID = req.CMID`，`resp.ClientTime = req.ClientTime`。
- 间隔取自配置：`VLActivationInterval`（默认 120 分钟）、`VLRenewalInterval`（默认 10080 分钟 = 7 天）。

## 6. 校验与错误码

`types.go` 定义 HRESULT 风格错误（`>= 0x80000000` 表示失败）：

| 名称 | 值 | 触发条件 |
| --- | --- | --- |
| `eInvalidArg` | `0x8007000D` | 请求过短、版本不支持、`NPolicy` 过大、解密/解析失败 |
| `eInvalidData` | `0xC004F06C` | `check_client_time=true` 且客户端时间与服务器偏差超过 4 小时 |
| `eRetailBeta` | `0xC004F042` | 白名单拒绝（未知 KMSID、零售/预览版、AppID 不匹配） |
| `eTooMany` | `0xC004D104` | 预留的客户端超限错误 |

白名单（配置 `whitelisting_level`，位掩码）：

- `& 1`：拒绝 `KMSID` 未命中（`index < 0`）的未知产品；并校验命中项的 `AppIndex` 对应 `AppItems[appIndex].GUID == req.AppID`，否则 `eRetailBeta`。
- `& 2`：拒绝命中项中 `IsRetail != 0` 或 `IsPreview != 0` 的产品。
- `0`：不限制（默认）。

新数据已包含 Windows 10/11 2021/2024、Server 2022/2025 的 KmsItem，因此开启白名单模式也能识别这些系统。

## 7. 产品名解析与事件

`resolveProductName(req)` 按 `ActID → KMSID → AppID` 在 `s.all`（`AppItems + KmsItems + SkuItems` 顺序拼接）中倒序查找，返回 `Item.Name`；全部未命中时返回 `ActID` 字符串。

每次请求生成 `RequestEvent`（时间、IP、主版本、产品名、工作站名、CMID/ActID/KMSID/AppID、ePID、Count、是否拒绝、错误码），通过 `Server.OnRequest` 回调交给 `server.Stats.Record`。日志格式由 `Server.Logf` 输出。
