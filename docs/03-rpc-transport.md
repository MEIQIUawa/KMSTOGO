# 03 · DCE/RPC over TCP 传输层

对应代码：`internal/rpc/rpc.go`。

## 1. 职责

KMS 客户端使用 DCE/RPC（`ncacn_ip_tcp`）封装激活请求，而不是裸 TCP 报文。`rpc.Serve(conn, ip, handler)` 实现所需的最小服务端子集：

- 接受 Bind / AlterContext / Request 三类 PDU；
- 对 Bind 返回 BindAck，协商 NDR32 或 NDR64 传输语法；
- 从 Request PDU 中剥离 RPC/NDR 头，将内层 KMS 字节交给 `handler(req, ip)`；
- 将 handler 返回的 KMS 响应（或 HRESULT 错误）按 NDR 封装回 Response PDU。

一个连接可处理多个 Request（KMS 客户端可能在同一 RPC 连接上多次调用）；单连接空闲/总超时 30 秒。

## 2. 连接绑定常量

| 名称 | 值/字节（线上顺序） | 含义 |
| --- | --- | --- |
| `interfaceUUID` | `75 21 C8 51 4E 84 50 47 B0 D8 EC 25 55 55 BC 06` | KMS 接口 `51c82175-844e-4750-b0d8-ec255555bc06` |
| `ndr32Syntax` | `04 5D 88 8A EB 1C C9 11 9F E8 08 00 2B 10 48 60` | NDR 2.0（32 位）传输语法 |
| `ndr64Syntax` | `33 05 71 71 BA BE 37 49 83 19 B5 DB EF 9C CC 36` | NDR64 传输语法 |
| `btfnSyntax` | `2C 1C B7 6C 12 98 40 45 03 00 00 00 00 00 00 00` | bind-time feature negotiation |
| `maxFragLen` | 5840 | 允许的最大分片体长度（不含 16 字节头） |

## 3. PDU 头（16 字节）

`readHeader` 解析：

| 偏移 | 大小 | 字段 |
| --- | --- | --- |
| 0 | 1 | 版本主号（应答固定 5） |
| 1 | 1 | 版本次号（应答固定 0） |
| 2 | 1 | PDU 类型 |
| 3 | 1 | 标志位（`pfFirst=1`、`pfLast=2`） |
| 4 | 4 | 数据表示（`dataRep`，响应回显请求值） |
| 8 | 2 | `fragLength`（含头） |
| 10 | 2 | `authLength`（本实现不鉴权，固定 0） |
| 12 | 4 | `callID`（响应回显） |

PDU 类型常量：`ptRequest=0`、`ptResponse=2`、`ptFault=3`、`ptBindReq=11`、`ptBindAck=12`、`ptAlterCtxReq=14`、`ptAlterCtxAck=15`。其它类型直接关闭连接；不完整/超长分片也关闭连接。

## 4. 报文处理流程

`Serve` 每次读取一个完整 PDU 后按类型分发：

1. **Bind（11）** → `buildBindAck(body, assocGroup, localPort, false, &ndrCtx, &ndr64Ctx)` → 回 `BindAck(12)`。
   - 读取 `maxXmitFrag`/`maxRecvFrag` 原样回显，`assocGroup` 每个连接随机生成。
   - 遍历 `num_ctx_items`（每项 44 字节：`ContextID u16 + NumTransItems u8 + pad + AbstractSyntax UUID16 + IfVersion u32 + TransferSyntax UUID16 + SyntaxVersion u32`）。
   - 若上下文接口为 `interfaceUUID`：
     - 客户端未提供 NDR64 且匹配 `ndr32Syntax` → 接受（`ackResult=0, ackReason=0`），回显 NDR32，`syntaxVersion=2`，记录 `ndrCtx=ContextID`；
     - 客户端提供 NDR64 且匹配 `ndr64Syntax` → 接受，回显 NDR64，`syntaxVersion=1`，记录 `ndr64Ctx=ContextID`；
     - 否则 NACK：接口不匹配 `RPC_ABSTRACTSYNTAX_UNSUPPORTED(1)`，接口匹配但传输语法不支持 `RPC_SYNTAX_UNSUPPORTED(2)`。
   - 返回体包含 secondary address（服务端本地端口字符串，仅 Bind 时非空，4 字节对齐）和逐上下文结果。
2. **AlterContext（14）** → 同一 `buildBindAck(..., isAlter=true, ...)`，回 `AlterContextResp(15)`（无端口字段）。
3. **Request（0）** → `buildRequestResponse(...)`：
   - `ContextID` 位于 body 偏移 4；
   - 依据绑定时记录选择 NDR64（`body[24:]`）或 NDR32（`body[16:]`）作为 KMS 原始请求；
   - 未知上下文返回 Fault（`writeFault`，`ncaUnkIf=0x1C010003`）并关闭连接；
   - 调用 `handler(data, ip)` 得到 `(resp, hres)`；
   - 成功（`hres < 0x80000000`）封装 `[len][0x00020000][len][resp][0]`（NDR64 时前三个字段为 64 位）；失败封装 `[0][0][hres]`（32/64 位对齐）；再前置 `AllocHint(4) | ContextID(2) | CancelCount/Pad1(2)`，末尾补 4 字节对齐；回 `Response(2)`。
4. **其它/关闭** → 退出 goroutine，`defer conn.Close()`。

`writePacket` 写 16 字节头 + body，标志采用请求标志或 `pfFirst|pfLast`，`callID`/`dataRep` 回显。

## 5. 与上层的关系

`rpc` 包不解析任何 KMS 字段；它唯一的契约是 `Handler func(req []byte, ip string) ([]byte, uint32)`。`internal/server.App.HandleKMS` 将调用转发给当前 `kms.Server`（原子指针，配置重载可无锁替换）。因此排查连接问题时可分层判断：

- 客户端报“无法联系 KMS”/端口不通：看 `internal/server/serveKMS`、监听地址、防火墙（见 `05`）。
- 连接建立但立即断开：看 RPC Bind/Request 封装或版本。
- `slmgr /ato` 返回 `0xC004F042`/`0xC004F06C`：RPC 正常，看 `kms.Server` 白名单/时间校验。
