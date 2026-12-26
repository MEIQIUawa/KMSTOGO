# 06 · 操作员认证、2FA、无痕人机验证与激活码一览

对应代码：`internal/server/auth.go`、`internal/server/keys.go`、`internal/server/keys_data.go`、`internal/server/server.go`、`internal/server/web/admin.js`、`admin.html`、`admin.css`、`public.js`、`index.html`、`public.css`。

## 1. 设计目标与约束

- 单操作员后台：全局只有一个操作员账号，默认 `admin` / `Admin@123456`，首次登录强制改密。
- 公开前台展示各系统/软件的 GVLK 激活码一览，支持按名称、激活码搜索，不展示 GUID，无需登录。
- 登录后进入管理后台，可修改密码；后台可主动开启「强制修改密码」，开启后当前及后续所有会话都必须先改密才能访问管理 API。
- 支持绑定 TOTP 两步验证（RFC 6238）。
- 登录使用无痕人机验证（工作量证明 PoW）：不依赖第三方/外网服务，内网/离线环境可运行，强度不降（签名令牌、IP 绑定、过期、一次性、服务端校验）。

## 2. 认证数据（`kmsd-auth.json`）

- 路径：`filepath.Join(filepath.Dir(configPath), "kmsd-auth.json")`；`configPath` 为空时为 `kmsd-auth.json`。文件权限 `0600`。
- 结构 `authData`（JSON 字段）：

| 字段 | 说明 |
| --- | --- |
| `username` | 操作员用户名，默认 `admin` |
| `password_hash` / `password_salt` / `password_iterations` | PBKDF2-HMAC-SHA256；随机 16 字节盐；210,000 次迭代；输出 32 字节 |
| `must_change_password` | 是否必须改密；初始 `true` |
| `totp_secret` / `totp_enabled` / `totp_last_step` | 已启用 TOTP 的 base32 密钥、开关、上次登录使用的时间步（防重放） |
| `pending_totp_secret` | 绑定流程中尚未确认的密钥 |
| `failed_attempts` / `locked_until` | 连续失败次数与锁定截止时间 |
| `updated_at` | 密码/安全信息最近更新时间 |

- 启动时文件不存在则由 `NewAuthManager` 创建默认账号并保存，日志打印初始密码；文件存在但无法解析时报错，`server.New` 返回 `init auth: ...`，进程退出。
- 会话只存内存（`AuthManager.sessions`），服务重启后需重新登录；人机验证已用 nonce 与登录限流窗口同样存内存。

## 3. 会话与 CSRF

- 登录成功生成随机 32 字节 token（hex），内存 `authSession{Token, CSRF, Username, CreatedAt, ExpiresAt, LastSeen}`；有效期 12 小时（`sessionTTL`）。
- Cookie 名 `kmsd_session`，`HttpOnly`、`SameSite=Strict`、`Path=/`（请求为 HTTPS 时加 `Secure`）。
- `GET /api/auth/me` 登录后返回 `csrf_token`；所有已登录的非 GET/HEAD 请求必须带 `X-CSRF-Token`，否则 403 `invalid_csrf`。
- `withAuth` 包装流程：
  1. 无有效会话 → 401 `{"code":"unauthorized"}`；
  2. 非 GET/HEAD 且 CSRF 不匹配 → 403 `{"code":"invalid_csrf"}`；
  3. `must_change_password=true` → 403 `{"code":"password_change_required"}`。
- 修改密码成功后 `dropOtherSessionsLocked` 清空全部旧会话，并立即为当前客户端签发新会话（新 Cookie + 新 CSRF），响应 `user` 内包含新的 `csrf_token`。

## 4. 无痕人机验证（PoW）

### 4.1 流程

1. 客户端 `GET` 或 `POST /api/auth/challenge` 获取挑战：
   `{challenge_token, difficulty: 4, algorithm: "sha256", expires_in: 180}`。
2. 客户端在本地寻找整数 `nonce`，使 `hex(sha256(challenge_token + ":" + nonce))` 以 `difficulty` 个 `0`（十六进制字符）开头。
3. 登录时把 `challenge_token` 与 `nonce` 一并提交到 `POST /api/auth/login`。

### 4.2 挑战令牌

- `challenge_token = base64url(payload JSON) + "." + hex(HMAC-SHA256(secret, payload))`。
- `payload` 字段：`V`（版本 1）、`N`（16 字节随机数 hex，一次性 ID）、`E`（过期 Unix 时间，签发后 180 秒）、`D`（难度 4）、`I`（客户端 IP 的 HMAC-SHA256 哈希）。
- `secret` 为 `NewAuthManager` 启动时随机生成的进程内密钥（重启后旧令牌全部失效）。
- 验证内容（`verifyChallengeLocked`）：令牌格式、HMAC 签名（常量时间比较）、版本、未过期、IP 哈希一致、`nonce` 长度/可见 ASCII 范围、PoW 前缀匹配、`N` 未被使用过（成功后加入 `usedTokens`，失败不消费但受登录限流保护）。
- 难度 4 表示平均 65,536 次 SHA-256，内网普通浏览器/终端可快速完成；服务端每次验证只做 1 次哈希校验，无外部依赖。

### 4.3 登录限流与账号锁定

- 每 IP 5 分钟窗口最多 20 次登录尝试（`loginWindow` / `maxLoginPerWindow`），超限返回 429 `rate_limited` 并带 `retry_after`。
- 密码错误或 TOTP 错误累计 `failed_attempts`；达到 5 次后锁定 3 分钟（`lockoutDuration`），之后每多失败一次翻倍，最长 30 分钟；锁定期间返回 429 `account_locked` 并带 `retry_after`；成功登录清零。
- 每次登录成功/失败均写回 `kmsd-auth.json`。

## 5. TOTP 两步验证

- 算法：RFC 6238，HMAC-SHA1，6 位数字，30 秒步长；密钥 20 字节随机，base32 无填充编码；验证窗口 ±1 个时间步。
- 登录成功后记录 `totp_last_step`；同一时间步的动态码再次登录会被拒绝（防重放）。绑定启用时重置 `totp_last_step=0`，允许绑定后立刻用当前码登录。
- 绑定流程：
  1. `POST /api/auth/totp/setup`（需登录+CSRF，非强制改密态）：生成 `pending_totp_secret`，返回 `{secret, otpauth_uri, issuer:"KMS TO GO", account:<username>, digits:6, period:30, algorithm:"SHA1"}`；`otpauth_uri` 形如 `otpauth://totp/KMS%20TO%20GO:admin?secret=...&issuer=KMS%20TO%20GO&algorithm=SHA1&digits=6&period=30`。
  2. `POST /api/auth/totp/enable {code}`：验证 `pending_totp_secret` 动态码，成功则转为 `totp_secret` 并置 `totp_enabled=true`、`totp_pending=false`。
  3. `POST /api/auth/totp/disable {password,code}`：同时校验当前密码与动态码（`rejectReplay=false`），成功清空密钥与 `totp_last_step`。
- 登录响应：
  - 账号已启用 TOTP 但未提交 `totp` 字段 → 401 `totp_required`；
  - 已提交但验证失败 → 401 `invalid_totp`；
  - 前端登录页在 `auth.totp_enabled` 为真时显示动态码输入框（`/api/auth/me` 未登录时仍返回 `totp_enabled`，供登录页判断）。

## 6. 登录接口错误码一览

| HTTP | `code` | 含义 |
| --- | --- | --- |
| 400 | `captcha_invalid` | 挑战缺失/签名错误/过期/IP 不匹配/PoW 不正确/已使用 |
| 401 | `invalid_credentials` | 用户名或密码错误（计入失败次数） |
| 401 | `totp_required` | 已启用 TOTP 但未提供动态码 |
| 401 | `invalid_totp` | 动态码错误或重放（计入失败次数） |
| 429 | `rate_limited` | 来源 IP 登录尝试过于频繁，附 `retry_after`（秒） |
| 429 | `account_locked` | 账号连续失败被临时锁定，附 `retry_after`（秒） |
| 400 | `weak_password` | 新密码不符合强度策略 |
| 400 | `invalid_current_password` | 当前密码错误（改密/关闭 TOTP 时） |
| 403 | `unauthorized` / `invalid_csrf` / `password_change_required` | 见第 3 节 |
| 400 | `bad_request` | 请求体不是有效 JSON 等 |

改密密码策略（`validatePassword`）：长度 10–128，不能与用户名相同（忽略大小写），至少包含大写字母、小写字母、数字、特殊字符中的三类。

## 7. 公开激活码一览

- 数据：`keys_data.go` 中 `builtinKeys` 共 216 条，字段：

```go
type ActivationKey struct {
    ID       int    `json:"id"`
    Category string `json:"category"` // Windows / Windows Server / Office
    Product  string `json:"product"`  // 如 "Windows 10 / 11"、"Windows Server 2025"、"Office 2024"
    Name     string `json:"name"`     // 中文版本名 + 英文名，如 "专业版 (Pro)"
    NameEN   string `json:"name_en"`
    Key      string `json:"key"`      // GVLK
    GUID     string `json:"guid"`     // 产品 GUID
}
```

- `GET /api/keys`（公开，仅 GET）：返回 `{"total":216,"count":N,"items":[...]}`；支持：
  - `q`：转小写后按空白分词，每个 token 必须命中 `category + product + name + name_en + key` 拼接文本；长度 ≥ 8 的 token 额外允许命中 `guid`（避免 `11` 这类短数字命中随机 GUID 字符）。
  - `category`：精确匹配分类。
- 前端首页在浏览器内对 `/api/keys` 返回的完整列表按 `category + product + name + name_en + key` 做本地过滤（不展示也不搜索 GUID），实现即时搜索/分类切换/分页（每页 15 条）；复制激活码在 HTTPS 下用 `navigator.clipboard`，内网 HTTP 下回退 `textarea + document.execCommand("copy")`。

## 8. 前端结构（`web/admin.js`、`web/public.js`）

- 前后端页面已分离：公开前台为 `/`（`index.html` + `public.js` + `public.css`），管理后台为 `/admin`（`admin.html` + `admin.js` + `admin.css`，服务端将 `/admin` 重写为 `/admin.html`）；前台「操作员登录」跳转 `/admin`，后台「返回激活码一览」与退出登录跳回 `/`。
- `admin.js` 中 `auth` reactive 状态：`authenticated / username / must_change_password / totp_enabled / totp_pending / csrf_token / updated_at`。
- `admin.js` 界面切换优先级：
  1. `!authReady` → 加载提示；
  2. `auth.authenticated && auth.must_change_password` → 强制改密全屏卡片（只能改密或退出登录）；
  3. `!auth.authenticated` → 登录页；
  4. 否则 → 管理后台（腾讯云控制台布局：顶部通栏 + 左侧菜单 + 蓝白方格主内容区）。
- `api(url, opts)` 统一 `fetch`：`credentials: "same-origin"`、自动 JSON 头、非 GET 自动附带 `X-CSRF-Token`；错误对象携带 `code / status / retry_after`；收到 `unauthorized` 或 `password_change_required` 时调用 `refreshAuth()` 重新拉取 `/api/auth/me` 并切换界面。
- 登录提交：先取挑战 → 内置纯 JS `sha256HexAscii` + `solvePow`（原生 `Uint32Array` 实现，每 2048 次让出事件循环，不依赖 WebCrypto，内网 HTTP 亦可用）→ `POST /api/auth/login`。
- 定时器仅在 `auth.authenticated && !auth.must_change_password` 时每 5 秒轮询 `/api/status`。
- 安全设置页：账号信息、修改密码、强制修改密码（`ElMessageBox.confirm` 后 `POST /api/auth/force-change {enabled:true}`，成功后立即切入强制改密卡片）、TOTP 绑定（`qrcode.js` 全局 `qrcode(0,"M")` 生成 SVG 二维码并 `v-html` 展示，密钥/URI 可复制）、登录保护说明。

## 9. 已知边界与修改指引

- 单操作员设计：不提供多用户/角色管理；用户名固定为 `admin`（`authData.username` 可保留但无创建入口）。
- 认证数据文件仅保存密码哈希与 TOTP 密钥，不保存明文；`kmsd-auth.json` 不应提交到版本库或暴露到 Web 静态目录（它位于配置目录而非 `web/` 下）。
- 会话与限流为进程内状态：多实例部署不共享，重启后所有会话失效。
- 修改人机验证难度：调整 `auth.go` 中 `powDifficulty` 常量即可；前端完全按接口返回的 `difficulty` 求解，无需改前端。
- 修改登录限流/锁定：`loginWindow`、`maxLoginPerWindow`、`maxLoginFailures`、`lockoutDuration` 常量。
- 前端静态资源必须保持在 `web/vendor/` 本地引用，新增资源需一并纳入 `//go:embed web/*`。
