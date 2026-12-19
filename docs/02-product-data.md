# 02 · 产品数据库与版本覆盖

对应代码：`internal/kms/kmsdata.go`、`data.go`、`products_2022.go`、`pid.go`。

## 1. 数据来源

- 早期移植使用 `d:\Projects\KMSGO\vlmcsd-master\src\kmsdata-full.c`（较旧，无 Windows 11 / Server 2022 / Server 2025）。`tools/gen_kmsdata.py` 仍指向该旧文件，**不要**直接运行它覆盖现有数据。
- 当前 `kmsdata.go` 的 `defaultKmsData` 来自 `wmysh/vlmcsd` 的 `src/kmsdata-full.c` 内嵌 KMD v2 blob（18723 字节），随后由 `products_2022.go` 在加载时做规范化与补全。
- 所有产品名称、GUID、ePID 组映射均以代码内数据为准，无需外部文件或网络。

## 2. KMD v2 二进制格式

`LoadData(blob)` 按小端解析，头部固定 72 字节：

| 偏移 | 大小 | 含义 |
| --- | --- | --- |
| 0 | 4 | 魔数 `"KMD\x00"`（`4b 4d 44 00`） |
| 4 | 2 | 次版本号（必须 0） |
| 6 | 2 | 主版本号（必须 2） |
| 8 | 1 | Csvlk 条目数 |
| 12 | 4 | App 条目数 |
| 16 | 4 | KMS 条目数 |
| 20 | 4 | SKU 条目数 |
| 24 | 4 | HostBuild 条目数 |
| 32 | 8 | App 数组文件偏移 |
| 40 | 8 | KMS 数组文件偏移 |
| 48 | 8 | SKU 数组文件偏移 |
| 56 | 8 | HostBuild 数组文件偏移 |
| 64 | 8 | 保留/未用 |

字符串（ePID、Name、DisplayName）以 NUL 结尾，指针为相对 blob 起始的绝对文件偏移（`cString`）。

### Csvlk（从偏移 72 开始，每项 32 字节）

| 相对偏移 | 类型 | 字段 |
| --- | --- | --- |
| 0 | u64 指针 | `EPid` 字符串 |
| 8 | i64 | `ReleaseDate`（Unix 秒） |
| 16 | u32 | `GroupID`（如 206=Windows、4919=Server 2025、3858=China Government、96=Office 2010） |
| 20 | u32 | `MinKeyID` |
| 24 | u32 | `MaxKeyID` |
| 28 | u8 | `MinActiveClients`（后 3 字节填充） |

### Item（App/KMS/SKU 共用，每项 32 字节）

| 相对偏移 | 类型 | 字段 |
| --- | --- | --- |
| 0 | 16B | `GUID`（线上字节序） |
| 16 | u64 指针 | `Name` 字符串 |
| 24 | u8 | `AppIndex`（0=Windows，1=Office 2010，2=Office 2013+） |
| 25 | u8 | `KmsIndex` |
| 26 | u8 | `ProtocolVersion`（4/5/6） |
| 27 | u8 | `NCountPolicy` |
| 28 | u8 | `IsRetail` |
| 29 | u8 | `IsPreview` |
| 30 | u8 | `EPidIndex`（指向 `Csvlk` 下标） |
| 31 | u8 | 填充 |

### HostBuild（每项 32 字节）

| 相对偏移 | 类型 | 字段 |
| --- | --- | --- |
| 0 | u64 指针 | `DisplayName` |
| 8 | i64 | `ReleaseDate`（Unix 秒） |
| 16 | i32 | `BuildNumber`（如 26100、22631、20348、17763、14393、19045） |
| 20 | i32 | `PlatformID`（如 3612 现代 Windows、6401 Win8.1、5426 Win8、55041 Win7/Vista） |
| 24 | u32 | `Flags`（7 或 6） |

## 3. 加载后的规范化（`applyModernData`）

`LoadData` 流程：解析 blob → `d.SkuItems = append(d.SkuItems, supplementarySkuItems...)` → `d.applyModernData()`。

`applyModernData()` 完成四件事：

1. **补回 China Government ePID 组**：新数据集缺失 GroupID 3858，若 `Csvlk` 中不存在则追加：
   `EPid="03612-03858-053-089516-03-1033-17763.0000-2972018"`、`ReleaseDate=1491350400`、`MinKeyID=15000000`、`MaxKeyID=999999999`。
2. **修正 Windows KMS 项的 ePID 分组**（仅 `AppIndex == 0`，Office 保留数据原值）：
   - 名称含 `Server 2025` → `Csvlk` 索引 `4919`；
   - 名称含 `Government` 或 `Enterprise G` → `Csvlk` 索引 `3858`；
   - 其余 Windows → `defaultCsvlkIndex()`（最新 GroupID 206 条目，当前数据集中为 Csvlk[6]，`05426-00206-601-010329-...`）。
   - 原因：新数据所有 Windows KmsItem 的原始 `EPidIndex=0`，而 `Csvlk[0]` 是 Server 2025 的 4919 组，必须重映射；KMS 项索引 9 `Windows 10/11 2019 (Volume, bundled with 2021 and 2024)` 等新条目也依赖此规则。
3. **修正 Windows SKU 项**：`AppIndex == 0` 的 SKU 同样按 Government/Enterprise G → 3858，其余 → 最新 206 组。
4. **补全 HostBuilds 并排序**：将 `extraHostBuilds` 中缺失构建号加入 `HostBuilds`，按 `BuildNumber` 降序排序；原始 3 项保留：
   - 原始：20348（Windows Server 2022，rd 1629244800）、17763（Windows 10 1809/Server 2019/Server 1809 SAC，rd 1538438400）、14393（Windows 10 1607/Server 2016，rd 1470096000）。
   - 追加：26100（Win11 24H2/Server 2025，rd 1727740800）、22631（23H2）、22621（22H2）、22000（21H2）、19045（Win10 22H2）、19044（21H2）、19041（2004）、9600（Win8.1/Server 2012 R2，platform 6401）、9200（Win8/Server 2012，platform 5426）、7601（Win7/Server 2008 R2 SP1，platform 55041）、6002（Vista/Server 2008 SP2，platform 55041）。

### 补充 SKU（`supplementarySkuItems`）

新数据缺少两个 Azure Core 版本，由代码追加到 `SkuItems`（`AppIndex=0`，`ProtocolVersion=6`，`NCountPolicy=5`，经规范化 `EPidIndex` 指向默认 206 组）：

| 名称 | GUID | GVLK（参考） |
| --- | --- | --- |
| Windows Server 2022 Datacenter: Azure Edition Core | `8c8f0ad3-9a43-4e05-b840-93b8d1475cbc` | `6N379-GGTMK-23C6M-XVVTC-CKFRQ` |
| Windows Server 2025 Datacenter: Azure Edition Core | `45b5aff2-60a0-42f2-bc4b-ec6e5f7b527e` | `FCNV3-279Q9-BQB46-FTKXX-9HPRH` |

## 4. 当前覆盖范围（加载后规模）

- Csvlk 8 条：4919(Server 2025)、96(Office 2010)、5 条 Group 206（不同 ReleaseDate）、3858(China Government)。
- App 3 个：Windows、Office 2010、Office 2013 and later。
- KmsItems 36 条：Windows 29 条（Vista 至 Server 2025）+ Office 7 条。
- SkuItems 254 条（数据 252 + 补充 2）。
- HostBuilds 14 条（见上）。

### 覆盖的关键 Windows 产品

- **Windows 10/11 通用 KMS 项**：
  - Home / Home N / Home Single Language / Home Country Specific（SKU，零售，仅展示/名称解析）
  - Professional / Professional N / Education / Education N / Enterprise / Enterprise N / Enterprise Preview / Education / Professional Education / Professional Workstation 等
  - **LTSC**：`Windows 10 Enterprise LTSC (2019, 2021)/Windows 11 Enterprise LTSC 2024 S`（`32d2fab3-e4a8-42c2-923b-4bf4fd13e6ee`）、`SN`（`7103a333-b8c8-49cc-93ce-d37c09687f92`）
  - **IoT**：`Windows IoT Enterprise LTSC (2021, 2024)`（`59eb965c-9150-42b7-a0ec-22151b9897c5`）
  - **SE / SE N**：`ca7df2e3-5ea0-47b8-9ac1-b1be4d8edd69` / `d30136fc-cb4b-416e-a23d-87207abc44a9`
  - **Enterprise G / G N**（`e0b2d383-d112-413f-8a80-97f373a5820c` / `e38454fb-41a4-4f59-a5dc-25080e354730`，对应 KMS 项 `Windows 10 Enterprise for Government` 与 3858 组）
  - 2021 卷激活 KMSID `3b576817-7b75-4362-9e13-223f2d9e9c97`、2024 卷激活 KMSID `e85ee727-69c4-4528-99d2-216b0f065e38`、2019 卷激活 KMSID `11b15659-e603-4cf1-9c1f-f0ec01b81888`
- **Windows Server**：
  - Server 2016 KMSID `6e9fc069-257d-4bc4-b4a7-750514d32743`
  - Server 2019 KMSID `8449b1fb-f0ea-497a-99ab-66ca96e9a0f5`
  - Server 2022 KMSID `b74263e4-0f92-46c6-bcf8-c11d5efe2959`；SKU：Standard（`9bd77860-9b31-4b7b-96ad-2564017315bf`）、Datacenter（`ef6cfc9f-8c5d-44ac-9aad-de6a2ea0ae03`）、Datacenter: Azure Edition（`19b5e0fb-4431-46bc-bac1-2f1873e4ae73`）、Standard (SAC)（`f5e9429c-f50b-4b98-b15c-ef92eb5cff39`）、Datacenter (SAC)（`39e69c41-42b4-4a0a-abad-8e3c10a797cc`）、Azure Edition Core（补充）
  - Server 2025 KMSID `907f1f65-adcd-4a2e-95bc-4bf500bc6e58`；SKU：Standard（`7dc26449-db21-4e09-ba37-28f2958506a6`）、Datacenter（`c052f164-cdf6-409a-a0cb-853ba0f0f55a`）、Datacenter: Azure Edition（`c2e946d1-cfa2-4523-8c87-30bc696ee584`）、Azure Edition Core（补充）
- **Office LTSC**（现代数据已内置完整 KMS/SKU 条目，不再通过旧 `supplementaryKmsItems` 追加；Office 项 `AppIndex != 0`，`applyModernData` 不改写其 `EPidIndex`）：
  - KMS 项：`Office 2021 (Volume)`（`86d50b16-4808-41af-b83b-b338274318b2`，`EPidIndex=5`）、`Office 2024 (Volume)`（`a8973cb5-bf03-0a4c-9cef-703099645ab3`，`EPidIndex=6`）
  - SKU 示例：`Office LTSC Professional Plus 2021`（`fbdb3e18-a8ef-4fb3-9183-dffd60bd0984`，ep=5）、`Office LTSC Standard 2021`（`080a45c5-9f9f-49eb-b4b0-c3c610a5ebd3`，ep=5）、`Office LTSC Professional Plus 2024`（`8d368fc1-9470-4be2-8d66-90e836cbb051`，ep=6）、`Office LTSC Standard 2024`（`bbac904f-6a7e-418a-bb4b-24c85da06187`，ep=6）
  - 完整的 Office 2010/2013/2016/2019/2021/2024 SKU 列表见运行时 `/api/products` 或 `kmsdata.go` 解析结果。

## 5. 修改/新增产品数据的正确做法

优先级从高到低：

1. **更新 `kmsdata.go` 的 `defaultKmsData`**：从可信上游（如新版 vlmcsd / `wmysh/vlmcsd`）提取 KMD v2 blob，保持 `var defaultKmsData = []byte{...}` 形式；确保头部版本仍为 2.0、结构解析通过。
2. **在 `products_2022.go` 中补充规范化**：
   - 新增缺失 SKU → 追加到 `supplementarySkuItems`；
   - 新增 HostBuild → 追加到 `extraHostBuilds`（会被去重并按构建号降序）；
   - 新 ePID 组/映射规则 → 在 `applyModernData()` 中实现，并同步更新 `defaultCsvlkIndex()` 的语义（默认 Windows 组始终取最新 GroupID 206）。
3. **不要**在 `data.go` 恢复旧的双向追加 `supplementaryKmsItems`（会导致 UI 重复且与内置 Office 条目冲突）。
4. 修改后执行：`gofmt -l ./internal ./cmd`、`go vet ./...`、`go build ./...`，并跑一次协议快速验证（构造 v4 明文请求调用 `kms.Server.Handle`，检查返回 ePID 的 GroupID：普通 Windows → `00206`、Server 2025 → `04919`、Government → `03858`）。

## 6. 关键辅助函数

- `productIndex(guid, list)`：倒序查找 GUID，返回下标或 -1。
- `platformID(hostBuild)`：顺序遍历降序 `HostBuilds`，返回首个 `BuildNumber <= hostBuild` 的 `PlatformID`；无匹配返回最小构建的 PlatformID。
- `releaseDate(hostBuild)`：逆序遍历降序 `HostBuilds`，返回首个 `BuildNumber >= hostBuild` 的 `ReleaseDate`；无匹配返回最大构建的 ReleaseDate。
- `csvlkIndex(groupID)`：返回首个匹配 GroupID 的 `Csvlk` 下标，否则 -1。
- `defaultCsvlkIndex()`：`Csvlk` 中 GroupID==206 且 `ReleaseDate` 最大者的下标；无 206 时为 0。
