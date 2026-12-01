# Code-Flow 規格（草稿 v0.1，2026-11-27）

Dev-Toolbox 第五個工具：把一個平台「實際有建置」的 BIOS 程式，整理成一份**開機流程圖資料庫**（SQLite）。
同一份資料有兩種用法：

1. **給人看**：本機網頁，像 agent flow 一樣從 SEC → PEI → DXE → BDS 一層一層點開、展開、追蹤。
2. **給 code agent 查**：stdio MCP server。agent 依問題單找 code 時，先查流程圖、拿到正確的模組／函式／檔案行號，再讀原始碼，不再整個 repo 亂找。

> 名稱、port 是暫定值。標「待定」的部分等實際資料確認後再補。
>
> **實作狀態（v0.1.0）**：第 1～4 階段的架構已完成（建置集、C 掃描、EDK2 規則、SQLite、MCP、CLI、網頁、開機 log 匯入），用 `tests/sample` 的假資料測試通過。
> 尚未做：Setup option（.vfr/.uni）節點、增量更新、`snippet` 以外的巨集展開。真實平台需另外驗證。

## 1. 基本資料

| 項目 | 值 |
| --- | --- |
| id | `code-flow` |
| 名稱 | Code Flow |
| 版本 | 0.1.0 |
| runtime | Python 3.10+，**只用標準函式庫**（後端、索引器、MCP 都是） |
| 前端 | 單頁 HTML＋`ui-kit.css`；圖形用 Cytoscape.js＋dagre 版面（MIT 授權，檔案放在 repo 的 `web/vendor/`，完全離線） |
| 預設 port | 8760（照 TOOL-SPEC：往上找 +20，找不到綁 port 0） |
| 使用者資料夾 | `%LOCALAPPDATA%\DevToolbox\code-flow\` |
| 位置 | `Dev-Toolbox\tools\Code-Flow\` |

**repo 不得含公司內容。** 平台名稱、路徑、模組清單、產生的資料庫全部放在使用者資料夾；repo 只放通用框架、規則檔範本和假名範例（`PlatformA`、`C:\src\sample`）。

## 2. 為什麼不直接用 CodeGraph 這類工具

| 問題 | 本工具的做法 |
| --- | --- |
| 整個 repo 建索引跑不完（同模組有幾十份跨平台副本） | 只索引「這個平台實際建置」的模組與原始檔（從 Build 輸出取得清單） |
| 函式指標、Protocol/PPI、Event、SMM handler 接不起來 | 用 EDK2 規則補上這些「間接邊」，並標出邊的類型與證據 |
| agent 依問題單找錯方向 | 提供「從關鍵字找進入點」的工具，只在建置集內搜尋，並回傳該點在開機流程中的位置 |

## 3. 名詞

| 名詞 | 意思 |
| --- | --- |
| Platform | 一個平台設定：repo 根目錄＋Build 輸出資料夾＋名稱。一個平台一份資料庫。 |
| 建置集 | 這個平台實際有 build 的模組（INF）與它們的原始檔。 |
| Node（節點） | 階段、FV、模組、函式、Protocol/PPI/GUID、Event、SMI handler、Setup option 等。 |
| Edge（邊） | 兩個節點的關係，例如 `calls`、`installs`、`locates`、`notify`、`fp_assign`（函式指標賦值）。 |
| 證據 | 每條邊都附 `檔案:行號` 和一行原始碼，人和 agent 都能直接點過去驗證。 |
| 信心 | `exact`（直接呼叫、解析確定）、`rule`（EDK2 規則推得）、`guess`（名稱比對、無法確定）。 |

## 4. 資料來源（建置集怎麼決定）

照優先順序：

1. **Build 輸出**（最準）：`Build/<...>/<TARGET>_<TOOLCHAIN>/` 底下每個模組資料夾（有 `Makefile`／`AutoGen.c`）代表實際有 build。
   - 從每個模組的 `Makefile` 取出：INF 路徑、原始檔清單、include 路徑、`-D` 巨集（待定：實際 Makefile 格式要看一份樣本）。
   - 從 `AutoGen.c` 取出：模組 entry point、constructor、使用的 Protocol/PPI/GUID 清單。
   - 若有 平台自訂的模組清單檔，用它補模組類型與 FV（待定：看格式）。
2. **ai-index**（已存在）：`Ai-Data/ai-index/<platform>/modules.md`、`symbols.md` 的 `Y`／`Y*` 欄位，當作 Build 輸出不完整時的備援。
3. **FDF**：決定模組在哪個 FV、FV 順序（PEI、DXE dispatch 的基本順序）。
4. **（選用）開機 debug log**：DEBUG build 的序列埠 log 有 `Loading PEIM`／`Loading driver` 等行，可匯入成「實際 dispatch 順序」，比靜態推算更準。

**只有建置集內的檔案會被解析。** 不在建置集內的副本只記數量，不建節點。

## 5. 索引器（indexer）

`python -m code_flow.cli index --platform <名稱>`，輸出 `platforms\<名稱>\flow.db`。分階段執行，每階段可單獨重跑：

| 階段 | 做什麼 |
| --- | --- |
| 1. modules | 讀 Build 輸出／ai-index／FDF，建立 階段 → FV → 模組 節點，記錄 entry point、DEPEX、模組類型 |
| 2. symbols | 每個原始檔用輕量 C 掃描器（去註解、去字串、追蹤大括號層級）抽出函式定義（名稱、檔案、起訖行） |
| 3. calls | 在函式本體內找 `名稱(` 形式的直接呼叫；只連到「同模組或該模組有連結的 Library 實作」裡的同名函式，避免連到別平台副本 |
| 4. edk2 規則 | 套用 `rules/edk2.json` 的規則（見第 6 節），建立間接邊 |
| 5. setup／字串 | 掃 `.vfr`／`.hfr`／`.uni`：Setup option 名稱、說明字串、對應的 VarStore 欄位，建 Setup option 節點並連到讀寫該欄位的函式（規則推得） |
| 6. finalize | 建全文索引（SQLite FTS5，標準函式庫的 sqlite3 有內建時才用；沒有就用 LIKE），記錄統計與未解析清單 |

- 巨集與條件編譯：第一版只處理 `#if 0`；其他 `#if`/`#ifdef` 用 Makefile 的 `-D` 值做簡單判斷，判斷不了就兩邊都收，邊標 `guess`。
- 效能目標：單一平台（約數千個 C 檔）全量索引 **10 分鐘內**；之後依檔案 mtime 做增量更新。
- 大小上限：預期資料庫 **數百 MB 以內**。`snippet` 只存一行（上限 200 字元），完整程式碼查詢時才讀原始檔。設定 `max_db_mb`（預設 2048）與 `max_edges_per_name`（同名函式候選超過 5 個時不連邊，改記 `unresolved`）；任一超過就停止並回報是哪個階段、哪些名稱造成，不會無限長大。
- 失敗不中斷：解析不了的檔案記到 `unresolved` 表，最後列出數量與前 20 筆。

## 6. EDK2 規則（`rules/edk2.json`，可擴充）

規則用資料檔描述，不寫死在程式裡。第一版內建：

| 規則 | 偵測樣式（簡化） | 產生的邊 |
| --- | --- | --- |
| Protocol install | `InstallProtocolInterface`、`InstallMultipleProtocolInterfaces`（`gBS->`／`gSmst->`／`SmmInstall...`） | 函式 → `installs` → Protocol GUID |
| Protocol 使用 | `LocateProtocol`、`HandleProtocol`、`OpenProtocol`、`LocateHandleBuffer` | 函式 → `locates` → Protocol GUID |
| Protocol 方法 | `Protocol->Member(` 呼叫；配合 install 時傳入的結構實例，找出 `Member` 實際指向的函式 | 呼叫端 → `calls_via_protocol` → 實作函式 |
| 函式指標賦值 | `X->Member = Func;`、結構初始化 `{ Func1, Func2 }` | 結構 → `fp_assign` → 函式 |
| PPI | `PeiServicesInstallPpi`、`LocatePpi`、`NotifyPpi`，`EFI_PEI_PPI_DESCRIPTOR` 陣列 | installs／locates／notify |
| Event | `CreateEvent`、`CreateEventEx`、`EfiCreateProtocolNotifyEvent`、`EfiCreateEventReadyToBootEx` 等 | 事件 GUID／時機 → `notify` → callback 函式 |
| SMM | `SmiHandlerRegister`、`SwDispatch->Register` 等 | SMI 來源 → `smi_handler` → handler 函式 |
| DEPEX | INF `[Depex]` 段 | 模組 → `depends_on` → Protocol/PPI GUID |
| PCD | `PcdGet*`／`PcdSet*` | 函式 → `reads_pcd`／`writes_pcd` → PCD |
| 模組進入點 | INF `ENTRY_POINT` | 模組 → `entry` → 函式 |

GUID 一律以 **C 名稱**（`gEfiXxxProtocolGuid`）當節點 id，`.dec` 裡的數值當別名，兩種都能查。

## 7. 資料庫（SQLite）

```sql
nodes(id TEXT PK, kind TEXT, name TEXT, phase TEXT, module TEXT,
      file TEXT, line_start INT, line_end INT, attrs JSON)
edges(src TEXT, dst TEXT, kind TEXT, confidence TEXT,
      file TEXT, line INT, snippet TEXT)
copies(module_name TEXT, built_inf TEXT, other_count INT)   -- 副本只記數量
dispatch(seq INT, phase TEXT, module TEXT, source TEXT)      -- source: fdf | depex | bootlog
unresolved(file TEXT, reason TEXT)
meta(key TEXT PK, value TEXT)                                -- 平台、建立時間、來源版本（git HEAD）
```

- `kind`（節點）：`phase` `fv` `module` `function` `protocol` `ppi` `guid` `event` `smi` `pcd` `setup_option`
- 寫入時用暫存檔再 `os.replace`，網頁和 MCP 查詢時不會讀到寫到一半的資料庫。

## 8. 網頁（給人看）

`python -m code_flow.web`，啟動後 stdout 第一行印 `READY http://127.0.0.1:<port>`。

### 8.1 版面

- **左側**：平台選擇、搜尋框（函式／模組／Protocol／Setup option／字串）、邊類型篩選（直接呼叫、Protocol、PPI、Event、SMM、函式指標、PCD）、信心篩選。
- **中間**：流程圖（Cytoscape.js＋dagre，由上到下）。
- **右側**：選取節點的詳細資料：類型、所屬階段與模組、檔案路徑:行號、程式片段（後端讀檔回傳前後 30 行）、進出的邊與證據。
- **下方麵包屑**：目前展開路徑，例如 `DXE › FvMain › XxxDxe › XxxEntry › gXxxProtocolGuid`。

### 8.2 互動

- 起始畫面：SEC → PEI → DXE → BDS（→ SMM）五個階段節點。
- 點節點：展開下一層（階段 → 模組（依 dispatch 順序）→ entry 函式 → 呼叫／Protocol／Event …）。再點一次收合。
- 每次展開最多 50 個子節點，超過時顯示「還有 N 個」節點，點了再載入。
- 邊的樣式：直接呼叫實線；`rule` 虛線；`guess` 點線＋淡色。Protocol／Event 等間接邊用不同顏色，並在圖例說明。
- Protocol 節點：同時列出誰 install、誰 locate，可以「穿過」Protocol 從使用端跳到實作端。
- 右鍵（或按鈕）：「從這裡往下追」、「誰會走到這裡（往上追）」、「找 A 到 B 的路徑」。
- 可匯出目前畫面為 PNG 與 JSON（JSON 可再匯入，方便貼到問題單或給別人看）。

## 9. MCP 介面（給 code agent）

- `mcp_server.py`：stdio MCP server（JSON-RPC 2.0，只用標準函式庫），唯讀查詢 `flow.db`。
- 在 opencode.json 註冊為 local MCP（OpenCode V2 用 `opencode mcp add --global` 寫入 `mcp.servers.<name>`）。
- 所有回傳都**精簡**：預設最多 20 筆，每筆一行（類型、名稱、`檔案:行號`、信心），讓 Qwen 不會被大量輸出淹沒。

| tool | 作用 |
| --- | --- |
| `list_platforms` | 列出已建好資料庫的平台與建立時間、對應的 git HEAD |
| `find_entry` | **依問題單關鍵字找進入點**：輸入症狀關鍵字（Setup option 名稱、debug 字串、POST code、錯誤訊息、硬體名詞），只在建置集內搜尋，回傳候選節點，並附它在開機流程中的位置（階段 › 模組 › 函式） |
| `resolve_module` | 模組名稱或 GUID → 這個平台實際建置的 INF 與原始檔，及其他副本數量 |
| `get_node` | 節點詳細資料與進出邊（含證據） |
| `callers` / `callees` | 往上／往下一層，包含 Protocol、函式指標、Event 等間接邊；可用 `depth`（上限 3）與 `edge_kinds` 篩選 |
| `protocol_flow` | Protocol/PPI/GUID → 誰 install、誰 locate、誰 notify、DEPEX 依賴它的模組 |
| `trace` | A 到 B 的路徑（最多回 3 條，最短優先） |
| `boot_position` | 某模組在 dispatch 順序中的位置與前後模組 |
| `read_code` | 讀某節點的原始碼範圍（上限 200 行），避免 agent 自己開錯檔 |

- 安全限制：只能讀 `flow.db` 和建置集內的原始檔；不提供寫入、重建索引的 tool（重建由人用 CLI 或網頁按鈕執行）。

### 9.1 搭配的 skill（`code-flow` skill，放在 `.opencode/skills/`）

規範 agent 依問題單找 code 的順序：

1. 若有問題單分析工具，先用它整理問題單，抽出 3～5 個關鍵字。
2. `find_entry` 找進入點 → 選 1～3 個候選，說明選擇原因。
3. 用 `callers`／`callees`／`protocol_flow` 沿流程追，**只追有證據的邊**；`guess` 邊要另外用原始碼驗證。
4. 用 `read_code` 讀程式，回報時每個結論附 `檔案:行號`。
5. MCP 查不到時才退回 `bios-index-lookup` 和 grep，並說明退回原因。

## 10. CLI

`python -m code_flow.cli <command>`（`Run-CLI.bat` 包一層），共通參數照 TOOL-SPEC（`--help --version --json --data-dir --yes --dry-run`）。

| command | 作用 |
| --- | --- |
| `platform add --name <名稱> --repo <路徑> --build-dir <路徑> [--index-dir <ai-index 路徑>]` | 新增平台 |
| `platform list` / `platform remove <名稱>` | 列出／移除 |
| `index --platform <名稱> [--stage <階段>] [--full]` | 建立／更新資料庫 |
| `import-bootlog --platform <名稱> <log 檔>` | 匯入開機 log 的 dispatch 順序 |
| `query <tool> [參數]` | 直接呼叫 MCP 同樣的查詢，方便測試 |
| `stats --platform <名稱>` | 節點／邊數量、各規則命中數、未解析數 |

## 11. 分階段計畫

| 階段 | 內容 | 驗收 |
| --- | --- | --- |
| 1 | 平台設定、modules 階段、symbols、直接呼叫、SQLite、CLI `query` | 對一個模組查 `callees` 結果正確，且不會連到其他平台副本 |
| 2 | EDK2 規則（Protocol、PPI、Event、函式指標、DEPEX、PCD） | 舊報告的 `InitializeCpu` 案例：`callers` 能透過 `fp_assign`／`calls_via_protocol` 找到呼叫端 |
| 3 | MCP server＋`code-flow` skill | 在 OpenCode 用 2～3 張舊問題單測試，比較用和不用 MCP 時找到的 code 是否正確 |
| 4 | 網頁（流程圖、展開、詳細面板、搜尋） | 從 SEC 一路點到某個 Protocol 的實作函式 |
| 5 | Setup option／字串、開機 log 匯入、增量更新、匯出 | 從 Setup option 名稱找到讀寫它的函式 |
| 6 | Hub 註冊、README、CHANGELOG | 照 TOOL-SPEC 檢查 |

## 12. 待確認

1. 一份模組 `Makefile`／`AutoGen.c` 樣本（確認原始檔清單和 `-D` 巨集怎麼取）。
2. 平台自訂的模組清單檔 格式。
3. 第一個平台：先選一個已有 Build 輸出（或 ai-index）的平台。
4. 是否有 DEBUG build 的開機序列埠 log 可以匯入。
5. 2～3 張「AI 找錯方向」的舊問題單，當第 3 階段的測試案例。
