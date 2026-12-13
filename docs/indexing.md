# Code Flow 索引指南

[回到 Code Flow README](../README.md)

## 選擇索引來源

| 手邊資料 | 設定 |
| --- | --- |
| EDK II Build 輸出 | 用 `--build-dir` 指定平台的輸出資料夾。Code Flow 依實際建置的 INF 與原始檔建立索引。 |
| 只有模組清單 | 用 `--inf-list` 指定逐行列出 INF 的檔案。可寫 `Pkg/X/X.inf` 或 `Pkg/X/X.inf\|X64`，也支援 ai-index 的 `modules.md`（取標有 `Y`／`Y*` 的模組）。 |
| FDF | 用 `--fdf` 提供韌體磁碟區和派送順序資訊。 |
| 映像內容報告 | Build 輸出內的報告會自動偵測，也可用 `--image-report` 指定 JSON。 |

映像報告的頂層為 `fds`，每個 FV 有 `name`、`parent` 和 `fileList`。報告會排除未進映像或位於未派發 FV 的模組，並依映像排列模組。比對到的模組少於三分之一時會略過報告，並在 `warnings` 說明。FD 外的 FV 記在 `image.outside_skipped`。模組 GUID 變更時，若映像檔名尚未被另一模組配對，可改用檔名比對，並記在 `image.guid_mismatch_name_matched`。

## 套件路徑與建置巨集

- **多份 EDK II 套件。** Code Flow 優先選擇符合最多已建置 INF 的套件。無法判定時，用 `--packages-path` 指定 EDK II 的 `PACKAGES_PATH`。可填相對於工作區的路徑，並用分號分隔，例如 `"Edk2\edk2-x;Edk2Platforms\edk2-platforms-x;."`。INF 的 `[Sources]` 在 INF 旁找不到時，也會依這些套件路徑查找。
- **DEC 路徑使用巨集。** `[Packages]` 內的 `$(MACRO)` 先取環境變數，再套用平台 DSC，最後由 `--define NAME=VALUE` 覆蓋。預設找 FDF 旁的同名 DSC，也可以用 `--dsc` 指定。若 `stats` 提醒缺少巨集值，可依建置指令的 `-D` 補上，`--define` 可重複使用。
- **INF 原始碼依工具鏈篩選。** `[Sources]` 裡的 `MSFT`／`GCC` 依建置工具鏈判斷，CLANGPDB 歸在 GCC。可在平台的 `platform.json` 以 `toolchainFamily` 覆寫。

## 開機 log 進階用法

- **時間順序。** `import-bootlog` 從 DEBUG 序列埠 log 的驅動程式載入記錄匯入實際派送順序。逐行對照會用索引裡的 DEBUG 字串比對函式，格式參數（如 `%a`、`%x`）視為萬用字元。相同的文字若在多個位置出現，會參考當時載入的模組與 log 中的函式名稱，並列出候選。沒有輸出訊息的位置只能追到最後一筆命中。
- **開機分段。** DXE 驅動程式載入後再次出現 `Loading PEIM at`，或同一個 PEIM 在同一段裡又載入一次（還在 PEI 就重開）時，會開始新的開機段落；網頁和 CLI 用同一個規則。`analyze-log` 的 `boots` 會列出各段落的行範圍、冷／暖開機判定、PEIM／DXE 數量、首尾驅動程式，以及與載入最多的一段相比缺少哪些驅動程式。重複出現的 ASSERT 記在 `recurringAsserts`，各筆異常也會標記段落編號。
- **行號與大小。** CRLF、LF 和單獨的 CR 都算換行。Web 介面最多開啟 256 MB 的 log，並分段比對。大量資料適合用 CLI 的 `analyze-log` 或 MCP 的 `analyze_log` 回傳摘要。摘要包含最後命中的模組與函式、ASSERT、疑似錯誤與結尾行。

| `analyze-log` 選項 | 用途 |
| --- | --- |
| `--around N` | 查看第 N 行附近的對照結果。 |
| `--tail N` | 指定摘要要列出幾行結尾 log。 |
| `--boot N` | 列出第 N 個開機段落的完整驅動程式載入順序。 |
| `--marker REGEX` | 統計每個開機段落有多少行符合指定樣式，例如韌體版本標頭。 |
| `--ignore REGEX` | 將指定樣式的行從疑似錯誤與最後命中排除，例如序列終端機選單。 |

## 連線信心等級

| 等級 | 判定來源 |
| --- | --- |
| `exact` | 唯一對應的直接呼叫。 |
| `rule` | 由 EDK II 規則推得，例如 Protocol 實作、callback 註冊或函式指標表。 |
| `guess` | 同名候選、只靠成員名稱，或出現在無法判斷的條件編譯分支。請回到原始碼確認。 |

「推定的開機路徑」可透過找到的 Protocol／PPI 安裝順序往上追，表示依賴關係。DEBUG 序列埠 log 提供的是實際開機當下收到的輸出。

## 解析範圍與限制

### 原始碼與條件編譯

- **條件編譯。** 掃描器會依架構、AutoGen.h 的 FixedAtBuild PCD、專案巨集和建置的標頭搜尋順序裁剪已知的分支。它支援標頭覆寫、include guard、巨集形式的 `#include`、跨行條件和部分巨集別名。可判斷必定提早回傳時，也會排除後續程式碼。無法判定的分支會保留給查詢。停用 `DEBUG_CODE` 的模組會略過對應區塊。
- **函式別名與連結 map。** `#define A_c B` 這類別名若有唯一成立的定義，節點用編譯時的名稱，原名保存在 `writtenAs`。條件不明時用建置輸出的 `*.map` 判定。若仍無法判斷，會在 `warnings` 提示。
- **組合語言與 C++。** `.nasm`、`.asm`、`.S` 只索引匯出的標籤及其中的 `call`／`jmp`。C++ 方法保留類別名稱，成員呼叫依類別及繼承鏈比對。
- **索引邊界。** ACPI、VFR／HFR、UNI、純二進位模組和沒有來源的預編譯 `.lib` 不建索引。DSC／FDF 可作為建置資訊，檔案本身不建節點。函式型巨集展開後的呼叫、運行時才決定的 handle、索引與欄位值也不在靜態解析範圍內。缺少原始檔與預編譯程式庫會列在 `warnings`。

### Protocol、函式指標與資料表

- **已綁定 Protocol。** 依 GUID 和可辨認的成員解析實作。按順序初始化的表格必須與成員數相符；巢狀成員用完整欄位路徑判定。嵌入私有結構的 Protocol 必須有安裝、回傳或其他傳遞證據。呼叫端本身連結的實作優先。
- **未綁定的成員呼叫。** 以成員指派比對候選，能辨認宣告型別時只採同型別的候選。不符時記為 `member_type_mismatch`。檔案內 `STATIC` 函式只連同一個來源檔，函式指標參數或區域變數不會被當成同名函式。
- **Console 與階段界線。** 已知只從系統表或 Console handle 取得的介面會連到 console splitter，包含可追到的結構欄位與 OUT 參數。來源混用時回到一般解析。PEI／SEC 與 DXE／SMM／BDS 不互連成員實作。註冊會依建置可達性過濾，未初始化的檔案層級指標不產生呼叫。
- **資料表與程式庫。** 有初始值的全域結構或陣列，可查到使用它的函式（`uses_table`）與表列的函式（`table_fn`）。同一程式庫有多個實作時，索引依 DSC 選擇，目前不會按宿主模組型別另選。

## 自訂 EDK II 規則

內建規則在 [rules/edk2.json](../rules/edk2.json)。自訂規則也使用其中的 `calls` 格式，依影響範圍放在使用者資料目錄內。

| 範圍 | 相對於使用者資料目錄 |
| --- | --- |
| 所有平台 | `rules/*.json` |
| 指定平台 | `platforms/<名稱>/rules.json` |

同名規則由本機設定覆蓋。修改後重建索引，可用 `stats` 檢查 `rules` 列出的規則檔。

## 資料位置與索引維護

預設資料目錄是 `%LOCALAPPDATA%\DevToolbox\code-flow\`。Web、CLI 和 MCP 均可傳入 `--data-dir` 覆寫，也可用 `DEVTOOLBOX_DATA` 統一指定父資料夾。每個平台的資料位於 `platforms/<名稱>/`。

| 檔案 | 用途 |
| --- | --- |
| `platform.json` | 平台設定與索引上限。 |
| `flow-<時間>.db`、`current.txt` | 每次建索引產生新的 SQLite 資料庫，`current.txt` 指向目前版本。 |
| `bootlog.json` | 已匯入的開機派送順序。 |

重建索引時，既有讀取仍可使用舊版。預設保留最新兩份資料庫，還在使用的舊檔會等釋放後再清理。可用 `index --keep N` 或 `platform.json` 的 `limits.keep_dbs` 調整份數。若發布索引時 `current.txt` 被占用且留下已完成的 `flow*.db.tmp`，可稍後執行 `index --platform <名稱> --finish`。同一個平台同時只能有一個建索引或匯入開機 log 的工作（網頁、CLI 共用平台資料夾裡的 `index.lock`），另一個會收到 `JOB_BUSY`；網頁的建索引可以中途停止，原本的索引不會變。

`platform.json` 的 `limits.max_db_mb` 預設為 2048 MB，超過時會回報索引停在哪個階段。`limits.max_edges_per_name` 預設為 5，同名候選太多時會列入未解析項目。

Web 的 **以 Code 開啟** 預設尋找 VS Code 的 `code` 指令。可用 `CODE_FLOW_EDITOR` 指定支援 `-g 檔案:行號` 的編輯器啟動檔。可開啟的檔案須位於平台工作區及索引範圍內。
