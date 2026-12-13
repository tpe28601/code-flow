# Code Flow

把一個 BIOS（EDK2）平台**實際建置**的程式，整理成一份開機流程資料庫（SQLite），提供：

- **網頁流程圖**：沿著 SEC → PEI → DXE → BDS 展開模組、函式、Protocol／PPI 和 Event callback。「SMM 模式」可另外查看系統管理模式的模組和 SMI handler。單擊選取，雙擊（或 Enter）展開下游；細節面板（空白鍵）固定有「展開下游／展開上游／展開上下游一層」三個按鈕，在原位展開、原位收合，另有關係清單、無法解析的呼叫。階段列是「跳到階段」：在目前畫布上跳過去，要只看該階段按「只看 DXE」。搜尋結果點一下就加入畫布並接上相關節點（已在畫布上的顯示「定位」），只想看細節按「預覽」。搜尋也比對原始檔名（加上 `/` 可比對路徑），符合的檔案列成一組，點開看裡面的函式和全域資料。細節面板的「以此為中心重排」（C）把畫布以選取的節點為中心重新排列。勾選「一鍵追到開機」後，點一下節點就直接畫出它從開機階段（含 SMM）一路過來的路徑；追不到時畫到斷點並說明原因。「清空」在「復原」旁邊，會先確認；全視窗（M）、全螢幕（Shift+F）在畫布左下角。網址會帶目前畫面，可以直接貼給同事；畫布上的操作都可用「復原」還原。
- **Log 播放器**：網頁上按「Log」貼上或開啟 DEBUG 序列埠 log，每一行會對回印出它的函式（檔案:行號），用 ↑／↓ 逐行切換，或按「▶ 自動」（空白鍵）一行行自己往下跑（極快同按住方向鍵；超快、飛快一次走 10／100 行），遇到 ASSERT 停下；一份 log 有好幾次開機時，「開機 N 次」選單列出每一次（冷／暖開機、行範圍、PEIM／DXE 數、ASSERT 數），選了就跳過去；上方的搜尋框可找 log 文字或函式名稱（Enter／Shift+Enter 前後跳，Ctrl+F 聚焦）；畫布同步標出目前跑到哪、從開機階段一路走到這裡的路徑。載入後停在最上面，有 ASSERT 時會提示在哪一行。
- **開檔**：函式節點的細節面板有「以 Code 開啟」（跳到該行）和「在檔案總管顯示」。
- **泳道／呼叫鏈**：流程圖預設依 SEC／PEI／DXE／BDS／SMM 分欄排；工具列可切到「呼叫鏈」，把目前的路徑列成一層一層的清單。
- **平台與索引**：網頁的第二個分頁。新增、編輯路徑、重建（可中途停止）或刪除平台；看索引建立時間、建立時的 commit、repo 之後是不是又有新 commit（索引舊了）、開機順序的來源、索引警告；也可以直接匯入開機 log 當開機順序，並複製給 code agent 用的 MCP 設定。
- **MCP server**：給 OpenCode 等 code agent 查詢，依問題單找到正確的 code，不會跑到其他平台的副本。
- **CLI**：建索引、查詢、匯入開機 log、把 log 對回程式碼。

分析與建索引使用 Python 3.10+ 標準函式庫，可離線執行。網頁圖形用 Cytoscape.js＋dagre（MIT，已放在 `ui/vendor/`）。

## 安裝與更新

- **透過 Dev-Toolbox Hub**：使用 Hub 0.5.6 以上，在「管理工具」找到 Code Flow 並安裝或更新。Hub 啟動的工具由 Hub 管理更新。
- **獨立使用**：在 [GitHub Releases](https://github.com/tpe28601/code-flow/releases) 下載 ZIP，解壓後執行 `Run-Web.bat`。完整 ZIP 內附 Windows x64 Python；檔名含 `-lite` 的 ZIP 適用於已有 Python 3.10 以上的環境。更新需要連線 GitHub，下次從原來的 Web、CLI 或 MCP 啟動檔開啟就會載入已安裝的新版本。
- 個人規則與索引保存在工具資料目錄。要跨版本沿用自訂規則，請放在資料目錄的 `rules/`，或放入平台的 `rules.json`。

## 快速開始

```bat
rem 1. 新增平台（repo 根目錄 + Build 輸出；FDF 選填，用來決定開機順序）
Run-CLI.bat platform-add --name PlatformA --repo C:\src\sample --build-dir Build\PlatformA\RELEASE_TOOLCHAIN --fdf PlatformA\PlatformA.fdf

rem 2. 建立索引（只掃建置集）
Run-CLI.bat index --platform PlatformA

rem 3. 看統計與無法解析的項目
Run-CLI.bat stats --platform PlatformA

rem 4. 查詢（和 MCP 工具相同）
Run-CLI.bat query callers --platform PlatformA node=SomeFunction depth=2
Run-CLI.bat query find_entry --platform PlatformA "keywords=memory training fail"

rem 5. 網頁
Run-Web.bat
```

repo 裡有多份 edk2（例如好幾個 `edk2-xxx/MdePkg`）時，工具會自動選「實際有建置的 INF 最多」的那一份 DEC。
判斷不了會出現警告，這時用 `--packages-path`（和 EDK2 的 `PACKAGES_PATH` 相同，`;` 分隔，可用相對 repo 的路徑）指定：

```bat
Run-CLI.bat platform-add --name PlatformA --repo C:\src\sample --build-dir ... --packages-path "Edk2\edk2-x;Edk2Platforms\edk2-platforms-x;." --yes
```

INF 的 `[Packages]` 用巨集寫 DEC 路徑（例如 `$(PLATFORM_PACKAGE)/PlatformPkg.dec`）時，巨集值依序取自環境變數、平台 DSC（預設用 FDF 旁的 .dsc，或用 `--dsc` 指定）、`--define NAME=VALUE`（可重複，和 `build -D` 一樣優先）。
`stats` 出現「DEC 路徑的巨集沒有值」時，照 build 腳本的 `-D` 補上 `--define`：

```bat
Run-CLI.bat platform-add --name PlatformA ... --define "SILICON_PKG_DEC=Silicon/ChipPkg/SiPkg.dec" --yes
```

建置輸出資料夾裡若有映像內容報告（列出每個 FD／FV 收了哪些檔案 GUID 的 JSON，頂層有 `fds`，每個 FV 有 `name`、`parent`、`fileList`），index 會自動依內容找到並使用，也可用 `--image-report <檔案>` 指定：沒進映像的模組（例如被 FDF 的 `!if` 排除）不列入索引，模組的 FV 與順序依映像。對到的模組少於三分之一時視為不是這個建置的報告，不套用並列在 warnings。

沒有 Build 輸出時，可用 `--inf-list <檔案>`：每行一個 INF（`Pkg/X/X.inf` 或 `Pkg/X/X.inf|X64`），或直接給 ai-index 的 `modules.md`（取 `Y`／`Y*` 的模組）。

有 DEBUG build 的序列埠 log 時，可匯入實際的 dispatch 順序：

```bat
Run-CLI.bat import-bootlog --platform PlatformA C:\logs\boot.log
```

查 log 每一行是哪個函式印的（網頁的 Log 面板用同一套比對）：

```bat
Run-CLI.bat map-log --platform PlatformA C:\logs\boot.log
```

想知道一份 log 有沒有問題、停在哪裡（給人看或給 agent 用），用摘要：

```bat
Run-CLI.bat analyze-log --platform PlatformA C:\logs\boot.log
Run-CLI.bat analyze-log --platform PlatformA --around 120345 C:\logs\boot.log
```

會列出：最後一行有對到的函式與當時的模組／階段、所有 ASSERT、疑似錯誤的行（ERROR、失敗、例外、EFI 錯誤碼等）、最後載入的幾個模組，以及結尾幾十行各自對到的函式；`--around N` 另外列出第 N 行前後。

一份擷取裡有好幾次開機時，`boots` 會分開統計：DXE driver 載入之後又出現 `Loading PEIM at` 就是新的一次開機（EDK2 core 固定字串，不靠機種 banner 或行距）。每次開機列出行範圍、冷／暖開機（有一行剛好是 `Cold boot`＝做了記憶體訓練）、PEIM 與 DXE driver 數、最先與最後載入的 driver、跟載入最多的那次比少了哪些 driver；`recurringAsserts` 說明同一個 ASSERT 出現在幾次開機裡（例如 3/5）；每一筆 ASSERT／問題行都標了 `boot`。`--boot N` 會列出第 N 次開機完整的 driver 載入順序；`--marker "BIOS version \["` 會統計每次開機有幾行符合（banner 應該剛好一行）；`--ignore "^Press \w to"` 讓終端機選單之類的行不算問題行。終端機重新連線的標頭（`=~=~=~=`）算擷取 session，不算開機，也不算問題行。

log 的行號跟編輯器一致：CRLF、LF、單獨的 CR 都算換行（form feed 等控制字元不算）。

網頁的 log 面板最大 256 MB，會分段比對並顯示進度（每段 30 萬行），一百萬行左右約半分鐘。`map-log` 會把**每一行**的結果都印出來，只適合幾萬行以內；大份 log 請用 `analyze-log`（或 MCP 的 `analyze_log`），它讀完整份但只回傳摘要。比對時間大致跟「有對到的行數」成正比。比對方式：索引裡的 debug 字串轉成比對規則（`%a %r %x %d` 等換成萬用字元），同一段文字出現在好幾處時，依當時正在載入的模組（`Loading driver X.efi`）、行裡的函式名稱來判斷，其他可能列為候選。需要 DEBUG build 的 log；沒有印字的位置（例如當機前最後一段）只能停在最後一行有對到的地方。

## 接到 OpenCode（MCP）

```bat
opencode mcp add --global
```

依提示選 local（stdio），指令填：

```text
<Dev-Toolbox>\tools\Code-Flow\Run-MCP.bat --platform PlatformA
```

或手動寫進設定（以下只是示意，欄位以 `opencode mcp add` 實際寫入的格式為準）：

```json
{
  "mcp": {
    "servers": {
      "code-flow": {
        "type": "local",
        "command": ["<Dev-Toolbox>\\tools\\Code-Flow\\Run-MCP.bat", "--platform", "PlatformA"],
        "enabled": true
      }
    }
  }
}
```

搭配一份 code-flow skill（放到 `.opencode/skills/code-flow/`），讓 agent 依問題單照固定順序查：`find_entry` → `callers`／`callees`／`protocol_flow` → `read_code`。

要 agent 自己看 log：給它 log 的完整路徑，請它先呼叫 `analyze_log`（例如「用 code-flow 的 analyze_log 看 C:\logs\fail.log，說明停在哪、可能原因，並用 read_code／callers 確認相關程式」）。它會拿到摘要，再用 `read_code`、`callers`、`trace` 追程式碼；需要某一段細節時用 `around` 指定行號。

### MCP 工具

| tool | 作用 |
| --- | --- |
| `find_entry` | 依問題單關鍵字（log 字串、錯誤訊息、裝置名稱、屬性 ID…）在建置集內找進入點，附開機流程位置；也搜全域資料（有初始值的陣列／結構）的列與數值 `#define` |
| `resolve_module` | 模組名稱／INF／FILE_GUID → 這個平台實際建置的那一份，及其他副本數量 |
| `get_node` | 節點詳細資料與進出連線（附 `檔案:行號` 與程式片段） |
| `callers` / `callees` | 往上／往下追，包含 Protocol 成員呼叫、函式指標、notify callback、SMI handler |
| `protocol_flow` | Protocol／PPI／GUID：誰 install、誰 locate、誰實作、通知誰、哪些模組 DEPEX 依賴 |
| `trace` | 兩個函式之間的路徑 |
| `boot_position` | 模組在 dispatch 順序的位置 |
| `read_code` | 讀建置集內的原始碼（一次最多 200 行） |
| `analyze_log` | 給 log 檔路徑（或貼一段），回傳摘要：停在哪個函式／模組／階段、ASSERT、疑似錯誤的行、最後載入的模組、結尾幾行各自對到的函式；`around` 可看指定行前後。看 log 先用這個 |
| `map_log` | 貼一段 DEBUG log，回傳每一行是哪個函式、哪一行印的（含候選與是否確定）；只適合短的片段 |
| `boot_paths` | 開機怎麼走到這個節點：每個階段（SEC／PEI／DXE／SMM／BDS）一條最短路徑；追不到時 `partial` 列出斷在哪、為什麼（`no_caller`／`guess_only`／`no_flow_caller`／`cycle`／`search_limit`）；`via=locates` 表示經它取得的 Protocol 是誰安裝的推定 |
| `search_files` | 依檔名（含 `/` 時比對路徑）找建置集內的原始檔與檔內函式；找不到時 `note` 說明原因 |
| `index_stats` | 索引統計、無法解析項目、警告（`scan.file_types.*` 是各副檔名掃過／跳過的數量） |

## 連線的信心等級

| 等級 | 意思 |
| --- | --- |
| `exact` | 直接呼叫，名稱只對到一個函式 |
| `rule` | 由 EDK2 規則推得（Protocol 實作、callback 註冊、函式指標表…） |
| `guess` | 名稱比對，有多個候選或只靠成員名稱，或呼叫位在判斷不了的 `#if` 分支裡；**要再看原始碼確認** |

## 規則與限制

- EDK2 標準規則在 `rules/edk2.json`。公司或專案自己的註冊 API 放本機規則檔，不要改 repo：`%LOCALAPPDATA%\DevToolbox\code-flow\rules\*.json`（所有平台）或 `platforms\<名稱>\rules.json`（單一平台），格式同 `edk2.json` 的 `calls`。同名規則以本機的為準，`stats` 的 `rules` 會列出用到哪些檔案。
- C 掃描器不是編譯器：`#if 0`、`MDE_CPU_*`（依模組 arch）、`FixedPcdGet*`（依 AutoGen.h）和專案巨集（依每個 .c 實際 include 到的標頭，含覆寫標頭的搜尋順序；只有 `//#define` 或整個專案都沒定義的視為未定義；標頭用 include guard 去重、`#include MACRO` 會展開；有 build Makefile 時依它的 `INC` 順序找標頭（`$(WORKSPACE)` 用 repo 根目錄，找不到的再試 PACKAGES_PATH）；`#define A B` 會代入 B 的值；`.h` 本身當來源時不當成封閉世界，判斷不了的兩邊都收）。`#if` 裡的 `#include` 會先依已看到的定義判斷要不要收；主機 OS 巨集（`__unix__` 等）視為未定義。函式最外層必定成立的 `if (...) return;`（依 FixedAtBuild PCD 與巨集算得出來，條件也可以是「只 `return FixedPcdGet*(...)` 的小函式」）之後的程式當成死碼；`DEBUG_CODE (...)`／`DEBUG_CODE_BEGIN ()…END ()` 在模組定義 `MDEPKG_NDEBUG` 或 `PcdDebugPropertyMask` 沒有 `0x04`（DEBUG_CODE_ENABLED）時不收。判斷得出來的分支只收會編譯的那邊，其他條件編譯兩邊都收；被剪分支裡落單的括號會補回去，避免檔案失去平衡。巨集展開出來的呼叫看不到。
- INF `[Sources]` 的 `| MSFT`／`| GCC` 依平台 toolchain 只收會編譯的那份（`RELEASE_CLANGPDB` 屬 GCC；可在 platform.json 設 `toolchainFamily` 覆寫）。
- 組合語言（`.nasm`／`.asm`／`.S`）只收匯出的標籤（`global ASM_PFX(...)`、`PROC`）和裡面的 `call`／`jmp`，當成函式節點。
- C++：`Class::Method` 保留類別名稱（`extern "C" {`、`namespace`、`class` 內的定義都會掃到）；`obj->Method()` 和類別方法內的非限定呼叫只在該類別的繼承鏈上找，不會連到無關類別或同名自由函式。
- Protocol 實作表依 `.Member = Fn` 的名稱對應；照順序寫的初始化列表只有欄位數完全相符才用。巢狀成員 `X->A.B` 依完整路徑解析。綁定到 Protocol 的呼叫只找 install 該 GUID 的模組；萬用 stub、掛勾、只填少數成員的物件不當成實作；私有結構借用 Protocol 的成員型別、或整個嵌了一份 Protocol 時，只有該結構的物件真的交出去（install／PPI 描述符／回傳／`*Out = &Dev->PciIo`）才當成實作；呼叫端自己連結的實作優先。
- 成員呼叫 `X->Member(...)` 找不到綁定的 Protocol 時，才用「哪裡把函式指派給 `.Member`」來猜；`X` 的宣告型別看得出來時，只接受同型別的指派（避免 Allocate、Free 這類同名成員亂連），否則記成 `member_type_mismatch`。
- `gST->ConOut／ConIn／StdErr` 和 `gST->Console*Handle` 上的 console 介面（SimpleTextIn／InEx／Out、SimplePointer、AbsolutePointer）只連 console splitter 的實作（猜測沒猜到時直接用 splitter 自己的那個成員）；存進結構欄位或經 `OUT` 參數轉手也追得到，但同一個欄位也從別處取得時不算；`mDevs[常數].Ptr->X ()` 只連寫進那個索引的物件。
- PEI／SEC 與 DXE／SMM／BDS 之間不互連成員實作；註冊宿主要從模組進入點、函式庫建構子或 protocol／表格等來源出發，沿已編譯程式碼提到的名稱可達，否則它的註冊（連結時會被丟掉）移除；藏在「沒人 install 的 protocol」判斷式裡的註冊，都會移除；從未被設定的檔案層級指標（`STATIC`，或只有這個檔案用到的）不產生呼叫；跨行的 `#if … \` 條件會接起來求值，只在條件下定義的衍生巨集會依它的條件判斷。
- `STATIC` 函式只連同一個 .c 的呼叫者；呼叫名稱是參數或區域變數（函式指標）時不連同名函式。
- 全域資料（`table` 節點：.c／.h 裡有初始值的全域陣列／結構，不是 ACPI／SMBIOS 表）會連 `uses_table`（哪些函式用到它）和 `table_fn`（表裡列了哪些函式）。
- INF `[Sources]` 在 INF 旁邊找不到時，會依 PACKAGES_PATH 每個根目錄找同一個相對路徑；還是找不到會列在 warnings。
- 預編譯的 `.lib`（INF 只有 `[Binaries] LIB|...`，或 `STATIC_LIBRARY_FILES` 裡沒有模組產出的 `.lib`）沒有原始碼，不在索引裡；`index` 的 warnings 會列出有哪些。
- 不在索引範圍：DSC／FDF 本身（PCD 值只取自各模組的 AutoGen.h，`_PCD_VALUE_*` 也收在 `defines` 表）、ACPI、VFR／HFR、UNI、只有二進位的模組、函式型巨集展開出來的呼叫，以及執行時才決定的索引、handle 和欄位值。`calls` 邊代表程式碼裡的呼叫，不代表執行時一定會跑到。
- 映像內容報告：判斷的是「這段程式在這個平台會不會執行」，不是「檔案實體在不在 ROM 裡」。FD 範圍外的 FV（`fvsOutside`）不會被派發，裡面的模組不列入索引，記在 `image.outside_skipped`，warnings 另列名單。模組的 GUID 在映像裡找不到（建置時改過 GUID）時，用檔名對回映像裡的檔案，前提是那個檔案沒有被其他模組的 GUID 認走（`image.guid_mismatch_name_matched`）。
- `#define A_c B` 這種把函式改名的巨集：節點用實際編譯出來的名稱 B，原本寫的名稱存在 `writtenAs`；只有在目前條件下唯一成立的那個定義才算。條件判斷不出來時，改看建置輸出裡的連結 map（`*.map`，含 FV 的 map）：map 裡只有 B、沒有 A_c 就用 B（`functions.macro_renamed_by_map`）；反過來 map 證明仍是 A_c 時不改名。沒有 map 又判斷不出的會列在 warnings。
- 函式庫有多個實作（例如 SMM 版與 DXE 版）時，目前依 DSC 解出來的那一份連結，還沒有依宿主模組型別分別選。
- 開檔按鈕：「以 Code 開啟」用環境變數 `CODE_FLOW_EDITOR` 指定的編輯器，沒有就找 PATH 裡的 `code`（VS Code），以 `-g 檔案:行號` 開啟；都沒有時會提示。只能開建置集內、repo 底下的檔案。
- 同名函式候選超過 `max_edges_per_name`（預設 5）時不連線，記到「無法解析」。
- 每次 index 會寫一個新的 `flow-<時間>.db`，再把 `current.txt` 指過去，不會覆蓋正在被讀的檔案，所以重建時不用關掉網頁或 OpenCode。預設保留最新的 2 份（新的一份加上前一份，方便前後版本比對），更舊的沒人用時刪掉，還被開著的會先留著；份數用 `index --keep N` 或 platform.json `limits.keep_dbs` 調整。網頁和 MCP 每次查詢才開資料庫，查完就關。`index --finish` 只在最後一步（寫 `current.txt`）失敗、留下 `flow.db.tmp` 時才需要。
- 資料庫超過 `max_db_mb`（預設 2048 MB）時停止並回報是哪個階段。兩個上限在 `%LOCALAPPDATA%\DevToolbox\code-flow\platforms\<名稱>\platform.json` 的 `limits`。

## 測試

```bat
python -m unittest discover -s tests -v
```

`tests/sample/` 是假的 EDK2 結構（build Makefile 存成 `Makefile.txt`，測試時複製到暫存資料夾再改名）（含一個未建置的副本），用來確認不會連到副本、能透過 Protocol 找到 `InitializeCpu` 這類的間接呼叫。

## 資料位置

`%LOCALAPPDATA%\DevToolbox\code-flow\platforms\<名稱>\`：`platform.json`、`flow.db`、`bootlog.json`。repo 內不放任何公司內容。
