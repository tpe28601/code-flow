# Code Flow

Code Flow 把 EDK II 韌體平台實際建置的模組與原始碼整理成 SQLite 索引。你可以在網頁上瀏覽開機流程、把 DEBUG 序列埠 log 對回原始碼，也可以透過 CLI 或 MCP 查詢同一份索引。建索引和查詢都能離線執行。

[安裝](#安裝與更新) · [快速開始](#快速開始) · [開機 log](#對照開機-log) · [MCP](#透過-mcp-接到-opencode) · [索引指南](docs/indexing.md)

## 安裝與更新

| 安裝方式 | 操作 |
| --- | --- |
| Dev-Toolbox Hub 0.5.6 以上 | 在 **管理工具** 安裝並啟動 Code Flow，更新也由 Hub 管理。 |
| 獨立版 | 從 GitHub 下載 Windows ZIP，解壓到可寫入的資料夾後執行 `Run-Web.bat`。完整版內附 Windows x64 Python，精簡版（`-lite.zip`）使用已安裝的 Python 3.10 以上版本，需支援 SQLite 與 SSL。 |

獨立版可在 Web 介面檢查與安裝更新。更新後關閉工具，再用原本的 Web、CLI 或 MCP 啟動檔重新開啟。下載與更新需要網路連線。[GitHub Releases](https://github.com/tpe28601/code-flow/releases)

## 快速開始

1. 開啟 Code Flow，按 **新增平台**。
2. 填入平台名稱、EDK II 工作區根目錄和 **Build 輸出資料夾**。可加上 FDF 協助判定韌體磁碟區與派送順序。手邊只有模組清單時，可改填 INF 清單。
3. 按 **新增並建立索引**。完成後選擇階段，或搜尋模組、函式與原始檔名。

### 用 CLI 建立相同的索引

以下指令從 Code Flow 資料夾執行。將 `..\Firmware` 換成你的 EDK II 工作區，並依實際建置調整 Build 輸出與 FDF 路徑。

```bat
Run-CLI.bat platform-add --name PlatformA --repo ..\Firmware --build-dir Build\PlatformA\DEBUG_TOOLCHAIN --fdf PlatformA\PlatformA.fdf
Run-CLI.bat index --platform PlatformA
Run-CLI.bat stats --platform PlatformA
Run-CLI.bat query --platform PlatformA find_entry "keywords=memory training fail"
Run-CLI.bat query --platform PlatformA callers node=SomeFunction depth=2
```

多份 EDK II 套件、DSC 巨集、映像內容報告或自訂規則的設定方式，見 [索引指南](docs/indexing.md)。

## 瀏覽開機流程

- **選階段或搜尋。** 從 SEC、PEI、DXE、BDS 開始，或切到 **SMM 模式** 看 SMI handler。搜尋支援 `.c` 檔名，輸入含 `/` 的字串可比對路徑。展開檔案結果可預覽或加入其中的函式和資料表。已在畫布上的結果可直接定位。
- **展開關係或開啟原始碼。** 雙擊節點或按 `Enter` 展開下游。按空白鍵開啟細節，可展開上游、查看未解析的呼叫，或用 **以 Code 開啟** 跳到檔案行號。
- **追到開機階段。** 開啟 **一鍵追到開機**，選取節點時會畫出可用的開機路徑，未指定階段時會一併搜尋 SMM。透過 Protocol 或 PPI 安裝關係找到的路徑會標為推定，找不到完整路徑時會顯示中斷位置和原因。
- **整理畫布。** 按 `C` 以選取節點為中心重排，`M` 切換全視窗，`Shift+F` 切換瀏覽器全螢幕。畫布支援復原和重做，清空前會顯示受影響的節點數。網址會保留目前的檢視，可用於分享。

流程圖的線表示程式碼中的關係。要確認開機時實際走到哪裡，可用 DEBUG log 對照，也可以回到原始碼驗證推定的連線。[連線信心等級與解析限制](docs/indexing.md#連線信心等級)

## 對照開機 log

在 Web 介面按 **開機 log**，貼上或開啟對應建置的 DEBUG 序列埠 log。選取一行後，畫布會標出對應的函式和檔案行號。可用 `↑`／`↓` 逐行查看、搜尋文字或函式名稱，也可以自動播放。播放遇到 ASSERT 會暫停。同一份 log 有多次開機時，可用開機選單跳到指定段落。

| 要做的事 | CLI |
| --- | --- |
| 匯入實際模組派送順序 | `import-bootlog --platform PlatformA boot.log` |
| 看短篇 log 的逐行對照 | `map-log --platform PlatformA boot.log` |
| 摘要大份 log 的最後命中、ASSERT 和錯誤 | `analyze-log --platform PlatformA boot.log` |

表內指令接在 `Run-CLI.bat` 後。`analyze-log` 可加 `--around N` 查看指定行前後，`--boot N` 列出指定開機段落的驅動程式載入順序。完整選項見 [開機 log 進階用法](docs/indexing.md#開機-log-進階用法)。

## 透過 MCP 接到 OpenCode

先建立平台索引。以下是 OpenCode v2 的本機 stdio 設定範例，假設專案根目錄就是 Dev-Toolbox。獨立安裝時，將批次檔路徑改成實際安裝位置。`--platform` 用來指定預設查詢的平台。

```json
{
  "mcp": {
    "servers": {
      "code-flow": {
        "type": "local",
        "command": ["cmd.exe", "/d", "/c", "tools\\Code-Flow\\Run-MCP.bat", "--platform", "PlatformA"]
      }
    }
  }
}
```

存進專案的 `opencode.json` 後，可用 `opencode mcp list` 檢查連線。[OpenCode MCP 設定](https://opencode.ai/docs/mcp-servers/)

| 任務 | MCP 工具 |
| --- | --- |
| 從問題描述找程式進入點 | `find_entry`，再用 `callers`、`callees` 或 `protocol_flow` 追關係，最後用 `read_code` 核對。 |
| 看一份開機 log 停在哪 | `analyze_log` 取得整份摘要，或用 `map_log` 逐行對照短片段。 |
| 查模組、節點與派送位置 | `resolve_module`、`get_node`、`boot_position`。 |
| 查兩個節點間的路徑或檢查索引 | `trace`、`index_stats`。 |

## 資料與測試

平台設定、索引和匯入的開機順序放在使用者資料目錄，預設為 `%LOCALAPPDATA%\DevToolbox\code-flow\`。自訂規則可放在資料目錄的 `rules/`，或放到單一平台的 `platforms/<名稱>/rules.json`。[資料位置與索引維護](docs/indexing.md#資料位置與索引維護)

從原始碼執行測試時，使用 Python 3.10 以上版本。測試使用 `tests/sample/` 的模擬 EDK II 建置。

```bat
python -m unittest discover -s tests -v
```

網頁圖形使用隨附的 Cytoscape.js 與 dagre，檔案在 `ui/vendor/`。[版本變更](CHANGELOG.md) · [MIT 授權](LICENSE)
