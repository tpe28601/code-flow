# Changelog

## [0.5.1] - 2026-12-03

- 搜尋也比對原始檔名：符合的 .c 檔列成一組（檔名、所屬模組、函式數），點開列出檔案裡的函式和資料表，可直接加入畫布或預覽。字串含 `/` 時比對完整路徑。不在這個平台建置集裡的檔案不會出現。
- 「以此為中心重排」：細節面板按鈕或 C 鍵。樹狀時呼叫、使用它的節點往上排，它呼叫的往下排，一層一列；散開時排成同心圓。沒有接到它的節點放在右邊。可以復原。
- 「清空」移到「復原／重做」旁邊，按了會先確認並寫出會清掉幾個節點；全視窗、全螢幕改成畫布左下角工具列的圖示按鈕（M、Shift+F），不用再進「更多」選單。
- 追到開機階段：
  - 不指定階段時也搜尋 SMM（以前預設只找 SEC／PEI／DXE／BDS，SMM 驅動裡的函式都追不到）。
  - 找不到完整路徑時，列出往上最遠追到哪裡、在哪個節點斷掉和原因（沒有呼叫者、只有推測的呼叫者、只有不算流程的關係、模組沒有派送紀錄），可「畫到斷點」或「展開它的上游」繼續追。
  - 沒有人呼叫的函式（例如經變數註冊的 callback）改從它取得（LocateProtocol／LocatePpi）的 Protocol／PPI 是誰安裝的往上追，標成「推定的開機路徑」。抽樣 1000 個函式，追得到的從 53% 提高到 65%（含上面的 SMM）。
  - 新增「一鍵追到開機」勾選（工具列）：勾了之後點節點（或從搜尋加入）就直接畫出最短的開機路徑；沒有確定路徑時改用推測的連線，再不行就畫到斷點並說明。
- 測試：檔名搜尋、斷點說明、經取得的 Protocol 推定路徑（範例 Timer.c 加了一個沒人呼叫的 callback）；SMM 預設納入搜尋的測試更新。

## [0.5.0] - 2026-12-02

- Code Flow 加入 Dev-Toolbox 官方工具清單，可由 Hub 安裝、啟動及更新，也可在獨立 Web 版檢查並安裝更新。
- Windows 提供內附 Python 的完整 ZIP 與使用既有 Python 的輕量 ZIP。更新後，Web、CLI 和 MCP 可沿用原啟動檔。
- 修正 Hub 光暈主題中流程圖的節點、文字和連線顏色，以及液態玻璃主題下工具列按鈕的選取狀態。

## [0.4.14] - 2026-12-02

- 收到畫面邊緣的面板改由視窗四邊的感應帶展開：下方 log 面板收起時滑鼠移到最底下就會展開，不會再因為頁面捲動或被其他層蓋住而觸發不到。全視窗／全螢幕時頁面本身不再捲動。
- 「固定」按鈕改成圖釘圖示：沒固定是斜放的空心圖釘，固定後是直立的實心圖釘（顏色跟主題強調色）。
- 平台還沒準備好時：平台清單載入中或失敗時，需要索引的按鈕先停用並說明原因；載入失敗可按「重試」。還沒索引的平台，按鈕顯示「建立索引」並直接開始；空白畫布會說明下一步並給對應按鈕。
- 關掉「保留走過的路徑」時，換到下一行會把上一行 log 帶進來的節點拿掉，畫布不會越走越多。
- 開機路徑查詢結果會快取；結果超過搜尋上限時狀態列註明「（已達搜尋上限）」。▶ 自動播放會等路徑查完再走下一行，查詢失敗就停下並提供「重試」。
- 螢幕閱讀器：log 列表用 aria-activedescendant 標出目前行，目前行在畫面外也讀得到；跳行、搜尋結果、播放開始／停止都會朗讀。播放時焦點移到「停止」鈕，按空白鍵就能停，方向鍵照樣會停下並移動一行。
- 從「不只一處會印」改選候選後，log 搜尋結果會依新的對照重新計算。
- ASSERT 跳轉按鈕改成「◀ 上一個 ASSERT」「▶ 下一個 ASSERT」並顯示第幾個／共幾個；只有一個 ASSERT 且已在上面時按鈕停用。「只看對到的行」改名為「只顯示已對照行與 ASSERT」。
- 測試：`test_open_source_in_editor_or_file_manager` 在 Windows 上改用 `code.cmd`，配合 0.4.12 的 Windows 編輯器規則。

## [0.4.13] - 2026-12-02

- 全視窗與全螢幕重做：全視窗把頁首收掉、畫布佔滿視窗；全螢幕用瀏覽器的全螢幕。兩種模式下，上（工具列）、左（搜尋）、右（細節）、下（開機 log）四邊面板都有「固定」按鈕：沒固定時收到畫面邊緣只露出一條邊，滑鼠移過去（或用 / 搜尋、開細節、開 log）就展開，離開後自動收起。全螢幕預設收起，全視窗預設固定，各自記住設定。
- 細節面板可以拖拉左邊調整寬度，開機 log 面板可以拖拉上緣調整高度（也可以用方向鍵），大小會記住。
- 嵌在不允許全螢幕的頁面（例如 Hub 的 iframe 沒開放）時，「全螢幕」按鈕停用並說明原因，不再按了沒反應。
- 「不只一處會印」候選列改成一行標籤：預設只列 3 個、其餘收在「＋N」，點開才換行顯示全部，不再把 log 列表擠下去。
- Hub 玻璃主題（尤其深色）下節點、文字看不清楚：畫布顏色先疊在實色背景上再交給 Cytoscape，浮在畫布上的面板與選單也墊實色底。

## [0.4.12] - 2026-12-02

- 「以 Code 開啟」在 Windows 沒反應：VS Code 的 bin 資料夾同時有給 Git Bash 用的 `code`（無副檔名的 shell 腳本）和 `code.cmd`，部分 Python 版本的 `shutil.which("code")` 會回傳前者，Windows 無法執行。現在 Windows 先找 `code.cmd`／`code.exe`；啟動失敗時顯示原因（EDITOR_FAILED），不再是沒有說明的伺服器錯誤。

## [0.4.11] - 2026-12-02

依第二輪 UI 審查修正：
- 背景索引完成時不再清掉正在看的畫布與復原紀錄：別的平台只更新平台清單；正在看的平台顯示「套用新索引」，按了才重新載入；還沒索引過的平台照舊直接載入。
- 索引進度輪詢失敗一次不會再永遠停在「索引中」：顯示「暫時取不到進度」並每 5 秒重試。
- 目前行被藏起來時（篩選、空的開機段），上一行／下一行按鈕、↑ ↓ 與 ▶ 自動都從同一個位置往前或往後走（▶ 從下一個看得到的行開始，不再跳回最上面）。
- 清空畫布或復原之後才回來的路徑查詢不會再把舊路徑畫回去。
- 載入新 log（包含一行都沒對到的）會清掉上一份 log 選取的函式、細節與路徑列。
- 比對中按「取消」會真的取消，比對結果不會再換掉畫面上的 log。
- 比對請求同時依行數與大小切段（每段約 4 MB，單行最多送 8000 字），含很長行的 log 不會再超過伺服器 24 MB 上限而中途失敗。

## [0.4.10] - 2026-12-02

- 搜尋結果的「加入／定位」將焦點移到畫布，「預覽」移到細節標題。畫布提供目前節點名稱、類型、展開狀態與快捷鍵說明。
- 700px 以下的階段列可換行，「開機 log」按鈕獨立於階段群組。窄螢幕可捲動頁面，在畫布與 log 列表各自保有操作空間。
- 樹狀節點以虛線外框標示已走過的路徑節點，保留原本的文字與底色。目前節點以粗實線標示。
- log 面板顯示目前行可換行、可複製的全文，以及對應節點與來源檔案位置。
- 篩選隱藏目前行時，移至最近的可見行並提示行號。上一行、下一行及自動播放接續該處，到最後一行即停止。
- 目前行全文預設收合成一行（點開才顯示全文），路徑查詢狀態移到搜尋列右側，log 面板至少 300px 高，768px 高的螢幕也看得到約 7 行 log。播到最後一行再按 ▶ 會從頭播。

## [0.4.9] - 2026-12-02

- 依 log 原文統計與標記 ASSERT，可跳到上一個或下一個 ASSERT。開啟篩選仍會顯示這些行，各播放速度遇到 ASSERT 都會暫停。
- 開機選單只跳到所選段落內的可見行。整段沒有對到時保留段落，並提供查看本段原始 log 的按鈕。
- 播放器依來源、目的與關係種類標亮實際路徑。面板顯示路徑查詢結果，查詢失敗時可重試。
- 選檔後立即顯示檔名，僅接受目前平台最新一次載入的結果。平台選單與新增平台共用切換流程，切換時停止播放並清除舊 log。

## [0.4.8] - 2026-12-02

log 面板加搜尋，並依第 12 輪續驗修正：CRLF 檔的改名巨集、console 欄位回歸、builder 經欄位轉手。

### Added
- log 面板搜尋列：比對 log 文字與對到的函式名稱（不分大小寫），顯示「第幾筆／共幾筆」，Enter 下一筆、Shift+Enter 上一筆、Esc 清除；在 log 面板按 Ctrl+F 跳到搜尋框。符合的字會標亮；「只看對到的行」藏住的那一筆會自動改成顯示全部。
- 自動播放加「超快」（一次走 10 行，每秒約 300 行）與「飛快」（一次走 100 行，每秒約 3000 行），只有最後一行更新畫布；不會跳過 ASSERT，遇到就停。

### Changed
- log 載入後停在最上面（第一行對到程式碼的地方）；有 ASSERT 時跳出提示（第幾行、可搜尋 ASSERT 或按 End 到結尾）。

### Fixed
- Log 自動播放時滑鼠滾輪縮放沒反應（Cytoscape 在頁面捲動後 250 ms 內會忽略滾輪，而播放每一步都會捲動 log 清單）；播放中改由本工具處理滾輪，且跟隨畫面只平移、不再改縮放。
- CRLF 換行的原始碼（Windows checkout 幾乎都是）裡的 `#define A_c B` 改名之前完全認不到：MULTILINE 正則的 `$` 不會在 `\r` 前成立。掃描前先把 CRLF 換成 LF（行號不變），改名與 linker map 判斷才真的會跑（#79，Round-12 A1）。其他以 `$` 結尾的正則都用 `\s*$`，不受影響。
- console 欄位判斷造成的回歸：在 `gST->ConsoleInHandle` 上開啟的介面，只有 console splitter 會發布的那幾種（SimpleTextIn／InEx／Out、SimplePointer、AbsolutePointer）才算 console；同一個欄位若也經 `LocateProtocol`／其他 handle 的 `HandleProtocol`／`OpenProtocol` 取得，就不算「只被 console 設定過」，成員呼叫照原本的方式解析（Round-12 A3 回歸）。
- console 接收者找 splitter 實作時，splitter 的私有資料是照順序初始化、讀不到成員名稱的情況，改用「splitter 模組裡以成員名稱結尾的函式」（`…ReadKeyStrokeEx`）（#65）。
- builder 判斷多追一層結構欄位：呼叫端傳的是 `Handle->Acc`，而某個函式 `BuildX (…, Acc); Handle->Acc = (T *) Acc;` 把 builder 建好的物件存進這個欄位時，用 builder 指派的函式（Round-12 A4）。
- `analyze-log` 的 `--ignore` 也讓符合的行不會被當成「最後對到的行」（終端機選單之類）。

## [0.4.7] - 2026-12-02

log 開機次數與順序統計，並依第 12 輪實機驗證修正。

### Added
- `analyze-log`／MCP `analyze_log` 依開機分段（`boots`）：DXE driver 載入之後又出現 `Loading PEIM at` 就是新的一次開機。每次開機列出行範圍、冷／暖開機、PEIM 與 DXE driver 數、最先與最後載入的 driver、跟載入最多的那次比少了哪些 driver；`recurringAsserts` 說明同一個 ASSERT 出現在幾次開機裡；每筆 ASSERT／問題行標上 `boot`。`--boot N` 列出那次開機完整的 driver 載入順序，`--marker` 統計每次開機符合的行數（例如 banner），`--ignore` 排除不算問題的行。超過 60 次開機時只列前後各 30 次。
- 網頁 log 面板的「開機 N 次」選單：每次開機的冷／暖、行範圍、PEIM／DXE 數、ASSERT 數，選了就跳過去；逐行看時選單跟著顯示目前在第幾次開機。
- 自動播放加「極快」（約每秒 30 行，同按住方向鍵），預設改為每秒 10 行。
- `index --keep N`／`limits.keep_dbs`：重建時保留幾份資料庫，預設 2 份（含前一份），方便前後版本比對（Round-12 B）。
- 計數器 `functions.macro_renamed_by_map`、`functions.macro_rename_rejected_by_map`、`maps.files`、`maps.symbols`、`members.console_field`。

### Fixed
- `#define A_c B` 改名在條件判斷不出來時，用建置輸出的連結 map 決定函式名稱；判斷不出又沒有 map 的會列在 warnings（#79，Round-12 A1）。
- GUID 欄位守衛找「最內層、有比對這個物件 GUID 的 `if`」：`else if (CompareGuid (SdMmc))` 裡面再包一層 `if (SubType == SD)` 時，不再退回看整個函式的所有 GUID（#75，Round-12 A2）。
- console 介面經過結構欄位或 `OUT` 參數轉手（`HandleProtocol (gST->ConsoleInHandle, …, &Dev->TextInEx)`、`*Out = Dev->TextInEx;`、`Assign (Dev, &mKeyEx)`）也追得到；只被 console 介面設定過的欄位，經由它的成員呼叫也只連 console splitter（#65，Round-12 A3）。
- builder 建的物件是檔案層級變數（在初始化函式裡 `Build…(&mAccess)`，用的地方再 `Acc = (T *) &mAccess`）時，也用 builder 指派的函式，不再按成員名稱猜（Round-12 A4）。轉型後的 `varAssigns` 來源也會先拿掉轉型。
- log 行號與編輯器一致：單獨的 CR 也算換行（之前只認 LF，遇到 CR-only 換行的 log 行號會比編輯器少）（Round-12 D1）。
- 沒對到原始檔的 ASSERT 行也列在 `asserts`；ASSERT 不再重複列在 `problems`。終端機重新連線的標頭不算問題行（Round-12 D2）。
- 自動播放與方向鍵在大 log 上不再每一步都從頭找目前位置。

## [0.4.6] - 2026-12-02

大份 log 整份都能比對、log 播放器自動模式與開檔按鈕、給 agent 的 log 摘要，並依第 11 輪實機驗證修正連線。

### Added
- `analyze_log`（MCP）／`analyze-log`（CLI）：給 log 檔路徑，讀完整份後只回傳摘要：最後一行有對到的函式與當時的模組／階段、ASSERT、疑似錯誤的行、最後載入的模組、結尾幾十行各自對到的函式；`around` 可看指定行前後。約一百萬行、50 MB 的 log 約 25 秒，回傳約 26 KB。
- Log 面板「▶ 自動」：一行行自己往下跑（0.3／1／2.5 秒一行），遇到 ASSERT 停下，空白鍵切換。
- 函式細節面板「以 Code 開啟」（跳到該行）與「在檔案總管顯示」。編輯器用環境變數 `CODE_FLOW_EDITOR`，沒有就找 PATH 裡的 `code`；只開建置集內、repo 底下的檔案。
- 計數器 `image.guid_mismatch_name_matched`、`image.outside_skipped`、`members.builder_assigned`、`members.private_lib_instance_dropped`、`members.console_splitter_direct`、`functions.macro_renamed`、`calls.const_guard_pruned`、`scan.debug_code_dropped`。

### Changed
- 網頁 log 不再只比對前 30 萬行：分段送出整份比對，上限改為 256 MB。
- 載入 log 後焦點停在最後一個 ASSERT，沒有就停在最後一行有對到的地方（原本停在開頭）。
- 映像內容報告的 `fvsOutside`（FD 範圍外的 FV）維持不算進映像：裡面的模組不會派發，不列入索引，warnings 另列名單（F8）。

### Fixed
- 建置時改寫了 FILE_GUID 的模組，不再被映像過濾誤刪：GUID 對不到時用檔名對回映像裡的檔案（該檔案沒被其他模組的 GUID 認走時）（#78）。
- 成員呼叫的接收者是參數時，看呼叫端傳進來的是什麼；是由某個建構函式填好的物件時（`Build…(&Obj)` 裡 `Obj->Op = Fn`），連到那個建構函式指派的函式（F2b）。別的函式庫私有、沒有交出去的 shim 不再當成這個呼叫的實作（F2a）。
- `#define A_c B` 把函式改名時，節點用實際編譯出來的名稱 B（原名存在 `writtenAs`），只在目前條件下唯一成立的定義才算，不把其他架構的死定義當成函式（#79）。
- GUID 欄位守衛只看呼叫所在那一層 `if` 的條件，`else if` 不再被前面分支的條件放寬（F4，#75 殘留）。
- 函式最外層 `if (IsX ()) return …;`，IsX() 只回傳一個建置時就固定的 PCD 且算出來為真時，後面的程式當成死碼（呼叫、表格使用、debug 字串都不收）（F5）。
- `DEBUG_CODE`／`DEBUG_CODE_BEGIN…END` 在模組定義 `MDEPKG_NDEBUG` 或 `PcdDebugPropertyMask` 沒有 0x04（DEBUG_CODE_ENABLED）時不收。0x0f 含 0x04，所以這種設定下照樣收（0x20 是 ASSERT 後 deadloop，與 DEBUG_CODE 無關）。
- 接收者確定是 console（`gST->Con*`、或經 `Console*Handle` 開到的全域指標）但猜測沒猜到 splitter 時，直接用 splitter 自己的那個成員，不再變成零邊加 `member_call`（#65）。

## [0.4.5] - 2026-12-02

依第 10 輪實機驗證修正連線正確率，並修好大份 log 卡住。

### Added
- 映像內容報告（建置輸出資料夾裡列出每個 FV 收了哪些檔案的 JSON，依內容格式自動找，不看檔名；也可用 `platform-add --image-report <檔案>` 指定）：有建置但沒進映像的模組不列入索引，`index` 的 warnings 會列出名單；每個模組的 FV 與開機順序改依映像，不再依 FDF 猜（#76）。只連結到這些模組的函式庫也一併排除。
- 網頁新增平台時可填映像內容報告。

### Fixed
- 10 MB 等級的 log 不再卡住：網頁分段送出比對，顯示「比對中… N%」，回應改用精簡格式（約 19 萬行從卡住改為約 6 秒）。重複的行只比對一次，過長的行只看前 1000 字。log 行號只依換行切分，不會被 form feed 等控制字元錯開。
- 註冊宿主改依「從模組進入點、函式庫建構子、protocol／表格等來源出發，沿已編譯程式碼提到的名稱可達」判斷；沒人可達的宿主（呼叫端在死分支、函式庫雖有連結但沒人呼叫）其 notify／registers／smi_handler 邊移除，記為 `host_unreachable`。只用「有人提到」當成活著的證據；含組譯原始碼或找不到進入點的模組整個當成活的（#72）。
- `#undef` 不再無條件讓巨集變成未知：在不會編譯的分支裡的 `#undef`、或對本來就未定義的名稱 `#undef`，都不影響判斷（#73）。
- `&gPtr->Member` 是讀取 gPtr，不再當成「有人設定 gPtr」，從未設定的檔案層級指標照樣不產生呼叫（#74）。
- 物件初始值裡的全大寫常數（`FEATURE_IFACE_X_GUID` 這類巨集）會保留給 GUID 欄位守衛比對（#75）。
- 一起連結進同一個模組的程式自己建一份物件、並把成員指派成自己的函式（`Dev->Access.PciIo.GetLocation = LibGetLocation;`）時，經由該物件型別的成員呼叫連到這個函式，不再猜給通用驅動的實作（#77）。
- 在某個函式裡把 `gST->Console*Handle`（或複製到區域變數的值）上的介面開到全域指標、或經 `OUT VOID **` 參數交給呼叫端存進全域指標時，其他函式透過這個指標的呼叫也只連 console splitter（#65）。
- 參數 `VOID **Out`、`VOID *Buffer` 的名稱現在讀得到（之前會被當成沒有名稱）。

## [0.4.4] - 2026-12-02

依操作審查修正復原：按一次復原就回到上一個畫面。

### Fixed
- 已展開「上游」時改按「展開上下游一層」（或反過來），現在先取回新方向的關係，成功後一次換掉，只記一筆復原；按一次復原就回到原本的上游。查詢失敗時原本的展開保持不動。載入期間兩個按鈕都暫停，避免重複觸發。
- 從概覽點 DXE 後按復原，階段按鈕和「只看 DXE」會跟著畫布回到概覽；重做也一起回來。
- 取消「保留走過的路徑」後按復原，勾選狀態和播放器畫過的節點清單都一起還原；再取消一次會得到同樣的整理結果。

## [0.4.3] - 2026-12-02

依操作審查調整：讓人能預期下一個動作會怎麼改變畫布。

### Changed
- 節點細節固定三個按鈕：「展開下游」「展開上游」「展開上下游一層」。每個都在原位切換成「收合…」，不再藏在「更多」裡、打開後收合鈕跑到別的位置；拿掉容易被看成選單的 ▾ ▴。按另一個方向的按鈕會直接切換過去。
- 階段列加上「跳到階段」標示，「全部」改名「開機概覽」，左下「全圖」改名「縮放至全圖」。跳到某階段後，旁邊出現可見的「只看 DXE」（原本只能 Shift＋點，現在仍可用）。
- 取消「保留走過的路徑」時立刻整理畫布，只留目前這行的路徑（手動展開或固定的節點會保留，可復原），不用等下一行。
- 搜尋結果右側的 `↗` 改成文字「預覽」；每筆結果標出點下去會「加入」還是「定位」（已在畫布上）。

### Fixed
- Log 一行都沒對到又勾「只看對到的行」時，清單不再一片空白：會說明「這份 log 沒有對到目前平台的程式碼」，並提供「顯示全部 N 行」。

## [0.4.2] - 2026-12-02

依 0.4.1 的程式碼審查再修 Log 播放器。

### Fixed
- 一般點選節點時，底部路徑不再沿著 log 推測的連線（「輸出前最近載入」「log 中於此階段載入」）往回追，不會把它們顯示成已確認的程式路徑。播放器自己的路徑在那一段會標成「⋯ 最近載入 ⋯」，滑過去可看說明。
- 比對 log 時切換平台，舊平台的請求失敗不會再把錯誤和舊統計寫到新平台的 Log 面板。
- 連續載入兩份 log、較新的那份失敗時，不再卡在「比對中…」：保留上一份完成的結果，並標示「新的 log 比對失敗」；較舊的請求晚到也不會蓋掉。

## [0.4.1] - 2026-12-02

依 0.4.0 的程式碼審查修正 Log 播放器。

### Fixed
- 找不到呼叫路徑的函式，不再用「包含」連到當時正在載入的模組（函式可能來自共用函式庫或別的模組的 callback，會讓人誤讀程式結構）。改畫一條點狀虛線「輸出前最近載入」，點它會說明這條線只代表 log 的時間順序。dispatch 順序排不到的模組同理，改用「log 中於此階段載入」，不再冒充派送關係。
- 點了 log 某一行、畫布還沒定位就關掉 Log 面板時，回應到達後不會再選取節點、移動畫布或改寫底部路徑。
- 新 log 還在比對時操作舊 log，不會讓新結果被丟掉、卡在「比對中…」；比對失敗時恢復原本的統計文字。
- 手選其他候選後，該行的函式名稱與檔案行號、畫布、之後對不到的行都沿用你選的那一個，並標「（手選）」；原本的答案移到其他可能裡，可以再換回來。選完後 ↑／↓ 可繼續用。
- 候選的檔案行號改為印出那段文字的位置（之前是函式開頭）。

## [0.4.0] - 2026-12-02

Log 播放器：在網頁上一行行看開機 log，畫布同步標出目前跑到哪段程式碼。索引格式不變，不用重建。

### Added
- 工具列「Log」打開下方的 log 面板：貼上或開啟 log 檔（最大 24 MB），每一行標出對到的種類（▶ 模組載入、● 訊息、⚠ ASSERT）和函式（檔案:行號）。
- ↑／↓、PgUp／PgDn、Home／End 或「上一行／下一行」逐行切換；畫布加入從開機階段走到該函式的路徑，目前這行的節點加粗標示，走過的節點淡色保留（可取消「保留走過的路徑」只看目前這段）。對不到的行停在上一個有對到的位置。
- log 裡有 ASSERT 時，載入後直接跳到那一行。
- 同一段文字好幾處都會印時，面板列出其他可能（附模組名稱），點一下改看那一個。
- 「只看對到的行」略過雜訊行；幾萬行的 log 只畫看得到的那幾行，捲動不卡。
- `/api/logmap` 每一行多回傳當時的開機階段 `phase`。

### Changed
- 找不到呼叫路徑的函式（callback、函式指標）會接在當時正在載入的模組下面；dispatch 順序排不到的模組接在該開機階段下面，不會孤零零浮在畫布上。
- 同一個函式在兩個地方印同一段文字時只列一次，候選不再重複。

### 實測（以約 850 模組的平台產生的模擬 log，2,798 行）
- 比對約 3.5 秒；94.8% 第一個答案就對，99.4% 正解在候選裡。

## [0.3.2] - 2026-12-02

Log 播放器第一步：把 DEBUG 開機 log 的每一行對回印出它的程式碼（索引格式不變，不用重建）。

### Added
- `code_flow/logmap.py`：索引裡的字串常值轉成比對規則（固定文字照比，`%a %r %x %d` 等格式換成萬用字元），log 每一行找出是哪個函式、哪一行印的。同一段文字出現在好幾個地方時，依序看當時正在載入的模組（`Loading driver X.efi`）、行裡出現的函式名稱（`%a` 印 `__FUNCTION__`）、比對到的文字長度和開機階段來判斷，其他可能列在 `candidates`，`sure` 表示是否唯一。
- 也認得 `Loading PEIM／driver … X.efi`（對到模組，並當成之後各行的「目前模組」）和 `ASSERT [Module] path\File.c(123): …`（對到包含那一行的函式）。
- `POST /api/logmap`（`{platform, text}`）、CLI `map-log --platform X log.txt`、MCP 工具 `map_log`（agent 可以貼 log 片段查是哪裡印的）。
- 網頁 API 的請求上限從 1 MB 提高到 24 MB，整份開機 log 可以一次送。

### 實測（以約 850 模組、4.4 萬函式的平台產生的模擬 log）
- 1,941 行印出訊息：94.8% 第一個答案就對，99.2% 正解在前 6 個候選裡；857 行模組載入全部對到。
- 約 5.6 萬行的 log 約 6 秒（第一次載入比對表另需約 1 秒）。

## [0.3.1] - 2026-12-01

### Fixed
- 畫布上已經有很多節點時，新展開的一批節點如果會壓到現有節點，會整批移到它們右邊，不再沿著畫面往下散開、拉出橫跨整張圖的長連線（在約 850 模組的平台上，從概覽跳到 SMM 時最明顯）。

## [0.3.0] - 2026-12-01

網頁操作改版完成（0.2.4～0.3.0）。索引格式不變，不用重建。

### Added
- 函式細節新增「無法解析的呼叫（N）」：列出這個函式裡解不出來的呼叫、行號和原因（例如「透過變數呼叫」「候選太多」），對應原因代碼。`/api/node` 對函式多回傳 `unresolved`（MCP 的節點查詢也會看到）。
- 點連線時說明信心等級的意思（確定／規則推得／推測），推測的連線會提醒對照程式碼證據。
- 深連結：網址會帶平台、階段、手動加入和展開的節點、展開上游的節點和目前選取，例如 `#p=PlatformA&x=phase:DXE|…&n=fn:…`。貼到瀏覽器會重建同一個畫面。「更多 → 複製畫面連結」可直接複製。
- 鍵盤操作：方向鍵在相鄰節點間移動選取（上下沿著連線、左右沿著同一排）、Enter 展開下游、Backspace 收合、空白鍵開關細節面板、`/` 跳到搜尋、F 全圖。說明放在「? 圖例」裡。

### Changed
- 縮小到看不清楚時（字小於約 5.5px），連線標籤自動隱藏，避免糊成一片。
- 細節面板改成空白鍵開關（Enter 改為展開，和雙擊一致）。

## [0.2.6] - 2026-12-01

網頁操作改版第三步：版面瘦身、工具列分組、概覽看得出規模。

### Changed
- 左欄預設只有搜尋框和結果。篩選收成底部的「篩選（全部顯示／隱藏 N 種連線）」摺疊列，裡面新增常用組合「全部／只看呼叫／Protocol 流程」。
- 圖例從左欄移到畫布右上角的「? 圖例」浮層。
- 工具列分成三組：導覽（側欄、階段、SMM）｜編輯（復原、重做）｜檢視（拖曳／框選、細節、更多）。「搜尋」和「篩選」兩顆合併成「☰ 側欄」。
- 「清空畫布」從左下角移到「更多」，避免誤觸。左下角視角工具改成半透明，滑過時才完全顯示。
- 概覽的階段節點顯示模組數和函式數，例如「DXE / 312 模組 · 9,000 函式」。平台有 SMM 模組時，概覽會在 DXE 旁邊用虛線框顯示「SMM 模式（獨立）」。

### Added
- `/api/stats` 多回傳 `phases`：每個階段的模組數和函式數（新增欄位，舊欄位不變；MCP 和 CLI 不受影響）。

## [0.2.5] - 2026-12-01

網頁操作改版第二步：統一「看一個節點的關係」的做法，搜尋結果直接上畫布。

### Changed
- 節點細節只留兩顆主要按鈕：「展開下游 ▾」（和雙擊節點一樣）與「展開上游 ▴」，都可以再按一次收合。「展開一層上下游」、固定位置、隱藏、只保留此節點收進「更多」。
- 拿掉摘要裡的「查上游／查下游」。「關係」分頁改名「關係清單」，用來勾選要加入畫布的項目，裡面用「上游（誰用到它）／下游（它用到誰）」切換方向。
- 點搜尋結果會直接加入畫布並定位；畫布上已經有相關的節點（例如它的模組、呼叫它的函式、它所屬的 Protocol）時會自動接上連線。只想看細節不動畫布，按結果右邊的「↗」預覽。
- 搜尋結果先列節點，再列「Debug 字串命中」，字串命中顯示成「在 X 裡找到字串」，同名結果不會再看不出差別。
- 細節面板打開後會一直跟著選取的節點，直到按 × 或 Esc 關掉。

## [0.2.4] - 2026-12-01

網頁操作改版第一步：操作後要看得到結果，也不會把畫好的圖弄掉。

### Changed
- 上方階段按鈕（全部／SEC／PEI／DXE／BDS／SMM 模式）改成在目前畫布上「跳到」該階段：沒有就加上去並展開，已經在畫布上就定位過去，不會清掉別的節點。要像以前一樣只看單一階段，請按住 Shift 再點（可復原）。畫布是空的時候照舊。
- 展開節點或加入關係後，畫面會自動平移，讓被展開的節點和新節點落在看得到的地方（扣掉左下角的視角工具）。放不下時會縮小，但不會小到看不清楚。
- 細節面板改成和畫布並排，不再蓋住畫布右側；開關面板時畫布會跟著調整寬度。窄螢幕（700px 以下）仍是下方抽屜。
- 單擊節點只選取，不會自動打開細節面板。要看細節請按「細節」或 Enter；打開後面板會跟著選取的節點更新，直到關掉為止。搜尋預覽和點連線仍會直接打開面板。

## [0.2.3] - 2026-12-01

### Fixed
- 雙擊路徑時，同一個節點不會再重複載入兩次細節。
- 畫布是空的時候，不會連續記兩筆一樣的復原紀錄。

## [0.2.2] - 2026-12-01

網頁操作改版（索引格式不變，不用重建）。

### Changed
- 開機主線改成 SEC → PEI → DXE → BDS。SMM 改成獨立的「SMM 模式」，也可以在「階段路徑」裡指定 SMM 來查。舊的索引裡如果還有 DXE → SMM → BDS 的階段連線，讀取時會自動改成主線，舊的匯出 JSON 也一樣。
- 右欄可以一鍵「展開一層上下游」，同一顆按鈕可以再收合。收合時會保留手動加入的節點，以及其他分支還在用的節點和連線。
- 左下角新增「清空」，節點右欄新增「只保留此節點」，兩者都可以復原。新增「重做」（Ctrl+Shift+Z／Ctrl+Y）。
- 左下角路徑依畫布上看得到的連線顯示。單擊定位到該節點，雙擊截短後面的路徑（可復原）。
- 左側搜尋欄可以拖曳或用方向鍵調整寬度，重新開頁會記住。連線篩選、信心篩選和圖例預設展開。

## [0.2.1] - 2026-12-01

網頁操作改版（索引格式不變，不用重建）。

### Changed
- 新增 API：`/api/relations`（上下游關係）、`/api/boot-paths`（追到開機階段）、`/api/dispatch`（依韌體卷分組的 dispatch 清單）。
- 同一對節點之間的多條呼叫合併成一條線，各呼叫位置列在連線細節裡。
- 右欄可快速查上下游、追到開機階段；調整重排和縮放。

## [0.2.0] - 2026-12-01

依第九輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- **跨行的 `#if` 條件之前完全沒有求值**（#50／#71 共同根因）：`#if defined(A) || \` 換行接 `defined(B)`、`#if FixedPcdGetBool (A) || \` 這類用反斜線續行的條件，掃描器只讀到第一行，所以整段一律判斷不了、兩邊都收。現在會把續行接起來再求值，標頭裡的 `#define` 收集也一樣。
  - #71 補充：AutoGen.h 其實一直有讀（`FixedPcdGet*` 的值來自每個模組自己的 AutoGen.h），只是沒放進 `defines` 表，所以從資料庫看不出來。這次把 `_PCD_VALUE_*` 也寫進 `defines` 表（`file` 是該模組的 AutoGen.h），可以用名稱或數值查。
  - `A || B` 只要有一邊成立就算成立、`A && B` 只要有一邊不成立就算不成立，另一邊判斷不了也沒關係。
- **衍生巨集**（#68）：`#if defined(A_C)  #define CAN_A  #endif` 這種只在條件下定義的巨集，會在每個 .c 自己的 include 範圍裡，依序判斷它的定義條件。所有定義條件都不成立時視為未定義，有成立的就採用；判斷不了的維持未知。
- **`uses_table` 的 extern 回歸**（#64）：`.c` 檔裡的 `extern T mTable;` 是宣告，表本身定義在別處，所以不能用它擋掉連到真正表格的邊。只有真正的定義（`DRIVE *mDrives = NULL;`）才會擋。
- **`static_ptr_never_set` 沒有觸發**（#58）：根因是 `if (Ready && gp != NULL)` 的 `&&` 被當成 `&gp`（取位址，等於「有被設定」）。已修正；另外：
  - 也接受 `= 0`、`= FALSE`、`= (VOID *) 0`、`= {0}` 和沒有初始值的宣告。
  - 改在套用註冊規則之前就檢查，所以這個指標上的註冊呼叫也不會產生邊。
  - 沒有 `STATIC` 的檔案層級指標也算，但前提是同模組其他檔案都沒提到這個名稱，而且任何檔案都沒有把它宣告成 `extern`。
- 主控台 handle 經過區域變數（#65）：`Handle = gST->ConsoleInHandle;  HandleProtocol (Handle, ..., &If)` 現在也會把 `If` 視為 console splitter 的聚合介面。
- 虛擬 handle 反向（#66）：如果取得 receiver 的那個函式，也對同一個 handle 要了 DevicePath（`HandleProtocol (..., &gEfiDevicePathProtocolGuid, ...)`），就不連 console splitter 的實作，因為 splitter 的虛擬 handle 沒有 device path。沒有其他候選時改記到 unresolved（`members.virtual_handle_filtered`）。
- 介面 GUID 欄位守衛（#67）：呼叫前如果有 `CompareGuid (&X->Interface, &gScsiGuid) || ...`，候選物件的 `Interface` 欄位初始化成其他 GUID 常數時就排除（`members.guid_field_guard`）。名稱比對會忽略 `g`／`Efi`／`Guid` 和底線，所以 `gEfiDiskInfoScsiInterfaceGuid` 等於 `EFI_DISK_INFO_SCSI_INTERFACE_GUID`。執行時才設定的欄位不在這個判斷範圍內。
- 不可達的宿主函式（#69a）：沒有任何模組連結的函式庫裡的函式，不再算成「有人呼叫或引用」。
- PCD 節點（#71）：`PcdGet*／FixedPcdGet*／PcdSet*` 的參數只要是單一識別字就收成 PCD，不再要求一定要是 `Pcd` 開頭。`*Ex` 系列的第一個參數是 token space，所以 `*Ex` 系列還是保留原本的名稱判斷。
- 函式庫／模組節點新增 `output`（實際產出的 `X.lib`／`X.efi`，依 BASE_NAME）和 `buildFolder` 欄位（#70b）。連結清單和 .map 用的是產出檔名，不是資料夾名稱。

### 立場與工具邊界
- **#69b 呼叫邊**：`calls` 邊維持原樣，不刪也不降級。呼叫邊描述的是「這段程式碼呼叫了誰」，就算宿主在執行時不會被呼叫，這仍然是事實；可不可達是查詢時要回答的問題（`trace`／`callers`）。註冊邊不一樣：註冊邊代表「執行時會掛上去」，所以宿主不可達時要刪掉。
- **識別字值、逗號串、多行巨集**：
  - `#define MODE MODE_REMOTE` 在求值時會代入 MODE_REMOTE 的值；`#ifdef 識別字值巨集` 只看有沒有定義，跟值無關，兩種都能判斷。
  - `defines` 表是「用數值找名稱」的搜尋索引，只收數值和無值的巨集，識別字值和逗號串不收。這只影響搜尋，不影響剪枝。
  - 多行（反斜線續行）的 `#define` 現在在求值時會接起來。
- **動態索引寫入**（#59 結案）：`for (j...) if (CompareGuid (...)) mDevs[j].Ptr = P;` 這種寫入，索引要到執行時才知道，所以保留所有候選並標成 guess，不再縮小。常數索引才會縮。
- **同結構多欄位、通用宣告型別**（#61）：分不開的情況維持現狀。有初始化常數可以比對的情況，已在 #67 處理。
- **索引不涵蓋的部分**：
  - DSC／FDF 的條件與 PCD 宣告：PCD 的值只取自 AutoGen.h。
  - ACPI（.asl／.aml）、VFR／HFR、UNI 字串。
  - 只有二進位的模組和預編譯的 `.lib`。
  - 函式型巨集展開出來的呼叫和資料。
  - 執行時才決定的索引、handle 和 GUID 欄位。

### 待補資料
- #70a（某宿主函式 0 個呼叫者）需要呼叫端那一行的形態（例如：是不是透過巨集、在 `#if` 裡面，或在 `.h` 裡）才能重現。

## [0.1.18] - 2026-12-01

依第八輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- **`#if` 裡的 include 會先判斷分支**（#54／#60 真正的卡點）：像 `#if !defined(CONFIG_FILE)  #include "default_config.h"  #else  #include CONFIG_FILE  #endif` 這種寫法，之前兩邊的標頭都會收，而且都當成「有條件」，所以 config 裡的開關（`#define FEATURE_X_C`）全部變成判斷不了。現在會依前面已 include 的標頭、這個檔自己的定義、`-D` 依序判斷：一定會編到的分支當成無條件，不會編到的分支直接略過（`macros.open.cond_include_taken`／`cond_include_skipped`）。
  - 求值時本來就把無值的 `#define X` 當成 1；`defines` 表只是給「用數值找名稱」的搜尋索引，所以之前沒收無值的開關。現在也收進來（值空白），方便查；include guard 不收。
  - `__unix__`、`__linux__`、`__APPLE__`、`_POSIX_VERSION` 這類主機 OS 巨集，韌體編譯器不會定義，所以視為未定義，可移植函式庫的 POSIX 分支會被剪掉（#43／#60）。
- 陣列變數索引（#59）：`mDevs[i].Ptr->Control (...)` 只連「曾被寫進這個陣列欄位任一格」的物件。
- 不會執行的註冊（#57），`registers`／`notify`／`smi_handler` 邊會移除，並記到 unresolved：
  - 註冊所在的函式庫函式，在整個 build 裡沒有任何呼叫或引用，所以根本不會被連結進去（`registrations.host_unreachable`）。
  - 註冊在 `if (X)` 裡，而 X 是從一個整個 build 都沒有人 install 的 protocol 讀出來的，例如 `LocateProtocol (&gMmBaseGuid, ...)` 接著 `MmBase->InMm (MmBase, &InMm)`（`registrations.guard_protocol_absent`）。
- `uses_table` 的範圍判斷（#55）：
  - 名稱只以成員出現時（`Policy->Grp.Field[i]`）不連。
  - 檔內或模組內有自己的同名變數（`DRIVE *mDrives = NULL;`）時，不連到別處的表。
- PEI／SEC 程式的成員呼叫不再連到 DXE／SMM／BDS 的實作，反過來也一樣（#56，`members.other_phase_dropped`）。
- `STATIC PROTO *gp = NULL;` 在整個檔案裡都沒有被設定過時，`gp->X (...)` 不產生候選，改記到 unresolved 的 `static_ptr_never_set`（#58）。
- 同一個結構有好幾個存取欄位時，用該欄位自己宣告的型別再縮小一次候選（#61）。

### 說明
- `unresolved.member_call` +310（#62）：0.1.17 起 receiver 會保留 `[i]`，`a[i].Ptr->X` 不再被截成 `Ptr->X`。截短時只能用成員名稱猜，現在用完整的鏈解析，解不出來就記成 member_call。同期 cvp 少了 329 條，兩邊數量對得上，這些是原本靠名稱猜出來的邊。

## [0.1.17] - 2026-12-01

依第七輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- **Makefile INC 在真實平台幾乎沒有生效**：AutoGen 產生的 GNUmakefile 不定義 `$(WORKSPACE)`（WORKSPACE 是從環境變數傳進來的），0.1.16 展開失敗後把這些 `-I` 靜默丟掉。現在會預先帶入 repo 根目錄。Makefile 裡寫的 WORKSPACE 不存在時（例如路徑是另一台電腦的）也改用 repo；在 WORKSPACE 下找不到的資料夾，會再到 PACKAGES_PATH 各根目錄找同一個相對路徑。
  - 新計數器 `macros.make_inc_dirs`／`macros.make_inc_found`。找到的資料夾不到一半時，該模組改回用 DEC 順序，並在 warnings 提醒。
  - 補了真實形態的測試：GNUmakefile 不定義 WORKSPACE、INC 用反斜線續行、路徑分隔用 `\`。
- 指標欄位的物件來源（#37 指定案）：
  - `X->Field = (T *) &mTable[i].Access;` 這種帶陣列索引的寫法之前抓不到，現在抓得到。
  - `X->Field = MakeAccess (...);` 會沿用函式回傳的物件。
  - 欄位在呼叫端沒有連結的函式庫裡設定時（例如 controller info 函式庫），只要全 build 對這個欄位的答案不超過兩種，就直接採用。
  - 兩級鏈 `A->B->Field` 和 cast 參數後的內嵌欄位 `Ctx->Cfg.Field->Read32 ()`，都看最後一個欄位的來源，所以同一個物件的 Read16、Read32、Write32 會一致。
- 一跳複製（#36）：被呼叫端的 `LocalReader = Reader;` 會跟回參數；呼叫端先寫 `Writer = Obj->Writer (Obj);` 再 `Routine (Writer, ...)` 時，也會回看這個區域變數是怎麼來的。
- 主控台虛擬 handle（#46）：`gST->ConOut／ConIn／StdErr`、從它們複製出來的指標，以及在 `gST->Console*Handle` 上 HandleProtocol／OpenProtocol 拿到的介面，只連到設定這些欄位的模組（console splitter）的實作。之前完全略過的 `gST->ConOut->X (...)` 直接呼叫，現在也會連到 splitter。
- 無線裝置回歸（#47）：成員呼叫的 receiver 之前遇到陣列索引就斷掉，`mDevs[i].Ptr->Control (...)` 只剩 `Ptr`，結果只能用成員名稱猜，整個家族都連上。現在保留完整的鏈；如果 `mDevs[DEV_WLAN].Ptr = WlanProtocol;` 有寫進某個索引，該索引的呼叫只連那個物件或 protocol（`members.array_slot`）。0.1.15 那次「消除」推測只是候選太多被丟掉，並非真的判斷對了。
- 同名函式有兩份，其中一份只在判斷不了的 `#if` 裡才存在時（例如加密庫的 `*_ms_time` 和平台的 `_ALT` 版），只連無條件的那份（`calls.conditional_dropped`）。
- `uses_table` 不再看註解和字串裡的名稱。只靠名稱比對到標頭裡的資料表時，信心改成 `guess`。
- 求值 `#if` 時偶爾印出的 `SyntaxWarning: 'int' object is not callable` 不再出現。

### Changed
- 找標頭時，每個資料夾只列一次目錄內容，取代每個（資料夾, 標頭）組合各做一次 stat。INC 有約 190 個資料夾時，可以少掉大部分失敗的檔案查詢。

## [0.1.16] - 2026-12-01

依第六輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- Protocol 實作的錨定改成看物件本身，不再看型別：私有結構裡整個嵌了一份 protocol（`NewDev->Access.PciIo.Pci.Read = PrivateRead;`），只有在這個結構的物件真的交出去時才算實作，例如傳給 install／register 呼叫、放進 PPI 描述符、`return &Dev->PciIo;`，或用 `*PciIo = &Dev->PciIo;` 傳出去。0.1.15 只要專案裡有人 install 這個 protocol 就放行。
- `STATIC` 函式只給同一個 .c 裡的呼叫者連；標頭裡的 `STATIC` 照舊看得到。
- `#define MODE MODE_REMOTE` 這種「巨集的值是另一個巨集」的情況會算出數值，`#if MODE == MODE_LOCAL` 可以判斷了；也支援 `(A | B)` 這類簡單運算。
- 判斷不了的 `#if` 分支裡的直接呼叫，信心從 `exact` 降成 `guess`（`stats` 的 `calls.undecided_branch`）。
- 函式最外層的 `if (條件) return ...;`，如果條件依建置值必定成立（例如 `if (!IS_XXX_ENABLED) return;`，巨集展開成 `PcdGet8 (...) & BIT1`，而 PCD 是 FixedAtBuild 0），後面的呼叫與註冊視為死碼（`scan.dead_after_guard`）。
- 呼叫的名稱如果是參數或區域變數（函式指標，例如 `ActionCallback (...)`），不再連到同名的函式；改記到 unresolved 的 `call_through_variable`。

### Changed
- 物件來源再補兩種：
  - `Access = Controller->CfgAccess;` 從欄位複製指標時，沿用該欄位被指向的物件，同一個物件的 Read16、Read32、Write32 都一樣。
  - 指標參數在函式裡被呼叫成員（`Reader->Read (...)`）時，會看呼叫端傳進來的是什麼。例如 `Check (Pkg->GetReader (Pkg))`、`Check (MakeReader ())`、`Check (&Ctx->Reader)`。
- Include 搜尋順序優先用 build Makefile 的 `INC` 清單，這是編譯器實際用的順序（`stats` 的 `macros.make_inc_modules`）；沒有 Makefile 時照舊用 DEC。
- `#if` 裡面才 include、但找不到的標頭不會讓這個 .c 變成「include 沒追完」，因為 build 成功表示那個分支沒有編到。
- 列在 INF [Sources] 的 `.h` 改成另外計數（`macros.tu_header`），不算進 `macros.tu_open`。0.1.15 的 `tu_complete` 從 940 掉到 436，推測主要是這些標頭從 complete 移到了 open（0.1.14 以前把它們算成 complete）。
- 新增 `macros.open.<原因>` 計數，原因包括 `not_found`、`macro_include`、`too_many`、`header_source`、`cond_missing_ignored`。warnings 也會列出最常找不到的 15 個標頭。
- 資料表節點（table）有連線了：
  - `uses_table`：函式 → 資料表，函式裡用到這張表的名稱就會連。
  - `table_fn`：資料表 → 函式，表格內容裡列到的函式。
  - 網頁的篩選和 MCP 的鄰居查詢都支援這兩種連線。

## [0.1.15] - 2026-12-01

依第五輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- 0.1.14 把列在 INF [Sources] 的標頭檔也當成獨立編譯單元，用「include 全追到、沒看到定義＝未定義」去剪：標頭裡的 `#if !defined(X) ... #else <函式定義>`，X 其實由 include 它的 .c 先定義，結果活的分支被剪掉、函式消失。標頭檔現在不做這種推論（它看到什麼取決於誰 include 它）。
- 同一個標頭有兩份（覆寫版和上游版）、而且都會被 include 時，第二份因為 include guard 相同其實是空的；現在依 include guard 跳過第二份，覆寫版的值才是生效的值。
- `#include MBEDTLS_CONFIG_FILE` 這類用巨集指定的 include，巨集值來自 `-D` 或前面標頭的 `#define` 時會照著追下去。
- 全 repo 建置範圍內完全沒有 `#define`、也不是 `-D` 的名稱，即使 include 追不完整也視為未定義（`#if X` 當成 0）。
- Protocol 的組成結構（例如 `EFI_PCI_IO_PROTOCOL_ACCESS`）只認放在 protocol／PPI 物件裡的實作：私有結構剛好用了同一個型別的欄位（某模組自己的 `Dev->Pci.Read = PrivateRead`）不再被當成 `PciIo->Pci.Read` 的實作。
- 兩個函式用同一個變數名稱（`Ctx`）填不同型別的物件時，實作表會把它們混在一起；現在依物件型別分開。
- 沒有任何模組連結的函式庫（例如 Null 變體）不當成實作候選。

### Changed
- 物件來源判斷再補三種：`Access = &Sb.Access;`（區域指標指向哪個物件）、`R = Obj->GetReader (Obj);`（先解出這個成員函式，再看它 `return &Ctx->Reader;` 回傳哪個物件）、`R = MakeReader (...)` 回傳的物件型別。
- 透過指向 protocol 的指標直接改成員（`ConOut->SetMode = MySetMode;`，指標不是在這裡建的物件）視為 hook。
- `prebuilt.libs` 在 0.1.14 起只算真正沒有原始碼的 `.lib`：之前認不出 build 資料夾、配不到模組的函式庫也被算進去，0.1.14 改用 build 資料夾和 `static_library_files.lst` 配對後，這些都配到了。

## [0.1.14] - 2026-12-01

依第四輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- 0.1.13 對「剪枝後括號不平衡」的檔案整檔不剪，死分支的連線又回來了。現在只把被剪分支裡落單的 `)`／`}`（或 `(`／`{`）放回去，數量剛好補平，其餘照剪（`stats` 的 `scan.prune_restored`；`scan.prune_fallback` 只剩補不平的檔）。
- 巨集判斷改成依每個 .c 實際 include 到的標頭（AutoGen.h 先，然後依 `"x.h"` 所在資料夾、模組資料夾、INF [Packages] 順序的 DEC [Includes] 找，跟編譯器一樣先找到的覆寫版生效）：
  - 這些標頭裡只有 `//#define` 的巨集視為未定義（例如 config 檔裡整組被註解的選項）。
  - include 全部追得到時，沒有定義也不是 build flag 的名稱視為未定義，`#if X` 當成 0（`_` 開頭的編譯器巨集除外）。
  - 只定義在沒被 include 的平台標頭裡的巨集，對這個檔案視為未定義。
  - 有 `#include MACRO` 這類追不到的 include 時，不推論「未定義」，退回 0.1.13 的全 repo 判斷。
- SMI／MMI handler 註冊的 GUID 認不出來（區域變數、巨集初始化）時，不再掛到 `event:RootSmi`（只有 NULL 才是 root SMI）；`gXxx` 形式的 GUID 變數會建成 GUID 節點，其他記成 `guid_not_resolved`，呼叫端的 `registers` 連線保留。
- 回呼或函式指標的值是參數／區域變數（`Link->Callback = ActionCallback;`）時，不再當成同名函式連過去（`callback_is_variable`）。
- 同一個函式庫有兩個 INF 變體時，依 build 資料夾和模組的 `OUTPUT/static_library_files.lst`（實際連結清單）選對的那一個。

### Changed
- Protocol 成員呼叫的候選再依接收物件的來源縮小：指標欄位被設成哪個物件（`Port->RegisterAccess = &Sideband.Access;` → 該物件型別的實作）、物件是哪個函式建出來的（`Reader = PkgReaderCtor (...)` → 該函式填的成員），最後才是呼叫端同一個檔案。
- 先存原值再替換的指派（`mSaved = X->SetMode; X->SetMode = MySetMode;`）視為掛勾，不再當成任何呼叫的實作。

## [0.1.13] - 2026-11-30

依第三輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- 0.1.12 的死分支剪枝造成整檔漏抓（MM 檔最明顯）：死分支裡剛好有一個 `)` 和別處的 `(` 配對（例如閉合括號寫在字串裡的 LOG 巨集），剪掉後檔案括號不平衡，之後的函式全部消失。現在剪枝若讓整檔比不剪時更不平衡，這個檔就不剪（`stats` 的 `scan.prune_fallback`）；檔案層級的 `(` 遇到 `;` 或 `{` 就視為落單，不再吞掉後面整個檔案。
- Protocol 成員呼叫改用一張「誰填了哪個成員」的表（全域初始化表，含巢狀；`x.A.B = Fn;` 指派），統一處理：
  - 萬用 stub：同一個函式填了 3 個以上、且至少一半的成員，就不當成實作（`members.stub_fns`）。
  - 接收者綁定到某個 Protocol（Locate／Handle／OpenProtocol）時，只從有 install 這個 GUID 的模組找實作；找不到就記成 `protocol_impl_not_found`，不再退回比對名稱。
  - `X->A.B` 依完整路徑比對；同一路徑出現在不同型別時不猜。
  - 對別人的實體掛勾（`gST->ConOut->SetMode = Hook`）不算實作；只填了少數成員的物件，在有完整實作時不採用。
  - 呼叫端自己的模組或連結的函式庫有實作時優先（rule），其次同階段；函式庫的階段取自連結它的模組。PEI 呼叫端不會再連到 DXE／SMM 變體。
  - 多個模組都有實作時信心降為 guess。
- C++：類別成員變數（`CInput *mSpin;`）的型別會記下來，`mSpin->SetStyle()` 依型別找方法；C++ 的成員呼叫不會連到同名的自由函式。
- 專案 `#define` 的死分支也會剪：只出現過被註解的 `//#define X` 視為未定義；標頭檔裡無條件、值一致的 `#define M 0`（包含 `#ifndef M` 的預設值）視為已知；build flag `-D` 設定的以 flag 為準。只在 .c 檔或條件式內定義的、有 `#undef` 的、include guard 都視為未知，照舊兩邊都收。

### Changed
- `implemented_by` 也包含巢狀成員（`gPciIoGuid → PciIoPciRead`）。
- 找不到原始檔時，若 repo 裡有多個同名檔，warning 會列出數量和其中一個位置。

## [0.1.12] - 2026-11-30

依第二輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- Protocol 實作表錯位：結構初始化列表照順序對應成員時，結構少解析或多解析一個欄位（`#ifdef` 內的欄位、巨集宣告的欄位）就會整排錯開一列，`->GetFanCurrentState` 連到隔壁的 `FanInstallCheck`。現在 `.Member = Fn` 依名稱對應；照順序的只有數量完全相符才用，不符記在 `members.init_count_mismatch`，不連線。
- 巢狀成員 `X->A.B(...)`：依完整路徑 `A.B` 解析，不再只看最後一段名稱；只有經過 `->` 的名稱才當 Protocol 指標（`PciIo->Pci.Read` 是 PciIo 自己的 `Pci` 欄位）。路徑相同但屬於不同 Protocol（PciIo 和 CpuIo2 都有 `Io.Read`）時，只取接收者型別相符的。
- 同名成員跨介面亂連：接收者綁定到 Protocol 時，候選只看有 install 該 GUID 的模組；型別看不出來且有多個介面都有這個成員時不連線（`members.ambiguous_owner`）。萬用 stub（大部分欄位都填同一個 Unsupported 函式）有真正實作時不採用。
- C++：`obj->Method()` 只找 `obj` 類別和它的基底類別，找不到記成 `cpp_method_not_found`，不再退回同名自由函式；類別方法內的非限定呼叫只找自己的繼承鏈，不會連到無關類別；自由函式不會連到類別方法。
- 參數含 `struct X *`／`enum Y` 的函式整個被跳過（第二輪漏抓最大宗）。
- `#if` 分支裡的 `{` 在 `#endif` 之後才關（分支各自不平衡、合起來才平衡）時，後面整檔被截斷。現在單獨不平衡的 `#if` 區塊會先拿掉，直到整檔平衡。

### Added
- 依平台的 toolchain 過濾 INF 來源：`IoLibMsc.c | MSFT`／`IoLibGcc.c | GCC` 只收本平台會編譯的那一份（從 build 資料夾名稱判斷，`RELEASE_CLANGPDB` 屬 GCC 家族；也可以在 platform.json 設 `toolchainFamily`）。
- 可以確定的死分支不收：`MDE_CPU_*` 依模組的 arch；`FixedPcdGet*(X)` 依該模組 AutoGen.h 的 `_PCD_VALUE_X`。看不出值的條件照舊兩邊都收。
- 預編譯庫偵測：INF 有 `[Binaries] LIB|*.lib` 且沒有 C／組語來源的模組；`STATIC_LIBRARY_FILES` 裡在 `OUTPUT/` 下但沒有任何模組產出的 `.lib`（建置時從二進位套件複製過去的）。
- INF 列的來源檔找不到時，若 repo 裡有同名檔，warning 會一併列出位置（`stats` 有 `sources.same_name`）。

### Known issues
- 標頭檔 inline 成員的行號可能差幾行（不影響連線）。

## [0.1.11] - 2026-11-30

依第一輪 .map 驗證報告修正（需要重建索引）。

### Fixed
- 成員呼叫的猜測連線不看型別：`X->Allocate()`、`kbd->SetProperty()` 這類只靠成員名稱，會連到別的介面上同名的函式。現在接收者的宣告型別看得出來時，只接受同型別的指派；對不上就記成 `member_type_mismatch`，不連線。同一份原始碼編成 DXE／MM 兩個模組時，優先選和呼叫端同階段的那一份。
- `#if`／`#else` 兩邊括號數不同（`if (a &&` / `if (b &&`）時，後面的函式會被吃掉或整檔漏抓。現在括號和大括號一樣，兩邊不平衡時只留第一個分支。
- `extern "C" { ... }`、`namespace X { ... }` 整段被當成一個區塊跳過，裡面的函式全漏。現在會掃進去。
- INF `[Sources]` 只在 INF 旁邊找檔，PACKAGES_PATH 另一個根目錄覆蓋的檔案被無聲跳過。現在會依 PACKAGES_PATH 找同一個相對路徑，找不到的列在 warnings（`stats` 有 `sources.packages_path`、`sources.missing`）。

### Added
- 解析組合語言（`.nasm`／`.asm`／`.S`）：匯出的標籤成為函式節點（`attrs.language = asm`），裡面的 `call`／`jmp` 也會連線，C 呼叫 `CpuSleep`、`AsmCpuid` 這類函式不再斷掉。
- C++：函式名稱保留 `Class::Method`（解構子 `Class::~Class`），類別內的 inline 方法、建構子初始化列表也會收；`obj->Method()` 依 `obj` 的宣告型別連到該類別的方法。
- 預編譯 `.lib`（Makefile 裡不是 `OUTPUT` 產出的 `.lib`）列在 warnings，`stats` 有 `prebuilt.libs`。

## [0.1.10] - 2026-11-30

### Changed
- 網頁：按「重建索引」會先跳確認視窗（預設停在「取消」，Esc 也是取消），避免誤觸。新增平台後自動建立索引不受影響。

## [0.1.9] - 2026-11-30

### Fixed
- 網頁：「只看上下游」往上找到模組就停了，接不到開機階段（階段→模組的關係來自 dispatch 順序，不是一條邊）。現在會補上模組所屬的階段，一路接到 SEC/PEI/DXE/BDS；往上最多 12 層、120 個節點。

## [0.1.8] - 2026-11-30

### Added
- 網頁：滑鼠模式「拖曳／選取」。選取模式下拖曳空白處可以框選多個節點，拖其中一個就整批移動（會記住）。
- 網頁：節點名稱前標出 ▸（未展開）／▾（已展開），樹狀模式下已展開的節點底色也不同。

### Changed
- 網頁：樹狀模式也改成單擊看細節、雙擊展開／收合（「載入更多」與「結束」標記仍是單擊）。
- 網頁：取消直角線，連線改回一般箭頭。
- 網頁：「只看上下游」會先從索引把上游補齊（誰呼叫、誰註冊、誰通知、屬於哪個模組，最多往上 4 層、80 個節點），不再只看畫面上剛好有的節點。

## [0.1.7] - 2026-11-30

### Added
- 網頁：排版可切換「樹狀／散開」（會記住）。散開是像圖形資料庫瀏覽器的樣子：依類型上色的圓形節點、名稱在下方、力導向排版；新展開的子節點先繞著父節點排一圈再散開，不會整張圖跳來跳去。散開模式下單擊看細節、雙擊展開／收合（「載入更多」和「結束」標記仍是單擊）。

## [0.1.6] - 2026-11-30

### Fixed
- 建索引時 `#define` 的值超過有號 64 位元（例如 `0xFFFFFFFFFFFFFFFFULL` 遮罩）會讓 SQLite 丟 OverflowError，整個 index 中斷。現在 64 位元內的值以二補數存（查詢時同樣換算，所以還是查得到）；超過 64 位元的只存名稱，不能用值反查。

## [0.1.5] - 2026-11-30

### Added
- 網頁：工具列可以選開機階段（全部／SEC／PEI／DXE／SMM／BDS）。選一個階段時只畫這個階段，用綠框標出「開始」（階段節點，寫出接在哪個階段之後、共幾個模組）、第一個與最後一個執行的模組，最後接一個「結束」標記（寫出最後的模組和下一個階段）；點「結束」會把最後的模組帶進畫面。
- 網頁：「上一步」（也可以按 Ctrl+Z）、「全部收合」（回到目前階段的起始畫面）、「只看上下游」（只留選取節點的上游與下游，再按一次還原）。
- 網頁：「每次顯示」設定一次展開最多顯示幾個（20／50／100／200／500／無上限），超過才出現「載入更多」；無上限最多一次 2000 個。`/api/children` 多了 `limit` 參數（0 = 無上限）。
- 網頁：全視窗（只留流程圖和工具列，Esc 離開）、瀏覽器全螢幕、左右面板可收合（會記住）。

### Changed
- 網頁：父節點到子節點一律畫箭頭，改成樹狀直角線；子節點多到排成好幾列時，線從欄與欄之間的空隙走，不會穿過上面的節點。
- `children` 回傳階段節點時多帶 `total`、`first`、`last`。

## [0.1.4] - 2026-11-30

### Fixed
- 網頁：「載入更多」節點被當成展開節點的子圖（Cytoscape compound），展開的節點變成一個大框跑到最下面，連線全部往那裡集中。

## [0.1.3] - 2026-11-30

### Added
- `find_entry` 會搜資料表：建置集原始碼與套件 include 標頭裡已初始化的全域陣列（屬性對照表、policy、預設值表），每一列一筆，連同列內字串；結果是 `kind=table`，附命中的列與行號。
- 數值 `#define` 也進索引：用值查（`0x0A51`、`0xA51`、`2641` 都算同一個）會找到對應的名稱，並一起搜用到這個名稱的表格列。
- 網頁：一次展開超過 8 個子節點時，改成每列 6 個往下排，並以可讀的縮放比例聚焦在前幾列，不再縮成一條細線。

## [0.1.2] - 2026-11-30

### Added
- 規則 `fnArgByCount`：同名不同簽名（C 函式與 C++ 方法）時，依參數個數決定 callback 位置。

### Fixed
- 掃描器：`#if`／`#else` 兩邊都多開一個大括號時，後面的函式全部消失（實測 138 個檔案）。這種分支現在只保留第一邊；大括號平衡的分支照舊全收。
- Windows：有任何程式開著舊的資料庫時重建索引仍會失敗。改成每次寫新的 `flow-<時間>.db`，再更新 `current.txt` 指過去；舊檔沒人用時才刪。
- callback 參數位置超出實際參數個數時，不再記成「無法解析」。

## [0.1.1] - 2026-11-30

### Added
- `--packages-path`（同 EDK2 `PACKAGES_PATH`）；repo 有多份 edk2 時，DEC 依「實際建置的 INF 最多」自動選，選不出來才警告。
- FDF `!include` 會依 repo 與 packagesPath 尋找，路徑含未展開的巨集時取最後一段比對。
- INF `[Packages]` 的 `$(MACRO)` DEC 路徑：從 DSC（`DEFINE`、`[Defines]`、`!include`，預設用 FDF 旁的 .dsc）、`--dsc`、`--define NAME=VALUE` 與環境變數展開；展不開時用巨集後面的路徑比對。
- 巢狀成員呼叫 `X->A->B(`、`X->A.B(`：依 struct 成員型別走巢狀初始化表；根變數沒有綁定 Protocol 時，用最後兩層成員名稱比對（`guess`）。
- 規則 `EfiLibInstallDriverBinding*`／`EfiLibInstallAllDriverProtocols*`：Supported／Start／Stop 會連到 DriverBinding Protocol。規則可用 `guid` 指定固定 GUID。
- 本機規則檔 `<資料夾>\rules\*.json`、`platforms\<名稱>\rules.json`：公司自有 API 不必進 repo。
- 標準規則補上 RegisterResetNotify、RegisterKeyNotify、RegisterCpuInterruptHandler／RegisterInterruptHandler、RegisterSecurity(2)Handler、Bluetooth LE 的 callback 註冊。
- `index --finish`：索引建好但 flow.db 被占用而換不上時，之後只做換檔。

### Fixed
- Windows：網頁與 MCP 長時間開著 flow.db，網頁「重建索引」永遠失敗。改成每次查詢才開連線。
- Event 規則在 callback 位置拿到 `TPL_*` 等常數時，改看相鄰參數；`NULL`（取消註冊）不再算無法解析。
- 移除 `EfiCreateEventReadyToBoot` 規則（MdePkg 版本只有一個參數，沒有 callback）。
- `implemented_by` 連線的程式片段改存原始碼那一行。

## [0.1.0] - 2026-11-27

### Added
- 從 Build 輸出（模組 Makefile）或 INF 清單／ai-index `modules.md` 決定建置集，只解析實際建置的模組；其他副本只計數。
- 輕量 C 掃描器（標準函式庫）：函式、直接呼叫、成員呼叫、函式指標賦值、全域初始化、struct typedef、debug 字串。
- EDK2 規則（`rules/edk2.json`）：Protocol install/locate、Protocol 成員呼叫解析、PPI install/locate/notify、Event callback、SMI handler、DEPEX、PCD。
- SQLite 流程資料庫，含大小上限與同名候選上限。
- 唯讀 MCP server：find_entry、resolve_module、get_node、callers、callees、protocol_flow、trace、boot_position、read_code、index_stats。
- CLI 與本機網頁（Cytoscape 流程圖，點節點展開／收合、詳細資料、原始碼、搜尋、PNG／JSON 匯出）。
- 匯入 DEBUG 開機 log 當作實際 dispatch 順序。
