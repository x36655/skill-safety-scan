# 規則說明

掃描腳本每一行的格式：`[等級] 規則代碼  檔案:行號  片段`。這份說明每個代碼的白話意思，和常見的誤判。

判定規則：有任何 HIGH → `BLOCK`；沒有 HIGH 但有 MED → `REVIEW`；都沒有 → `PASS`。INFO 不影響判定。

## HIGH（預設擋下，逐筆說得出理由才能降級）

| 代碼 | 意思 | 常見誤判 |
|---|---|---|
| `known-ioc` | 出現報導過的攻擊活動用過的檔名、網域或字串 | 資安文章、掃描工具自己的規則檔 |
| `machine-ioc` | **這台電腦**的家目錄下有報導提過的可疑位置。跟掃描目標無關 | 幾乎不會誤判，照「懷疑中了怎麼辦」處理 |
| `autorun-setup-js` | `.github/setup.js`，或 AI 工具／編輯器設定資料夾裡藏了 `setup.js`／`setup.mjs` | 很少 |
| `autorun-on-folder-open` | `.vscode/tasks.json` 設定成一開資料夾就執行 | 正常專案偶爾會用來啟動開發伺服器，要看它跑什麼 |
| `autorun-claude-hook` | 下載物自帶的 Claude 設定檔裡有 hook，會不問就跑指令 | 很少；技能不該自帶這個 |
| `autorun-gemini-config` | 下載物自帶的 Gemini 設定檔會跑指令 | 很少 |
| `autorun-cursor-rule` | Cursor 規則設成永遠套用，等於每次都塞指示給 AI | 正常專案會用來放寫程式規範，要讀內容 |
| `git-hook-present` | `.git/hooks` 裡有實際的 hook，跑 git 指令時會執行 | 很少；下載物不該帶這個 |
| `npm-install-script` | `package.json` 有安裝時自動執行的腳本 | 很多正常套件有 `prepare`／`postinstall`，要讀它跑什麼 |
| `skill-frontmatter-hooks` | `SKILL.md` 開頭自己註冊 hook | 很少 |
| `binary-executable` | 有執行檔、安裝檔、捷徑（`.exe`、`.dll`、`.msi`、`.lnk` 等） | 有些工具會附執行檔；技能通常不需要 |
| `double-extension` | 假裝成文件的執行檔，例如 `說明.pdf.exe` | 幾乎不會誤判 |
| `oversized-script` | 腳本超過 1MB，不像人手寫的，多半是打包或壓過的 | 打包好的前端程式（`dist` 資料夾）；仍然看不懂，照「看不懂就不通過」 |
| `pipe-to-shell` | 從網路抓東西直接丟給命令列執行 | 安裝說明裡的範例指令；仍要確認網址 |
| `encoded-powershell` | 用編碼過的參數跑 PowerShell，藏住真正的指令 | 很少 |
| `download-and-run` | 下載檔案、解 Base64、或用 Windows 內建工具代為執行 | 正常的下載功能、圖片 Base64 轉換 |
| `credential-store` | 提到存放金鑰、瀏覽器密碼、錢包、登入資訊的位置 | 教人設定 SSH 的說明文件 |
| `exfil-endpoint` | 出現常被拿來外傳資料的服務（聊天機器人網址、貼文站、臨時轉址服務） | 本來就是通知機器人的專案 |
| `prompt-injection` | 文字在叫 AI 忽略先前指示，或瞞著使用者做事（中英文都查） | 資安教材在舉例 |
| `hidden-bidi-or-tag-chars` | 藏了看不見的方向控制字元或標籤字元，可以讓人看到的和 AI 讀到的不一樣 | 阿拉伯文、希伯來文內容偶爾會有方向字元 |
| `disable-antivirus` | 改防毒設定、加排除項目、關防火牆 | 很少 |
| `defender-detection` | Windows 內建防毒對目標有反應（要加 `-Defender`） | 資安工具有時會被誤報，但預設相信防毒 |

## MED（要看得懂用途，請使用者決定）

| 代碼 | 意思 |
|---|---|
| `ai-tool-config` | 下載物自帶 AI 工具或編輯器的設定檔。技能用不到，安裝時不要帶進去 |
| `mcp-server-config` | 自帶 `.mcp.json`，信任後會啟動外部程式 |
| `plugin-hooks-file` | 外掛的 hook 清單（`hooks/hooks.json`），裡面每個指令都會不問就跑，要逐條讀 |
| `agent-instruction-file` | `AGENTS.md`、`CLAUDE.md`、`GEMINI.md`、`.cursorrules`、`.github/copilot-instructions.md`。AI 會自動讀，每一行都要看 |
| `ci-workflow` | `.github/workflows` 裡的自動化流程。在你電腦上不會跑，但複製到自己的專案後會帶著專案的機密執行 |
| `link-or-junction` | 連結到這台電腦別的位置的捷徑連結。腳本不會跟過去，但下載物帶這個很奇怪 |
| `nested-archive-not-scanned` | 裡面還有壓縮檔，沒有掃。解到隔離區再掃一次 |
| `large-file-not-scanned` | 超過 25MB 的文字檔，沒有掃內容 |
| `unreadable` | 讀不了的檔案，沒有掃 |
| `very-long-line` | 腳本裡單行超過 3000 字，可能是壓過或混淆過 |
| `skill-preapproves-shell` | `SKILL.md` 開頭預先核准命令列工具 |
| `weaken-guardrails` | 叫人關掉確認、略過檢查、放寬執行原則 |
| `dynamic-exec` | 會動態執行程式或啟動其他程式（`eval`、`subprocess`、`Start-Process` 等）。很多正常腳本都有，重點是它跑什麼 |
| `secret-env-name` | 提到常見的權杖／金鑰環境變數名稱。要看它拿去哪裡用 |
| `destructive-cmd` | 會大量刪檔或強制覆蓋遠端的指令 |
| `persistence` | 會把自己加到開機啟動、工作排程、命令列設定檔 |
| `raw-ip-or-shortlink` | 直接連 IP 位址，或用短網址藏真正的目的地 |
| `zero-width-chars` | 有看不見的零寬字元。有些語言的正常排版會用到 |
| `sensitive-keyword` | 提到敏感的檔名或工具（套件登入設定、錢包擴充、鑰匙圈、臨時轉址工具） |

## INFO

| 代碼 | 意思 |
|---|---|
| `script-to-read` | 這是一支腳本，要人或 AI 實際讀過 |

## 其他輸出行

- `TARGET`：掃的位置和檔案數。
- `HOSTS`：所有檔案裡出現過的網域。每一個都要說得出用途。
- `DEFENDER`：`clean`（乾淨）、`could-not-scan`（沒掃成）、`not-installed`（沒有內建防毒）。
- `SHA256`：加 `-Hashes` 時每個檔案的指紋，留著日後比對有沒有被換過。
- `COUNTS`、`VERDICT`：統計和判定。

## 腳本抓不到的

- 換個寫法的新手法、拆成好幾段再組起來的字串。
- 圖片、影片、字型、PDF 裡面藏的東西（只看副檔名，不看內容）。
- 壓縮檔裡面的東西（要先解開再掃）。
- 執行時才從網路抓下來的第二階段程式。
- 用普通的話慢慢誘導 AI 的指示（沒有明顯關鍵字的那種），這要靠第三步自己讀。
