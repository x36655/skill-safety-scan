# skill-safety-scan　外來技能安全掃描

English: [README.md](README.md)

給 Claude Code（和其他讀得懂 `SKILL.md` 的 AI 工具）用的技能：在安裝別人做的技能、外掛、MCP 伺服器，或打開陌生專案**之前**，先掃一遍。

免費、MIT 授權。只支援 Windows。

## 它做什麼

1. 教 AI 一套固定流程：先隔離 → 跑掃描腳本 → 自己把腳本和說明讀一遍 → 查來源 → 用固定格式回報 → 通過才安裝。
2. 附一支唯讀的 PowerShell 掃描腳本，找已知的危險手法：
   - 會自己執行的設定檔（AI 工具的 hook、一開資料夾就跑的任務、安裝腳本、MCP 設定）
   - 從網路抓東西直接執行、編碼過的指令、關防毒
   - 碰金鑰和登入資料的位置、常見的資料外傳網址
   - 叫 AI 瞞著使用者做事的文字、看不見的隱藏字元
   - 執行檔、假副檔名、大到不像人寫的腳本
   - 列出所有出現過的網域，方便逐一確認用途
3. 可以順便叫 Windows 內建防毒掃一次（只偵測，不自動刪）。
4. 附「懷疑中毒時先做什麼、後做什麼」的順序。

## 它不做什麼

- **通過掃描不等於安全。** 腳本是比對關鍵字和檔案結構，換個寫法就抓不到。它是第一道篩子，後面還是要有人或 AI 實際把內容讀過。
- 不執行可疑程式、不解混淆、不做動態分析。
- 不是防毒軟體，也不是事件應變服務。
- 不支援 macOS／Linux（腳本用的是 Windows PowerShell）。

## 需要什麼

- Windows 10 或 11，內建的 Windows PowerShell 5.1 就夠，不用另外裝任何東西。
- 不需要管理員權限、不需要連網。

## 安裝

把整個 `zh-TW\skill-safety-scan` 資料夾複製到：

```
%USERPROFILE%\.claude\skills\skill-safety-scan\
```

重開 Claude Code 就會出現。之後說「幫我掃一下這個技能」「這個安全嗎」就會用到。

（裝之前，歡迎先把這份技能自己讀一遍：一支腳本、三份說明，總共幾百行。）

## 單獨使用腳本

不用 AI 也可以直接跑：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\zh-TW\skill-safety-scan\scripts\scan-skill.ps1 -Path "C:\要掃的資料夾"
```

| 參數 | 用途 |
|---|---|
| `-Path` | 要掃的資料夾或單一檔案（必填） |
| `-Defender` | 加掃 Windows 內建防毒，只偵測 |
| `-Hashes` | 列出每個檔案的 SHA256 指紋 |

最後一行是判定：`BLOCK`（有高風險項目）、`REVIEW`（有要人看的項目）、`PASS`（沒找到已知手法）。每個規則代碼的意思在 [zh-TW/skill-safety-scan/references/rules.md](zh-TW/skill-safety-scan/references/rules.md)。

指令裡的 `-ExecutionPolicy Bypass` 只對這一次執行有效，不會改電腦的設定。

## 已知限制

- 這份技能自己被掃會出現很多 HIGH，因為規則檔和說明裡本來就寫著那些危險字眼。資安類的技能都會這樣。
- 壓縮檔裡面的內容不會掃，要先解開。
- 圖片、影片、字型、PDF 只看副檔名，不看內容。
- 腳本裡內建的事件跡象來自公開報導，沒有獨立查證，而且會過期，見 [zh-TW/skill-safety-scan/references/incidents.md](zh-TW/skill-safety-scan/references/incidents.md)。

## 同類工具

做類似事情的開源工具不只這一個，例如 NVIDIA 的 SkillSpector、Snyk 的技能檢查工具，以及社群裡幾個掃描技能。功能需求比較多（跨平台、更多規則、持續更新）的話，建議一起比較。這份的定位是：純 Windows、不用安裝、繁體中文、流程和處理順序寫給一般使用者看。

## 授權

MIT，見 [LICENSE](LICENSE)。歡迎自行修改、補規則。
