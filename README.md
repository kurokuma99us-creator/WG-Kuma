# WG-Kuma

macOS 原生 SwiftUI WireGuard 按應用分流（Per-App Split-Tunneling）與智慧自動隧道客戶端，基於 [kanishkdan/vpnonly](https://github.com/kanishkdan/vpnonly) 的 MIT 授權特權引擎架構擴充打造。

> **聲明**：WG-Kuma 為獨立開源專案，與 WireGuard®、Apple Inc. 或任何第三方商業 VPN 服務無隸屬或背書關係。詳細授權與合規聲明請參閱 [LICENSE](LICENSE)、[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) 與 [LICENSES/GPL-2.0-only.txt](LICENSES/GPL-2.0-only.txt)。

---

## 核心特色

1. **標準 WireGuard `.conf` 多配置檔管理**
   - 支援匯入、貼上、編輯與快速切換多組自建 WireGuard 配置檔（完整支援 `Address`、`DNS`、`MTU`、`PresharedKey`、`AllowedIPs`、`PersistentKeepalive`）。
   - 私鑰與配置檔以 `0600` 權限儲存於本機 `~/.config/wg-kuma/profiles/`，不涉入雲端同步或外部伺服器。
2. **雙模式流量分流（免付費 Apple 開發者帳號）**
   - **按應用白名單分流（Per-App）**：不更動 macOS 系統預設路由，透過獨立 Unix 群組（`wgk_<12hex>`，GID `7900–8699`）、PF 獨立 anchor（`com.apple/wg-kuma`）與內層 Source NAT 補丁版 `wireguard-go`，讓指定 App／CLI 走隧道，並可切換「允許區域網（LAN）直連」與「允許透過隧道連入這台 Mac（SSH / VNC / Ping）」。
   - **一鍵全域隧道（Global）**：需要時可於選單列一鍵切換全機流量走隧道，切回時自動還原路由。
   - **智慧斷網保護（Kill Switch）**：意外斷線時強制鎖定分流 App 防洩漏；連上信任 Wi-Fi 自動斷開時則放行直連，已開啟的 App 無須重啟即可繼續上網。
3. **三層混合 DNS 與 Endpoint DDNS 熱更新**
   - Endpoint 域名解析與定時 DDNS 偵測一律經由 `wgkuma-dnsd` 綁定物理網卡（`IP_BOUND_IF`）走底層系統 DNS，避免循環依賴；IP 變動時透過 `wg set` 熱更新 Peer，不中斷現行連線。
   - 隧道內 App 直連的 UDP/TCP 53 埠查詢於 `wireguard-go` 內部透明 DNAT 至 `.conf` DNS。
   - 針對系統 `mDNSResponder` 提供 **Split-DNS（`/etc/resolver`）** 與 **嚴格隧道 DNS（`127.0.0.53:53` + `scutil`）** 雙模式。
4. **依 Wi-Fi SSID 智慧自動開關隧道（Auto-Tunnel）**
   - 信任 Wi-Fi（SSID）清單支援 `*` / `?` 萬用字元（例如 `Home-*`）：連上信任 Wi-Fi 自動關閉隧道並放行直連，離開後或連上其他 Wi-Fi／熱點時自動開啟預設隧道。
   - 支援「有線網路（Ethernet）自動開啟」與「手動覆蓋保護」（手動開關後暫停自動切換，直到網路實際變更才恢復）。
5. **接通電源時防止 MacBook 合蓋休眠**
   - 於選單列、總覽與設定頁提供即時開關，透過 IOKit 電源監測與特權引擎（`pmset disablesleep`）讓 MacBook 接通 AC 電源時合蓋維持 SSH 與隧道連線。
   - 拔除電源切換電池、關閉開關、正常退出或程式異常中斷時，由 App 與根權限看門狗雙重保障自動還原正常休眠。

---

## 系統需求

- **執行環境**：macOS 13 (Ventura) 或更新版本（Apple Silicon `arm64` + Intel `x86_64` Universal Binary）
- **建置需求**：Xcode Command Line Tools（Swift 5.9+、Clang）與 Go 1.22+

---

## 建置與打包

```bash
xcode-select --install
brew install go
./scripts/build-app.sh
```

打包產物位於 `dist/WG-Kuma.app` 與 `dist/WG-Kuma.dmg`（不納入 Git 版控）。

> **從 Windows 透過 SSH 遠端於 Mac 建置**：
> 設定環境變數 `WGKUMA_MAC_HOST="user@your-mac-ip"`（或建立未入版控的 `scripts/.remote-mac.local.json`，內容如 `{"RemoteHost":"user@your-mac-ip"}`）後執行：
> ```powershell
> ./scripts/remote-build-mac.ps1
> ```

---

## 執行靜態檢查與單元測試

```bash
# 跨平台靜態檢查（換行符、語法、Plist、安全不變量）
python3 scripts/verify-repo.py

# Go DNS 守護程式測試
cd engine/dnsd && go test -v ./...

# 補丁版 wireguard-go 封包層 NAT / MSS / DNS DNAT / No-Wake 測試
./scripts/build-wireguard-go.sh

# Swift 核心邏輯單元測試
cd app && swift test
```

---

## 安全模型與解除安裝

- **最小權限安裝**：僅於首次啟用時透過 macOS 原生管理員授權安裝一次，將單一編譯式 Swift 特權引擎（`wgkuma-engine`）與資料面組件部署至 `root:wheel` 擁有的 `/Library/Application Support/WG-Kuma/engine`，並寫入嚴格限縮 9 個執行期子命令的 `/etc/sudoers.d/wg-kuma`（不含 `install`/`uninstall`）。
- **完整還原移除**：可隨時透過主視窗「DNS 與設定 → 徹底移除引擎」或於終端機執行：
  ```bash
  sudo "/Library/Application Support/WG-Kuma/engine/bin/wgkuma-engine" uninstall "$USER"
  ```
  完整清除 PF anchor、路由與 DNS 覆寫、休眠旗標、`wgk_*` 群組與 `sudoers` 規則（使用者配置檔 `~/.config/wg-kuma` 會被保留）。

---

## 授權與第三方聲明（Licensing & Compliance）

- **WG-Kuma 本體**：採用 [MIT License](LICENSE)。
- **衍生與致謝**：部分 macOS 特權分流引擎設計與 `wireguard-go` 補丁基底衍生自 [VPNonly](https://github.com/kanishkdan/vpnonly)（MIT License，Copyright (c) 2026 Kanishk Razdan）。
- **上游第三方組件**：
  - `wireguard-go`（MIT License，依鎖定版本與雜湊於建置期下載編譯）
  - `wireguard-tools` / `wg`（**GPL-2.0-only**，未修改上游源碼，不進入本 Git 倉庫；於打包二進位檔時以獨立子行程工具隨附，對應完整 GPL-2.0 授權條文見 [LICENSES/GPL-2.0-only.txt](LICENSES/GPL-2.0-only.txt)，精確上游對應原始碼與雜湊載明於 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) 與 `scripts/build-wg.sh`）
- **商標聲明**：「WireGuard」為 Jason A. Donenfeld 之註冊商標；「Apple」、「macOS」、「MacBook」、「Safari」為 Apple Inc. 之商標。本專案與上述商標持有人無任何隸屬或合作關係。
