<h1 align="center">SealTor</h1>

<p align="center">
  以 Tor onion service 為核心的端對端加密通訊軟體，使用 Rust 撰寫。
</p>

<p align="center">
  <a href="https://github.com/Restatw/SealTor/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Restatw/SealTor/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#授權"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg"></a>
  <img alt="Rust 1.100" src="https://img.shields.io/badge/rust-1.100-orange.svg">
</p>

<p align="center"><a href="README.md">English</a> | <b>繁體中文</b></p>

> [!WARNING]
> SealTor 已有 Tor onion service、端對端加密與 sealed sender，但**尚未經過安全審計**。
> 目前請勿用於敏感的通訊。

## 特色

- **沒有認識你的伺服器**：每台裝置都是一個 Tor onion service，彼此透過 Tor 直接連線。relay 是選用的，只替離線的裝置保管密封信封。
- **端對端加密**：每一對裝置之間使用 Olm 雙棘輪（vodozemac），並以安全碼偵測中間人。
- **保護 metadata**：sealed-sender 信封補到固定大小，relay 看不到寄件者、message id 與長度。
- **只能用邀請加好友**：一次性邀請（7 天、限一個帳號）；陌生人、已刪除的聯絡人、冒充者一律拒收。
- **檔案**：端對端加密傳送最大 16 MiB 的檔案，直連或經 relay 都可以；收到後比對 SHA-256，存檔前一直保持加密。
- **多裝置**：用短效連結碼加入新裝置；帳號金鑰簽署有版本的裝置清單；訊息與聯絡人在裝置間同步；遺失的裝置可以撤銷。
- **救援**：24 個字的救援詞可在任何裝置上還原帳號。
- **加密儲存**：SQLCipher + Argon2id，或把隨機金鑰存進作業系統金鑰庫（Keychain、認證管理員、Secret Service）。
- **跨平台**：Linux、Windows、macOS 執行檔；核心也能編譯到 Android 與 iOS（行動 App 規劃中，之後會經由 App Store / Google Play 發佈，不放在這裡的 Releases）。
- **可驗證**：Linux 可重現建置、fuzzing、私有 Tor 網路端對端測試，以及每條規則都有測試對應的[威脅模型](docs/zh-TW/THREAT_MODEL.md)。

## 快速開始

### 安裝

到 [Releases](https://github.com/Restatw/SealTor/releases) 下載，並用 `SHA256SUMS` 核對；或從原始碼建置：

```sh
cargo build --release -p sealtor-cli -p sealtor-tui -p sealtor-relay
# 本機沒有 Rust 也可以：
docker compose run --rm dev cargo build --release -p sealtor-cli -p sealtor-tui -p sealtor-relay
```

執行檔：`sealtor`（命令列）、`sealtor-tui`（終端機介面）、`sealtor-relay`（信箱中繼）。
Linux 版需要 glibc 2.35 以上（Debian 12、Ubuntu 22.04 或更新）。

### 用終端機介面聊天

```sh
sealtor-tui --relay <relay.onion:7100>   # 第一次執行會詢問裝置名稱和密碼
```

```
 SealTor   alice · 主裝置  │  ● Tor  │  ● relay 1/1  │  未讀 carol(2)
   › /chat bob
   05:03 bob 嗨！
   05:04 我  你好  ✓
╭ 對話：bob ───────────────────────────────╮
│› 傳訊息給 bob…                           │
╰──────────────────────────────────────────╯
```

1. Bob：`/invite` 產生一次性邀請碼（會自動複製到剪貼簿，點一下底線文字可再複製），用可信任的管道交給 Alice。
2. Alice：`/add <邀請碼> bob`。
3. 雙方：`/verify bob`（或 `alice`），當面或電話比對安全碼；一致就 `/verify bob ok`。
4. `/chat bob` 之後直接打字。按 `/` 開啟指令選單。
5. 檔案：`/file <路徑>`（或直接把檔案拖進視窗）傳給目前的對話對象；`/files` 列出對話中的檔案，`/save <編號> [目的地]` 儲存（預設存到 `~/Downloads`，不會覆蓋同名檔）。

訊息狀態：`◌ 傳送中`、`✓` 已送達、`✉ 存在 relay`（對方離線）、`✗ 被拒收`。
底線文字（邀請碼、連結碼、安全碼、id）點一下就會複製；滑鼠滾輪可捲動畫面，要選取文字時多數終端機需按住 Shift。
介面有英文和繁體中文：用 `--lang en|zh-TW`（或 `SEALTOR_LANG`）指定，否則依系統語系；執行中可用 `/lang` 切換。
TUI 與 CLI 共用同一個資料目錄。記錄檔寫在資料目錄的 `sealtor-tui.log`。

### 或使用命令列

```sh
sealtor init --name laptop               # 加 --keystore 改把金鑰存進作業系統金鑰庫
sealtor run --relay <relay.onion:7100>
```

| 指令 | 用途 |
|---|---|
| `/id` | 你的 id 與新的一次性邀請碼 |
| `/add <邀請碼> <名字>` | 加好友 |
| `/msg <名字> <文字>` | 傳訊息（上限 16 KiB） |
| `/file <名字> <路徑>`、`/files <名字>`、`/save <名字> <編號> [目的地]` | 傳送、列出、儲存檔案（上限 16 MiB） |
| `/history <名字> [n]` | 最近 n 則訊息 |
| `/contacts`、`/verify <名字> [ok\|reset]`、`/remove <名字>` | 管理聯絡人 |
| `/devices`、`/link [連結碼]`、`/revoke <裝置>` | 管理裝置 |
| `/recovery`、`/recover <24 個字>` | 救援詞 |
| `/relay [add\|rm <位址>]`、`/rotate`、`/fetch` | 路由與信箱 |
| `/help`、`/quit` | |

其他子指令：`sealtor passwd`（更換資料庫密碼）、`sealtor init --recover`（用救援詞還原帳號）。

### 背景常駐

```sh
sealtor daemon --relay <relay.onion:7100>   # 解鎖一次，Tor 和 onion 服務持續運作
sealtor-tui                                 # 連上 daemon：不用輸入密碼，也不用等 Tor
```

daemon 執行期間，就算關掉介面，裝置仍然連得到，訊息會直接送達，而不是存在 relay 信箱等你上線。
資料目錄有 daemon 在服務時，`sealtor-tui` 會自動連上去（`--attach` 要求一定要有 daemon，`--no-attach` 則不連）。
同一個資料目錄同時只能給一個行程使用：daemon 執行時，`sealtor run` 和 `sealtor-tui --no-attach` 會顯示「使用中」並結束。

daemon 只在本機、只對你的使用者帳號開放：Unix 上是 `<資料目錄>/sealtor.sock`（權限 0600，並檢查對方的 uid），Windows 上是 ACL 只允許你的帳號的 named pipe。
以你的使用者身分執行的程式都能使用它，並擁有帳號的完整權限，就像它們也讀得到已解鎖的資料庫一樣。
協定是一行一個 JSON（見 `crates/api/src/wire.rs`），所以其他介面和腳本也能接。

要隨登入自動啟動（systemd user service），用作業系統金鑰庫解鎖（`sealtor init --keystore`），或設定 `SEALTOR_PASSPHRASE`：

```ini
# ~/.config/systemd/user/sealtor.service
[Service]
ExecStart=%h/.local/bin/sealtor daemon --relay <relay.onion:7100>
Restart=on-failure

[Install]
WantedBy=default.target
```

`systemctl --user enable --now sealtor`；記錄（只有網路狀態，不含名字或訊息）用 `journalctl --user -u sealtor` 查看。

### 快速通道（選用，隱私較低）

同一個網路裡的聯絡人之間，可以用部分隱私換取速度：建立 QUIC 直連，協商過程端對端加密並透過 Tor 進行。
之後訊息和檔案會優先走這條路，失敗時自動改回 Tor。
這個功能預設關閉，需要雙方都允許，而且對方會看到你的位址。

```sh
/fast on                 # 總開關（各選項另外設定：/fast lan on|off）
/fast connect bob        # 向 bob 提出；開啟後標題列會出現 ⚡
/fast bob lan off        # 針對單一聯絡人，只能在全域設定的範圍內調整
```

目前只有 `lan` 路徑，打洞和 relay 轉送還在規劃中。詳見 [docs/zh-TW/FAST_PATH.md](docs/zh-TW/FAST_PATH.md)。

### 虛擬身分

虛擬身分是同一台裝置上的另一個帳號，和主帳號完全分開：有自己的金鑰、聯絡人、訊息和 relay 信箱，所以透過它聊天的人無法把它和你連起來。
它是群組聊天的基礎（[docs/zh-TW/GROUPS.md](docs/zh-TW/GROUPS.md)），現在就能用在一對一聊天。

```sh
/persona new club        # 建立虛擬身分，在你的 relay 上開好信箱
/persona use club        # 切換：之後的邀請碼、聯絡人和對話都屬於這個虛擬身分
/persona use main        # 回到主帳號
/persona delete club     # 永久刪除（會要求確認）
```

虛擬身分只用 relay 信箱，永遠不用快速通道。它有自己的 Tor 線路、依自己的隨機排程收信（每 10–15 秒，不會和你的其他帳號同時），而且只讓對方看到「分鐘」，讓 relay 比較難從時間把幾個虛擬身分連在一起。
daemon 和 TUI 會讓所有虛擬身分保持在線；目前沒在看的帳號收到訊息時，會在標題列顯示數量。
在一台裝置建立的虛擬身分會自動出現在你的其他裝置上（那些裝置要開著 daemon 或 TUI），在任何一台刪除，所有裝置都會一起刪除。

### 群組

每個群組都有自己的虛擬身分，所以成員永遠不會知道你的真實帳號，relay 看到的也只是一對一訊息（[docs/zh-TW/GROUPS.md](docs/zh-TW/GROUPS.md)）。上限 50 人，可以傳文字和檔案。

```sh
/group new ann 讀書會             # 以「ann」的名義建立群組（新的虛擬身分；你是管理員）
                                  #   --mode relay|mixed|tor（預設 relay）、--relay <位址>,…（虛擬身分用的 relay）
/group invite 5                   # 可供 5 人使用的邀請碼（加上 manual 則要逐一核准）
/group join <邀請碼> bob          # 以「bob」的名義加入（新的虛擬身分；等管理員放行）
/group                            # 成員、管理員、禁言狀態；名字旁的圖案是金鑰指紋
/group mute bob 60 · /group remove bob · /group approve dee · /group leave    # 見 /group help
/group admin bob · /group demote bob   # 管理員只能處置比自己晚加入的成員
/group takeover                   # 管理員全部失聯：群組 30 天沒有變動後，最資深的成員可以接手
/group fork ann 新讀書會          # 另開新群組，邀請碼私下寄給這個群組的成員
/block bob                        # 在這台裝置上丟棄 bob 的訊息（他看不出來）
```

群組和好友一樣是一個對話：不論目前在哪個帳號，`/chat #club`（虛擬身分的名稱）就能打開，在裡面打字會以那個虛擬身分傳給所有成員。輸入框會以洋紅色標示你用哪個名字發言；在群組對話裡 `/file`、`/files`、`/save` 處理的是群組的檔案。群組的未讀訊息會在頂端顯示成 `#club(n)`。每份副本各自送出，所以 relay 看到的和一對一訊息一樣。
群組的傳輸方式在建立時選定：**relay**（成員看不到你何時在線）、**mixed**（雙方都在線時直連，否則經過 relay；`/group direct off` 可以關掉自己的 onion）或 **tor**（完全不用 relay，但只有同時在線的成員能通訊）。加入有直連的群組時會要求確認。

### 架設 relay

```sh
sudo sealtor-relay init        # onion 金鑰、/etc/sealtor-relay/relay.toml，以及強化過的 systemd 服務
sudo sealtor-relay status      # 位址、健康狀態、記憶體用量、拒絕次數、警告
sudo sealtor-relay monitor     # 管理畫面（見下方）
sudo sealtor-relay reload      # 改完 relay.toml 的容量設定後免重啟套用（或 systemctl reload sealtor-relay）
journalctl -u sealtor-relay -f
```

`init` 只問兩個問題（目錄、記憶體），最後印出要給使用者的 relay 位址；加 `-y` 全部用預設值。
在有 systemd 的機器上以 root 執行時，會安裝 `sealtor-relay.service`：金鑰以 credential 傳入，狀態放在 `/run/sealtor-relay`（tmpfs），服務以臨時使用者執行，不用 swap、不產生 core dump。
不是 root 時只把金鑰和設定寫到 `~/.config/sealtor-relay`，再用 `sealtor-relay run` 啟動。

信箱只存在記憶體，不寫入硬碟。設定在 `relay.toml`（命令列優先，見 `sealtor-relay run --help`）：
`max_total_mib`（預設 256），其中一半保留給每個信箱一定有的保底空間 `mailbox_floor_kib`（預設 32），這也決定 relay 最多接受幾個信箱；單一信箱最多 `max_mailbox_mib`（預設 32）。
不加子命令時照舊依參數執行（Docker 映像檔用的就是這種方式）。
`status`、`monitor`、`reload` 透過狀態目錄裡的 `admin.sock` 和執行中的 relay 溝通：這是只有 relay 的使用者和 root 能開啟的 Unix socket，不會開放到網路上，回應也只有統計數字，不含任何信箱 ID。要管理伺服器上的 relay，就在伺服器上執行：`ssh -t 伺服器 sudo sealtor-relay monitor`。

`monitor` 有五個分頁（按 `1`–`5` 切換）：

| 分頁 | 內容 | 按鍵 |
|---|---|---|
| 總覽 | 健康狀態（onion 服務、外部能否連到、存取模式）、警告（沒用 tmpfs、swap、快滿了、被拒次數）、使用量、一天的活動量 | `t` 自我檢測、`a` 複製位址 |
| 流量 | 投信、收信、被拒與連線數，每 5 分鐘一格 | `h` 切換最近 1 小時或 1 天 |
| 設定 | 各項上限：執行中的值和 `relay.toml` 裡的值，以及哪些要重啟才生效 | `↑↓` `Enter`：修改並寫入設定檔，再自動 reload |
| 通行碼 | 公開或私人、通行碼、打錯的次數 | `p` 切換私人／公開、`n` 換新碼、`v` 顯示、`c` 複製（都會先確認） |
| 記錄 | 最近的警告和通知 | `↑↓` `PgUp` `PgDn` |

**自我檢測**會用一條新的 Tor 線路，從外面連回 relay 自己的位址（和客戶端連進來的方式一樣），送一個不會改動任何東西的請求。流量歷史（24 小時、每 5 分鐘一格）和最近 200 行記錄都只存在 relay 的記憶體裡。修改 `relay.toml` 時會保留檔案裡的註解，而且會先用 relay 讀設定的方式檢查過，才取代原檔。

**私人 relay** 只讓拿到通行碼的人開信箱（任何人仍然可以投信到已存在的信箱，否則聯絡人就寄不到信給信箱主人）：

```sh
sudo sealtor-relay code        # 顯示通行碼（第一次會自動產生）；加 --rotate 換新的
# 在 relay.toml 設定 access = "code"，然後
sudo sealtor-relay reload
```

通行碼是 128 位元的隨機數，猜不到；猜錯會直接斷線，`status` 會統計被拒次數。所有人共用同一組通行碼，這是刻意的設計：如果每人一組，營運者就能看出哪些信箱（主帳號與虛擬身分）屬於同一個人。使用者用 `/relay add <位址> <通行碼>` 加入；營運者 `--rotate` 換碼後，已開好的信箱照常運作，需要開新信箱的人（例如 relay 重啟後）會被要求輸入新碼（`/relay code <位址> <通行碼>`）。群組邀請碼會帶上它建議的私人 relay 的通行碼。

## 運作方式

```
帳號金鑰（只在主裝置）─簽─► 裝置清單 v{n} = [laptop, phone, …]
                     └簽─► DeviceCert（每台裝置）─► 裝置金鑰 ─簽─► DeviceBundle（Olm 金鑰）

送出 ─► 對方有位址？─是─► 經 Tor 直連 ─► ACK ─► 已送達
            │                  │ 失敗
            否                 ▼
            └──────────► 存進對方所有 relay 信箱 ─► 存在 relay
                               │ 全部失敗
                               ▼
                       留在 outbox，指數退避重試
```

- 每則訊息只用 Olm 加密一次，再包進 sealed-sender 信封（X25519 + HKDF + ChaCha20-Poly1305），補到 1 / 4 / 16 / 64 KiB，存進 outbox；重試時原樣重送。
- 有信箱時，邀請碼不含 onion 位址；位址只以加密方式給已接受的聯絡人。
- 刪除聯絡人或撤銷裝置時，會輪換你的 onion 位址與信箱，並把新的加密送給其他人。
- 信箱 id 是 fetch secret 的雜湊：聯絡人只能投遞，只有你能取信。信箱要由擁有者取信才會在 relay 上註冊，內容最多保存 7 天。

完整細節：[協定規格](docs/zh-TW/PROTOCOL.md) · [威脅模型](docs/zh-TW/THREAT_MODEL.md) · [審計準備](docs/zh-TW/AUDIT.md)

## 專案結構

```
crates/
  proto/      線路格式：Frame / Envelope / Sealed / Routes，長度前綴 + postcard（協定 v6）；token bucket
  crypto/     帳號／裝置金鑰、DeviceCert、DeviceBundle、簽章裝置清單、Olm（vodozemac）、
              sealed-sender 信封、安全碼、救援詞
  transport/  Transport trait；TcpTransport（開發用）、ArtiTransport（Tor，feature `tor`）、LazyTransport
  storage/    SQLCipher 資料庫與 migrations
  platform/   平台差異：資料目錄、金鑰庫、程序強化
  core/       跨平台核心：指令 API、事件串流、start / pause / resume 生命週期
  api/        所有介面共用的客戶端 API：在行程內，或透過 `sealtor daemon` 的本機 socket
  app/        桌面前端共用的啟動流程：密碼／金鑰庫、Tor bootstrap、啟動網路
  cli/        `sealtor` 命令列客戶端
  tui/        `sealtor-tui` 終端機介面（ratatui）
  relay/      `sealtor-relay` 純記憶體信箱中繼
  ffi/        行動端函式庫（.so / .a，含 Tor）；之後以 UniFFI 接 Kotlin / Swift
docs/         協定、威脅模型、審計準備（英文與繁體中文）
fuzz/         cargo-fuzz 目標
docker/       開發、交叉編譯、fuzz、可重現建置、Tor 測試用映像檔
third_party/  內附的 sysinfo，修了一個 iOS 問題（見 third_party/README.md）
```

## 開發

全部在 Docker 內進行，本機不需要 Rust。編譯器版本固定在 `rust-toolchain.toml`。

```sh
docker compose run --rm dev cargo test --workspace
docker compose run --rm dev cargo clippy --workspace --all-targets --features sealtor-core/fuzzing -- -D warnings
docker compose run --rm dev cargo fmt --all
```

| 檢查 | 指令 |
|---|---|
| Fuzzing（nightly cargo-fuzz，預設每個目標 60 秒） | `docker compose --profile fuzz run --rm fuzz [秒數]` |
| 私有 Tor 網路端對端測試（[chutney](https://gitlab.torproject.org/tpo/core/chutney)） | `docker compose --profile e2e run --rm e2e` |
| 可重現的 release 建置（輸出 `SHA256SUMS`） | `docker compose --profile repro run --rm repro` |
| 相依套件漏洞、授權、來源 | `cargo deny check` |
| 公共 Tor 網路長時間測試 | `SOAK_RELAY=<relay.onion:7100> docker compose --profile soak up -d soak` |

### 本地展示網路

```sh
docker compose up -d --build relay client-a client-b     # 容器間走一般 TCP，不匿名
docker attach sealtor-client-b                           # /id，複製邀請碼（離開：Ctrl-P Ctrl-Q）
docker attach sealtor-client-a                           # /add <邀請碼> bob，然後 /msg bob 你好
```

改走公共 Tor 網路：

```sh
docker/tor-setup.sh      # 一次性：relay onion 金鑰放 dev-secrets/，RELAY_ONION 寫進 .env
docker compose -f docker-compose.yml -f docker-compose.tor.yml up -d --build relay client-a client-b
```

第一次 Tor bootstrap 約 30–60 秒；新的 onion service 還要再約 30–60 秒才連得到。

### 跨平台建置

| 平台 | 產物 | 怎麼建 |
|---|---|---|
| Linux x86_64 | `sealtor`、`sealtor-tui`、`sealtor-relay` | `cargo build --release` 或 Docker |
| Windows x86_64 | 以上的 `.exe` | CI（MSVC）；本機 `docker compose --profile cross run --rm cross docker/cross/build.sh windows`（MinGW） |
| macOS | 同 Linux | CI（macOS runner） |
| Android（僅編譯檢查，不發佈） | `libsealtor_ffi.so`（arm64-v8a、x86_64） | CI；本機 `docker compose --profile cross run --rm cross docker/cross/build.sh android` |
| iOS（僅編譯檢查，不發佈） | `libsealtor_ffi.a`（實機、模擬器） | CI（macOS runner） |

### 持續整合

| 時機 | 執行內容 |
|---|---|
| push 到 `main`、對 `main` 開 PR | fmt、clippy、測試、相依套件檢查 |
| 每週 | 再加 chutney e2e、fuzzing |
| `v*` tag | 全部（五平台建置、可重現建置），通過後建立 GitHub Release（壓縮檔 + `SHA256SUMS`） |
| 手動（Actions → Run workflow） | 全部，但不發版 |

### 本機資料檔

| 檔案 | 內容 |
|---|---|
| `sealtor.db` | SQLCipher 資料庫（金鑰 = Argon2id(密碼, salt)，或來自作業系統金鑰庫） |
| `sealtor.kdf` | Argon2id 參數與 salt（非機密） |
| `sealtor.keystore` | 金鑰存在作業系統金鑰庫時才有，記錄項目名稱 |
| `sealtor-tui.log` | TUI 記錄檔 |
| `sealtor.lock` | 有行程開著帳號時會被鎖住 |
| `sealtor.sock` | `sealtor daemon` 的本機 socket（Unix），執行期間存在 |
| `personas/<id>/` | 每個虛擬身分一個資料目錄（有自己的 `sealtor.db`；金鑰存在主資料庫裡） |

## 進度與規劃

M1–M7 全部完成：CLI 傳訊、Argon2id 與更換密碼、relay 信箱、Arti onion service、
邀請與 Olm 端對端加密、多裝置、sealed sender 與速率限制、私有 Tor 網路 e2e 測試與五平台 CI，
另外加上終端機介面。詳見 [CHANGELOG.md](CHANGELOG.md)。

接下來：

- 第三方安全審計；
- Android 與 iOS App（UniFFI 綁定、平台金鑰庫、背景收信）；
- Arti 的 onion client authorization 穩定後啟用；
- 更多平台的可重現建置；
- 群組聊天：每個群組使用專屬、用完即丟的虛擬身分，relay 只看到一對一流量（設計：[docs/zh-TW/GROUPS.md](docs/zh-TW/GROUPS.md)）。

## 貢獻與安全

歡迎貢獻，請見 [CONTRIBUTING.md](CONTRIBUTING.md)。
發現安全漏洞請依 [SECURITY.md](SECURITY.md) 私下回報，不要開公開的 issue。

## 授權

以 [Apache License 2.0](LICENSE-APACHE) 或 [MIT 授權](LICENSE-MIT) 雙重授權，由你任選其一。
除非你另外明確聲明，你有意提交並納入本專案的任何貢獻（依 Apache-2.0 授權的定義），
都將以上述雙重授權釋出，不附加任何其他條款或條件。
