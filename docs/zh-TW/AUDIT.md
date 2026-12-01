# 審計準備

[English](../AUDIT.md) | **繁體中文**

給第三方審計員（或自我審查）的入口：範圍、怎麼重現每一項檢查、每條規則由哪個測試驗證、已知例外。
設計依據是 [PROTOCOL.md](PROTOCOL.md) 與 [THREAT_MODEL.md](THREAT_MODEL.md)。

## 1. 範圍

| 優先 | 檔案 | 內容 |
|---|---|---|
| 高 | `crates/core/src/e2ee.rs` | 封裝與拆封、所有接收端授權規則（PROTOCOL §4） |
| 高 | `crates/crypto/src/sealed.rs` | Sealed-sender 信封（Ed25519→X25519、HKDF、ChaCha20-Poly1305、補位） |
| 高 | `crates/crypto/src/lib.rs`、`crates/crypto/src/olm.rs` | Cert、Bundle、DeviceList 簽章格式；救援詞；Olm 包裝；安全碼 |
| 中 | `crates/core/src/lib.rs` | 連結、撤銷、輪換、救援流程；fallback key 輪換 |
| 中 | `crates/core/src/invite.rs` | 邀請碼、連結碼 |
| 中 | `crates/core/src/files.rs` | 檔案區塊：檢查、完成判定、檔名清理 |
| 中 | `crates/storage/src/lib.rs` | 交易邊界、token 兌換、清單版本、SQLCipher 初始化 |
| 中 | `crates/relay/src/` | 信箱註冊、租約、限制 |
| 低 | `crates/core/src/net.rs`、`crates/transport/` | 傳輸、重試、速率限制 |
| 外部 | `third_party/sysinfo-0.38.4` | 只改了一個函式（見 `third_party/README.md`） |

建議特別檢查的設計決定：

1. 用同一把裝置 Ed25519 金鑰做簽章，並轉成 X25519 解信封（§2.1）。
2. 連結時新裝置就地切換身分（`accept_link`、`Inner::set_me`）。
3. 裝置清單「版本較新者勝」，以及救援時以時間當版本（`init_recovered`）。
4. 拒收前完全不寫入的保證（`Store::atomic`；fuzz 以 `state_fingerprint` 檢查）。

## 2. 重現所有檢查

全部在 Docker 內，本機不需要 Rust。

| 檢查 | 指令 |
|---|---|
| 單元、整合、屬性測試 | `docker compose run --rm dev cargo test --workspace` |
| Lint | `docker compose run --rm dev cargo clippy --workspace --all-targets --features sealtor-core/fuzzing -- -D warnings` |
| Fuzz（nightly） | `docker compose --profile fuzz run --rm fuzz 3600`（每個目標 1 小時） |
| 私有 Tor 網路 e2e | `docker compose --profile e2e run --rm e2e` |
| 相依套件（漏洞、授權、來源） | `cargo deny check`（設定在 `deny.toml`，CI 用 cargo-deny-action） |
| 可重現建置 | `docker compose --profile repro run --rm repro`，跑兩次後比對 `target/repro/SHA256SUMS` |
| 公共 Tor 長時間測試 | `docker compose --profile soak up -d soak`；`scripts/soak_report.py` 產生統計 |

## 3. 接收端規則與測試對照

每條 `refuse!` 都有一則刻意偽造的訊息，證明它會被擋下、而且原因正確：
`crates/core/src/e2ee/tests/rules.rs`（`rules_for_*`）。另外 `fuzzing.rs` 的屬性測試與 `fuzz/` 目標檢查整體不變條件。

| 規則（拒收原因） | 測試 |
|---|---|
| not addressed to this device | `rules_for_a_known_contact_device` |
| message id already used | `rules_for_a_known_contact_device` |
| malformed ciphertext | `rules_for_a_known_contact_device` |
| no session with this sender | `rules_for_unknown_devices` |
| cannot decrypt | `rules_for_unknown_devices` |
| malformed payload | `rules_for_a_known_contact_device` |
| header does not match payload | `rules_for_a_known_contact_device` |
| invalid device bundle / bundle belongs to another account / device is not on its account's device list（intro 檢查） | `rules_for_a_known_contact_device` |
| bundle belongs to another device | `impersonating_a_known_device_is_refused` |
| unexpected link message | `rules_for_a_known_contact_device` |
| sender account mismatch | `fuzzing::tests::*`（屬性測試） |
| new session with an untrusted identity key | `impersonating_a_known_device_is_refused` |
| identity key does not match the bundle | `rules_for_unknown_devices`、`rules_for_linking` |
| device is not on its account's device list（已知帳號的新裝置） | `rules_for_unknown_devices`（含「版本較新則接受」的對照組） |
| contact request without an invite | `request_without_invite_is_refused` |
| invite unknown, already used or expired | `invite_admits_exactly_one_device`、`removed_contact_cannot_come_back_with_old_invite` |
| unknown sender | `rules_for_unknown_devices` |
| plain text from an own device | `rules_for_own_devices` |
| sync message from another account | `rules_for_a_known_contact_device`、`rules_for_files`、`fuzzing::tests::authorization_by_sender_and_content` |
| sync of our own account | `rules_for_own_devices` |
| invalid device list | `rules_for_a_known_contact_device`、`rules_for_linking` |
| link without introduction | `rules_for_linking` |
| no matching link request | `rules_for_linking`、`linking_needs_the_code_and_the_primary` |
| this device already has contacts | `rules_for_linking` |
| cert is not for this device | `rules_for_linking` |
| cert is not from the sender's account | `rules_for_linking` |
| file from an own device | `rules_for_files_from_own_devices` |
| invalid file description | `rules_for_files` |
| file id already used | `rules_for_files` |
| invalid file chunk | `rules_for_files` |

**結構上不可達**（保留作縱深防禦，請審計員確認推論）：

| 規則 | 為何不可達 |
|---|---|
| introduction does not match the known device | intro 的裝置 id 必須等於寄件裝置（先檢查）；id 是公鑰前 16 位元組，換公鑰需要 128 位元前綴碰撞 |
| device was removed from its account | 套用清單時就刪除被移除的裝置，之後它是未知裝置（「no session」） |
| unknown device for this contact | 同上的前綴論證；只有「沒有任何裝置也沒有清單」的聯絡人列才可能觸發 |
| own account without a device list | 開啟資料庫時一定會建立 self 列與清單 |
| 第二次 unexpected link message、accept_link 的 sender account mismatch | 先前的檢查已對這些輸入返回 |

量測方式：暫時讓 `refuse!` 印出原因後跑完整測試，再與程式中所有 `refuse!` 比對（2026-12-01：可達規則全部被觸發）。

## 4. 已知例外與限制

- `deny.toml` 忽略 3 則 RustSec 公告，每則附理由與移除條件：rsa 私鑰時間側通道（Arti 只做驗證）、SQLite `-wal` CVE（需本機寫入權限、SQLCipher 尚無修正版）、curve25519-dalek AVX-512（只在 nightly 編譯）。
- 已知限制見 THREAT_MODEL §5。
- fuzz 的 `envelope` 目標覆蓋率低是預期的：隨機輸入過不了 AEAD。深層邏輯由 `sealed`、`payload` 目標負責。
