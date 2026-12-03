# SealTor 協定規格（協定 v6、資料庫 schema v15）

[English](../PROTOCOL.md) | **繁體中文**

本文件描述線路格式、密碼學結構與**每一條接收端驗證規則**，是審計時對照實作的依據。
若程式碼與本文件不一致，視為錯誤（不論錯的是哪一邊）。

符號：`‖` 串接；`BE64(x)` 為 8 位元組大端序；`postcard(x)` 為 [postcard](https://docs.rs/postcard) 序列化；
`H16(pk)` 為 32 位元組公鑰的前 16 位元組（`AccountId` / `DeviceId`，只當查詢鍵用，所有信任判斷都比對完整公鑰）。

---

## 1. 金鑰與身分

| 金鑰 | 演算法 | 位置 | 用途 |
|---|---|---|---|
| 帳號金鑰 AccountKey | Ed25519 | **只在主裝置**的加密資料庫 | 簽 DeviceCert、DeviceList |
| 裝置金鑰 DeviceKey | Ed25519 | 每台裝置的加密資料庫 | 簽 DeviceBundle；轉成 X25519 解 sealed-sender 信封 |
| Olm identity / fallback | Curve25519（vodozemac） | Olm account pickle（加密資料庫內） | Olm 3DH 建 session |
| Onion 服務金鑰 | Ed25519 種子 | 加密資料庫 | 固定 `.onion` 位址，可輪換 |
| 信箱 fetch secret | 32 位元組隨機 | 加密資料庫 | 向 relay 證明擁有信箱 |
| 資料庫金鑰 | Argon2id(密碼, salt) 或平台金鑰庫的 32 位元組 | 不落地 | SQLCipher raw key |

### 1.1 DeviceCert（帳號 → 裝置）
```
簽章內容 = "sealtor-device-cert-v1" ‖ account_pub ‖ device_pub ‖ BE64(issued_at_ms) ‖ device_name(UTF-8)
DeviceCert { account_pub, device_pub, device_name, issued_at_ms, signature = Ed25519(AccountKey, 簽章內容) }
```

### 1.2 DeviceBundle（裝置 → Olm 金鑰）
```
簽章內容 = "sealtor-device-bundle-v1" ‖ device_pub ‖ olm_identity ‖ olm_fallback
DeviceBundle { cert, olm_identity, olm_fallback, signature = Ed25519(DeviceKey, 簽章內容) }
```
`verify()` = cert 簽章有效 **且** bundle 簽章由 `cert.device_pub` 驗證通過。

### 1.3 DeviceList（帳號目前所有裝置）
```
devices 先排序、去重
簽章內容 = "sealtor-device-list-v1" ‖ account_pub ‖ BE64(version) ‖ BE64(len) ‖ device_pub_1 ‖ … ‖ device_pub_n
DeviceList { account_pub, version, devices, signature = Ed25519(AccountKey, 簽章內容) }
```
- 版本只能前進；接收端只存 `version` **嚴格大於**已存版本的清單（`set_device_list`）。
- 套用新清單時，刪除該帳號所有 `device_pub` 不在清單上的裝置（session、路由、outbox 一併刪除）。
- **聯絡人**的新清單（來自 intro、`DeviceList`、`Contact` 同步或邀請碼）如果多了前一份清單沒有的裝置，或來自用救援詞救回的帳號（`version` ≥ 10^12，這是時鐘值，從 1 往上數的一般清單永遠到不了，而且清單上沒有任何先前的裝置），就會通知使用者（`ContactDevicesChanged`），並取消這位聯絡人的「已驗證」。拿到對方帳號金鑰或救援詞的人也會做出一樣的事，所以必須重新比對安全碼。第一次得知某個帳號的清單不算變動。
- `list_covers(list, bundle)` = 清單簽章有效 ∧ `list.account_pub == bundle.cert.account_pub` ∧ 清單含 `bundle.cert.device_pub`。

### 1.4 安全碼
```
(lo, hi) = 兩個 account_pub 依位元組排序
h = SHA-512("sealtor-safety-number-v1" ‖ lo ‖ hi)
安全碼 = h 每 5 位元組一組、取前 12 組，每組 (大端整數 mod 100000) 補零成 5 位數，空白分隔
```

---

## 2. 線路格式

每條連線傳一串 frame：`BE32(長度) ‖ postcard(Frame)`，長度上限 256 KiB。

```
Frame =
  Hello { version: u16 }                 連線端第一個 frame（client↔client），version 必須 = 6
  Envelope { envelope: bytes }           一則 sealed-sender 信封
  Ack { message_id }                     接收端已持久化該訊息
  Reject { message_id, reason }          接收端永久拒收，寄件端停止重試
  Error { reason }                       協定層錯誤，之後關閉連線
  MailboxPut { mailbox_id, blob }        → MailboxPutOk | Error
  MailboxFetch { secret, max }           → MailboxItems { items: [{seq, blob}] }（不刪除；同時註冊/續約信箱；
                                           最多 100 項、blob 合計 192 KiB，但至少一項，確保回應放得進一個 frame）
  MailboxAck { secret, up_to_seq }       → MailboxAckOk（刪除 seq ≤ up_to_seq）
  MailboxClose { secret }                → MailboxClosed（刪除整個信箱）
```
`mailbox_id = SHA-256("sealtor-mailbox-v1" ‖ secret)[..16]`。

### 2.1 Sealed-sender 信封
```
inner      = postcard(Sealed { message_id, sender_device, recipient_device, kind: u8, ciphertext })
padded     = BE32(len(inner)) ‖ inner ‖ 0x00…   補到 bucket − 48 位元組
bucket     ∈ {1024, 4096, 16384, 65536}，取能容納的最小者
R          = 收件裝置 Ed25519 公鑰轉 Montgomery（拒絕小階點）
e          = 隨機 32 位元組；E = X25519(e, 基點)
S          = X25519(e, R)；S 全零則拒絕
okm        = HKDF-SHA256(salt = E ‖ recipient_device_pub, ikm = S, info = "sealtor-sealed-sender-v1", 44 位元組)
key, nonce = okm[0..32], okm[32..44]
envelope   = E ‖ ChaCha20-Poly1305(key, nonce, aad = "sealtor-sealed-sender-v1", padded)
```
接收端：長度必須等於某個 bucket；解密失敗、長度欄位越界、或補位不全為 0 → 丟棄。
私鑰側使用 `SigningKey::to_scalar_bytes()`（與 libsodium `crypto_sign_ed25519_sk_to_curve25519` 相同）。

### 2.2 Olm 層
- vodozemac Olm（`SessionConfig::version_1()`），每對裝置一條雙棘輪。
- 新 session 以對方 bundle 的 identity + **fallback** key 建立（沒有一次性金鑰伺服器）。
- Fallback key 每 7 天輪換：重新簽 bundle，並把所有已知裝置標記為需要重新介紹，讓新 bundle 隨下一則訊息送出。
  被取代的 key 再保留一個週期（涵蓋 7 天有效的邀請與途中的訊息），之後刪除，因此任何 fallback 私鑰最多可用 14 天。
- `kind` 0 = pre-key 訊息（建 session），1 = 一般訊息。
- 每則訊息只做一次 Olm 加密：內層訊息（`postcard(Sealed)`）存在 outbox，重試時沿用，棘輪不會因重試前進。
- 外層的 sealed-sender 信封（§2.1）**每次送出都重新產生**：每次直連、每次重試、每個 relay 信箱都用新的臨時金鑰。因此 relay 互相比對手上的資料時，同一則訊息的各份副本沒有任何相同的位元組。（schema v11 之前寫入 outbox 的項目存的是整個信封，會原樣送出。）

### 2.3 Payload（Olm 明文）
```
Payload {
  message_id,            必須等於 Sealed.message_id
  sender_account,        H16(寄件帳號公鑰)
  counter, sent_at_ms, hlc,
  intro: Option<Intro>,  session 未確認（尚未收到對方訊息）或對方需要重新介紹時附上
  content: Content,
}
Intro { bundle: DeviceBundle, list: DeviceList, token: Option<[u8;16]>, routes: Routes }
Routes { version, address: Option<String>, mailboxes: [(relay 位址, mailbox_id)] }

Content =
  Text(String)                              給聯絡人的文字
  Routes(Routes)                            我的路由（變更時、或作為加好友請求/自我介紹）
  DeviceList(DeviceList)                    我的帳號裝置變了
  SentText { peer, text }                   ┐
  Contact(ContactSync)                      │ 只能來自自己帳號的其他裝置
  ContactRemoved(AccountId)                 ┘
  Link(Link)                                只能送給等待連結的新裝置
  File(FileOffer)                           給聯絡人的檔案（見 §2.4）
  SentFile { peer, file: FileOffer }        只能來自自己帳號的其他裝置
  FileChunk { file_id, index: u32, data }   寄件帳號某個檔案的第 [index × 48 KiB, …) 位元組
  FastOffer(FastOffer)                      ┐ 快速通道協商（FAST_PATH.md）；只限聯絡人之間，
  FastAnswer(FastAnswer)                    ┘ 自己的裝置之間不使用
  Removed14 … Removed29                     0.3.x 虛擬身分與群組訊息的佔位類型；一律拒收
  SeqState(SeqState)                        序號狀態與送達確認（§8.3）；只接受已知裝置寄來的
FastOffer   { session: [u8;16], cert: QUIC 憑證的 SHA-256, candidates: [FastCandidate]（≤ 16）, expires_ms }
FastAnswer  { session, cert: Option<…>（None = 拒絕）, candidates: [FastCandidate] }
FastCandidate { path: lan|upnp|direct|relayed, addr: "ip:port"（≤ 64 位元組；`lan` 必須是私有或 loopback IPv4） }
FileOffer   { file_id: [u8;16], name, size: u64, sha256: [u8;32], chunks: u32 }
ContactSync { account, name, verified, list: Option<DeviceList>, devices: [DeviceInfo] }
DeviceInfo  { bundle, routes, intro_token: Option<[u8;16]> }
Link        { token, cert: DeviceCert, list: DeviceList, devices: [DeviceInfo] }
```

### 2.4 檔案
檔案以一般訊息傳送，所以加密、封裝、投遞、重送與去重都和文字訊息完全相同：
- 寄件端切成每塊 48 KiB 的 `FileChunk`（最後一塊可較短）。每塊都填滿最大的信封（64 KiB），因此信封只透露「有幾塊」；
- 一則 `File` 訊息描述這個檔案，也是對話中顯示的那一則。它排在所有區塊之後送出，但可能比區塊早到、夾在中間或最後才到；
- 檔案以 `(寄件帳號, file_id)` 識別，區塊只能屬於「同一個寄件帳號」的檔案；
- 上限 16 MiB（342 塊）；`name` 必須是單一路徑元件、不含控制字元、最長 255 位元組、不以 `.` 開頭；
- 描述與所有區塊都到齊後，接收端檢查大小與 SHA-256，標記為完整或損壞。只有完整的檔案能儲存。檔案留在資料庫中，直到使用者另存一份。

不支援檔案的舊版 client 會把這些訊息當成格式錯誤的 payload 拒收。

---

## 3. 帶外交換的代碼

| 代碼 | 格式 | 內容 | 有效期 |
|---|---|---|---|
| 邀請 | `sealtor4:` + base64url(postcard(Invite)) | `Invite { bundle, list, token, routes(version 0) }` | 7 天，綁定第一個兌換的**帳號** |
| 連結碼 | `sealtor-link1:` + base64url(postcard(LinkRequest)) | `LinkRequest { bundle, token, routes }` | 10 分鐘 |

- 邀請解碼時驗證 bundle 簽章與 `list_covers(list, bundle)`。
- 有 relay 信箱時，邀請**不含** onion 位址（只在加密通道內給已接受的聯絡人）。
- 連結碼的 bundle 是新裝置用一次性臨時帳號簽的；主裝置只信任其中的 `device_pub` 與 Olm 公鑰（由裝置金鑰簽章綁定）。

---

## 4. 接收端處理（`e2ee::open`）

所有檢查在**任何寫入之前**完成；寫入在單一交易內（`Store::atomic`）。任何一條不成立 → 拒收（直連回 `Reject`，信箱來源則丟棄），資料庫不變。

### 4.1 拆封與解密
1. 拆信封（§2.1），失敗：直連回 `Error` 並關閉；信箱來源丟棄。
2. `recipient_device` = 本裝置，且 `sender_device` ≠ 本裝置。
3. 去重：已存在同 `message_id` 且同寄件裝置 → 回 `Ack`、不處理；同 id 不同寄件裝置 → 拒收。
4. 解密：
   - 寄件裝置已知：依序嘗試已存 session（pre-key 訊息只試 session id 相符者）；
   - 都不行且是 pre-key 訊息：用本機 Olm account 建 inbound session。解得開 = 寄件者確實持有該 identity key（記為 `new_session_key`）。
   - 否則拒收。
5. `Payload` 解碼成功，且 `payload.message_id == Sealed.message_id`。
6. 若有 `intro`：bundle 簽章有效、`H16(cert.device_pub) == sender_device`、`H16(cert.account_pub) == sender_account`、`list_covers(intro.list, intro.bundle)`。

### 4.2 連結訊息（`Content::Link`）
只有在寄件裝置未知、且 `sender_account` ≠ 本帳號時才處理，另外需要：
- 有 intro，且 `new_session_key == intro.bundle.olm_identity`；
- 本裝置有未過期的連結 token，且等於 `link.token`；
- 本裝置沒有任何聯絡人、也沒有其他自己的裝置；
- `link.cert` 簽章有效、`cert.device_pub == 本裝置公鑰`、`cert.account_pub == intro.bundle.cert.account_pub`；
- `link.list` 簽章有效、屬於同一帳號、同時包含本裝置與寄件裝置；
- `H16(cert.account_pub) == sender_account`。

通過後：換成新帳號（裝置金鑰與 Olm 金鑰不變、bundle 以新 cert 重簽），存下清單、主裝置（標記需重新自我介紹）與 `link.devices` 中通過驗證者，並向它們自我介紹。

### 4.3 一般訊息的授權
令 `account = sender_account`、`is_self = (account == 本帳號)`、`row` = 該帳號的聯絡人列（自己帳號為隱藏的 self 列）。

| 情況 | 條件 |
|---|---|
| **已知裝置** | 存的帳號 = `account`；若有 intro，其 cert 的 device_pub 與 account_pub 必須與已存 cert 相同；若是新 session，`new_session_key` 必須等於 intro 裡的 Olm identity（沒有 intro 時則為已存的；intro 的 bundle 由同一把裝置金鑰簽章，因此裝置可以換 Olm 金鑰）；若已存清單存在，該裝置必須在清單上 |
| **已知帳號的新裝置** | 必須有 intro；`new_session_key == intro.bundle.olm_identity`；cert 的 account_pub = 已知的帳號公鑰（自己帳號為本機 cert 的 account_pub）；裝置必須在「已存清單與 intro 清單中版本較新者」上 |
| **陌生帳號** | 必須有 intro 且不是自己帳號；`new_session_key == intro.bundle.olm_identity`；intro.token 必須能兌換本機未過期、未被其他帳號用過的邀請 token |
| 無 intro 的未知裝置 | 拒收 |

內容限制：
- `Text` 與 `File` 不可來自自己的裝置；
- `SentText`、`SentFile`、`Contact`、`ContactRemoved` 只能來自自己的裝置，且 `Contact` / `ContactRemoved` 不可指向自己帳號；
- `File` / `SentFile`：`size` ≤ 16 MiB、`chunks` = ⌈size / 48 KiB⌉、`name` 已是乾淨的名稱（§2.4）；同一檔案不可已有描述；
- `FileChunk`：不可為空、≤ 48 KiB、`index` < 342；已知描述時，`index` < `chunks` 且長度必須剛好等於該塊應有的長度；
- `DeviceList` 的 account_pub 必須等於寄件帳號公鑰且簽章有效；
- `Link` 走 §4.2，出現在這裡一律拒收；
- `Removed14` … `Removed29` 一律拒收；
- `SeqState` 只接受已知裝置寄來的，且格式正確（§8.3）；

### 4.4 套用（同一交易內）
1. 陌生帳號：建立聯絡人（名稱取自裝置名稱，只留英數與 `-_`、最長 32 字，重名加後綴）。
2. intro 的清單 → `apply_device_list`；intro 的 bundle 與路由 → 存入（路由只在版本較新時覆蓋）。
3. 內容：
   - `Routes`：更新寄件裝置的位址與信箱（版本較新時）；
   - `DeviceList`：`apply_device_list`，若自己帳號的新清單不含本裝置，發出「本裝置已被移除」事件；
   - `Contact`：合併——帳號公鑰前 16 位元組須等於 `account`，裝置須通過 bundle 簽章、屬於該帳號且在清單上；新認識的裝置會收到我們的自我介紹；
   - `ContactRemoved`：刪除該聯絡人，並輪換自己的路由（§5）；
   - `File` / `SentFile`：存描述（先前收到、超出 `chunks` 的區塊會刪除）；`FileChunk`：存區塊。
   - `SeqState`：§8.5（確認、補送、回覆 `gone`）與 §8.4（`sent`、`gone`）。
   - 來自在本機被封鎖的帳號（`blocked` 資料表）：`Text`、`File` 和 `FileChunk` 照常確認收到，但不儲存（只留去重用的空紀錄）也不顯示；其他內容照常處理。
4. 存 Olm session（與更新後的 Olm account），存訊息（`SentText` 與 `SentFile` 存成該對話中的「我送出的」訊息；`FileChunk` 只存訊息本身、不存資料，用來辨認重送）。
   若這則訊息讓某個檔案到齊，就檢查雜湊並回報完整或損壞。
   若 `counter` 的第 63 位元有設，寄件裝置就算支援 §8；有編號的訊息（`Text`、`SentText`、`File`、`SentFile`、`FileChunk`）會記下序號（§8.4），被封鎖帳號寄來的也一樣。
5. 若寄件裝置原本未知：回送我們的路由（同時確認 session）。
6. 若聯絡人（非自己帳號）的裝置集合有變：把該聯絡人同步給自己的其他裝置。

---

## 5. 路由與信箱

- 路由版本取自 HLC tick，恆 > 0；邀請內的版本為 0，任何更新都會蓋過它。
- **輪換**（`/rotate`、刪除聯絡人、撤銷裝置、收到 `ContactRemoved`）：每個 relay 換一個新信箱（舊的標記 retired），完整模式另換 onion 金鑰；新路由加密送給所有剩下的聯絡人裝置與自己的其他裝置。
- 舊信箱繼續讀取 24 小時，之後送 `MailboxClose` 並從本機刪除。
- relay 端：`MailboxFetch` 註冊或續約信箱（租約 30 天）；投遞到未註冊或租約過期的信箱一律拒絕。
- 線路：取信、確認和關閉自己的某個信箱時，使用該信箱專屬的 Tor 線路（隔離鍵為 `fetch`、relay、mailbox_id）；存信時每個目標信箱各用一條（`deposit`、relay、mailbox_id）；直連則每個位址各用一條。隔離鍵不同的連線永遠不會共用線路。
- 直連不上的裝置，如果有 relay 信箱，接下來 5 分鐘直接投到它的信箱，不先試直連。
- 送往同一台裝置的訊息依序送出（依 HLC）：同一台裝置有較早的訊息在等重試時，較晚的都不送；relay 拒收某一則時，這一輪就不再存入它之後的訊息。因此即將被連結的裝置一定會先收到 `Link`（§4.2），才收到帳號的其他訊息；否則它會把那些訊息當成陌生人寄來的而拒收。

## 6. Relay 限制（預設值）

**私人 relay**（`access = "code"`）：對 relay 還沒有的信箱送 `MailboxFetch` 時，該連線必須先送出 `Access { code }`，附上 relay 的 128 位元通行碼（以常數時間比對）；否則，或通行碼錯誤時，relay 回 `Error { "access code required or wrong" }` 並關閉連線。投信、讀取已存在的信箱、確認與關閉都不需要通行碼。客戶端讀取前會先送出它對該 relay 的通行碼；被拒後就不再使用那台 relay，直到使用者提供新的通行碼。通行碼的寫法是 `sealtor-relay-code1:` 加上 32 個十六進位數字。

| 項目 | 值 |
|---|---|
| 同時連線 | 1024 |
| 每連線 frame 速率 | 突發 500、每秒 50 |
| 每信箱投遞速率 | 突發 300、每秒 2 |
| 單一 blob | 64 KiB |
| 單次 fetch 回應 | 100 項、blob 合計 192 KiB（至少一項） |
| 每信箱項目數 | 1000 |
| 每信箱容量 | 32 MiB |
| 總記憶體 | 256 MiB：一半保留給各信箱的保底，一半共用 |
| 每信箱保底（一定有） | 32 KiB |
| 信箱數 | 總記憶體的一半 ÷ 保底（預設 4096），最多 100,000 |
| 項目存活 | 7 天 |
| 信箱租約 | 30 天 |

信箱超出保底的部分使用共用的那一半。大量註冊信箱的人可以用光共用空間和剩下的信箱名額，
但用不到先前已註冊信箱的保底。relay 會回 `mailbox full` 或 `relay full`，寄件端把項目留在
待送佇列並重試。管理者可用 `--max-total-mib`、`--max-mailbox-mib`、`--mailbox-floor-kib` 調整。

Client 端 onion listener：同時 32 條連線；每連線突發 200、每秒 20 個信封。

## 7. 本機儲存

- SQLCipher 4，raw key（不使用 SQLCipher 內建 PBKDF2）。
- 密碼模式：Argon2id，桌面預設 m = 64 MiB、t = 3、p = 1；salt 與參數存在 `sealtor.kdf`（非機密）。
- 更換密碼：先寫 `sealtor.kdf.new` → rekey → rename，中途當機下次開啟時自動復原。
- 所有寫入以 SAVEPOINT 包成交易；訊息與其 Olm 狀態一起提交或一起回滾。
- 檔案（送出與收到的）存在資料庫內，和訊息一樣靜態加密；另存出去的副本就是一般檔案，不再受 SealTor 保護。刪除聯絡人時，該對話的檔案一併刪除。
- 0.3.x 的資料庫可能還留有虛擬身分與群組的資料表（`personas`、`groups`、`group_*`）以及 `local_account.persona` 欄位。這些都保留下來，讓虛擬身分的資料仍能用舊版讀取，但程式已不再讀取它們。

---

## 8. 對話序號與補送

**問題。** 副本一旦存進 relay 信箱，寄件端就不再重試（`Relayed`，§5）。relay
只把它放在記憶體裡，預設保存 7 天（§6），重啟就會遺失。收件端離線更久，或
relay 中途重啟，這則訊息就永遠到不了，而且雙方都不會知道。`Payload.counter`
看不出來：它計算的是寄件裝置寄給所有人的所有訊息，收件端看到的號碼本來就不連續。

**目標。** 讓 relay 只是暫存區，不再是唯一的一份。寄件端保留寄出的訊息，直到
收件裝置確認收到；收件端能發現缺了什麼；任何一方都能啟動補送。雙方不需要同時
在線：以下所有內容也都能經由信箱傳遞。

### 8.1 序號
- 每一**對裝置**（寄件裝置 S、收件裝置 R）有自己的序號，從 1 開始。這和 Olm
  session、outbox 一樣以裝置對為單位。之後才連結的裝置，新的裝置對也從 1
  開始，所以永遠不會去要它存在之前寄出的訊息。
- 要編號的：所有以 `Text`、`File`、`FileChunk` 類型儲存的訊息，包括寄給自己
  其他裝置的 `SentText`／`SentFile`。不編號的：控制訊息（`Routes`、
  `DeviceList`、`Contact`、快速通道…），它們傳的是狀態，以最新的為準。
- 序號在建立給 R 的 outbox 項目時決定，之後不變；補送的副本沿用同一個
  `message_id` 和同一個序號。
- **線路上**沿用 `Payload.counter`，所以 `Payload` 結構不變，協定維持第 6 版：
  有編號的訊息 `counter = 2^63 | seq`。沒編號的訊息仍用裝置層級的計數器，它的
  第 63 位元永遠不會被設起來。沒有實作本設計的客戶端只會把 `counter` 存起來，
  不受影響。

### 8.2 誰會參與
- 某台裝置只要有任何一則訊息的 `counter` 設了第 63 位元，或寄過 `SeqState`，
  就視為**支援**。依聯絡人的每台裝置（以及自己的每台裝置）記錄。
- `SeqState` 只寄給支援的裝置：舊版客戶端無法解碼。
- 寄件端只期待支援的裝置回報確認；對其他裝置，§5 照舊適用。

### 8.3 `SeqState`
新的 `Content` 類型，放在編號 14–29 的佔位類型之後（§2.3）：
```
SeqState {
  received: u64,                  你寄來的序號 ≤ received 都已收到（0 = 一則都沒有）
  seen: u64,                      你寄來、已收到的最大序號
  missing: [(from, to)],          received 以上確定缺少的範圍；最多 32 段
  sent: u64,                      我寄給你的最大序號（讓你發現結尾遺失）
  gone: [(from, to)],             你要求補送、但我已經無法再寄的範圍；最多 32 段
}
```
檢查（§4.3）：只接受已知裝置寄來的；範圍從 1 以上開始、非空、遞增，彼此不重疊
也不相連；`seen` ≥ `received`，`missing` 在 `received` 之上，`gone` 不超過 `sent`。
否則拒收。

### 8.4 收件端（R，針對寄件裝置 S）
- 記錄 `received`（連續收到的最大序號），以及在它之上已經收到的序號。
- 缺號的定義：某個大於 `received` 的序號還沒到，但更大的序號已經到了，或 S
  最近一則 `SeqState` 的 `sent` 比它大。寄給同一台裝置的副本依序送出（§5），
  但直連的副本可能比經由 relay 的先到，所以缺號要持續一整輪收信、而且超過 2
  分鐘才算數。
- **寄出 `SeqState`** 給 S 的時機：
  - 要寄其他訊息給 S、而且有尚未確認的序號時，就在那則訊息之前一起送出，不另外
    佔用一次存信；
  - 有缺號時，隨機延遲 30 秒～5 分鐘後寄出，兩台都在線的裝置幾分鐘內就能補齊；
  - 只有確認要回、又沒有其他訊息要寄給 S 時，隨機延遲 10–30 分鐘後寄出，這段
    時間內每個裝置對最多一則。使用者可以關閉這種單獨寄出的確認（§8.6）；缺號
    不論如何都會回報。

  隨機延遲是為了不讓「R 收完信、S 的信箱馬上有人存信」成為 relay 能精準比對的
  固定模式。這層保護很薄（正常的回覆看起來也一樣，信箱在不同 relay 上時更是無從
  比對），所以延遲刻意設得很短。
- 收到 `gone`：這些序號視為已收到，並告訴使用者「S 有 n 則訊息無法補回」。
- 被封鎖的寄件人（§4.4）一樣會收到確認，所以封鎖仍然不會被察覺。

### 8.5 寄件端（S，針對收件裝置 R）
- 每份有編號的副本都記下 `(R, seq, message_id)`，直到確認為止。
- 收到 `SeqState` 時：
  - 所有 ≤ `received` 的序號，以及不超過 `seen`、又不在 `missing` 裡的序號，都算已確認：
    刪掉紀錄；聯絡人只要有一台裝置確認，訊息就改為 `Delivered`（使用者看到 ✓，
    經由 relay 也一樣），和現在直連時的 `Ack` 相同；
  - `missing` 裡、S 仍保有的序號，重新排入寄送（還在 outbox 裡的就不動）：建立新的 outbox 項目，重新以 Olm 加密（舊的密文可能用到 R
    已經丟棄的訊息金鑰）。每則 `SeqState` 最多補 500 則，其餘等下一則。補送的
    副本只存進 R 的 relay 信箱、不走直連，避免直連時被看出這是補送；沒有信箱的
    裝置（只用 Tor）則直接送；
  - `missing` 裡、S 已經不再保有的序號（先前已確認、超過保留時間，或對話已刪除），
    以 `gone` 回覆；
  - 如果 `seen` 小於 S 寄給 R 的最大序號，S 會很快（30 秒～5 分鐘）回一則
    `SeqState`，讓 R 知道 `sent`，回報它缺少的結尾。
- **一直沒收到 `SeqState` 時**：副本 3 天（*重存時間*）仍未確認，就比照
  `missing` 重新排入寄送（副本存進 relay 後，outbox 項目連同舊的密文就已刪除），
  趕在 relay 的 7 天保存期限之前。這可以涵蓋 relay 重啟，以及收件人始終不回訊息
  的情況。30 天（*保留時間*）後停止：訊息維持 `Relayed`；之後 R 若來要，寄件端
  下一則 `SeqState` 會把它列在 `gone`。
- 使用者可以調整這兩個時間：重存 1–6 天（必須短於 relay 預設的保存期限），保留
  7–90 天。
- 移除聯絡人、撤銷裝置，或收到不含 R 的裝置清單時，刪除 R 的相關狀態。

### 8.6 代價
- relay 會看到更多存信：補送的副本，以及沒有其他訊息時寄出的 `SeqState`（有缺號
  時幾分鐘內寄出；單純確認時，每個裝置對每 10–30 分鐘最多一則）。它的信封和其他
  信封看起來一樣。
- 聯絡人會在幾分鐘內大致知道你何時上線，和現在直連時的 `Ack` 一樣。關閉單獨寄出
  的確認（§8.4）後，除非你回訊息，否則對方看不出來；代價是你的訊息要等你回覆後
  才會顯示 ✓，而寄件端看不到確認的副本，會在重存時間到了以後重新存一次。
- 寄件端會保留未確認的訊息和檔案資料最多 30 天；這些本來就在它的資料庫裡（§7），
  不會多存任何明文。

### 8.7 儲存（schema v15）
- `contact_devices.seq_next`（寄給該裝置的下一個序號）與
  `contact_devices.seq_capable`；自己的其他裝置也存在 contact_devices 裡。
- `outbox.seq`（這份副本的序號，若有編號）與 `outbox.relay_only`（補送的副本）。
- `seq_sent (target_device, seq, message_id, sent_at_ms, deposited_at_ms)`：
  尚未確認的副本。直連收到 `Ack` 時，和收到確認一樣刪除該列。
- `seq_peer (device_id, received, above, head, dirty, report_due_ms,
  gap_since_ms, gone)`：該裝置寄來的已收到哪些（`above` 是 `received` 之後已收到
  的序號，以 `a-b,c-d` 表示）、它上次告知的 `sent`、是否有事要回報與何時回報，
  以及要回報給它的 `gone` 範圍。
- `seq_settings (name, value)`：`confirmations`、`redeposit_days`、`keep_days`。

TUI 用 `/delivery` 調整這些設定（daemon 協定為 `delivery_settings`／
`set_delivery`）。回報過某段缺號後，R 要過一小時才會再回報同一段，因為 S 可能
不在線。

### 8.8 已定案
- 聯絡人只要有一台裝置確認，訊息就算 `Delivered`（§8.5），和直連時的 `Ack` 相同。
- 補送的副本只走 relay（§8.5）。
- 重存（3 天）和保留（30 天）時間是預設值，使用者可以調整（§8.5）。
- `SeqState` 只延遲幾秒到幾分鐘（§8.4）：聯絡人都是使用者自己選的，延遲對 relay
  隱藏不了多少，延遲太長反而做不到「兩邊在線就同步」。
