# SealTor 協定規格（協定 v6、資料庫 schema v13）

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
  PersonaAdd { persona_id, account, label } ┐
  PersonaLinkCode { persona_id, code }      │ 虛擬身分（GROUPS.md §3）；只限主帳號自己的裝置之間，
  PersonaRemoved { persona_id }             │ 虛擬身分帳號內一律不用
  PersonaHello                              ┘
  GroupRoster(Roster)                       ┐
  GroupRosterRequest { group_id, from_version }
  GroupJoin { group_id, name }              │
  GroupWelcome { roster, cards: [Card] }    │ 群組（§8）；只限虛擬身分之間
  GroupCards { group_id, cards: [Card] }    │
  GroupHello { group_id }                   │
  GroupText { group_id, roster: RosterRef, seq, text }
  GroupLeave(Leave)                         │
  GroupFile { group_id, roster, seq, file } │
  GroupOffer { group_id, name, code }       │
  GroupProposal(Proposal)                   │
  GroupBallot(Ballot)                       ┘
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
- `PersonaAdd`、`PersonaLinkCode`、`PersonaRemoved`、`PersonaHello` 只能來自自己的裝置，而且本帳號不能是虛擬身分；`PersonaAdd.label` 為 1–32 個字元，不含控制字元、前後沒有空白；`PersonaLinkCode.code` 最多 8 KiB。

### 4.4 套用（同一交易內）
1. 陌生帳號：建立聯絡人（名稱取自裝置名稱，只留英數與 `-_`、最長 32 字，重名加後綴）。
2. intro 的清單 → `apply_device_list`；intro 的 bundle 與路由 → 存入（路由只在版本較新時覆蓋）。
3. 內容：
   - `Routes`：更新寄件裝置的位址與信箱（版本較新時）；
   - `DeviceList`：`apply_device_list`，若自己帳號的新清單不含本裝置，發出「本裝置已被移除」事件；
   - `Contact`：合併——帳號公鑰前 16 位元組須等於 `account`，裝置須通過 bundle 簽章、屬於該帳號且在清單上；新認識的裝置會收到我們的自我介紹；
   - `ContactRemoved`：刪除該聯絡人，並輪換自己的路由（§5）；
   - `PersonaAdd`：若尚未知道這個虛擬身分，就記錄下來（新的隨機資料庫金鑰、之後要連結進去的帳號、寄件裝置；名稱已被使用時加上 ` 2`、` 3`…）。負責開啟虛擬身分的程式接著建立它的資料庫、開啟它，並從它產生一組 `PersonaLinkCode` 寄給寄件裝置（7 天內有效，永不顯示）；
   - `PersonaLinkCode`：只接受本機建立、且未刪除的虛擬身分；連結碼暫存在記憶體，由負責開啟虛擬身分的程式用一般的連結流程（§4.2）輸入該虛擬身分；
   - `PersonaRemoved`：把虛擬身分標記為已刪除，關閉後清除（最晚在下次啟動時）；
   - `PersonaHello`：對本機建立的每個虛擬身分，各寄一則 `PersonaAdd` 給寄件裝置；
   - `File` / `SentFile`：存描述（先前收到、超出 `chunks` 的區塊會刪除）；`FileChunk`：存區塊。
   - 來自在本機被封鎖的帳號（`blocked` 資料表）：`Text`、`File`、`FileChunk` 和 `GroupText` 照常確認收到，但不儲存（只留去重用的空紀錄）也不顯示；其他內容照常處理。
4. 存 Olm session（與更新後的 Olm account），存訊息（`SentText` 與 `SentFile` 存成該對話中的「我送出的」訊息；`FileChunk` 只存訊息本身、不存資料，用來辨認重送）。
   若這則訊息讓某個檔案到齊，就檢查雜湊並回報完整或損壞。
5. 若寄件裝置原本未知：回送我們的路由（同時確認 session）。
6. 若聯絡人（非自己帳號）的裝置集合有變：把該聯絡人同步給自己的其他裝置。
7. 剛被連結（§4.2）進主帳號的裝置，會寄 `PersonaHello` 給該帳號的其他裝置。

---

## 5. 路由與信箱

- 路由版本取自 HLC tick，恆 > 0；邀請內的版本為 0，任何更新都會蓋過它。
- **輪換**（`/rotate`、刪除聯絡人、撤銷裝置、收到 `ContactRemoved`）：每個 relay 換一個新信箱（舊的標記 retired），完整模式另換 onion 金鑰；新路由加密送給所有剩下的聯絡人裝置與自己的其他裝置。
- 舊信箱繼續讀取 24 小時，之後送 `MailboxClose` 並從本機刪除。
- relay 端：`MailboxFetch` 註冊或續約信箱（租約 30 天）；投遞到未註冊或租約過期的信箱一律拒絕。
- 線路：取信、確認和關閉自己的某個信箱時，使用該信箱專屬的 Tor 線路（隔離鍵為 `fetch`、relay、mailbox_id）；存信時每個目標信箱各用一條（`deposit`、relay、mailbox_id）；直連則每個位址各用一條。隔離鍵不同的連線永遠不會共用線路。
- 直連不上的裝置，如果有 relay 信箱，接下來 5 分鐘直接投到它的信箱，不先試直連。
- 送往同一台裝置的訊息依序送出（依 HLC）：同一台裝置有較早的訊息在等重試時，較晚的都不送；relay 拒收某一則時，這一輪就不再存入它之後的訊息。因此即將被連結的裝置一定會先收到 `Link`（§4.2），才收到帳號的其他訊息；否則它會把那些訊息當成陌生人寄來的而拒收。
- 虛擬身分（GROUPS.md §3）存信時每台 relay 只用一條線路（`persona-deposit`、虛擬身分帳號 id、relay），而不是每個目標信箱一條；取信同上。虛擬身分沒有 onion 位址、不用快速通道，每 1–3 分鐘隨機取信一次（第一次在隨機 0–60 秒後），每筆新的 outbox 項目第一次送出前隨機延遲 0–30 秒。
- 虛擬身分 `Payload` 中的 `sent_at_ms` 會向下取整到分鐘，`hlc` 為 `(該分鐘 << 16) | (counter & 0xffff)`。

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
- 虛擬身分：每個是一個資料目錄 `personas/<hex id>/`，有自己的資料庫，用隨機的 32 bytes raw key 開啟。主資料庫的 `personas` 資料表保存 `(persona_id, label, db_key)`；虛擬身分自己的資料庫標記為 `persona = 1`，不能再管理虛擬身分。刪除虛擬身分會移除那一列和它的目錄（必須先關閉）。
- 群組（§8），存在虛擬身分的資料庫：`groups`（狀態：加入中、成員、已離開）、`group_rosters`（每個版本）、`group_invites` 與 `group_invite_uses`、`group_requests`（手動核准的加入申請）、`group_leaves`（保留到名冊移出該成員）。

---

## 8. 群組（只限虛擬身分；模型與規則見 GROUPS.md）

群組存在虛擬身分裡；虛擬身分的聯絡人就是其他成員。有簽章的聲明使用虛擬身分的帳號金鑰，所以只有建立或加入時用的那台裝置能簽署（邀請碼、管理員變更、離開）。

```
Roster      { body: RosterBody, proof: Admin { signer: 帳號金鑰, signature } }
RosterBody  { group_id, version, at（分鐘）, name, members: [Member]（1–50，依加入順序）, policy, departures: [Leave] }
Member      { 帳號金鑰, name（1–32 字元）, role: Admin|Member, since, muted_until, suspended: Option<{ by, at }> }
Leave       { group_id, account, at, signature }        簽署 "sealtor-group-leave-v1" ‖ group_id ‖ account ‖ BE64(at)
簽署內容    "sealtor-roster-v1" ‖ group_id ‖ BE64(version) ‖ postcard(body)
GroupInvite { group_id, name, invite: Invite, max_uses（1–50）, expires_at_ms（≤ 7 天）, manual, signature }
            代碼 "sealtor-group1:" + base64url(postcard)，由邀請的帳號簽署 "sealtor-group-invite-v1" ‖ postcard(欄位)
Card        { list: DeviceList, devices: [DeviceInfo] }
```

**第 1 版**只有建立者一人，身分為管理員，由他自己簽署。**新成員的第一份名冊**（在 `GroupWelcome` 裡）必須格式正確、由其中一位管理員簽署，並且列出新成員。**之後每個版本** n+1，只有在以下條件都成立時才接受（GROUPS.md §5.1–5.2）：由第 n 版的管理員簽署；`at` 不早於第 n 版，且最多比本機時鐘快 60 分鐘；設定未改變；保留的成員維持原順序並排在所有新成員之前；新成員是一般成員且沒有任何設定；沒有人的名稱、角色或 `since` 被改；禁言（最多 24 小時後）與停權（由簽署者、時間為 `at`）只能改動順位在簽署者之後的一般成員，且簽署者過去 24 小時的停權不超過 `admin_removals_per_day`；成員只有在 `departures` 附有他有效的 `Leave`，或停權滿一週後，才能移出。版本不連續時不套用，改向寄件人送 `GroupRosterRequest`。同一個版本號有兩份不同的名冊時，SHA-256 較小者勝出。

收件規則（否則拒收，且在任何寫入之前）：

| 內容 | 接受條件 |
|---|---|
| `GroupRoster` | 屬於我們的群組（也接受自己的裝置寄來的；還沒有群組的裝置，如果名冊列出自己，就當成第一份名冊） |
| `GroupRosterRequest` | 來自成員；回覆最多 20 個之後的版本 |
| `GroupJoin { name }` | 我們是管理員且是成員，寄件人兌換過本群組的邀請碼，名稱有效。自動邀請：把寄件人加進名冊（名稱自動避免重複），把它的 `Card` 寄給成員（`GroupCards`），把名冊和成員的名片寄給寄件人（`GroupWelcome`，每則 8 張名片）。手動邀請：保留到管理員核准 |
| `GroupWelcome` | 加入中時，只接受我們透過他加入的帳號；成為成員後，只接受管理員 |
| `GroupCards`、`GroupHello` | 來自成員 |
| `GroupText { roster: RosterRef, text }` | 我們是成員；寄件人是成員，未被停權、未離開、未被禁言；文字 ≤ 16 KiB。`RosterRef` 較新或不同時，向寄件人要它的名冊 |
| `GroupFile { roster, file }` | 同 `GroupText`，且 `file.size` ≤ 群組設定的 `file_max_mib`；檔案區塊是寄件帳號的一般 `FileChunk`，檔案屬於群組的對話 |
| `GroupOffer { name, code }` | 來自成員，且我們仍是成員；`code`（≤ 8 KiB）是有效的群組邀請碼。顯示給使用者，由他決定是否用新的虛擬身分加入 |
| `GroupLeave(Leave)` | 簽章有效，且是寄件人自己的離開聲明。能簽署的管理員會立刻把該成員移出 |

**新增的授權情況**（§4.3）：虛擬身分接受兌換了它某個群組邀請碼的陌生帳號（每個 token 依帳號計數，上限 `max_uses`），或是名冊上未被停權的成員。這類聯絡人以名冊上的名稱命名。成員之間雙向建立 session：新成員對 `Welcome` 裡的每張名片送 `GroupHello`，每位成員也對新成員的名片送；哪一則在收件人已有名冊之後送達，就由哪一則建立 session。

**傳輸方式**（`Policy.transport`，GROUPS.md §8.1）：`relay`（預設）、`mixed` 或 `tor`，在第 1 版設定，管理員不能更改。傳輸方式為 `tor`，或為 `mixed` 且成員沒有關閉時，虛擬身分會為群組開 onion 服務；否則沒有，它的路由也不帶位址。邀請碼帶有傳輸方式，並以邀請者虛擬身分的 relay 作為建議；`relay` 群組的邀請碼永遠不帶 onion 位址。`tor` 群組的虛擬身分沒有信箱。

**送出：** 一則群組訊息是一筆訊息紀錄，對話鍵是群組 id；每位會收到訊息的成員的每台裝置，以及我們自己的其他裝置（`SentText { peer: group_id }`）各有一筆 outbox。每份副本各自加密、各自封裝；從虛擬身分送出時，各自隨機延遲。

**整理：** 套用名冊後，虛擬身分裡不在名冊上（也不在等待核准）的聯絡人會被移除。套用群組訊息時發生錯誤會回滾並回報，不會卡住信箱。

**投票**（GROUPS.md §6）：

```
Proposal    { group_id, base_version, motion, proposer, created_at（分鐘）, signature }
            簽署 "sealtor-group-proposal-v1" ‖ postcard(欄位)；截止 = created_at + 7 天，截止後再過 1 天開票
Motion      = promote | demote | remove | reinstate { member } | rename { name } | policy { policy }
Ballot      { proposal（其 SHA-256）, voter, veto, signature }   簽署 "sealtor-group-ballot-v1" ‖ proposal ‖ voter ‖ veto
Certificate { proposal, votes: [同意的 Ballot] }
Proof       = … | Vote(Certificate) | Freeze(Certificate)
RosterBody  … frozen: [{ admin, until, proposal }]
```

- 選民是基準名冊中、在 `created_at` 之前至少 `vote_wait_hours` 就已加入的成員，包括被停權的成員。同意票達到選民的 ⌈2/3⌉ 即通過；已知有否決時需要 ⌈5/6⌉（否決者須是比提案人早加入的選民，且不是提案所涉及的成員）。每位成員同時只能有一個進行中的提案；被停權的成員只能提案恢復自己，或針對停權他的管理員。
- `GroupProposal` 和 `GroupBallot` 寄給每位成員（包括被停權的），且只接受來自成員的（否決可以由任何人轉寄；同意票只接受投票者本人）。每個客戶端都會保存，並在每次變動和每一輪收信後計票。
- **投票通過：** 從開票時間起，數到足夠同意票的客戶端發布第 n+1 版 = 目前名冊套用提案內容（並移除該提案造成的凍結），其他一律不變；收件人依基準名冊和自己知道的否決檢查，拒收時把那些否決轉寄出去。
- **凍結：** 投票期間，撤換或移除管理員的提案達到 ⌈1/3⌉ 同意票時，任何人都可以發布第 n+1 版 = 目前名冊，把該管理員凍結到開票時間，並撤銷他在基準名冊之後做的停權。被凍結管理員簽署的名冊一律拒收；管理員名冊必須原樣保留進行中的凍結。
