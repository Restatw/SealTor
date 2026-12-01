# Security Policy

**English** | [繁體中文](#繁體中文)

SealTor has **not been independently audited yet**. Please do not rely on it for
sensitive communication.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub:
**[Security → Report a vulnerability](https://github.com/Restatw/SealTor/security/advisories/new)**.

Please include:

- the affected version or commit;
- what an attacker can do, and under which assumptions (see the [threat model](docs/THREAT_MODEL.md));
- steps or a proof of concept to reproduce it.

We aim to acknowledge reports within 7 days, agree on a fix and a disclosure
date with you, and credit you in the advisory unless you prefer otherwise.

## Scope

In scope: everything in this repository — the protocol and its implementation,
cryptography, storage, the relay, the CLI / TUI, and the build and release
process (including reproducible builds).

Known limitations listed in [THREAT_MODEL.md §5](docs/THREAT_MODEL.md#5-known-limitations-explicitly-not-guaranteed)
are not vulnerabilities by themselves, but ideas for addressing them are welcome.

## Supported versions

Until 1.0, only the latest release and the `main` branch receive fixes.

---

## 繁體中文

SealTor **尚未經過第三方安全審計**，請勿用於敏感的通訊。

### 回報漏洞

請**不要開公開的 issue**。請透過 GitHub 私下回報：
**[Security → Report a vulnerability](https://github.com/Restatw/SealTor/security/advisories/new)**。

請附上：受影響的版本或 commit；攻擊者能做到什麼、在什麼前提下（見[威脅模型](docs/zh-TW/THREAT_MODEL.md)）；重現步驟或概念驗證。

我們會在 7 天內回覆，與你協調修正與公開日期，並在公告中致謝（除非你不希望具名）。

### 範圍

本 repo 的全部內容：協定與實作、密碼學、儲存、relay、CLI / TUI，以及建置與發版流程（含可重現建置）。
[威脅模型 §5](docs/zh-TW/THREAT_MODEL.md) 列出的已知限制本身不算漏洞，但歡迎提出改善方法。

### 支援的版本

1.0 之前，只有最新版本與 `main` 分支會收到修正。
