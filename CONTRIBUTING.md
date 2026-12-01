# Contributing to SealTor

**English** | [繁體中文](#繁體中文)

Thanks for your interest! SealTor is security software, so changes are reviewed
with care. Small, focused pull requests are the easiest to review.

## Before you start

- **Security issues**: do not open a public issue — see [SECURITY.md](SECURITY.md).
- For larger changes (protocol, cryptography, storage schema), open an issue first to discuss the design.
- Protocol or authorization changes must update [docs/PROTOCOL.md](docs/PROTOCOL.md)
  (and its [繁體中文 version](docs/zh-TW/PROTOCOL.md)) in the same pull request. A mismatch between code and spec is a bug.

## Development setup

Everything runs in Docker; you do not need Rust installed locally.

```sh
docker compose run --rm dev cargo test --workspace
docker compose run --rm dev cargo clippy --workspace --all-targets --features sealtor-core/fuzzing -- -D warnings
docker compose run --rm dev cargo fmt --all
```

Further checks (fuzzing, private Tor network e2e, reproducible build) are listed in the
[README](README.md#development) and [docs/AUDIT.md](docs/AUDIT.md).

## Pull request checklist

- [ ] `cargo fmt`, `cargo clippy -D warnings` and `cargo test --workspace` pass.
- [ ] New receiver rules (`refuse!`) come with a test in `crates/core/src/e2ee/tests/rules.rs`.
- [ ] Database changes add a new migration; existing migrations are never edited.
- [ ] New dependencies pass `cargo deny check` (licenses and advisories).
- [ ] User-visible changes are noted in [CHANGELOG.md](CHANGELOG.md) under "Unreleased".
- [ ] Documentation is updated in both English and 繁體中文 where it applies (a rough translation is fine; maintainers can polish it).

## Style

- Follow `rustfmt.toml`. Avoid `unsafe`; the only uses are two libc calls for process hardening in `crates/platform`, and new ones need a `SAFETY:` comment and a good reason.
- Errors returned to users should say what went wrong and what to do.
- Comments explain *why*; the code shows *what*.
- Commit messages: a short imperative summary line, then details if needed.

## License

By contributing, you agree that your contributions are dual licensed under
[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), as described in the README.

---

## 繁體中文

感謝你的參與！SealTor 是資安軟體，每個變更都會仔細審查；小而聚焦的 PR 最容易審。

### 開始之前

- **安全問題**請不要開公開 issue，見 [SECURITY.md](SECURITY.md)。
- 較大的變更（協定、密碼學、資料庫 schema）請先開 issue 討論設計。
- 協定或授權規則的變更，必須在同一個 PR 更新 [docs/PROTOCOL.md](docs/PROTOCOL.md) 與
  [繁體中文版](docs/zh-TW/PROTOCOL.md)。程式碼與規格不一致就是錯誤。

### 開發環境

全部在 Docker 內進行，本機不需要安裝 Rust，指令同上方英文段落。其他檢查（fuzzing、私有 Tor 網路 e2e、可重現建置）
見 [README](README.zh-TW.md#開發) 與 [審計準備](docs/zh-TW/AUDIT.md)。

### PR 檢查清單

- [ ] `cargo fmt`、`cargo clippy -D warnings`、`cargo test --workspace` 都通過。
- [ ] 新增的接收端規則（`refuse!`）在 `crates/core/src/e2ee/tests/rules.rs` 有對應測試。
- [ ] 資料庫變更以新的 migration 進行，不修改既有的 migration。
- [ ] 新的相依套件通過 `cargo deny check`（授權與安全公告）。
- [ ] 使用者看得到的變更記在 [CHANGELOG.md](CHANGELOG.md) 的「Unreleased」。
- [ ] 文件盡量中英文同步更新（翻譯粗略也沒關係，維護者會潤飾）。

### 授權

提交貢獻即表示你同意以 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 雙重授權釋出。
