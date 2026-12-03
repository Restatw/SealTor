//! Slash commands: the table behind the completion popup, and the work each
//! command does against the api. Commands that touch the network or the
//! database run as background tasks and report back as [`Out`] values, so the
//! screen never freezes.

use crate::app::{Entry, Status, Who};
use crate::ui::pad;
use anyhow::{Context, Result, bail};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use sealtor_api::{Api, FileData, FileInfo, FileStatus, MessageInfo, MessageKind, MessageState};
use sealtor_app::{clean, human_size};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

/// What a command argument completes to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    None,
    Contact,
    Other,
}

pub struct Command {
    pub name: &'static str,
    /// Chinese, English.
    usage: [&'static str; 2],
    help: [&'static str; 2],
    pub arg: Arg,
}

impl Command {
    pub fn usage(&self) -> &'static str {
        self.usage[lang_index()]
    }

    pub fn help(&self) -> &'static str {
        self.help[lang_index()]
    }
}

fn lang_index() -> usize {
    match crate::i18n::lang() {
        crate::i18n::Lang::Zh => 0,
        crate::i18n::Lang::En => 1,
    }
}

pub const COMMANDS: &[Command] = &[
    Command {
        name: "/chat",
        usage: ["/chat <名字>", "/chat <name>"],
        help: [
            "切換對話對象，之後直接打字就會傳給他（不加名字則離開）",
            "switch conversation; then just type to send (no name: leave it)",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/contacts",
        usage: ["/contacts", "/contacts"],
        help: [
            "聯絡人列表、驗證狀態、裝置數",
            "contacts, verification state, device count",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/info",
        usage: ["/info <名字>", "/info <name>"],
        help: [
            "聯絡人詳細資訊：帳號、安全碼、裝置與路由",
            "contact details: account, safety number, devices and routes",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/history",
        usage: ["/history [名字] [n]", "/history [name] [n]"],
        help: [
            "顯示最近 n 則訊息（預設目前對話、20 則）",
            "last n messages (default: this conversation, 20)",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/msg",
        usage: ["/msg <名字> <文字>", "/msg <name> <text>"],
        help: [
            "傳訊息給某人（不切換對話）",
            "send a message without switching conversation",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/file",
        usage: ["/file <路徑>", "/file <path>"],
        help: [
            "傳檔案給目前對話對象（最大 16 MiB；也可把檔案拖進視窗）",
            "send a file to this conversation (up to 16 MiB; or drop it onto the window)",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/files",
        usage: ["/files [名字]", "/files [name]"],
        help: [
            "對話中的檔案、編號與接收進度",
            "files in a conversation, numbered, with progress",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/save",
        usage: ["/save <編號> [目的地]", "/save <n> [dest]"],
        help: [
            "儲存 /files 列出的檔案（預設 ~/Downloads，不覆蓋同名檔）",
            "save a file listed by /files (default ~/Downloads, never overwrites)",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/invite",
        usage: ["/invite", "/invite"],
        help: [
            "產生一次性邀請碼（7 天內有效，只給一個人）",
            "make a one-time invite (valid 7 days, for one person)",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/add",
        usage: ["/add <邀請碼> <名字>", "/add <invite> <name>"],
        help: ["用對方的邀請碼加好友", "add a contact from their invite"],
        arg: Arg::Other,
    },
    Command {
        name: "/verify",
        usage: ["/verify <名字> [ok|reset]", "/verify <name> [ok|reset]"],
        help: [
            "顯示安全碼；當面比對一致後加 ok",
            "show the safety number; add ok once it matches in person",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/block",
        usage: ["/block <名字>", "/block <name>"],
        help: [
            "封鎖聯絡人：在這台裝置上丟棄他的訊息（/unblock 解除）",
            "block a contact: drop their messages on this device (/unblock undoes it)",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/unblock",
        usage: ["/unblock <名字>", "/unblock <name>"],
        help: ["解除封鎖", "unblock"],
        arg: Arg::Contact,
    },
    Command {
        name: "/remove",
        usage: ["/remove <名字>", "/remove <name>"],
        help: [
            "刪除聯絡人與對話（同時更換你的位址與信箱）",
            "delete a contact and the conversation (also changes your address and mailboxes)",
        ],
        arg: Arg::Contact,
    },
    Command {
        name: "/status",
        usage: ["/status", "/status"],
        help: [
            "連線狀態：Tor、onion 位址、relay、模式",
            "connection state: Tor, onion address, relays, mode",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/me",
        usage: ["/me", "/me"],
        help: [
            "你的帳號 id、裝置 id 與裝置名稱",
            "your account id, device id and device name",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/devices",
        usage: ["/devices", "/devices"],
        help: ["你帳號下的所有裝置", "all devices of your account"],
        arg: Arg::None,
    },
    Command {
        name: "/link",
        usage: ["/link [連結碼]", "/link [code]"],
        help: [
            "新裝置：顯示連結碼；主裝置：輸入連結碼加入新裝置",
            "new device: show a link code; primary: enter one to add the device",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/revoke",
        usage: ["/revoke <裝置名或 id>", "/revoke <device name or id>"],
        help: ["（主裝置）移除一台裝置", "(primary) remove a device"],
        arg: Arg::Other,
    },
    Command {
        name: "/recovery",
        usage: ["/recovery", "/recovery"],
        help: [
            "（主裝置）顯示 24 字救援詞",
            "(primary) show the 24-word recovery phrase",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/recover",
        usage: ["/recover <24 個字>", "/recover <24 words>"],
        help: [
            "（已連結裝置）主裝置遺失時接手成為主裝置",
            "(linked device) take over as primary if the primary is lost",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/relay",
        usage: ["/relay [add|code|rm <位址> …]", "/relay [add|code|rm <addr> …]"],
        help: [
            "列出或管理 relay 信箱；私人 relay：add <位址> <通行碼>、code <位址> <新通行碼>",
            "list or manage relay mailboxes; private relays: add <addr> <code>, code <addr> <new code>",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/rotate",
        usage: ["/rotate", "/rotate"],
        help: [
            "換新的 onion 位址與信箱（加密通知聯絡人）",
            "new onion address and mailboxes (contacts are told, encrypted)",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/fetch",
        usage: ["/fetch", "/fetch"],
        help: ["立刻去 relay 收信", "collect mail from relays now"],
        arg: Arg::None,
    },
    Command {
        name: "/delivery",
        usage: [
            "/delivery [confirm on|off | redeposit <天> | keep <天>]",
            "/delivery [confirm on|off | redeposit <days> | keep <days>]",
        ],
        help: [
            "遺失訊息的補送：單獨寄出的送達確認、幾天後重存、保留幾天",
            "recovery of lost messages: standalone confirmations, redeposit and keep times",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/fast",
        usage: ["/fast [on|off|connect <名字>]", "/fast [on|off|connect <name>]"],
        help: [
            "快速通道：區網 QUIC 直連（對方看得到你的位址）；設定、開關、連線",
            "fast path: direct LAN QUIC (the contact sees your address); settings, switch, connect",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/lang",
        usage: ["/lang <en|zh>", "/lang <en|zh>"],
        help: [
            "切換介面語言（English / 中文）",
            "switch the interface language (English / 中文)",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/clear",
        usage: ["/clear", "/clear"],
        help: [
            "清除畫面（不影響已存的訊息）",
            "clear the screen (stored messages stay)",
        ],
        arg: Arg::None,
    },
    Command {
        name: "/help",
        usage: ["/help", "/help"],
        help: ["所有指令與快捷鍵", "all commands and keys"],
        arg: Arg::None,
    },
    Command {
        name: "/quit",
        usage: ["/quit", "/quit"],
        help: ["離開", "quit"],
        arg: Arg::None,
    },
];

fn copied() -> &'static str {
    trs!(
        "已複製到剪貼簿（終端機需支援 OSC 52）；也可以再點一下黃色底線文字複製",
        "copied to the clipboard (needs a terminal with OSC 52); click the underlined text to copy it again"
    )
}

pub fn find(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|c| c.name == name)
}

/// Result of a background command, applied to the app on the UI task.
pub enum Out {
    Lines(Vec<Line<'static>>),
    Entries(Vec<Entry>),
    /// The contact list changed; refresh the completion cache.
    Contacts(Vec<String>),
    /// Switch the conversation to this contact.
    Chat(String),
    /// Put this text on the clipboard (OSC 52).
    Copy(String),
}

pub fn dim(s: impl Into<String>) -> Line<'static> {
    Line::styled(s.into(), Style::new().fg(Color::DarkGray))
}

pub fn ok(s: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::styled("✓ ", Style::new().fg(Color::Green)),
        Span::raw(s.into()),
    ])
}

pub fn title(s: impl Into<String>) -> Line<'static> {
    Line::styled(s.into(), Style::new().add_modifier(Modifier::BOLD))
}

/// `key: value` with a dimmed key padded to `w` columns.
pub fn kv(k: &str, v: impl Into<String>, w: usize) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{}  ", pad(k, w)), Style::new().fg(Color::DarkGray)),
        Span::raw(v.into()),
    ])
}

/// Text that a click copies (invites, codes, ids). The transcript finds it
/// by this style, so use it for nothing else.
pub const COPYABLE: Style = Style::new().fg(Color::Yellow).add_modifier(Modifier::UNDERLINED);

/// A highlighted value meant to be copied (invite, link code).
pub fn code(s: impl Into<String>) -> Line<'static> {
    Line::from(Span::styled(s.into(), COPYABLE))
}

/// [`kv`] whose value a click copies.
pub fn copy_kv(k: &str, v: impl Into<String>, w: usize) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{}  ", pad(k, w)), Style::new().fg(Color::DarkGray)),
        Span::styled(v.into(), COPYABLE),
    ])
}

/// What a click on `line` copies: its [`COPYABLE`] text, if any.
pub fn copy_text(line: &Line) -> Option<String> {
    let s: String = line
        .spans
        .iter()
        .filter(|s| s.style == COPYABLE)
        .map(|s| s.content.as_ref())
        .collect();
    (!s.is_empty()).then_some(s)
}

pub fn status_of(m: &MessageInfo) -> Option<Status> {
    m.outgoing.then_some(match m.state {
        MessageState::Pending => Status::Pending,
        MessageState::Delivered | MessageState::Received => Status::Delivered,
        MessageState::Relayed => Status::Relayed,
        MessageState::Failed => Status::Failed,
    })
}

/// How a file shows in the transcript.
pub fn file_label(name: &str, size: u64) -> String {
    let (name, size) = (clean(name), human_size(size));
    tr!("📎 {name}（{size}）", "📎 {name} ({size})")
}

fn file_state(f: &FileInfo) -> String {
    match f.status {
        FileStatus::Complete if f.outgoing => tr!("已傳送", "sent"),
        FileStatus::Complete => tr!("已收齊", "received"),
        FileStatus::Corrupt => tr!("損壞", "damaged"),
        FileStatus::Incomplete => {
            let (got, all) = (f.received, f.chunks);
            tr!("接收中 {got}/{all}", "receiving {got}/{all}")
        }
    }
}

pub fn history_entries(name: &str, msgs: Vec<MessageInfo>, files: &[FileInfo]) -> Vec<Entry> {
    let files: HashMap<Uuid, &FileInfo> = files.iter().map(|f| (f.message_id, f)).collect();
    msgs.into_iter()
        .map(|m| {
            let body = match (m.kind, files.get(&m.message_id)) {
                (MessageKind::File, Some(f)) => file_label(&f.name, f.size),
                (MessageKind::File, None) => tr!("📎（檔案）", "📎 (file)"),
                _ => clean(&m.body),
            };
            Entry::Msg {
                time: m.sent_at_ms,
                who: if m.outgoing { Who::Me } else { Who::Them },
                peer: name.to_owned(),
                body,
                status: status_of(&m),
                id: Some(m.message_id),
            }
        })
        .collect()
}

pub async fn contact_names(api: &dyn Api) -> Result<Vec<String>> {
    Ok(api.contacts().await?.into_iter().map(|c| c.name).collect())
}

/// Removes all whitespace: long codes copied from a wrapped terminal line
/// often pick up line breaks or indentation.
fn squash(s: &str) -> String {
    s.split_whitespace().collect()
}

/// Runs one command that needs the api. `line` is the full input.
pub async fn run(api: Arc<dyn Api>, chat: Option<String>, line: String) -> Result<Vec<Out>> {
    let (cmd, rest) = line.split_once(' ').map(|(c, r)| (c, r.trim())).unwrap_or((&line, ""));
    let mut out = Vec::new();
    let mut lines = Vec::new();
    match cmd {
        "/chat" => {
            let name = rest
                .split_whitespace()
                .next()
                .context(trs!("用法：/chat <名字>", "usage: /chat <name>"))?;
            let msgs = api.history(name, 20).await?;
            let files = api.files(name).await?;
            out.push(Out::Chat(name.to_owned()));
            if msgs.is_empty() {
                lines.push(dim(tr!(
                    "（和 {name} 還沒有訊息，直接輸入文字開始聊天）",
                    "(no messages with {name} yet; just type to start)"
                )));
            } else {
                let n = msgs.len();
                lines.push(dim(tr!(
                    "── 與 {name} 的最近 {n} 則訊息 ──",
                    "── last {n} messages with {name} ──"
                )));
                out.push(Out::Lines(std::mem::take(&mut lines)));
                out.push(Out::Entries(history_entries(name, msgs, &files)));
            }
        }
        "/history" => {
            let mut parts = rest.split_whitespace();
            let first = parts.next();
            // `/history 50` in a conversation means "50 of the current one".
            let (name, n) = match (first, first.and_then(|f| f.parse::<u32>().ok())) {
                (_, Some(n)) => (
                    chat.clone()
                        .context(trs!("用法：/history <名字> [n]", "usage: /history <name> [n]"))?,
                    n,
                ),
                (Some(name), None) => (name.to_owned(), parts.next().map(str::parse).transpose()?.unwrap_or(20)),
                (None, _) => (
                    chat.clone()
                        .context(trs!("用法：/history <名字> [n]", "usage: /history <name> [n]"))?,
                    20,
                ),
            };
            let msgs = api.history(&name, n).await?;
            let files = api.files(&name).await?;
            let count = msgs.len();
            lines.push(dim(tr!(
                "── 與 {name} 的最近 {count} 則訊息 ──",
                "── last {count} messages with {name} ──"
            )));
            out.push(Out::Lines(std::mem::take(&mut lines)));
            out.push(Out::Entries(history_entries(&name, msgs, &files)));
        }
        "/msg" => {
            let (name, text) = rest
                .split_once(' ')
                .context(trs!("用法：/msg <名字> <文字>", "usage: /msg <name> <text>"))?;
            out.push(send(api.as_ref(), name, text.trim()).await?);
        }
        "/file" => {
            let to = chat.context(trs!(
                "先用 /chat <名字> 選擇對話對象，再 /file <路徑>",
                "pick a conversation with /chat <name> first, then /file <path>"
            ))?;
            if rest.is_empty() {
                bail!(trs!("用法：/file <路徑>", "usage: /file <path>"));
            }
            let path = sealtor_app::user_path(rest);
            let size = std::fs::metadata(&path)
                .with_context(|| {
                    let p = path.display();
                    tr!("讀不到 {p}", "cannot read {p}")
                })?
                .len();
            if size > sealtor_core::MAX_FILE_BYTES as u64 {
                let (size, max) = (human_size(size), human_size(sealtor_core::MAX_FILE_BYTES as u64));
                bail!(tr!(
                    "檔案太大：{size}（上限 {max}）",
                    "file too large: {size} (limit {max})"
                ));
            }
            let p = path.clone();
            let data = tokio::task::spawn_blocking(move || std::fs::read(p))
                .await?
                .with_context(|| {
                    let p = path.display();
                    tr!("讀不到 {p}", "cannot read {p}")
                })?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let f = api.send_file(&to, &name, data).await?;
            out.push(Out::Entries(vec![Entry::Msg {
                time: now_ms(),
                who: Who::Me,
                peer: to.clone(),
                body: file_label(&f.name, f.size),
                status: Some(Status::Pending),
                id: Some(f.message_id),
            }]));
        }
        "/files" => {
            let name = rest
                .split_whitespace()
                .next()
                .map(str::to_owned)
                .or(chat)
                .context(trs!("用法：/files <名字>", "usage: /files <name>"))?;
            let files = api.files(&name).await?;
            if files.is_empty() {
                lines.push(dim(tr!("（和 {name} 之間還沒有檔案）", "(no files with {name} yet)")));
            }
            for (i, f) in files.iter().enumerate() {
                let color = match f.status {
                    FileStatus::Complete => Color::Green,
                    FileStatus::Corrupt => Color::Red,
                    FileStatus::Incomplete => Color::Yellow,
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("{:>3}  ", i + 1), Style::new().fg(Color::Cyan)),
                    Span::styled(if f.outgoing { "→ " } else { "← " }, Style::new().fg(Color::DarkGray)),
                    Span::raw(format!("{}  ", file_label(&f.name, f.size))),
                    Span::styled(file_state(f), Style::new().fg(color)),
                ]));
            }
            if !files.is_empty() {
                lines.push(dim(trs!(
                    "儲存：/save <編號> [目的地]（在與對方的對話中）",
                    "save: /save <n> [dest] (in the conversation with them)"
                )));
            }
        }
        "/save" => {
            let peer = chat.context(trs!(
                "先用 /chat <名字> 進入對話，再 /save <編號>",
                "open the conversation with /chat <name> first, then /save <n>"
            ))?;
            let (n, dest) = match rest.split_once(' ') {
                Some((n, d)) => (n, Some(d.trim())),
                None => (rest, None),
            };
            let n: usize = n.parse().ok().filter(|n| *n > 0).context(trs!(
                "用法：/save <編號> [目的地]（編號見 /files）",
                "usage: /save <n> [dest] (numbers from /files)"
            ))?;
            let files = api.files(&peer).await?;
            let f = files
                .get(n - 1)
                .with_context(|| tr!("沒有第 {n} 個檔案（/files 查看）", "there is no file {n} (see /files)"))?;
            let FileData { name, data } = api.file_data(f.message_id).await?;
            let dest = dest.filter(|d| !d.is_empty()).map(sealtor_app::user_path);
            let path = tokio::task::spawn_blocking(move || sealtor_app::save_file(dest.as_deref(), &name, &data))
                .await?
                .context(trs!("無法寫入檔案", "cannot write the file"))?;
            let p = path.display();
            lines.push(ok(tr!("已儲存到 {p}", "saved to {p}")));
        }
        "/contacts" => {
            let cs = api.contacts().await?;
            if cs.is_empty() {
                lines.push(dim(trs!(
                    "（還沒有聯絡人：用 /invite 產生邀請碼，或 /add 對方的邀請碼）",
                    "(no contacts yet: make an invite with /invite, or /add theirs)"
                )));
            }
            for c in &cs {
                let (mark, color) = if c.verified {
                    (trs!("✓ 已驗證", "✓ verified"), Color::Green)
                } else {
                    (trs!("! 未驗證", "! not verified"), Color::Yellow)
                };
                lines.push(Line::from(vec![
                    Span::styled(pad(&clean(&c.name), 16), Style::new().add_modifier(Modifier::BOLD)),
                    Span::styled(format!("{mark}  "), Style::new().fg(color)),
                    Span::styled(
                        {
                            let n = c.devices.len();
                            tr!("{n} 台裝置", "{n} device(s)")
                        },
                        Style::new().fg(Color::DarkGray),
                    ),
                    Span::styled(
                        if c.blocked {
                            trs!("  ⛔ 已封鎖", "  ⛔ blocked")
                        } else {
                            ""
                        },
                        Style::new().fg(Color::Red),
                    ),
                ]));
            }
            out.push(Out::Contacts(cs.into_iter().map(|c| c.name).collect()));
        }
        "/info" => {
            let name = rest
                .split_whitespace()
                .next()
                .or(chat.as_deref())
                .context(trs!("用法：/info <名字>", "usage: /info <name>"))?;
            let c = api
                .contacts()
                .await?
                .into_iter()
                .find(|c| c.name == name)
                .with_context(|| tr!("沒有名為 {name} 的聯絡人", "no contact named {name}"))?;
            lines.push(title(clean(&c.name)));
            lines.push(copy_kv(trs!("帳號", "account"), c.account_id.clone(), 8));
            lines.push(kv(
                trs!("驗證", "verified"),
                if c.verified {
                    tr!("已驗證", "yes")
                } else {
                    tr!("未驗證（/verify {name}）", "no (/verify {name})")
                },
                8,
            ));
            if let Ok(sn) = api.safety_number(name).await {
                lines.push(copy_kv(trs!("安全碼", "safety no."), sn, 8));
            }
            let v = c.device_list_version;
            lines.push(kv(trs!("裝置清單", "dev. list"), tr!("第 {v} 版", "version {v}"), 8));
            for d in &c.devices {
                lines.push(kv(
                    trs!("裝置", "device"),
                    d.device_id.chars().take(8).collect::<String>(),
                    8,
                ));
                lines.push(kv(
                    trs!("  直連", "  direct"),
                    d.address
                        .as_deref()
                        .map(clean)
                        .unwrap_or_else(|| tr!("無（離線或行動模式）", "none (offline or mobile)")),
                    8,
                ));
                if d.relays.is_empty() {
                    lines.push(kv(trs!("  信箱", "  mailbox"), trs!("無", "none"), 8));
                }
                for relay in &d.relays {
                    lines.push(kv(trs!("  信箱", "  mailbox"), format!("relay {}", clean(relay)), 8));
                }
            }
        }
        "/invite" | "/id" => {
            let invite = api.invite().await?;
            lines.push(title(trs!(
                "一次性邀請碼（7 天內有效，只交給一個人）",
                "one-time invite (valid 7 days, give it to one person only)"
            )));
            lines.push(code(invite.clone()));
            lines.push(dim(trs!(
                "對方輸入：/add <這串邀請碼> <幫你取的名字>",
                "they enter: /add <this invite> <a name for you>"
            )));
            lines.push(dim(copied()));
            out.push(Out::Copy(invite));
            if !api.info().await?.primary {
                lines.push(dim(trs!(
                    "（在連結裝置產生的邀請碼對整個帳號有效）",
                    "(an invite made on a linked device is valid for the whole account)"
                )));
            }
        }
        "/add" => {
            // The name is the last word; everything before it is the invite.
            let (invite, name) = rest
                .rsplit_once(' ')
                .context(trs!("用法：/add <邀請碼> <名字>", "usage: /add <invite> <name>"))?;
            let stored = api.add_contact(&squash(invite), name.trim()).await?;
            lines.push(ok(tr!(
                "已加入 {stored}，對方上線後就會收到請求",
                "added {stored}; they get your request once they are online"
            )));
            lines.push(dim(tr!(
                "記得當面比對安全碼：/verify {stored}",
                "remember to compare safety numbers in person: /verify {stored}"
            )));
            out.push(Out::Contacts(contact_names(api.as_ref()).await?));
        }
        "/verify" => {
            let mut parts = rest.split_whitespace();
            let name = parts.next().or(chat.as_deref()).context(trs!(
                "用法：/verify <名字> [ok|reset]",
                "usage: /verify <name> [ok|reset]"
            ))?;
            match parts.next() {
                None => {
                    lines.push(title(tr!("與 {name} 的安全碼", "safety number with {name}")));
                    lines.push(code(api.safety_number(name).await?));
                    lines.push(dim(tr!(
                        "當面或電話比對，雙方完全一致才確認：/verify {name} ok",
                        "compare in person or by phone; only if both match exactly: /verify {name} ok"
                    )));
                }
                Some("ok") => {
                    api.set_verified(name, true).await?;
                    lines.push(ok(tr!("{name} 已標記為已驗證", "{name} is marked as verified")));
                }
                Some("reset") => {
                    api.set_verified(name, false).await?;
                    lines.push(ok(tr!("{name} 已改回未驗證", "{name} is no longer verified")));
                }
                Some(_) => bail!(trs!(
                    "用法：/verify <名字> [ok|reset]",
                    "usage: /verify <name> [ok|reset]"
                )),
            }
        }
        "/block" | "/unblock" => {
            let on = cmd == "/block";
            let name = rest.split_whitespace().next().context(if on {
                trs!("用法：/block <名字>", "usage: /block <name>")
            } else {
                trs!("用法：/unblock <名字>", "usage: /unblock <name>")
            })?;
            let name = clean(&api.set_blocked(name, on).await?);
            lines.push(ok(if on {
                tr!(
                    "已封鎖 {name}：他的訊息和檔案在這台裝置上一律丟棄（他看不出被封鎖）",
                    "blocked {name}: their messages and files are dropped on this device (they cannot tell)"
                )
            } else {
                tr!("已解除封鎖 {name}", "unblocked {name}")
            }));
        }
        "/remove" => {
            let name = rest
                .split_whitespace()
                .next()
                .context(trs!("用法：/remove <名字>", "usage: /remove <name>"))?;
            api.remove_contact(name).await?;
            lines.push(ok(tr!(
                "已刪除 {name} 與對話紀錄",
                "deleted {name} and the conversation"
            )));
            lines.push(dim(trs!(
                "你的位址與信箱已更換，其他聯絡人會收到加密的新位址",
                "your address and mailboxes changed; other contacts get the new ones, encrypted"
            )));
            out.push(Out::Contacts(contact_names(api.as_ref()).await?));
        }
        "/me" => {
            let info = api.info().await?;
            lines.push(kv(trs!("裝置名稱", "device"), clean(&info.device_name), 8));
            lines.push(copy_kv(trs!("裝置 id", "device id"), info.device_id, 8));
            lines.push(copy_kv(trs!("帳號 id", "account id"), info.account_id, 8));
            lines.push(kv(
                trs!("角色", "role"),
                if info.primary {
                    trs!("主裝置（持有帳號金鑰）", "primary (holds the account key)")
                } else {
                    trs!("已連結裝置", "linked device")
                },
                8,
            ));
            lines.push(kv(trs!("模式", "mode"), format!("{:?}", info.mode), 8));
        }
        "/devices" => {
            for d in api.devices().await? {
                let mut spans = vec![
                    Span::styled(format!("{}  ", &d.device_id[..8]), Style::new().fg(Color::DarkGray)),
                    Span::styled(clean(&d.name), Style::new().add_modifier(Modifier::BOLD)),
                ];
                if d.this_device {
                    spans.push(Span::styled(
                        trs!("  （本機）", "  (this device)"),
                        Style::new().fg(Color::Cyan),
                    ));
                }
                if !d.reachable {
                    spans.push(Span::styled(
                        trs!("  （尚無路由）", "  (no route yet)"),
                        Style::new().fg(Color::Yellow),
                    ));
                }
                lines.push(Line::from(spans));
            }
            lines.push(dim(if api.info().await?.primary {
                trs!(
                    "本機是主裝置：可用 /link <碼> 加入、/revoke 移除裝置",
                    "this is the primary: add devices with /link <code>, remove them with /revoke"
                )
            } else {
                trs!(
                    "本機是已連結裝置：由主裝置管理裝置",
                    "this is a linked device: the primary manages devices"
                )
            }));
        }
        "/link" if rest.is_empty() => {
            let code_s = api.link_code().await?;
            lines.push(title(trs!("連結碼（10 分鐘內有效）", "link code (valid 10 minutes)")));
            lines.push(code(code_s.clone()));
            lines.push(dim(trs!(
                "在主裝置輸入：/link <這串連結碼>；完成後這裡會顯示「已加入帳號」",
                "on the primary, enter: /link <this code>; this screen says so once the device joined"
            )));
            lines.push(dim(copied()));
            out.push(Out::Copy(code_s));
        }
        "/link" => {
            let name = api.link_device(&squash(rest)).await?;
            let name = clean(&name);
            lines.push(ok(tr!(
                "正在連結「{name}」，對方連上後會收到你的聯絡人",
                "linking \"{name}\"; it receives your contacts once it connects"
            )));
        }
        "/revoke" => {
            let which = rest.split_whitespace().next().context(trs!(
                "用法：/revoke <裝置名或 id>",
                "usage: /revoke <device name or id>"
            ))?;
            let name = api.revoke_device(which).await?;
            let name = clean(&name);
            lines.push(ok(tr!(
                "已移除裝置 {name}，聯絡人會收到新的簽章裝置清單",
                "removed device {name}; contacts get the new signed device list"
            )));
        }
        "/recovery" => {
            let phrase = api.recovery_phrase().await?;
            lines.push(title(trs!(
                "救援詞：抄在紙上離線保存，不要輸入到任何其他地方",
                "recovery phrase: write it on paper, keep it offline, never type it anywhere else"
            )));
            let words: Vec<&str> = phrase.split(' ').collect();
            for (row, chunk) in words.chunks(6).enumerate() {
                let s: String = chunk
                    .iter()
                    .enumerate()
                    .map(|(i, w)| format!("{:>2}. {w:<10}", row * 6 + i + 1))
                    .collect();
                // Highlighted but never clickable: no clipboard for this one.
                lines.push(Line::styled(s, Style::new().fg(Color::Yellow)));
            }
            lines.push(dim(trs!(
                "擁有這些字的人就能控制你的帳號。看完建議 /clear",
                "whoever has these words controls your account. /clear when you are done"
            )));
        }
        "/recover" => {
            api.promote_to_primary(rest).await?;
            lines.push(ok(trs!(
                "本機已成為主裝置；用 /revoke <名字> 移除遺失的裝置",
                "this device is now the primary; remove the lost one with /revoke <name>"
            )));
        }
        "/relay" => {
            let mut parts = rest.split_whitespace();
            match (parts.next(), parts.next()) {
                (None, _) => {
                    let relays = api.relays().await?;
                    if relays.is_empty() {
                        lines.push(dim(trs!(
                            "（沒有 relay：別人只能在你在線時直連）",
                            "(no relays: others can reach you only while you are online)"
                        )));
                    }
                    let refused = api.refused_relays().await.unwrap_or_default();
                    for r in relays {
                        if refused.contains(&r) {
                            let hint = tr!(
                                "  ⛔ 通行碼被拒：/relay code {r} <新通行碼>",
                                "  ⛔ access code refused: /relay code {r} <new code>"
                            );
                            lines.push(Line::from(vec![
                                Span::raw(r.clone()),
                                Span::styled(hint, Style::new().fg(Color::Red)),
                            ]));
                        } else {
                            lines.push(Line::raw(r));
                        }
                    }
                }
                (Some("add"), Some(addr)) => {
                    let code = parts.next().map(str::to_owned);
                    lines.push(if api.add_relay(addr, code).await? {
                        ok(tr!(
                            "已在 {addr} 建立信箱，聯絡人會收到加密通知",
                            "created a mailbox on {addr}; contacts are told, encrypted"
                        ))
                    } else {
                        dim(tr!("已經在使用 {addr}", "already using {addr}"))
                    })
                }
                (Some("code"), Some(addr)) => {
                    let code = parts.next().context(trs!(
                        "用法：/relay code <位址> <通行碼>",
                        "usage: /relay code <addr> <access code>"
                    ))?;
                    api.set_relay_code(addr, code).await?;
                    lines.push(ok(tr!(
                        "已更新 {addr} 的通行碼，正在重新登記",
                        "updated the access code of {addr}; registering again"
                    )));
                }
                (Some("rm"), Some(addr)) => lines.push(if api.remove_relay(addr).await? {
                    ok(tr!("已移除 {addr}", "removed {addr}"))
                } else {
                    dim(tr!("沒有使用 {addr}", "not using {addr}"))
                }),
                _ => bail!(trs!(
                    "用法：/relay、/relay add <位址> [通行碼]、/relay code <位址> <通行碼>、/relay rm <位址>",
                    "usage: /relay, /relay add <addr> [access code], /relay code <addr> <code>, /relay rm <addr>"
                )),
            }
        }
        "/rotate" => {
            api.rotate_routes().await?;
            lines.push(ok(trs!(
                "已換上新的位址與信箱，正在加密通知聯絡人",
                "switched to a new address and mailboxes; telling contacts, encrypted"
            )));
        }
        "/fast" => fast(api.as_ref(), rest, &mut lines).await?,
        "/delivery" => delivery(api.as_ref(), rest, &mut lines).await?,
        "/fetch" => {
            let n = api.fetch_once(std::time::Duration::from_secs(60)).await?;
            lines.push(ok(tr!("從 relay 收到 {n} 則新訊息", "{n} new message(s) from relays")));
        }
        _ => bail!(tr!(
            "未知指令 {cmd}，輸入 /help 查看所有指令",
            "unknown command {cmd}; /help lists them all"
        )),
    }
    if !lines.is_empty() {
        out.push(Out::Lines(lines));
    }
    Ok(out)
}

/// `/delivery`: PROTOCOL.md §8 settings.
async fn delivery(api: &dyn Api, rest: &str, lines: &mut Vec<Line<'static>>) -> Result<()> {
    use sealtor_api::DeliverySetting as D;
    let usage = || {
        anyhow::anyhow!(trs!(
            "用法：/delivery、/delivery confirm on|off、/delivery redeposit <1–6 天>、/delivery keep <7–90 天>",
            "usage: /delivery, /delivery confirm on|off, /delivery redeposit <1–6 days>, /delivery keep <7–90 days>"
        ))
    };
    let words: Vec<&str> = rest.split_whitespace().collect();
    let setting = match words.as_slice() {
        [] => None,
        ["confirm", "on"] => Some(D::Confirmations(true)),
        ["confirm", "off"] => Some(D::Confirmations(false)),
        ["redeposit", n] => Some(D::RedepositDays(n.parse().map_err(|_| usage())?)),
        ["keep", n] => Some(D::KeepDays(n.parse().map_err(|_| usage())?)),
        _ => return Err(usage()),
    };
    if let Some(setting) = setting {
        api.set_delivery(setting).await?;
    }
    let d = api.delivery_settings().await?;
    let (r, k) = (d.redeposit_days, d.keep_days);
    lines.push(Line::raw(if d.confirmations {
        trs!(
            "送達確認：會單獨寄出（10–30 分鐘內；對方因此大致知道你何時上線）",
            "confirmations: sent on their own (within 10–30 min; the contact roughly learns when you were online)"
        )
    } else {
        trs!(
            "送達確認：只跟著你的訊息一起寄出（缺號仍會回報）",
            "confirmations: only along with your messages (gaps are still reported)"
        )
    }));
    lines.push(Line::raw(tr!(
        "未確認的訊息：{r} 天後重新存進對方的 relay，最多保留 {k} 天",
        "unconfirmed messages: deposited again after {r} days, kept up to {k} days"
    )));
    Ok(())
}

async fn fast(api: &dyn Api, rest: &str, lines: &mut Vec<Line<'static>>) -> Result<()> {
    use sealtor_api::FastOverride;
    use sealtor_app::FastCmd;
    let on_off = |on: bool| if on { trs!("開", "on") } else { trs!("關", "off") };
    let cmd = sealtor_app::parse_fast(rest).context(trs!(
        "用法：/fast [on|off] · /fast <選項> on|off · /fast connect <名字> · /fast <名字> [<選項> on|off|inherit]",
        "usage: /fast [on|off] · /fast <option> on|off · /fast connect <name> · /fast <name> [<option> on|off|inherit]"
    ))?;
    match cmd {
        FastCmd::Show => {
            let g = api.fast_settings().await?;
            lines.push(title(if g.enabled {
                trs!("快速通道：開（總開關）", "Fast path: on (master switch)")
            } else {
                trs!("快速通道：關（總開關）", "Fast path: off (master switch)")
            }));
            for (o, on) in &g.options {
                let mut v = on_off(*on).to_owned();
                if !o.implemented() {
                    v.push_str(trs!("（規劃中）", " (planned)"));
                }
                lines.push(kv(o.name(), v, 12));
            }
            let sessions = api.fast_sessions().await?;
            if sessions.is_empty() {
                lines.push(dim(trs!(
                    "（沒有開啟中的快速通道；/fast connect <名字> 向對方提出）",
                    "(no open fast paths; offer one with /fast connect <name>)"
                )));
            }
            for s in sessions {
                let c = clean(&s.contact);
                lines.push(ok(format!("⚡ {c} ({})  {}  {}", s.device, s.path.name(), s.remote)));
            }
            lines.push(dim(trs!(
                "快速通道會讓對方（和網路上的觀察者）看到你的位址；雙方都允許才會使用",
                "a fast path shows your address to the contact (and to network observers); used only if both allow it"
            )));
        }
        FastCmd::Master(on) => {
            api.set_fast(None, on).await?;
            lines.push(ok(if on {
                trs!(
                    "快速通道總開關：開。用 /fast connect <名字> 提出連線",
                    "fast path master switch: on. Offer a connection with /fast connect <name>"
                )
            } else {
                trs!(
                    "快速通道總開關：關（開啟中的連線已關閉）",
                    "fast path master switch: off (open connections were closed)"
                )
            }));
        }
        FastCmd::Option(o, on) => {
            api.set_fast(Some(o), on).await?;
            let (name, v) = (o.name(), on_off(on));
            lines.push(ok(tr!("{name}：{v}", "{name}: {v}")));
        }
        FastCmd::Connect(name) => {
            api.fast_connect(&name).await?;
            lines.push(ok(tr!(
                "已透過 Tor 向 {name} 提出快速通道，等待對方回覆",
                "offered a fast path to {name} over Tor; waiting for the answer"
            )));
        }
        FastCmd::Contact(name) => {
            lines.push(title(tr!("{name} 的快速通道設定", "Fast path settings for {name}")));
            for (o, v) in api.contact_fast(&name).await? {
                let v = match v {
                    FastOverride::Inherit => trs!("跟隨全域", "inherit"),
                    FastOverride::On => trs!("開", "on"),
                    FastOverride::Off => trs!("關", "off"),
                };
                lines.push(kv(o.name(), v, 12));
            }
            lines.push(dim(trs!(
                "個別設定只能在全域已開啟的範圍內選擇",
                "per-contact settings only choose within what is on globally"
            )));
        }
        FastCmd::ContactSet(name, o, v) => {
            api.set_contact_fast(&name, o, v).await?;
            let opt = o.name();
            lines.push(ok(tr!("已更新 {name} 的 {opt}", "updated {opt} for {name}")));
        }
    }
    Ok(())
}

/// Sends `text` to `name` and returns the entry to show (status: pending).
pub async fn send(api: &dyn Api, name: &str, text: &str) -> Result<Out> {
    if text.is_empty() {
        bail!(trs!("訊息是空的", "the message is empty"));
    }
    let id: Uuid = api.send(name, text).await?;
    Ok(Out::Entries(vec![Entry::Msg {
        time: now_ms(),
        who: Who::Me,
        peer: name.to_owned(),
        body: text.to_owned(),
        status: Some(Status::Pending),
        id: Some(id),
    }]))
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The `/help` text.
pub fn help() -> Vec<Line<'static>> {
    let mut lines = vec![title(trs!("指令", "Commands"))];
    for c in COMMANDS {
        lines.push(Line::from(vec![
            Span::styled(format!("  {}", pad(c.usage(), 26)), Style::new().fg(Color::Cyan)),
            Span::raw(c.help()),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(title(trs!("快捷鍵", "Keys")));
    for (k, v) in [
        (
            "/",
            trs!(
                "開啟指令選單；↑↓ 選擇、Tab 補完、Enter 執行",
                "open the command menu; ↑↓ select, Tab complete, Enter run"
            ),
        ),
        (
            trs!("直接打字 + Enter", "type + Enter"),
            trs!(
                "傳給目前對話對象（先 /chat <名字>）",
                "send to the current conversation (/chat <name> first)"
            ),
        ),
        (
            trs!("拖放檔案", "drop a file"),
            trs!(
                "在對話中把檔案拖進視窗，會帶出 /file <路徑>，按 Enter 傳送",
                "in a conversation, drop a file onto the window to get /file <path>; Enter sends it"
            ),
        ),
        (
            trs!("點一下底線文字", "click underlined text"),
            trs!(
                "複製邀請碼、連結碼、安全碼、id（選取文字請按住 Shift 拖曳）",
                "copy an invite, link code, safety number or id (hold Shift to select text)"
            ),
        ),
        ("↑ ↓", trs!("輸入歷史", "input history")),
        (
            trs!("PgUp PgDn / 滾輪", "PgUp PgDn / wheel"),
            trs!("捲動畫面（End 回到最底）", "scroll (End for the latest)"),
        ),
        ("Esc", trs!("關閉選單／清空輸入", "close the menu / clear the input")),
        ("Ctrl+L", trs!("清除畫面", "clear the screen")),
        ("Ctrl+C", trs!("離開", "quit")),
    ] {
        lines.push(Line::from(vec![
            Span::styled(format!("  {}", pad(k, 20)), Style::new().fg(Color::Cyan)),
            Span::raw(v),
        ]));
    }
    lines
}
