//! Slash commands: the table behind the completion popup, and the work each
//! command does against the core. Commands that touch the network or the
//! database run as background tasks and report back as [`Out`] values, so the
//! screen never freezes.

use crate::app::{Entry, Status, Who};
use crate::ui::pad;
use anyhow::{Context, Result, bail};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use sealtor_app::{clean, human_size};
use sealtor_core::{Core, FileInfo, FileStatus, MessageKind, MessageState, StoredMessage};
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
    pub usage: &'static str,
    pub help: &'static str,
    pub arg: Arg,
}

pub const COMMANDS: &[Command] = &[
    Command {
        name: "/chat",
        usage: "/chat <名字>",
        help: "切換對話對象，之後直接打字就會傳給他（不加名字則離開）",
        arg: Arg::Contact,
    },
    Command {
        name: "/contacts",
        usage: "/contacts",
        help: "聯絡人列表、驗證狀態、裝置數",
        arg: Arg::None,
    },
    Command {
        name: "/info",
        usage: "/info <名字>",
        help: "聯絡人詳細資訊：帳號、安全碼、裝置與路由",
        arg: Arg::Contact,
    },
    Command {
        name: "/history",
        usage: "/history [名字] [n]",
        help: "顯示最近 n 則訊息（預設目前對話、20 則）",
        arg: Arg::Contact,
    },
    Command {
        name: "/msg",
        usage: "/msg <名字> <文字>",
        help: "傳訊息給某人（不切換對話）",
        arg: Arg::Contact,
    },
    Command {
        name: "/file",
        usage: "/file <路徑>",
        help: "傳檔案給目前對話對象（最大 16 MiB；也可把檔案拖進視窗）",
        arg: Arg::Other,
    },
    Command {
        name: "/files",
        usage: "/files [名字]",
        help: "對話中的檔案、編號與接收進度",
        arg: Arg::Contact,
    },
    Command {
        name: "/save",
        usage: "/save <編號> [目的地]",
        help: "儲存 /files 列出的檔案（預設 ~/Downloads，不覆蓋同名檔）",
        arg: Arg::Other,
    },
    Command {
        name: "/invite",
        usage: "/invite",
        help: "產生一次性邀請碼（7 天內有效，只給一個人）",
        arg: Arg::None,
    },
    Command {
        name: "/add",
        usage: "/add <邀請碼> <名字>",
        help: "用對方的邀請碼加好友",
        arg: Arg::Other,
    },
    Command {
        name: "/verify",
        usage: "/verify <名字> [ok|reset]",
        help: "顯示安全碼；當面比對一致後加 ok",
        arg: Arg::Contact,
    },
    Command {
        name: "/remove",
        usage: "/remove <名字>",
        help: "刪除聯絡人與對話（同時更換你的位址與信箱）",
        arg: Arg::Contact,
    },
    Command {
        name: "/status",
        usage: "/status",
        help: "連線狀態：Tor、onion 位址、relay、模式",
        arg: Arg::None,
    },
    Command {
        name: "/me",
        usage: "/me",
        help: "你的帳號 id、裝置 id 與裝置名稱",
        arg: Arg::None,
    },
    Command {
        name: "/devices",
        usage: "/devices",
        help: "你帳號下的所有裝置",
        arg: Arg::None,
    },
    Command {
        name: "/link",
        usage: "/link [連結碼]",
        help: "新裝置：顯示連結碼；主裝置：輸入連結碼加入新裝置",
        arg: Arg::Other,
    },
    Command {
        name: "/revoke",
        usage: "/revoke <裝置名或 id>",
        help: "（主裝置）移除一台裝置",
        arg: Arg::Other,
    },
    Command {
        name: "/recovery",
        usage: "/recovery",
        help: "（主裝置）顯示 24 字救援詞",
        arg: Arg::None,
    },
    Command {
        name: "/recover",
        usage: "/recover <24 個字>",
        help: "（已連結裝置）主裝置遺失時接手成為主裝置",
        arg: Arg::Other,
    },
    Command {
        name: "/relay",
        usage: "/relay [add|rm <位址>]",
        help: "列出或管理 relay 信箱",
        arg: Arg::Other,
    },
    Command {
        name: "/rotate",
        usage: "/rotate",
        help: "換新的 onion 位址與信箱（加密通知聯絡人）",
        arg: Arg::None,
    },
    Command {
        name: "/fetch",
        usage: "/fetch",
        help: "立刻去 relay 收信",
        arg: Arg::None,
    },
    Command {
        name: "/clear",
        usage: "/clear",
        help: "清除畫面（不影響已存的訊息）",
        arg: Arg::None,
    },
    Command {
        name: "/help",
        usage: "/help",
        help: "所有指令與快捷鍵",
        arg: Arg::None,
    },
    Command {
        name: "/quit",
        usage: "/quit",
        help: "離開",
        arg: Arg::None,
    },
];

const COPIED: &str = "已嘗試複製到剪貼簿（終端機需支援 OSC 52）；手動選取也可以，換行與空白會自動忽略";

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

/// A highlighted value meant to be copied (invite, link code).
pub fn code(s: impl Into<String>) -> Line<'static> {
    Line::styled(s.into(), Style::new().fg(Color::Yellow))
}

pub fn status_of(m: &StoredMessage) -> Option<Status> {
    m.outgoing.then_some(match m.state {
        MessageState::Pending => Status::Pending,
        MessageState::Delivered | MessageState::Received => Status::Delivered,
        MessageState::Relayed => Status::Relayed,
        MessageState::Failed => Status::Failed,
    })
}

/// How a file shows in the transcript.
pub fn file_label(name: &str, size: u64) -> String {
    format!("📎 {}（{}）", clean(name), human_size(size))
}

fn file_state(f: &FileInfo) -> String {
    match f.status {
        FileStatus::Complete if f.outgoing => "已傳送".into(),
        FileStatus::Complete => "已收齊".into(),
        FileStatus::Corrupt => "損壞".into(),
        FileStatus::Incomplete => format!("接收中 {}/{}", f.received, f.chunks),
    }
}

pub fn history_entries(name: &str, msgs: Vec<StoredMessage>, files: &[FileInfo]) -> Vec<Entry> {
    let files: HashMap<Uuid, &FileInfo> = files.iter().map(|f| (f.message_id, f)).collect();
    msgs.into_iter()
        .map(|m| {
            let body = match (m.kind, files.get(&m.message_id)) {
                (MessageKind::File, Some(f)) => file_label(&f.name, f.size),
                (MessageKind::File, None) => "📎（檔案）".into(),
                _ => clean(&String::from_utf8_lossy(&m.body)),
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

pub async fn contact_names(core: &Core) -> Result<Vec<String>> {
    Ok(core.contacts().await?.into_iter().map(|c| c.name).collect())
}

/// Removes all whitespace: long codes copied from a wrapped terminal line
/// often pick up line breaks or indentation.
fn squash(s: &str) -> String {
    s.split_whitespace().collect()
}

/// Runs one command that needs the core. `line` is the full input.
pub async fn run(core: Arc<Core>, chat: Option<String>, line: String) -> Result<Vec<Out>> {
    let (cmd, rest) = line.split_once(' ').map(|(c, r)| (c, r.trim())).unwrap_or((&line, ""));
    let mut out = Vec::new();
    let mut lines = Vec::new();
    match cmd {
        "/chat" => {
            let name = rest.split_whitespace().next().context("用法：/chat <名字>")?;
            let msgs = core.history(name, 20).await?;
            let files = core.files(name).await?;
            out.push(Out::Chat(name.to_owned()));
            if msgs.is_empty() {
                lines.push(dim(format!("（和 {name} 還沒有訊息，直接輸入文字開始聊天）")));
            } else {
                lines.push(dim(format!("── 與 {name} 的最近 {} 則訊息 ──", msgs.len())));
                out.push(Out::Lines(std::mem::take(&mut lines)));
                out.push(Out::Entries(history_entries(name, msgs, &files)));
            }
        }
        "/history" => {
            let mut parts = rest.split_whitespace();
            let first = parts.next();
            // `/history 50` in a conversation means "50 of the current one".
            let (name, n) = match (first, first.and_then(|f| f.parse::<u32>().ok())) {
                (_, Some(n)) => (chat.clone().context("用法：/history <名字> [n]")?, n),
                (Some(name), None) => (name.to_owned(), parts.next().map(str::parse).transpose()?.unwrap_or(20)),
                (None, _) => (chat.clone().context("用法：/history <名字> [n]")?, 20),
            };
            let msgs = core.history(&name, n).await?;
            let files = core.files(&name).await?;
            lines.push(dim(format!("── 與 {name} 的最近 {} 則訊息 ──", msgs.len())));
            out.push(Out::Lines(std::mem::take(&mut lines)));
            out.push(Out::Entries(history_entries(&name, msgs, &files)));
        }
        "/msg" => {
            let (name, text) = rest.split_once(' ').context("用法：/msg <名字> <文字>")?;
            out.push(send(&core, name, text.trim()).await?);
        }
        "/file" => {
            let to = chat.context("先用 /chat <名字> 選擇對話對象，再 /file <路徑>")?;
            if rest.is_empty() {
                bail!("用法：/file <路徑>");
            }
            let path = sealtor_app::user_path(rest);
            let size = std::fs::metadata(&path)
                .with_context(|| format!("讀不到 {}", path.display()))?
                .len();
            if size > sealtor_core::MAX_FILE_BYTES as u64 {
                bail!(
                    "檔案太大：{}（上限 {}）",
                    human_size(size),
                    human_size(sealtor_core::MAX_FILE_BYTES as u64)
                );
            }
            let p = path.clone();
            let data = tokio::task::spawn_blocking(move || std::fs::read(p))
                .await?
                .with_context(|| format!("讀不到 {}", path.display()))?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let f = core.send_file(&to, &name, data).await?;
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
                .context("用法：/files <名字>")?;
            let files = core.files(&name).await?;
            if files.is_empty() {
                lines.push(dim(format!("（和 {name} 之間還沒有檔案）")));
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
                lines.push(dim("儲存：/save <編號> [目的地]（在與對方的對話中）"));
            }
        }
        "/save" => {
            let peer = chat.context("先用 /chat <名字> 進入對話，再 /save <編號>")?;
            let (n, dest) = match rest.split_once(' ') {
                Some((n, d)) => (n, Some(d.trim())),
                None => (rest, None),
            };
            let n: usize = n
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .context("用法：/save <編號> [目的地]（編號見 /files）")?;
            let files = core.files(&peer).await?;
            let f = files
                .get(n - 1)
                .with_context(|| format!("沒有第 {n} 個檔案（/files 查看）"))?;
            let (name, data) = core.file_data(f.message_id).await?;
            let dest = dest.filter(|d| !d.is_empty()).map(sealtor_app::user_path);
            let path = tokio::task::spawn_blocking(move || sealtor_app::save_file(dest.as_deref(), &name, &data))
                .await?
                .context("無法寫入檔案")?;
            lines.push(ok(format!("已儲存到 {}", path.display())));
        }
        "/contacts" => {
            let cs = core.contacts().await?;
            if cs.is_empty() {
                lines.push(dim("（還沒有聯絡人：用 /invite 產生邀請碼，或 /add 對方的邀請碼）"));
            }
            for c in &cs {
                let (mark, color) = if c.verified {
                    ("✓ 已驗證", Color::Green)
                } else {
                    ("! 未驗證", Color::Yellow)
                };
                lines.push(Line::from(vec![
                    Span::styled(pad(&clean(&c.name), 16), Style::new().add_modifier(Modifier::BOLD)),
                    Span::styled(format!("{mark}  "), Style::new().fg(color)),
                    Span::styled(format!("{} 台裝置", c.devices.len()), Style::new().fg(Color::DarkGray)),
                ]));
            }
            out.push(Out::Contacts(cs.into_iter().map(|c| c.name).collect()));
        }
        "/info" => {
            let name = rest
                .split_whitespace()
                .next()
                .or(chat.as_deref())
                .context("用法：/info <名字>")?;
            let c = core
                .contacts()
                .await?
                .into_iter()
                .find(|c| c.name == name)
                .with_context(|| format!("沒有名為 {name} 的聯絡人"))?;
            lines.push(title(clean(&c.name)));
            lines.push(kv("帳號", hex(&c.account_id), 8));
            lines.push(kv(
                "驗證",
                if c.verified {
                    "已驗證".to_owned()
                } else {
                    format!("未驗證（/verify {name}）")
                },
                8,
            ));
            if let Ok(sn) = core.safety_number(name).await {
                lines.push(kv("安全碼", sn, 8));
            }
            lines.push(kv("裝置清單", format!("第 {} 版", c.device_list_version), 8));
            for d in &c.devices {
                let id = hex(&d.device_id);
                lines.push(kv("裝置", id[..8].to_owned(), 8));
                lines.push(kv(
                    "  直連",
                    d.address
                        .as_deref()
                        .map(clean)
                        .unwrap_or_else(|| "無（離線或行動模式）".into()),
                    8,
                ));
                if d.mailboxes.is_empty() {
                    lines.push(kv("  信箱", "無", 8));
                }
                for mb in &d.mailboxes {
                    lines.push(kv("  信箱", format!("relay {}", clean(&mb.relay_address)), 8));
                }
            }
        }
        "/invite" | "/id" => {
            let invite = core.invite().await?;
            lines.push(title("一次性邀請碼（7 天內有效，只交給一個人）"));
            lines.push(code(invite.clone()));
            lines.push(dim("對方輸入：/add <這串邀請碼> <幫你取的名字>"));
            lines.push(dim(COPIED));
            out.push(Out::Copy(invite));
            if !core.is_primary() {
                lines.push(dim("（在連結裝置產生的邀請碼對整個帳號有效）"));
            }
        }
        "/add" => {
            // The name is the last word; everything before it is the invite.
            let (invite, name) = rest.rsplit_once(' ').context("用法：/add <邀請碼> <名字>")?;
            let stored = core.add_contact(&squash(invite), name.trim()).await?;
            lines.push(ok(format!("已加入 {stored}，對方上線後就會收到請求")));
            lines.push(dim(format!("記得當面比對安全碼：/verify {stored}")));
            out.push(Out::Contacts(contact_names(&core).await?));
        }
        "/verify" => {
            let mut parts = rest.split_whitespace();
            let name = parts
                .next()
                .or(chat.as_deref())
                .context("用法：/verify <名字> [ok|reset]")?;
            match parts.next() {
                None => {
                    lines.push(title(format!("與 {name} 的安全碼")));
                    lines.push(code(core.safety_number(name).await?));
                    lines.push(dim(format!("當面或電話比對，雙方完全一致才確認：/verify {name} ok")));
                }
                Some("ok") => {
                    core.set_verified(name, true).await?;
                    lines.push(ok(format!("{name} 已標記為已驗證")));
                }
                Some("reset") => {
                    core.set_verified(name, false).await?;
                    lines.push(ok(format!("{name} 已改回未驗證")));
                }
                Some(_) => bail!("用法：/verify <名字> [ok|reset]"),
            }
        }
        "/remove" => {
            let name = rest.split_whitespace().next().context("用法：/remove <名字>")?;
            core.remove_contact(name).await?;
            lines.push(ok(format!("已刪除 {name} 與對話紀錄")));
            lines.push(dim("你的位址與信箱已更換，其他聯絡人會收到加密的新位址"));
            out.push(Out::Contacts(contact_names(&core).await?));
        }
        "/me" => {
            lines.push(kv("裝置名稱", clean(&core.device_name()), 8));
            lines.push(kv("裝置 id", core.device_id_hex(), 8));
            lines.push(kv("帳號 id", core.account_id_hex(), 8));
            lines.push(kv(
                "角色",
                if core.is_primary() {
                    "主裝置（持有帳號金鑰）"
                } else {
                    "已連結裝置"
                },
                8,
            ));
            lines.push(kv("模式", format!("{:?}", core.mode()), 8));
        }
        "/devices" => {
            for d in core.devices().await? {
                let mut spans = vec![
                    Span::styled(format!("{}  ", &d.device_id[..8]), Style::new().fg(Color::DarkGray)),
                    Span::styled(clean(&d.name), Style::new().add_modifier(Modifier::BOLD)),
                ];
                if d.this_device {
                    spans.push(Span::styled("  （本機）", Style::new().fg(Color::Cyan)));
                }
                if !d.reachable {
                    spans.push(Span::styled("  （尚無路由）", Style::new().fg(Color::Yellow)));
                }
                lines.push(Line::from(spans));
            }
            lines.push(dim(if core.is_primary() {
                "本機是主裝置：可用 /link <碼> 加入、/revoke 移除裝置"
            } else {
                "本機是已連結裝置：由主裝置管理裝置"
            }));
        }
        "/link" if rest.is_empty() => {
            let code_s = core.link_code().await?;
            lines.push(title("連結碼（10 分鐘內有效）"));
            lines.push(code(code_s.clone()));
            lines.push(dim("在主裝置輸入：/link <這串連結碼>；完成後這裡會顯示「已加入帳號」"));
            lines.push(dim(COPIED));
            out.push(Out::Copy(code_s));
        }
        "/link" => {
            let name = core.link_device(&squash(rest)).await?;
            lines.push(ok(format!("正在連結「{}」，對方連上後會收到你的聯絡人", clean(&name))));
        }
        "/revoke" => {
            let which = rest.split_whitespace().next().context("用法：/revoke <裝置名或 id>")?;
            let name = core.revoke_device(which).await?;
            lines.push(ok(format!("已移除裝置 {}，聯絡人會收到新的簽章裝置清單", clean(&name))));
        }
        "/recovery" => {
            let phrase = core.recovery_phrase().await?;
            lines.push(title("救援詞：抄在紙上離線保存，不要輸入到任何其他地方"));
            let words: Vec<&str> = phrase.split(' ').collect();
            for (row, chunk) in words.chunks(6).enumerate() {
                let s: String = chunk
                    .iter()
                    .enumerate()
                    .map(|(i, w)| format!("{:>2}. {w:<10}", row * 6 + i + 1))
                    .collect();
                lines.push(code(s));
            }
            lines.push(dim("擁有這些字的人就能控制你的帳號。看完建議 /clear"));
        }
        "/recover" => {
            core.promote_to_primary(rest).await?;
            lines.push(ok("本機已成為主裝置；用 /revoke <名字> 移除遺失的裝置"));
        }
        "/relay" => {
            let mut parts = rest.split_whitespace();
            match (parts.next(), parts.next()) {
                (None, _) => {
                    let relays = core.relays();
                    if relays.is_empty() {
                        lines.push(dim("（沒有 relay：別人只能在你在線時直連）"));
                    }
                    for r in relays {
                        lines.push(Line::raw(r));
                    }
                }
                (Some("add"), Some(addr)) => lines.push(if core.add_relay(addr).await? {
                    ok(format!("已在 {addr} 建立信箱，聯絡人會收到加密通知"))
                } else {
                    dim(format!("已經在使用 {addr}"))
                }),
                (Some("rm"), Some(addr)) => lines.push(if core.remove_relay(addr).await? {
                    ok(format!("已移除 {addr}"))
                } else {
                    dim(format!("沒有使用 {addr}"))
                }),
                _ => bail!("用法：/relay [add|rm <位址>]"),
            }
        }
        "/rotate" => {
            core.rotate_routes().await?;
            lines.push(ok("已換上新的位址與信箱，正在加密通知聯絡人"));
        }
        "/fetch" => {
            let n = core.fetch_once(std::time::Duration::from_secs(60)).await?;
            lines.push(ok(format!("從 relay 收到 {n} 則新訊息")));
        }
        _ => bail!("未知指令 {cmd}，輸入 /help 查看所有指令"),
    }
    if !lines.is_empty() {
        out.push(Out::Lines(lines));
    }
    Ok(out)
}

/// Sends `text` to `name` and returns the entry to show (status: pending).
pub async fn send(core: &Core, name: &str, text: &str) -> Result<Out> {
    if text.is_empty() {
        bail!("訊息是空的");
    }
    let id: Uuid = core.send(name, text).await?;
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `/help` text.
pub fn help() -> Vec<Line<'static>> {
    let mut lines = vec![title("指令")];
    for c in COMMANDS {
        lines.push(Line::from(vec![
            Span::styled(format!("  {}", pad(c.usage, 26)), Style::new().fg(Color::Cyan)),
            Span::raw(c.help),
        ]));
    }
    lines.push(Line::raw(""));
    lines.push(title("快捷鍵"));
    for (k, v) in [
        ("/", "開啟指令選單；↑↓ 選擇、Tab 補完、Enter 執行"),
        ("直接打字 + Enter", "傳給目前對話對象（先 /chat <名字>）"),
        ("拖放檔案", "在對話中把檔案拖進視窗，會帶出 /file <路徑>，按 Enter 傳送"),
        ("↑ ↓", "輸入歷史"),
        ("PgUp PgDn", "捲動畫面（End 回到最底）"),
        ("Esc", "關閉選單／清空輸入"),
        ("Ctrl+L", "清除畫面"),
        ("Ctrl+C", "離開"),
    ] {
        lines.push(Line::from(vec![
            Span::styled(format!("  {}", pad(k, 20)), Style::new().fg(Color::Cyan)),
            Span::raw(v),
        ]));
    }
    lines
}
