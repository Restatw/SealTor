//! Slash commands: the table behind the completion popup, and the work each
//! command does against the api. Commands that touch the network or the
//! database run as background tasks and report back as [`Out`] values, so the
//! screen never freezes.

use crate::app::{Entry, GROUP_CHAT, Status, Who};
use crate::ui::pad;
use anyhow::{Context, Result, bail};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use sealtor_api::{
    Accounts, Api, FileData, FileInfo, FileStatus, GroupAction, GroupState, GroupTransport, MessageInfo, MessageKind,
    MessageState, MotionRequest, MotionView, PersonaInfo, RelayChoice,
};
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
            "封鎖聯絡人或群組成員：在這台裝置上丟棄他的訊息（/unblock 解除）",
            "block a contact or group member: drop their messages on this device (/unblock undoes it)",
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
        name: "/fast",
        usage: ["/fast [on|off|connect <名字>]", "/fast [on|off|connect <name>]"],
        help: [
            "快速通道：區網 QUIC 直連（對方看得到你的位址）；設定、開關、連線",
            "fast path: direct LAN QUIC (the contact sees your address); settings, switch, connect",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/group",
        usage: ["/group [new|join|invite|leave …]", "/group [new|join|invite|leave …]"],
        help: [
            "群組：每個群組一個虛擬身分。/group help 看所有子指令",
            "groups: one persona per group. /group help lists the subcommands",
        ],
        arg: Arg::Other,
    },
    Command {
        name: "/persona",
        usage: ["/persona [new|use|delete] <名稱>", "/persona [new|use|delete] <label>"],
        help: [
            "虛擬身分：和主帳號完全分開的帳號（use main 回到主帳號）",
            "personas: accounts kept apart from your main one (use main to go back)",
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
    /// The personas changed.
    Personas(Vec<PersonaInfo>),
    /// Show this persona (`None`: the main account).
    Switch(Option<PersonaInfo>),
    /// The shown persona's group changed: load it again.
    GroupChanged,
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

/// `/persona …`. `current` is the persona shown (its id), if any.
pub async fn persona(accounts: &dyn Accounts, current: Option<&str>, rest: &str) -> Result<Vec<Out>> {
    let mut lines = Vec::new();
    let mut out = Vec::new();
    let (sub, arg) = rest.split_once(' ').map(|(s, a)| (s, a.trim())).unwrap_or((rest, ""));
    let find = |all: &[PersonaInfo], name: &str| {
        all.iter()
            .find(|p| p.label == name || p.id == name)
            .cloned()
            .with_context(|| tr!("沒有叫「{name}」的虛擬身分", "no persona called \"{name}\""))
    };
    match sub {
        "" | "list" => {
            let all = accounts.personas().await?;
            lines.push(Line::from(vec![
                Span::raw(if current.is_none() { "▶ " } else { "  " }),
                Span::raw(trs!("main（主帳號）", "main (your account)")),
            ]));
            for p in &all {
                let here = current == Some(p.id.as_str());
                lines.push(Line::from(vec![
                    Span::raw(if here { "▶ " } else { "  " }),
                    Span::styled(clean(&p.label), Style::new().fg(Color::Magenta)),
                ]));
            }
            if all.is_empty() {
                lines.push(dim(trs!(
                    "（還沒有虛擬身分：/persona new <名稱> 建立一個。別人不會知道它和你的主帳號有關）",
                    "(no personas yet: /persona new <label> makes one. Nobody can tell it is yours)"
                )));
            }
            out.push(Out::Personas(all));
        }
        "new" if !arg.is_empty() => {
            let p = accounts.create_persona(arg, None).await?;
            let label = clean(&p.label);
            lines.push(ok(tr!(
                "已建立虛擬身分「{label}」：新的金鑰、信箱和 Tor 線路。用 /persona use {label} 切換過去",
                "created persona \"{label}\": new keys, mailboxes and Tor circuits. Switch with /persona use {label}"
            )));
            out.push(Out::Personas(accounts.personas().await?));
        }
        "use" if arg == "main" => out.push(Out::Switch(None)),
        "use" if !arg.is_empty() => {
            let all = accounts.personas().await?;
            out.push(Out::Switch(Some(find(&all, arg)?)));
            out.push(Out::Personas(all));
        }
        "delete" if !arg.is_empty() => {
            let (name, confirm) = match arg.rsplit_once(' ') {
                Some((n, "yes")) => (n.trim(), true),
                _ => (arg, false),
            };
            let all = accounts.personas().await?;
            let p = find(&all, name)?;
            let label = clean(&p.label);
            if !confirm {
                bail!(tr!(
                    "刪除會永久清除「{label}」的金鑰、聯絡人和訊息，無法復原。確定的話輸入：/persona delete {label} yes",
                    "deleting erases the keys, contacts and messages of \"{label}\" for good. If you are sure: /persona delete {label} yes"
                ));
            }
            if current == Some(p.id.as_str()) {
                bail!(trs!(
                    "這是目前使用中的虛擬身分：先用 /persona use main 切換出去，再刪除",
                    "this persona is in use: switch away first (/persona use main), then delete it"
                ));
            }
            accounts.delete_persona(&p.id).await?;
            lines.push(ok(tr!("已刪除虛擬身分「{label}」", "deleted persona \"{label}\"")));
            out.push(Out::Personas(accounts.personas().await?));
        }
        _ => bail!(trs!(
            "用法：/persona、/persona new <名稱>、/persona use <名稱|main>、/persona delete <名稱>",
            "usage: /persona, /persona new <label>, /persona use <label|main>, /persona delete <label>"
        )),
    }
    out.insert(0, Out::Lines(lines));
    Ok(out)
}

const GROUP_HELP: [[&str; 2]; 17] = [
    ["/group", "/group"],
    ["/group new <我的名字> <群組名稱>", "/group new <my name> <group name>"],
    ["/group join <邀請碼> <我的名字>", "/group join <code> <my name>"],
    [
        "/group fork <我的名字> <新群組名稱>",
        "/group fork <my name> <new group name>",
    ],
    ["/group invite [人數] [manual]", "/group invite [uses] [manual]"],
    ["/group mute <名字> [分鐘]", "/group mute <name> [minutes]"],
    ["/group unmute <名字>", "/group unmute <name>"],
    ["/group remove <名字>", "/group remove <name>"],
    ["/group reinstate <名字>", "/group reinstate <name>"],
    ["/group approve <名字>", "/group approve <name>"],
    ["/group reject <名字>", "/group reject <name>"],
    ["/group rename <新名稱>", "/group rename <new name>"],
    ["/group direct on|off", "/group direct on|off"],
    ["/group propose <…>", "/group propose <…>"],
    ["/group proposals", "/group proposals"],
    ["/group vote <編號> yes|veto", "/group vote <id> yes|veto"],
    ["/group leave", "/group leave"],
];

const GROUP_HELP_TEXT: [[&str; 2]; 17] = [
    ["成員、管理員、禁言與停權狀態", "members, admins, mutes and suspensions"],
    [
        "建立群組：新的虛擬身分，你是管理員",
        "start a group: a new persona, you are its admin",
    ],
    [
        "用邀請碼加入：新的虛擬身分，等管理員放行",
        "join with a code: a new persona, wait for an admin",
    ],
    [
        "用同一批成員另開新群組（--only a,b 只邀部分人），邀請碼私下寄給他們",
        "a new group with the same members (--only a,b for some), the invite sent to them privately",
    ],
    [
        "管理員：邀請碼（預設 1 人；manual 要逐一核准）",
        "admins: an invite (1 person by default; manual: approve each)",
    ],
    [
        "管理員：禁言（最多 24 小時，可續）",
        "admins: mute (up to 24 hours, renewable)",
    ],
    ["管理員：解除禁言", "admins: unmute"],
    [
        "管理員：停權，7 天後正式移出",
        "admins: suspend; removed for good after 7 days",
    ],
    ["管理員：撤銷停權", "admins: lift a suspension"],
    ["管理員：核准加入申請", "admins: let a request in"],
    ["管理員：拒絕加入申請", "admins: turn a request down"],
    ["管理員：群組改名", "admins: rename the group"],
    [
        "混合群組：自己的直連開關（開啟時成員看得到你何時在線）",
        "mixed groups: your own direct connections (on: members see when you are online)",
    ],
    [
        "提案：admin|demote|remove|reinstate <名字>、rename <名稱>、transport <方式>、files <MiB>",
        "propose: admin|demote|remove|reinstate <name>, rename <name>, transport <mode>, files <MiB>",
    ],
    ["提案列表與票數", "proposals and their votes"],
    [
        "投票：yes 同意；veto 否決（只有比提案人早加入的成員，否決後需要六分之五）",
        "vote: yes; veto (members who joined before the proposer; then it needs five-sixths)",
    ],
    [
        "離開群組（之後可以 /persona delete 刪掉這個虛擬身分）",
        "leave (then /persona delete removes the persona)",
    ],
];

/// A free persona label based on `name` (`name`, `name 2`, …).
async fn persona_for(accounts: &dyn Accounts, name: &str, relays: Option<Vec<RelayChoice>>) -> Result<PersonaInfo> {
    let base: String = name.chars().take(sealtor_core::MAX_LABEL_CHARS - 3).collect();
    let mut label = base.trim().to_owned();
    for n in 2..100 {
        match accounts.create_persona(&label, relays.clone()).await {
            Err(e) if e.message.contains("already a persona") => label = format!("{} {n}", base.trim()),
            r => return Ok(r?),
        }
    }
    bail!(trs!("找不到可用的名稱", "no free persona name"))
}

/// A motion in words.
pub fn motion_text(m: &MotionView) -> String {
    match m {
        MotionView::Promote { name } => {
            let name = clean(name);
            tr!("讓 {name} 成為管理員", "make {name} an admin")
        }
        MotionView::Demote { name } => {
            let name = clean(name);
            tr!("撤除 {name} 的管理員身分", "take {name}'s admin role away")
        }
        MotionView::Remove { name } => {
            let name = clean(name);
            tr!("把 {name} 移出群組", "remove {name} from the group")
        }
        MotionView::Reinstate { name } => {
            let name = clean(name);
            tr!("撤銷 {name} 的停權", "lift {name}'s suspension")
        }
        MotionView::Rename { name } => {
            let name = clean(name);
            tr!("群組改名為「{name}」", "rename the group to \"{name}\"")
        }
        MotionView::Policy { policy } => {
            let t = transport_name(policy.transport);
            let (f, r, w) = (
                policy.file_max_mib,
                policy.admin_removals_per_day,
                policy.vote_wait_hours,
            );
            tr!(
                "群組設定改為：傳輸方式 {t}、檔案上限 {f} MiB、管理員每日停權 {r} 人、新成員 {w} 小時後可投票",
                "settings: transport {t}, files up to {f} MiB, {r} suspensions per admin a day, newcomers vote after {w} hours"
            )
        }
    }
}

/// Takes `--name value` out of `words`.
fn take_flag(words: &mut Vec<String>, name: &str) -> Option<String> {
    let i = words.iter().position(|w| w == name)?;
    words.remove(i);
    (i < words.len()).then(|| words.remove(i))
}

fn transport_name(t: GroupTransport) -> &'static str {
    match t {
        GroupTransport::Relay => trs!("只用 relay", "relay only"),
        GroupTransport::Mixed => trs!(
            "混合（在線時直連，否則經 relay）",
            "mixed (direct when online, relays otherwise)"
        ),
        GroupTransport::Tor => trs!("只用 Tor 直連（不經 relay）", "Tor only (no relays)"),
    }
}

/// Relays for a group persona: `--relay a,b` (`address#code` for a private
/// one), else `fallback` (if any). Warns when they are the main account's
/// (docs/GROUPS.md §8.2).
async fn group_relays(
    accounts: &dyn Accounts,
    flag: Option<String>,
    fallback: Vec<RelayChoice>,
    lines: &mut Vec<Line<'static>>,
) -> Result<Option<Vec<RelayChoice>>> {
    let chosen: Option<Vec<RelayChoice>> = match flag {
        Some(list) => Some(
            list.split(',')
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .map(|r| match r.split_once('#') {
                    Some((a, c)) => RelayChoice {
                        address: a.to_owned(),
                        code: Some(c.to_owned()),
                    },
                    None => RelayChoice {
                        address: r.to_owned(),
                        code: None,
                    },
                })
                .collect(),
        ),
        None if !fallback.is_empty() => Some(fallback),
        None => None,
    };
    let main = accounts.account(None)?.relays().await.unwrap_or_default();
    let shared: Vec<String> = match &chosen {
        Some(c) => c
            .iter()
            .filter(|r| main.contains(&r.address))
            .map(|r| r.address.clone())
            .collect(),
        None => main.clone(),
    };
    if !shared.is_empty() {
        let list = shared.join(", ");
        lines.push(Line::styled(
            tr!(
                "注意：這個群組的虛擬身分和你的主帳號用同一台 relay（{list}）。如果它很少人用，認識你主帳號的成員可能從這裡推測是你；可以用 --relay 指定其他台",
                "note: this group's persona uses the same relay as your main account ({list}). If few people use it, members who know your main account could guess it is you; --relay picks others"
            ),
            Style::new().fg(Color::Yellow),
        ));
    }
    Ok(chosen)
}

/// `/group …`. Runs on the shown account (`api`); `new` and `join` make a
/// persona first and switch to it.
pub async fn group(accounts: &dyn Accounts, api: &dyn Api, rest: &str) -> Result<Vec<Out>> {
    let mut lines = Vec::new();
    let mut out = Vec::new();
    let (sub, arg) = rest.split_once(' ').map(|(s, a)| (s, a.trim())).unwrap_or((rest, ""));
    let name_arg = |usage: &str| -> Result<String> {
        if arg.is_empty() {
            bail!(tr!("用法：{usage}", "usage: {usage}"));
        }
        Ok(arg.to_owned())
    };
    let admin = |action: GroupAction| async move { api.group_admin(action).await };
    match sub {
        "help" => {
            lines.push(title(trs!("群組指令", "Group commands")));
            for (u, h) in GROUP_HELP.iter().zip(GROUP_HELP_TEXT) {
                lines.push(Line::from(vec![
                    Span::styled(format!("  {}", pad(u[lang_index()], 34)), Style::new().fg(Color::Cyan)),
                    Span::raw(h[lang_index()]),
                ]));
            }
        }
        "" => {
            let Some(g) = api.group_info().await? else {
                bail!(trs!(
                    "這個帳號沒有群組：/group new 建立，或 /group join 加入（都會建立新的虛擬身分）",
                    "no group here: /group new starts one, /group join joins one (each makes a new persona)"
                ));
            };
            let name = clean(&g.name);
            lines.push(title(&match g.state {
                GroupState::Joining => tr!("等待管理員放行……", "waiting for an admin to let you in…"),
                GroupState::Left => tr!("群組「{name}」（你已離開）", "group \"{name}\" (you left)"),
                GroupState::Member => {
                    let n = g.members.len();
                    tr!("群組「{name}」，{n} 位成員", "group \"{name}\", {n} members")
                }
            }));
            lines.push(kv(trs!("傳輸方式", "transport"), transport_name(g.transport), 10));
            if g.transport == GroupTransport::Mixed {
                lines.push(kv(
                    trs!("我的直連", "my direct"),
                    if g.direct {
                        trs!(
                            "開啟（成員看得到你何時在線；/group direct off 關閉）",
                            "on (members see when you are online; /group direct off)"
                        )
                    } else {
                        trs!(
                            "關閉（別人經 relay 寄給你；/group direct on 開啟）",
                            "off (others send through your relays; /group direct on)"
                        )
                    },
                    10,
                ));
            }
            for (rank, m) in g.members.iter().enumerate() {
                let mut tags = Vec::new();
                if m.admin {
                    tags.push(trs!("管理員", "admin").to_owned());
                }
                if m.me {
                    tags.push(trs!("你", "you").to_owned());
                }
                if let Some(t) = m.muted_until_ms {
                    let t = &sealtor_app::fmt_time(t)[..5];
                    tags.push(tr!("禁言到 {t}", "muted until {t}"));
                }
                if m.suspended {
                    tags.push(trs!("停權中", "suspended").to_owned());
                }
                if m.leaving {
                    tags.push(trs!("已離開", "left").to_owned());
                }
                lines.push(Line::from(vec![
                    Span::styled(format!("  {:>2}. ", rank + 1), Style::new().fg(Color::DarkGray)),
                    Span::styled(clean(&m.name), Style::new().fg(Color::Cyan)),
                    Span::raw(format!(" {} ", m.fingerprint)),
                    Span::styled(tags.join(" · "), Style::new().fg(Color::DarkGray)),
                ]));
            }
            for r in &g.requests {
                let r = clean(r);
                lines.push(Line::styled(
                    tr!(
                        "  等待核准：{r}（/group approve {r}）",
                        "  waiting: {r} (/group approve {r})"
                    ),
                    Style::new().fg(Color::Yellow),
                ));
            }
            lines.push(dim(trs!(
                "數字是加入順序（越前面越資深）；名字旁的圖案是金鑰指紋，名字看起來一樣但圖案不同就是不同的人",
                "numbers are the joining order (earlier is more senior); the symbols are key fingerprints: same-looking names with different symbols are different people"
            )));
        }
        "new" | "fork" => {
            let mut words: Vec<String> = arg.split_whitespace().map(str::to_owned).collect();
            let relay_flag = take_flag(&mut words, "--relay");
            // fork: the members of this group (or --only a,b) are invited too.
            let only: Vec<String> = take_flag(&mut words, "--only")
                .map(|l| {
                    l.split(',')
                        .map(|n| n.trim().to_owned())
                        .filter(|n| !n.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let invitees = if sub == "fork" {
                let g = api.group_info().await?.context(trs!(
                    "/group fork 要在群組的虛擬身分裡使用",
                    "/group fork works from a group's persona"
                ))?;
                let others = g.members.iter().filter(|m| !m.me && !m.suspended).count();
                Some(if only.is_empty() { others } else { only.len() })
            } else {
                None
            };
            let transport = match take_flag(&mut words, "--mode").as_deref() {
                None | Some("relay") => GroupTransport::Relay,
                Some("mixed") => GroupTransport::Mixed,
                Some("tor") => GroupTransport::Tor,
                Some(_) => bail!(trs!(
                    "--mode 只能是 relay、mixed 或 tor",
                    "--mode is relay, mixed or tor"
                )),
            };
            let (me, name) = match words.split_first() {
                Some((me, rest)) if !rest.is_empty() => (me.clone(), rest.join(" ")),
                _ => bail!(trs!(
                    "用法：/group new <我的名字> <群組名稱> [--mode relay|mixed|tor] [--relay 位址,…]",
                    "usage: /group new <my name> <group name> [--mode relay|mixed|tor] [--relay addr,…]"
                )),
            };
            let (me, name) = (me.as_str(), name.as_str());
            let relays = if transport == GroupTransport::Tor {
                Some(Vec::new())
            } else {
                group_relays(accounts, relay_flag, Vec::new(), &mut lines).await?
            };
            let p = persona_for(accounts, name, relays).await?;
            let a = accounts.account(Some(&p.id))?;
            if let Err(e) = a.create_group(name, me, transport).await {
                let _ = accounts.delete_persona(&p.id).await;
                return Err(e.into());
            }
            let name = clean(name);
            lines.push(ok(tr!(
                "已建立群組「{name}」，用的是新的虛擬身分。/group invite 產生邀請碼",
                "started the group \"{name}\" with a new persona. /group invite makes an invite"
            )));
            if let Some(n) = invitees.filter(|n| *n > 0) {
                let code = a.group_invite(n.min(50) as u8, false).await?;
                let sent = api.group_offer(&code, only.clone()).await?;
                lines.push(ok(tr!(
                    "已把新群組的邀請碼私下寄給舊群組的 {sent} 位成員（不經過管理員）",
                    "sent the new group's invite privately to {sent} member(s) of the old group (no admin involved)"
                )));
            }
            let mode = transport_name(transport);
            lines.push(dim(tr!(
                "傳輸方式：{mode}（建立後只能由成員投票修改）。其他選項：--mode relay|mixed|tor",
                "transport: {mode} (once created, only a vote of the members changes it). Options: --mode relay|mixed|tor"
            )));
            out.push(Out::Switch(Some(p)));
            out.push(Out::Personas(accounts.personas().await?));
        }
        "join" => {
            let mut words: Vec<String> = arg.split_whitespace().map(str::to_owned).collect();
            let relay_flag = take_flag(&mut words, "--relay");
            let confirmed = words.last().is_some_and(|w| w == "yes");
            if confirmed {
                words.pop();
            }
            let (code, me) = match words.split_first() {
                Some((code, rest)) if !rest.is_empty() => (squash(code), rest.join(" ")),
                _ => bail!(trs!(
                    "用法：/group join <邀請碼> <我的名字> [--relay 位址,…]",
                    "usage: /group join <code> <my name> [--relay addr,…]"
                )),
            };
            let me = me.as_str();
            let invite = sealtor_core::group::GroupInvite::decode(&code, now_ms())
                .map_err(|e| anyhow::anyhow!(tr!("邀請碼無效：{e}", "invalid invite: {e}")))?;
            if invite.transport.direct() && !confirmed {
                let mode = transport_name(invite.transport);
                bail!(tr!(
                    "這個群組的傳輸方式是「{mode}」：成員會直接連到你，看得到你的裝置何時在線。確定要加入的話，在指令最後加上 yes",
                    "this group's transport is \"{mode}\": members connect to you directly and can see when your device is online. To join anyway, add yes at the end"
                ));
            }
            let relays = if invite.transport == GroupTransport::Tor {
                Some(Vec::new())
            } else {
                let hints = invite
                    .relays
                    .iter()
                    .map(|h| RelayChoice {
                        address: h.address.clone(),
                        code: h.code.as_ref().map(sealtor_proto::access_code_text),
                    })
                    .collect();
                group_relays(accounts, relay_flag, hints, &mut lines).await?
            };
            let p = persona_for(accounts, &invite.name, relays).await?;
            let a = accounts.account(Some(&p.id))?;
            if let Err(e) = a.join_group(&code, me).await {
                let _ = accounts.delete_persona(&p.id).await;
                return Err(e.into());
            }
            let name = clean(&invite.name);
            lines.push(ok(tr!(
                "已用新的虛擬身分申請加入「{name}」，等管理員放行（對方不在線時會久一點）",
                "asked to join \"{name}\" with a new persona; waiting for an admin (longer if they are offline)"
            )));
            out.push(Out::Switch(Some(p)));
            out.push(Out::Personas(accounts.personas().await?));
        }
        "invite" => {
            let mut uses = 1u8;
            let mut manual = false;
            for w in arg.split_whitespace() {
                match w {
                    "manual" => manual = true,
                    n => {
                        uses = n.parse().ok().filter(|n| (1..=50).contains(n)).context(trs!(
                            "用法：/group invite [1–50] [manual]",
                            "usage: /group invite [1–50] [manual]"
                        ))?
                    }
                }
            }
            let code = api.group_invite(uses, manual).await?;
            lines.push(ok(tr!(
                "邀請碼（{uses} 人可用，7 天內有效）：",
                "invite ({uses} people, valid 7 days):"
            )));
            lines.push(self::code(code.clone()));
            lines.push(dim(copied()));
            out.push(Out::Copy(code));
        }
        "mute" => {
            let a = name_arg("/group mute <name> [minutes]")?;
            let (name, minutes) = match a.rsplit_once(' ') {
                Some((n, m)) if m.parse::<u64>().is_ok() => (n.trim().to_owned(), m.parse().unwrap_or(60)),
                _ => (a, 60),
            };
            admin(GroupAction::Mute { name, minutes }).await?;
            out.push(Out::GroupChanged);
        }
        "unmute" => {
            admin(GroupAction::Unmute {
                name: name_arg("/group unmute <name>")?,
            })
            .await?;
            out.push(Out::GroupChanged);
        }
        "remove" => {
            admin(GroupAction::Suspend {
                name: name_arg("/group remove <name>")?,
            })
            .await?;
            out.push(Out::GroupChanged);
        }
        "reinstate" => {
            admin(GroupAction::Reinstate {
                name: name_arg("/group reinstate <name>")?,
            })
            .await?;
            out.push(Out::GroupChanged);
        }
        "approve" => {
            admin(GroupAction::Approve {
                name: name_arg("/group approve <name>")?,
            })
            .await?;
            out.push(Out::GroupChanged);
        }
        "reject" => {
            admin(GroupAction::Reject {
                name: name_arg("/group reject <name>")?,
            })
            .await?;
            out.push(Out::GroupChanged);
        }
        "rename" => {
            admin(GroupAction::Rename {
                name: name_arg("/group rename <name>")?,
            })
            .await?;
            out.push(Out::GroupChanged);
        }
        "propose" => {
            let (what, rest) = arg.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((arg, ""));
            let usage = || {
                anyhow::anyhow!(trs!(
                    "用法：/group propose admin|demote|remove|reinstate <名字>、rename <新名稱>、transport relay|mixed|tor、files <MiB>",
                    "usage: /group propose admin|demote|remove|reinstate <name>, rename <new name>, transport relay|mixed|tor, files <MiB>"
                ))
            };
            if rest.is_empty() {
                return Err(usage());
            }
            let name = rest.to_owned();
            let motion = match what {
                "admin" => MotionRequest::Promote { name },
                "demote" => MotionRequest::Demote { name },
                "remove" => MotionRequest::Remove { name },
                "reinstate" => MotionRequest::Reinstate { name },
                "rename" => MotionRequest::Rename { name },
                "transport" | "files" => {
                    let mut policy = api.group_info().await?.context(trs!("沒有群組", "no group"))?.policy;
                    if what == "transport" {
                        policy.transport = match rest {
                            "relay" => GroupTransport::Relay,
                            "mixed" => GroupTransport::Mixed,
                            "tor" => GroupTransport::Tor,
                            _ => return Err(usage()),
                        };
                    } else {
                        policy.file_max_mib = rest.parse().ok().filter(|n| (1..=16).contains(n)).ok_or_else(usage)?;
                    }
                    MotionRequest::Policy { policy }
                }
                _ => return Err(usage()),
            };
            let p = api.group_propose(motion).await?;
            let (what, id, need) = (motion_text(&p.motion), p.id[..8].to_owned(), p.needed);
            lines.push(ok(tr!(
                "已提案：{what}（編號 {id}）。需要 {need} 票同意，投票 7 天，之後再等 1 天才開票；你已自動投下同意",
                "proposed: {what} (id {id}). It needs {need} yes votes; voting lasts 7 days, counting a day later; you voted yes"
            )));
            if p.electorate == 0 {
                lines.push(dim(trs!(
                    "（目前沒有人能投票：成員加入 72 小時後才有投票權）",
                    "(nobody can vote yet: members vote 72 hours after joining)"
                )));
            }
        }
        "proposals" => {
            let all = api.group_proposals().await?;
            if all.is_empty() {
                lines.push(dim(trs!("（沒有提案）", "(no proposals)")));
            }
            for p in all {
                let (id, by, what) = (p.id[..8].to_owned(), clean(&p.proposer), motion_text(&p.motion));
                let state = if p.closed {
                    trs!("已結束", "closed").to_owned()
                } else {
                    let until = sealtor_app::fmt_time(p.deadline_ms);
                    let until = &until[..5];
                    let (y, n) = (p.yes, p.needed);
                    let veto = if p.vetoed {
                        trs!("，已被否決", ", vetoed")
                    } else {
                        ""
                    };
                    tr!(
                        "{y}/{n} 票{veto}，投票到 {until}（UTC）",
                        "{y}/{n} votes{veto}, voting until {until} (UTC)"
                    )
                };
                let mine = match p.mine {
                    Some(false) => trs!(" · 你：同意", " · you: yes"),
                    Some(true) => trs!(" · 你：否決", " · you: veto"),
                    None if p.can_vote => trs!(" · 你還沒投", " · you have not voted"),
                    None => "",
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("  {id} "), COPYABLE),
                    Span::raw(format!("{what} — {by}  ")),
                    Span::styled(format!("{state}{mine}"), Style::new().fg(Color::DarkGray)),
                ]));
            }
        }
        "vote" => {
            let (id, how) = arg.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((arg, ""));
            let veto = match how {
                "yes" => false,
                "veto" => true,
                _ => bail!(trs!(
                    "用法：/group vote <編號> yes|veto",
                    "usage: /group vote <id> yes|veto"
                )),
            };
            let p = api.group_vote(id, veto).await?;
            let (y, n) = (p.yes, p.needed);
            lines.push(ok(if veto {
                tr!("已否決，現在需要 {n} 票同意", "vetoed; it now needs {n} yes votes")
            } else {
                tr!("已投同意，目前 {y}/{n} 票", "voted yes; {y}/{n} votes so far")
            }));
        }
        "direct" => {
            let on = match arg {
                "on" => true,
                "off" => false,
                _ => bail!(trs!("用法：/group direct on|off", "usage: /group direct on|off")),
            };
            api.group_set_direct(on).await?;
            lines.push(ok(if on {
                trs!(
                    "已開啟直連：在線時成員可以直接連到你（約一分鐘後生效），也看得到你何時在線",
                    "direct connections on: members reach you directly while you are online (in about a minute), and see when you are"
                )
            } else {
                trs!(
                    "已關閉直連：成員改經過你的 relay 寄給你",
                    "direct connections off: members send to you through your relays"
                )
            }));
            out.push(Out::GroupChanged);
        }
        "leave" => {
            api.group_leave().await?;
            lines.push(ok(trs!(
                "已離開群組。訊息送出後，可以用 /persona delete 刪掉這個虛擬身分",
                "you left the group. Once that has gone out, /persona delete removes this persona"
            )));
            out.push(Out::GroupChanged);
        }
        _ => bail!(trs!("不認得的子指令：/group help", "unknown subcommand: /group help")),
    }
    if out.iter().any(|o| matches!(o, Out::GroupChanged)) && lines.is_empty() {
        lines.push(ok(trs!(
            "已更新名冊，正在通知成員",
            "roster updated; telling the members"
        )));
    }
    out.insert(0, Out::Lines(lines));
    Ok(out)
}

/// Sends `text` to the group and returns the entry to show.
pub async fn group_send(api: &dyn Api, text: &str) -> Result<Out> {
    if text.is_empty() {
        bail!(trs!("訊息是空的", "the message is empty"));
    }
    let id = api.group_send(text).await?;
    Ok(Out::Entries(vec![Entry::Msg {
        time: now_ms(),
        who: Who::Me,
        peer: GROUP_CHAT.to_owned(),
        body: text.to_owned(),
        status: Some(Status::Pending),
        id: Some(id),
    }]))
}

/// Runs one command that needs the api. `line` is the full input.
pub async fn run(api: Arc<dyn Api>, chat: Option<String>, line: String) -> Result<Vec<Out>> {
    let (cmd, rest) = line.split_once(' ').map(|(c, r)| (c, r.trim())).unwrap_or((&line, ""));
    let mut out = Vec::new();
    let mut lines = Vec::new();
    match cmd {
        "/chat" if rest == GROUP_CHAT => {
            let msgs = api.group_history(30).await?;
            out.push(Out::Chat(GROUP_CHAT.to_owned()));
            let entries = msgs
                .into_iter()
                .map(|m| Entry::Msg {
                    time: m.sent_at_ms,
                    who: if m.outgoing { Who::Me } else { Who::Them },
                    peer: m.from.as_deref().map(clean).unwrap_or_else(|| GROUP_CHAT.to_owned()),
                    status: status_of(&m),
                    body: clean(&m.body),
                    id: Some(m.message_id),
                })
                .collect();
            out.push(Out::Entries(entries));
        }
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
            let f = if to == GROUP_CHAT {
                api.group_send_file(&name, data).await?
            } else {
                api.send_file(&to, &name, data).await?
            };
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
            let files = if name == GROUP_CHAT {
                api.group_files().await?
            } else {
                api.files(&name).await?
            };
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
            let files = if peer == GROUP_CHAT {
                api.group_files().await?
            } else {
                api.files(&peer).await?
            };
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
                    "已封鎖 {name}：他的訊息和檔案在這台裝置上一律丟棄（他看不出被封鎖）。群組的名冊和投票照常處理",
                    "blocked {name}: their messages and files are dropped on this device (they cannot tell). Group rosters and votes still count"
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
