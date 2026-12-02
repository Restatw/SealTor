//! Drawing: header, transcript, completion popup, input box, footer.
//! Wrapping is done here (not by ratatui) so we know the exact row count for
//! scrolling, and so wide (CJK) characters wrap and place the cursor correctly.

use crate::app::{App, Entry, Status, Tor, Who};
use crate::commands::copy_text;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use sealtor_app::fmt_time;
use unicode_width::UnicodeWidthChar;

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ACCENT: Color = Color::Magenta;
/// Most rows the input box grows to before it scrolls.
const MAX_INPUT_ROWS: usize = 6;
const MAX_POPUP_ROWS: usize = 10;

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    let width = area.width.saturating_sub(2).max(1) as usize;
    let (input_rows, cursor) = wrap_input(app, width);
    let input_h = input_rows.len().min(MAX_INPUT_ROWS) as u16 + 2;
    let [header, body, input, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(input_h),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(f, app, header);
    draw_transcript(f, app, body);
    draw_input(f, app, input, input_rows, cursor);
    draw_footer(f, app, footer);
    draw_popup(f, app, body);
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let sep = Span::styled("  │  ", Style::new().fg(Color::DarkGray));
    let mut spans = vec![
        Span::styled(
            " SealTor ",
            Style::new().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
    ];
    match &app.persona {
        Some(p) => {
            spans.push(Span::styled(
                format!("◆ {}", sealtor_app::clean(&p.label)),
                Style::new().fg(Color::Magenta).add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(
                trs!(" · 虛擬身分", " · persona"),
                Style::new().fg(Color::DarkGray),
            ));
        }
        None => {
            spans.push(Span::styled(
                app.device.clone(),
                Style::new().add_modifier(Modifier::BOLD),
            ));
            spans.push(Span::styled(
                if app.primary {
                    trs!(" · 主裝置", " · primary")
                } else {
                    trs!(" · 已連結", " · linked")
                },
                Style::new().fg(Color::DarkGray),
            ));
        }
    }
    match app.daemon {
        Some(true) => spans.push(Span::styled(" · daemon", Style::new().fg(Color::DarkGray))),
        Some(false) => spans.push(Span::styled(
            trs!(" · daemon 已斷線", " · daemon lost"),
            Style::new().fg(Color::Red),
        )),
        None => {}
    }
    spans.push(sep.clone());
    let (dot, label) = match &app.net.tor {
        Tor::Off => (Color::Blue, tr!("TCP（開發用）", "TCP (development)")),
        Tor::Starting(p, _) => (Color::Yellow, format!("Tor {p}%")),
        Tor::Ready if !app.net.started => (Color::Yellow, tr!("Tor 啟動服務中", "Tor starting services")),
        Tor::Ready if app.net.listening.is_none() && !app.mobile => {
            (Color::Yellow, tr!("Tor 發布中", "Tor publishing"))
        }
        Tor::Ready => (Color::Green, "Tor".to_owned()),
        Tor::Failed(_) => (Color::Red, tr!("Tor 失敗", "Tor failed")),
    };
    spans.push(Span::styled("● ", Style::new().fg(dot)));
    spans.push(Span::raw(label));
    if !app.net.relays.is_empty() {
        let up = app.net.relays.values().filter(|r| **r).count();
        let color = if up == app.net.relays.len() {
            Color::Green
        } else {
            Color::Yellow
        };
        spans.push(sep.clone());
        spans.push(Span::styled("● ", Style::new().fg(color)));
        spans.push(Span::raw(format!("relay {up}/{}", app.net.relays.len())));
    }
    if !app.fast.is_empty() {
        spans.push(sep.clone());
        let list: Vec<&str> = app.fast.iter().map(String::as_str).collect();
        spans.push(Span::styled(
            format!("⚡ {}", list.join(" ")),
            Style::new().fg(Color::Yellow),
        ));
    }
    if !app.unread.is_empty() {
        spans.push(sep.clone());
        let list: Vec<String> = app.unread.iter().map(|(n, c)| format!("{n}({c})")).collect();
        let list = list.join(" ");
        spans.push(Span::styled(
            tr!("未讀 {list}", "unread {list}"),
            Style::new().fg(Color::Yellow),
        ));
    }
    if !app.elsewhere.is_empty() {
        spans.push(sep.clone());
        let list: Vec<String> = app
            .elsewhere
            .iter()
            .map(|(p, c)| format!("{}({c})", app.account_label(p.as_deref())))
            .collect();
        let list = list.join(" ");
        spans.push(Span::styled(
            tr!("其他身分 {list}", "elsewhere {list}"),
            Style::new().fg(Color::Magenta),
        ));
    }
    f.render_widget(Line::from(spans), area);
}

fn draw_transcript(f: &mut Frame, app: &mut App, area: Rect) {
    let width = area.width.saturating_sub(2).max(1) as usize;
    let mut rows: Vec<Line<'static>> = Vec::new();
    // What a click on each row copies (every row of a wrapped line copies all of it).
    let mut copies: Vec<Option<std::rc::Rc<str>>> = Vec::new();
    for (i, e) in app.entries.iter().enumerate() {
        // A blank row before each command echo groups output by command.
        if i > 0 && matches!(e, Entry::Input(_)) {
            rows.push(Line::raw(""));
            copies.push(None);
        }
        // Continuation rows line up under the text, not under the margin.
        let indent = if matches!(e, Entry::Msg { .. }) { 6 } else { 2 };
        for line in entry_lines(e, app.chat.as_deref()) {
            let copy: Option<std::rc::Rc<str>> = copy_text(&line).map(Into::into);
            let wrapped = wrap(line, width, indent);
            copies.extend(std::iter::repeat_n(copy, wrapped.len()));
            rows.extend(wrapped);
        }
    }
    let h = area.height as usize;
    let max_scroll = rows.len().saturating_sub(h);
    app.scroll = app.scroll.min(max_scroll);
    let end = rows.len() - app.scroll;
    let start = end.saturating_sub(h);
    let visible: Vec<Line> = rows.drain(start..end).collect();
    // Anchor to the bottom like a chat: pad on top when there is little output.
    let pad = h.saturating_sub(visible.len()) as u16;
    let inner = Rect {
        x: area.x + 1,
        y: area.y + pad,
        width: area.width.saturating_sub(2),
        height: area.height - pad,
    };
    app.copy_rows = (start..end)
        .zip(inner.y..)
        .filter_map(|(i, y)| copies[i].as_ref().map(|t| (y, t.to_string())))
        .collect();
    f.render_widget(Paragraph::new(visible), inner);
    if app.scroll > 0 {
        let n = app.scroll;
        let tag = tr!(
            " ↑ 已往上捲 {n} 行 · End 回到最新 ",
            " ↑ scrolled up {n} rows · End for the latest "
        );
        let w = str_width(&tag) as u16;
        let r = Rect {
            x: area.right().saturating_sub(w + 1),
            y: area.y,
            width: w.min(area.width),
            height: 1,
        };
        f.render_widget(Line::styled(tag, Style::new().fg(Color::Black).bg(Color::Yellow)), r);
    }
}

pub fn welcome(device: &str) -> Vec<Line<'static>> {
    let d = Style::new().fg(Color::DarkGray);
    let c = Style::new().fg(Color::Cyan);
    let row = |cmd: &'static str, text: &'static str| Line::from(vec![Span::styled(pad(cmd, 13), c), Span::raw(text)]);
    vec![
        Line::styled("SealTor", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
        Line::styled(
            tr!(
                "端對端加密 · Tor onion · 裝置「{device}」",
                "end-to-end encrypted · Tor onion · device \"{device}\""
            ),
            d,
        ),
        Line::raw(""),
        row("/invite", trs!("產生邀請碼給朋友", "make an invite for a friend")),
        row("/add", trs!("用朋友的邀請碼加他", "add a friend from their invite")),
        row(
            trs!("/chat 名字", "/chat name"),
            trs!(
                "開始對話，之後直接打字就會傳送",
                "open a conversation, then just type to send"
            ),
        ),
        row(
            trs!("/file 路徑", "/file path"),
            trs!(
                "在對話中傳檔案（或直接把檔案拖進視窗）",
                "send a file in the conversation (or drop it onto the window)"
            ),
        ),
        row("/", trs!("看所有指令", "all commands")),
        row(
            trs!("點底線文字", "click underlined"),
            trs!("複製邀請碼等代碼", "copy an invite or other code"),
        ),
        Line::raw(""),
    ]
}

fn entry_lines(e: &Entry, chat: Option<&str>) -> Vec<Line<'static>> {
    match e {
        Entry::Input(s) => vec![Line::from(vec![
            Span::styled("› ", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD)),
            Span::styled(s.clone(), Style::new().add_modifier(Modifier::BOLD)),
        ])],
        Entry::Lines(lines) => lines
            .iter()
            .map(|l| {
                let mut spans = vec![Span::raw("  ")];
                spans.extend(l.spans.iter().cloned());
                Line::from(spans).style(l.style)
            })
            .collect(),
        Entry::Msg {
            time,
            who,
            peer,
            body,
            status,
            ..
        } => {
            let t = Span::styled(format!("{} ", &fmt_time(*time)[..5]), Style::new().fg(Color::DarkGray));
            let in_chat = chat == Some(peer.as_str());
            let name = match who {
                Who::Them => Span::styled(
                    format!("{peer} "),
                    Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
                Who::Me if in_chat => {
                    Span::styled(trs!("我 ", "me "), Style::new().fg(ACCENT).add_modifier(Modifier::BOLD))
                }
                Who::Me => Span::styled(
                    tr!("我 → {peer} ", "me → {peer} "),
                    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
                Who::MyOtherDevice => Span::styled(
                    tr!("我（其他裝置）→ {peer} ", "me (other device) → {peer} "),
                    Style::new().fg(ACCENT).add_modifier(Modifier::BOLD),
                ),
            };
            let mark = match status {
                None => Span::raw(""),
                Some(Status::Pending) => {
                    Span::styled(trs!("  ◌ 傳送中", "  ◌ sending"), Style::new().fg(Color::DarkGray))
                }
                Some(Status::Delivered) => Span::styled("  ✓", Style::new().fg(Color::Green)),
                Some(Status::Relayed) => {
                    Span::styled(trs!("  ✉ 存在 relay", "  ✉ at relay"), Style::new().fg(Color::Blue))
                }
                Some(Status::Failed) => Span::styled(trs!("  ✗ 被拒收", "  ✗ refused"), Style::new().fg(Color::Red)),
            };
            vec![Line::from(vec![t, name, Span::raw(body.clone()), mark])]
        }
    }
}

fn draw_input(f: &mut Frame, app: &App, area: Rect, rows: Vec<Line<'static>>, cursor: (usize, usize)) {
    let group = app.chat_group();
    let title = match &app.chat {
        // A group: always say which persona speaks (docs/GROUPS.md §3).
        Some(c) if group.is_some() => {
            let id = group.clone().unwrap_or_default();
            let g = app.groups.get(&id);
            let (name, me) = g
                .map(|g| (sealtor_app::clean(&g.name), sealtor_app::clean(&g.me)))
                .unwrap_or_default();
            Line::from(vec![
                Span::raw(" "),
                Span::styled(c.clone(), Style::new().fg(Color::Magenta).add_modifier(Modifier::BOLD)),
                Span::raw(format!(" {name} · ")),
                Span::styled(
                    tr!("以「{me}」發言（虛擬身分）", "as \"{me}\" (persona)"),
                    Style::new().fg(Color::Magenta),
                ),
                Span::raw(" "),
            ])
        }
        Some(c) => Line::from(vec![
            Span::raw(trs!(" 對話：", " chat: ")),
            Span::styled(c.clone(), Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(if app.fast.contains(c) {
                trs!(" ⚡ 快速通道 ", " ⚡ fast path ")
            } else {
                " "
            }),
        ]),
        None => Line::styled(trs!(" 指令 ", " commands "), Style::new().fg(Color::DarkGray)),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(if group.is_some() {
            Color::Magenta
        } else if app.chat.is_some() {
            Color::Cyan
        } else {
            Color::DarkGray
        }))
        .title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    // Keep the cursor row visible when the input is taller than the box.
    let h = inner.height as usize;
    let first = cursor.0.saturating_sub(h.saturating_sub(1));
    let shown: Vec<Line> = rows.into_iter().skip(first).take(h).collect();
    f.render_widget(Paragraph::new(shown), inner);
    f.set_cursor_position(Position {
        x: inner.x + cursor.1 as u16,
        y: inner.y + (cursor.0 - first) as u16,
    });
}

/// The input wrapped to `width`, with a `› ` prompt (or a placeholder), and
/// the cursor's (row, column).
fn wrap_input(app: &App, width: usize) -> (Vec<Line<'static>>, (usize, usize)) {
    let prompt = Span::styled("› ", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    if app.input.is_empty() {
        let hint = match &app.chat {
            Some(c) => tr!("傳訊息給 {c}…（/ 開啟指令）", "message {c}… (/ for commands)"),
            None => tr!(
                "輸入 / 查看指令，或 /chat <名字> 開始對話",
                "type / for commands, or /chat <name> to start a conversation"
            ),
        };
        return (
            vec![Line::from(vec![
                prompt,
                Span::styled(hint, Style::new().fg(Color::DarkGray)),
            ])],
            (0, 2),
        );
    }
    let mut rows = vec![vec![prompt]];
    let (mut col, mut cur) = (2usize, (0usize, 2usize));
    let mut buf = String::new();
    let style = if app.input.first() == Some(&'/') {
        Style::new().fg(Color::Cyan)
    } else {
        Style::new()
    };
    for (i, ch) in app.input.iter().enumerate() {
        let w = ch.width().unwrap_or(0);
        if col + w > width {
            rows.last_mut()
                .unwrap()
                .push(Span::styled(std::mem::take(&mut buf), style));
            rows.push(Vec::new());
            col = 0;
        }
        if i == app.cursor {
            cur = (rows.len() - 1, col);
        }
        buf.push(*ch);
        col += w;
    }
    rows.last_mut().unwrap().push(Span::styled(buf, style));
    if app.cursor == app.input.len() {
        if col >= width {
            rows.push(Vec::new());
            col = 0;
        }
        cur = (rows.len() - 1, col);
    }
    (rows.into_iter().map(Line::from).collect(), cur)
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let d = Style::new().fg(Color::DarkGray);
    let mut spans = Vec::new();
    if app.busy > 0 {
        let spin = SPINNER[app.tick % SPINNER.len()];
        spans.push(Span::styled(
            tr!(" {spin} 處理中… ", " {spin} working… "),
            Style::new().fg(ACCENT),
        ));
    } else if let Tor::Starting(p, what) = &app.net.tor {
        let spin = SPINNER[app.tick % SPINNER.len()];
        spans.push(Span::styled(
            tr!(
                " {spin} 連線 Tor {p}%：{what} ",
                " {spin} connecting to Tor {p}%: {what} "
            ),
            Style::new().fg(Color::Yellow),
        ));
    } else if let Some((msg, at)) = &app.flash
        && at.elapsed() < std::time::Duration::from_secs(2)
    {
        spans.push(Span::styled(format!(" ✓ {msg} "), Style::new().fg(Color::Green)));
    } else {
        spans.push(Span::raw(" "));
    }
    spans.push(Span::styled(
        trs!(
            "/ 指令 · Tab 補完 · ↑↓ 歷史 · PgUp/PgDn 捲動 · Ctrl+C 離開",
            "/ commands · Tab complete · ↑↓ history · PgUp/PgDn scroll · Ctrl+C quit"
        ),
        d,
    ));
    f.render_widget(Line::from(spans), area);
}

fn draw_popup(f: &mut Frame, app: &App, body: Rect) {
    let items = app.completions();
    if items.is_empty() {
        return;
    }
    let sel = app.popup_sel.min(items.len() - 1);
    let rows = items.len().min(MAX_POPUP_ROWS);
    // Scroll the list so the selection stays visible.
    let first = (sel + 1).saturating_sub(rows);
    let label_w = items.iter().map(|(_, l, _)| str_width(l)).max().unwrap_or(0) + 3;
    let h = rows as u16 + 2;
    let area = Rect {
        x: body.x,
        y: body.bottom().saturating_sub(h),
        width: body.width,
        height: h.min(body.height),
    };
    let lines: Vec<Line> = items
        .iter()
        .enumerate()
        .skip(first)
        .take(rows)
        .map(|(i, (_, label, help))| {
            let selected = i == sel;
            let base = if selected {
                Style::new().bg(Color::DarkGray).fg(Color::White)
            } else {
                Style::new()
            };
            Line::from(vec![
                Span::styled(if selected { " ❯ " } else { "   " }, base.fg(ACCENT)),
                Span::styled(pad(label, label_w), base.fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::styled(
                    help.clone(),
                    if selected {
                        base
                    } else {
                        Style::new().fg(Color::DarkGray)
                    },
                ),
            ])
            .style(base)
        })
        .collect();
    f.render_widget(Clear, area);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::DarkGray))
        .title(Line::styled(
            format!(" {}/{} ", sel + 1, items.len()),
            Style::new().fg(Color::DarkGray),
        ));
    f.render_widget(Paragraph::new(lines).block(block), area);
}

pub fn str_width(s: &str) -> usize {
    s.chars().map(|c| c.width().unwrap_or(0)).sum()
}

/// Pads `s` with spaces to `w` terminal columns.
pub fn pad(s: &str, w: usize) -> String {
    format!("{s}{}", " ".repeat(w.saturating_sub(str_width(s))))
}

/// Character-wraps a styled line to `width` columns (works for CJK, where
/// there are no spaces to break at).
pub fn wrap(line: Line<'static>, width: usize, indent: usize) -> Vec<Line<'static>> {
    let indent = if indent * 2 > width { 0 } else { indent };
    let mut out: Vec<Vec<Span<'static>>> = vec![Vec::new()];
    let mut col = 0;
    for span in line.spans {
        let mut buf = String::new();
        for ch in span.content.chars() {
            let w = ch.width().unwrap_or(0);
            if col + w > width && col > 0 {
                out.last_mut()
                    .unwrap()
                    .push(Span::styled(std::mem::take(&mut buf), span.style));
                out.push(vec![Span::raw(" ".repeat(indent))]);
                col = indent;
            }
            buf.push(ch);
            col += w;
        }
        if !buf.is_empty() {
            out.last_mut().unwrap().push(Span::styled(buf, span.style));
        }
    }
    out.into_iter().map(|s| Line::from(s).style(line.style)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(l: &Line) -> String {
        l.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    #[test]
    fn wraps_wide_characters_by_column() {
        let rows = wrap(Line::raw("你好世界ab"), 5, 0);
        let got: Vec<String> = rows.iter().map(text).collect();
        assert_eq!(got, ["你好", "世界a", "b"]);
        let got: Vec<String> = wrap(Line::raw("abcdefgh"), 5, 2).iter().map(text).collect();
        assert_eq!(got, ["abcde", "  fgh"]);
    }

    #[test]
    fn wrap_keeps_styles_and_empty_lines() {
        let line = Line::from(vec![Span::styled("ab", Style::new().fg(Color::Red)), Span::raw("cd")]);
        let rows = wrap(line, 3, 0);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].spans[0].style.fg, Some(Color::Red));
        assert_eq!(wrap(Line::raw(""), 10, 2).len(), 1);
    }

    #[test]
    fn clicks_find_copyable_rows() {
        use crate::commands::{code, copy_kv};
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        let mut app = App::new("me".into(), true, false);
        let invite = "A".repeat(50);
        app.lines(vec![
            Line::raw("plain"),
            code(invite.clone()),
            copy_kv("id", "abcd", 4),
            // Yellow but not underlined (the recovery phrase): not copyable.
            Line::styled("secret words", Style::new().fg(Color::Yellow)),
        ]);
        let mut term = Terminal::new(TestBackend::new(30, 20)).unwrap();
        term.draw(|f| draw(f, &mut app)).unwrap();
        // The 50-char invite wraps over two rows; both copy all of it.
        let texts: Vec<&str> = app.copy_rows.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(texts, [invite.as_str(), invite.as_str(), "abcd"]);
        let (y, _) = app.copy_rows[1];
        app.click(y);
        assert_eq!(app.clipboard.as_deref(), Some(invite.as_str()));
        app.clipboard = None;
        app.click(0);
        assert_eq!(app.clipboard, None, "the header copies nothing");
    }

    #[test]
    fn pads_by_display_width() {
        assert_eq!(pad("名字", 6), "名字  ");
        assert_eq!(pad("ab", 1), "ab");
    }
}
