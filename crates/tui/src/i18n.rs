//! Interface language. Both languages are written where the text is used:
//! `tr!("中文 {x}", "English {x}")` gives a `String`, `trs!` a `&'static str`.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    /// Traditional Chinese.
    Zh,
    En,
}

static LANG: AtomicU8 = AtomicU8::new(0);

pub fn lang() -> Lang {
    match LANG.load(Ordering::Relaxed) {
        1 => Lang::En,
        _ => Lang::Zh,
    }
}

pub fn set(l: Lang) {
    LANG.store(if l == Lang::En { 1 } else { 0 }, Ordering::Relaxed);
}

/// `zh`, `zh-TW`, `zh_TW.UTF-8` → Chinese; `en…` → English.
pub fn parse(s: &str) -> Option<Lang> {
    let s = s.trim().to_ascii_lowercase();
    if s.starts_with("zh") {
        Some(Lang::Zh)
    } else if s.starts_with("en") {
        Some(Lang::En)
    } else {
        None
    }
}

/// The language asked for (`--lang` / `SEALTOR_LANG`), else the locale's
/// (`LC_ALL`, `LC_MESSAGES`, `LANG`): Chinese for `zh*`, English otherwise.
pub fn detect(given: Option<&str>) -> Lang {
    if let Some(l) = given.and_then(parse) {
        return l;
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(var)
            && !v.is_empty()
        {
            return parse(&v).unwrap_or(Lang::En);
        }
    }
    Lang::En
}

macro_rules! tr {
    ($zh:literal, $en:literal $(,)?) => {
        match $crate::i18n::lang() {
            $crate::i18n::Lang::Zh => format!($zh),
            $crate::i18n::Lang::En => format!($en),
        }
    };
    ($zh:literal, $en:literal, $($arg:tt)+) => {
        match $crate::i18n::lang() {
            $crate::i18n::Lang::Zh => format!($zh, $($arg)+),
            $crate::i18n::Lang::En => format!($en, $($arg)+),
        }
    };
}

macro_rules! trs {
    ($zh:literal, $en:literal $(,)?) => {
        match $crate::i18n::lang() {
            $crate::i18n::Lang::Zh => $zh,
            $crate::i18n::Lang::En => $en,
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_locales() {
        assert_eq!(parse("zh_TW.UTF-8"), Some(Lang::Zh));
        assert_eq!(parse("zh-tw"), Some(Lang::Zh));
        assert_eq!(parse("en_US.UTF-8"), Some(Lang::En));
        assert_eq!(parse("C.UTF-8"), None);
        assert_eq!(detect(Some("en")), Lang::En);
        assert_eq!(detect(Some("zh-TW")), Lang::Zh);
    }

    #[test]
    fn captures_variables() {
        let n = 3;
        set(Lang::Zh);
        assert_eq!(tr!("{n} 則", "{n} items"), "3 則");
        assert_eq!(trs!("是", "yes"), "是");
    }
}
