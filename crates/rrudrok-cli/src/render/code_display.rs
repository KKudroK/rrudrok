use super::Colorizer;
use crate::terminal;
use rrudrok_core::elf_image::safe_text;
use unicode_width::UnicodeWidthStr;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Space,
    Word,
    Quoted,
    Comment,
    Punctuation,
}

struct Token<'a> {
    text: &'a str,
    kind: Kind,
}

fn word(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn quoted_end(text: &str, quote: char) -> usize {
    let mut escaped = false;
    for (offset, ch) in text.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if ch == quote {
            return offset + ch.len_utf8();
        } else if ch == '\\' && quote != '`' {
            escaped = true;
        }
    }
    text.len()
}

fn tokens<'a>(mut text: &'a str, in_comment: &mut bool) -> Vec<Token<'a>> {
    let mut result = Vec::new();
    while let Some(ch) = text.chars().next() {
        let (end, kind) = if *in_comment || text.starts_with("/*") {
            let start = if *in_comment { 0 } else { 2 };
            let end = text[start..].find("*/").map(|i| start + i + 2);
            *in_comment = end.is_none();
            (end.unwrap_or(text.len()), Kind::Comment)
        } else if text.starts_with("//") {
            (text.len(), Kind::Comment)
        } else if matches!(ch, '"' | '\'' | '`') {
            (quoted_end(text, ch), Kind::Quoted)
        } else if ch.is_whitespace() {
            (
                text.find(|c: char| !c.is_whitespace())
                    .unwrap_or(text.len()),
                Kind::Space,
            )
        } else if word(ch) {
            (text.find(|c| !word(c)).unwrap_or(text.len()), Kind::Word)
        } else {
            (ch.len_utf8(), Kind::Punctuation)
        };
        let (head, rest) = text.split_at(end);
        result.push(Token { text: head, kind });
        text = rest;
    }
    result
}

fn paint(token: &Token<'_>, call: bool, col: &Colorizer) -> String {
    let text = token.text;
    match token.kind {
        Kind::Comment => col.dim(text),
        Kind::Quoted if col.enabled() => format!("\x1b[38;2;159;188;150m{text}\x1b[0m"),
        Kind::Word if text.as_bytes()[0].is_ascii_digit() => col.yellow(text),
        Kind::Word if matches!(text, "true" | "false" | "None" | "nil" | "NULL" | "nullptr") => {
            col.yellow(text)
        }
        Kind::Word
            if matches!(
                text,
                "as" | "auto"
                    | "break"
                    | "case"
                    | "const"
                    | "continue"
                    | "default"
                    | "defer"
                    | "do"
                    | "else"
                    | "enum"
                    | "fn"
                    | "for"
                    | "func"
                    | "goto"
                    | "if"
                    | "let"
                    | "loop"
                    | "match"
                    | "mut"
                    | "pub"
                    | "range"
                    | "return"
                    | "select"
                    | "sizeof"
                    | "static"
                    | "struct"
                    | "switch"
                    | "union"
                    | "unsafe"
                    | "var"
                    | "while"
            ) =>
        {
            col.magenta(text)
        }
        Kind::Word
            if matches!(
                text,
                "bool"
                    | "byte"
                    | "char"
                    | "double"
                    | "f32"
                    | "f64"
                    | "float"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "int"
                    | "isize"
                    | "long"
                    | "Option"
                    | "short"
                    | "size_t"
                    | "str"
                    | "string"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "uint"
                    | "uintptr"
                    | "unsigned"
                    | "usize"
                    | "void"
            ) =>
        {
            col.blue(text)
        }
        Kind::Word if call => col.cyan(text),
        _ => text.to_owned(),
    }
}

fn wrap_line(tokens: &[Token<'_>], limit: usize, continuation: usize) -> Vec<(usize, usize)> {
    let mut rows = Vec::new();
    let mut start = 0;
    while start < tokens.len() {
        let mut width = if rows.is_empty() { 0 } else { continuation };
        let mut split_at = None;
        let mut preferred_split = None;
        let mut row = (tokens.len(), tokens.len());
        for (index, token) in tokens.iter().enumerate().skip(start) {
            if index > start && token.kind == Kind::Space {
                let next = tokens.get(index + 1).map(|t| t.text);
                if next != Some("{") {
                    split_at = Some((index, index + 1));
                }
                if next == Some("-") && tokens.get(index + 2).is_some_and(|t| t.text == ">") {
                    preferred_split = split_at;
                }
            }
            width += token.text.width();
            if width > limit {
                if let Some(boundary) = preferred_split.or(split_at) {
                    row = boundary;
                    break;
                }
            }
            if token.text == "," {
                split_at = Some((index + 1, index + 1));
                preferred_split = split_at;
            }
        }
        rows.push((start, row.0));
        start = row.1;
        while tokens.get(start).is_some_and(|t| t.kind == Kind::Space) {
            start += 1;
        }
    }
    rows
}

pub(super) fn lines(text: &str, width: usize, col: &Colorizer) -> Vec<String> {
    let digits = text.lines().count().max(1).to_string().len().max(2);
    let gutter = digits + 5;
    let limit = width.saturating_sub(gutter).max(1);
    let mut output = Vec::new();
    let mut in_comment = false;
    for (index, line) in text.lines().enumerate() {
        let safe = terminal::display_safe(&safe_text(line));
        let tokens = tokens(&safe, &mut in_comment);
        let indent = safe.len() - safe.trim_start_matches(' ').len();
        let continuation = (indent + 4).min(limit / 2);
        let line_number = index + 1;
        let numbered = col.dim(&format!("  {line_number:>digits$} | "));
        if tokens.is_empty() {
            output.push(numbered);
            continue;
        }
        let continued = format!(
            "{}{}",
            col.dim(&format!("  {:>digits$} | ", "")),
            " ".repeat(continuation)
        );
        let continuation_limit = limit - continuation;
        for (start, end) in wrap_line(&tokens, limit, continuation) {
            let (prefix, available) = if start == 0 {
                (&numbered, limit)
            } else {
                (&continued, continuation_limit)
            };
            let mut code = String::new();
            for (position, token) in tokens.iter().enumerate().take(end).skip(start) {
                let call = tokens[position + 1..]
                    .iter()
                    .find(|t| t.kind != Kind::Space)
                    .is_some_and(|t| t.text == "(");
                code.push_str(&paint(token, call, col));
            }
            let row = &tokens[start..end];
            // Long literals and comments may have no usable token boundary.
            if row
                .iter()
                .any(|token| matches!(token.kind, Kind::Quoted | Kind::Comment))
                && row.iter().map(|token| token.text.width()).sum::<usize>() > available
            {
                let parts = terminal::wrap(&code, continuation_limit);
                for (index, part) in parts.into_iter().enumerate() {
                    let prefix = if index == 0 { prefix } else { &continued };
                    output.push(format!("{prefix}{part}"));
                }
            } else {
                output.push(format!("{prefix}{code}"));
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render::{strip_ansi, visible_width};

    #[test]
    fn wraps_at_code_boundaries_and_keeps_literals_intact() {
        let body = "    return check_request(input, \"한글, // still a string\", flags);";
        let plain = lines(body, 49, &Colorizer::new("never"));
        let colored = lines(body, 49, &Colorizer::new("always"));
        assert!(plain.len() > 1);
        assert!(plain[0].starts_with("   1 | "));
        assert!(plain[1..].iter().all(|row| row.starts_with("     | ")));
        assert!(plain
            .iter()
            .any(|row| row.contains("\"한글, // still a string\"")));
        assert!(colored.iter().all(|row| visible_width(row) <= 49));
        assert_eq!(
            colored
                .iter()
                .map(|row| strip_ansi(row))
                .collect::<Vec<_>>(),
            plain
        );
        assert!(colored[0].contains("\x1b[35mreturn"));
    }

    #[test]
    fn long_identifiers_and_comment_state_survive_rendering() {
        let symbol = "namespace::VeryLongType::very_long_method_name_with_suffix";
        let body = format!("    {symbol}();\n/* block\nreturn */ return 0;");
        let colored = lines(&body, 40, &Colorizer::new("always"));
        assert!(colored.iter().any(|row| strip_ansi(row).contains(symbol)));
        let last = colored.last().unwrap();
        assert!(last.contains("\x1b[2mreturn */\x1b[0m"));
        assert!(last.contains("\x1b[35mreturn\x1b[0m"));
    }

    #[test]
    fn long_literals_wrap_with_their_color_and_content_intact() {
        let literal = format!("\"{}\"", "서울 | Business | ACTIVE ".repeat(8));
        let colored = lines(&literal, 49, &Colorizer::new("always"));
        assert!(colored.len() > 1);
        assert!(colored.iter().all(|row| visible_width(row) <= 49));
        assert!(colored
            .iter()
            .all(|row| row.contains("\x1b[38;2;159;188;150m")));

        let restored = colored
            .iter()
            .map(|row| strip_ansi(row))
            .enumerate()
            .map(|(index, row)| {
                let prefix = if index == 0 { "   1 | " } else { "     |     " };
                row.strip_prefix(prefix).unwrap().to_owned()
            })
            .collect::<String>();
        assert_eq!(restored, literal);
    }

    #[test]
    fn function_signatures_wrap_before_return_type_or_between_parameters() {
        let plain = Colorizer::new("never");
        let rust = lines(
            "pub unsafe fn reconstructed_1000(r: &mut [u64; 16]) -> u64 {",
            65,
            &plain,
        );
        assert!(rust[1].ends_with("-> u64 {"));

        let cpp = lines(
            "int sample::native_entry(const char *request, unsigned long length) {",
            65,
            &plain,
        );
        assert!(cpp[0].ends_with("*request,"));
        assert!(cpp[1].ends_with("unsigned long length) {"));
    }
}
