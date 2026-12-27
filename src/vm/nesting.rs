/// Conservative lexical upper bound on syntax nesting depth so `oxc_parser` cannot overflow
/// the Wasm linear stack on adversarial inputs (nested brackets, unary/binary/ternary/member
/// chains, template substitutions, comments, regexes, or TypeScript generic lists).
pub(super) fn exceeds_nesting_limit(source: &str, max_depth: usize) -> bool {
    let mut scan = NestingScan::new(source.as_bytes());
    scan.run();
    scan.finish() > max_depth
}

#[derive(Clone, Copy, PartialEq)]
enum SlashMode {
    Regex,
    Division,
    Either,
}

#[derive(Clone, Copy, PartialEq)]
struct PrevToken {
    slash: SlashMode,
    ends_stmt: bool,
}

const PREV_START: PrevToken = PrevToken {
    slash: SlashMode::Regex,
    ends_stmt: false,
};
const PREV_VALUE: PrevToken = PrevToken {
    slash: SlashMode::Division,
    ends_stmt: true,
};
const PREV_PREFIX: PrevToken = PrevToken {
    slash: SlashMode::Division,
    ends_stmt: false,
};
const PREV_BRACE: PrevToken = PrevToken {
    slash: SlashMode::Either,
    ends_stmt: true,
};
const PREV_EITHER: PrevToken = PrevToken {
    slash: SlashMode::Either,
    ends_stmt: false,
};

struct NestingFrame {
    open: u8,
    tokens: usize,
    child: usize,
    best: usize,
    chained: usize,
    control: bool,
    ambiguous: bool,
    angles: usize,
}

impl NestingFrame {
    fn new(open: u8, control: bool) -> Self {
        Self {
            open,
            tokens: 0,
            child: 0,
            best: 0,
            chained: 0,
            control,
            ambiguous: false,
            angles: 0,
        }
    }

    fn end_item(&mut self) {
        self.best = self.best.max(self.tokens.saturating_add(self.child));
        self.tokens = 0;
        self.child = 0;
        self.angles = 0;
    }

    fn close(&mut self) -> usize {
        self.end_item();
        1usize
            .saturating_add(self.best)
            .saturating_add(self.chained)
    }
}

struct NestingScan<'a> {
    src: &'a [u8],
    at: usize,
    frames: Vec<NestingFrame>,
    prev: PrevToken,
    newline: bool,
    control: bool,
    dot: bool,
    raw_prefix: bool,
}

impl<'a> NestingScan<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            at: 0,
            frames: vec![NestingFrame::new(b'\0', false)],
            prev: PREV_START,
            newline: false,
            control: false,
            dot: false,
            raw_prefix: false,
        }
    }

    fn finish(mut self) -> usize {
        let mut child = 0usize;
        while let Some(mut frame) = self.frames.pop() {
            frame.child = frame.child.max(child);
            child = frame.close();
        }
        child
    }

    fn run(&mut self) {
        if self.src.starts_with(b"#!") {
            self.raw(false);
        }
        while let Some(&b) = self.src.get(self.at) {
            match b {
                b'\n' | b'\r' => {
                    self.newline = true;
                    self.at += 1;
                }
                0xe2 if is_unicode_line_sep(self.src, self.at) => {
                    self.newline = true;
                    self.at += 3;
                }
                b' ' | b'\t' | 0x0b | 0x0c => self.at += 1,
                b'/' if self.peek(1) == Some(b'/') => {
                    self.at = find_line_end(self.src, self.at);
                }
                b'/' if self.peek(1) == Some(b'*') => {
                    let rest = self.src.get(self.at + 2..).unwrap_or_default();
                    let closed = rest.windows(2).position(|w| w == b"*/");
                    let body = &rest[..closed.unwrap_or(rest.len())];
                    if find_line_end(body, 0) < body.len() {
                        self.newline = true;
                    }
                    self.at += 2 + closed.map_or(rest.len(), |n| n + 2);
                }
                b'<' if self.src[self.at..].starts_with(b"<!--") => self.raw(false),
                b'-' if self.src[self.at..].starts_with(b"-->")
                    && (self.newline || self.prev == PREV_START) =>
                {
                    self.raw(false);
                }
                b'(' | b'[' | b'{' => {
                    self.token(false);
                    let control = b == b'(' && self.control;
                    let mut frame = NestingFrame::new(b, control);
                    if b == b'(' && self.raw_prefix {
                        frame.ambiguous = true;
                    }
                    self.frames.push(frame);
                    self.after(PREV_START);
                    self.at += 1;
                }
                b')' | b']' | b'}' => {
                    self.at += 1;
                    self.close(b);
                }
                b',' if self.frames.last().is_some_and(|f| f.angles > 0) => {
                    self.token(false);
                    self.after(PREV_START);
                    self.at += 1;
                }
                b';' | b',' => {
                    if let Some(top) = self.frames.last_mut() {
                        top.end_item();
                    }
                    self.after(PREV_START);
                    self.at += 1;
                }
                b'\'' | b'"' => {
                    let start = self.at;
                    self.token(true);
                    if !self.scan_string(b) {
                        self.at = start;
                        self.raw(true);
                        return;
                    }
                    self.after(PREV_VALUE);
                }
                b'`' => {
                    self.token(false);
                    self.at += 1;
                    self.scan_template();
                }
                b'/' => match self.prev.slash {
                    SlashMode::Regex => {
                        let start = self.at;
                        self.token(false);
                        if !self.scan_regex() {
                            self.at = start;
                            self.raw(true);
                            return;
                        }
                        self.after(PREV_VALUE);
                    }
                    SlashMode::Division if self.newline => self.raw(false),
                    SlashMode::Division => {
                        self.token(false);
                        self.after(PREV_START);
                        self.at += 1;
                    }
                    SlashMode::Either => self.raw(false),
                },
                b'#' => {
                    self.token(false);
                    self.at += 1;
                    self.skip_ident_run();
                    self.after(PREV_VALUE);
                }
                b'0'..=b'9' => {
                    self.token(true);
                    self.scan_number();
                    self.after(PREV_VALUE);
                }
                b'.' if self.peek(1).is_some_and(|c| c.is_ascii_digit()) => {
                    self.token(true);
                    self.scan_number();
                    self.after(PREV_VALUE);
                }
                _ if is_ident_start(b) => self.scan_word(),
                b'.' if self.src[self.at..].starts_with(b"...") => {
                    self.token(false);
                    self.after(PREV_START);
                    self.at += 3;
                }
                b'.' => {
                    self.token(false);
                    self.after(PREV_START);
                    self.dot = true;
                    self.at += 1;
                }
                b'<' => {
                    self.token(false);
                    if let Some(top) = self.frames.last_mut() {
                        top.angles = top.angles.saturating_add(1);
                    }
                    self.after(PREV_START);
                    self.at += 1;
                }
                b'>' => {
                    self.token(false);
                    let arrow = self.at.checked_sub(1).and_then(|i| self.src.get(i)) == Some(&b'=');
                    if !arrow && let Some(top) = self.frames.last_mut() {
                        top.angles = top.angles.saturating_sub(1);
                    }
                    self.after(if arrow { PREV_START } else { PREV_EITHER });
                    self.at += 1;
                }
                b'!' if self.prev.slash != SlashMode::Regex => {
                    self.token(false);
                    self.after(PREV_EITHER);
                    self.at += 1;
                }
                b'+' | b'-' => {
                    self.token(false);
                    let doubled = self.at.checked_sub(1).and_then(|i| self.src.get(i)) == Some(&b);
                    self.after(if doubled { PREV_EITHER } else { PREV_START });
                    self.at += 1;
                }
                b'\\' => self.raw(true),
                _ if b >= 0x80 => {
                    if let Some(ch) = self.peek_utf8_char()
                        && is_js_whitespace(ch)
                    {
                        self.at += ch.len_utf8();
                        continue;
                    }
                    self.token(true);
                    self.skip_ident_run();
                    self.after(PREV_EITHER);
                }
                _ => {
                    self.token(false);
                    self.after(PREV_START);
                    self.at += 1;
                }
            }
        }
    }

    fn peek(&self, offset: usize) -> Option<u8> {
        self.src.get(self.at.saturating_add(offset)).copied()
    }

    fn token(&mut self, starts_stmt: bool) {
        if let Some(top) = self.frames.last_mut() {
            if self.newline && starts_stmt && self.prev.ends_stmt {
                top.end_item();
            }
            top.tokens = top.tokens.saturating_add(1);
        }
        self.newline = false;
    }

    fn after(&mut self, prev: PrevToken) {
        self.prev = prev;
        self.control = false;
        self.dot = false;
        self.raw_prefix = false;
    }

    fn peek_utf8_char(&self) -> Option<char> {
        let rest = self.src.get(self.at..)?;
        let len = rest.len().min(4);
        for n in (1..=len).rev() {
            if let Ok(s) = std::str::from_utf8(&rest[..n]) {
                return s.chars().next();
            }
        }
        None
    }

    fn skip_ident_run(&mut self) {
        while let Some(&b) = self.src.get(self.at) {
            if is_ident_start(b) || b.is_ascii_digit() {
                self.at += 1;
            } else if b == b'\\' {
                self.raw(true);
                return;
            } else if b >= 0x80 {
                if let Some(ch) = self.peek_utf8_char() {
                    if is_js_whitespace(ch) || is_unicode_line_sep(self.src, self.at) {
                        break;
                    }
                    self.at += ch.len_utf8();
                } else {
                    self.at += 1;
                }
            } else {
                break;
            }
        }
    }

    fn raw(&mut self, to_end: bool) {
        let in_template = self.frames.iter().any(|f| f.open == b'$');
        let line = find_line_end(self.src, self.at);
        let stops_at_unicode_sep = line < self.src.len() && is_unicode_line_sep(self.src, line);
        let rest = &self.src[self.at..line];
        let spans_lines = in_template
            || stops_at_unicode_sep
            || rest.contains(&b'`')
            || rest.windows(2).any(|w| w == b"/*")
            || rest.ends_with(b"\\");
        let end = if to_end || spans_lines {
            self.src.len()
        } else {
            line
        };
        self.newline = false;
        let mut saw_delim = false;
        for &b in &self.src[self.at..end] {
            if b.is_ascii_whitespace() {
                continue;
            }
            if let Some(top) = self.frames.last_mut() {
                top.tokens = top.tokens.saturating_add(1);
            }
            if matches!(b, b'(' | b')' | b'[' | b']' | b'{' | b'}') {
                saw_delim = true;
            } else if b == b'<'
                && let Some(top) = self.frames.last_mut()
            {
                top.angles = top.angles.saturating_add(1);
            }
        }
        if saw_delim && end < self.src.len() {
            for frame in &mut self.frames {
                frame.ambiguous = true;
            }
        }
        self.at = end;
        self.after(PREV_EITHER);
        self.raw_prefix = end < self.src.len();
    }

    fn close(&mut self, b: u8) {
        let expected = match b {
            b')' => b'(',
            b']' => b'[',
            _ => b'{',
        };
        let matches_top = self.frames.len() > 1
            && self
                .frames
                .last()
                .is_some_and(|f| f.open == expected || (f.open == b'$' && b == b'}'));
        if !matches_top {
            self.token(false);
            self.after(PREV_EITHER);
            return;
        }
        let Some(mut frame) = self.frames.pop() else {
            return;
        };
        let depth = frame.close();
        if let Some(parent) = self.frames.last_mut() {
            parent.child = parent.child.max(depth);
        }
        match frame.open {
            b'$' => self.scan_template(),
            _ if frame.ambiguous => self.after(PREV_EITHER),
            b'{' => self.after(PREV_BRACE),
            _ if frame.control => self.after(PREV_START),
            _ => self.after(PREV_VALUE),
        }
    }

    fn scan_word(&mut self) {
        let start = self.at;
        while self
            .src
            .get(self.at)
            .is_some_and(|&c| is_ident_start(c) || c.is_ascii_digit())
        {
            self.at += 1;
        }
        if self.src.get(self.at) == Some(&b'\\') {
            self.raw(true);
            return;
        }
        let has_ident_tail = self.src.get(self.at).is_some_and(|&b| {
            b >= 0x80
                && !is_unicode_line_sep(self.src, self.at)
                && self.peek_utf8_char().is_none_or(|ch| !is_js_whitespace(ch))
        });
        if has_ident_tail {
            self.skip_ident_run();
            self.token(true);
            self.after(PREV_EITHER);
            return;
        }
        let word = &self.src[start..self.at];
        let member = self.dot;
        let continues = !member
            && matches!(
                word,
                b"in"
                    | b"instanceof"
                    | b"of"
                    | b"else"
                    | b"catch"
                    | b"finally"
                    | b"while"
                    | b"extends"
                    | b"as"
                    | b"satisfies"
                    | b"is"
            );
        self.token(!continues);
        if matches!(word, b"else" | b"do")
            && let Some(top) = self.frames.last_mut()
        {
            top.chained = top.chained.saturating_add(1);
        }
        if self.raw_prefix {
            let rearm = matches!(word, b"if" | b"for" | b"while" | b"with" | b"await");
            self.after(PREV_EITHER);
            self.raw_prefix = rearm;
            return;
        }
        let prev = match word {
            _ if member => PREV_VALUE,
            b"this" | b"null" | b"true" | b"false" | b"super" => PREV_VALUE,
            b"await" | b"yield" | b"of" | b"let" | b"const" | b"void" => PREV_EITHER,
            b"get" | b"set" | b"static" | b"async" | b"accessor" => PREV_PREFIX,
            _ if is_ts_type_word(word) => PREV_PREFIX,
            _ if is_expr_keyword(word) => PREV_START,
            _ => PREV_VALUE,
        };
        let control = !member
            && (matches!(word, b"if" | b"for" | b"while" | b"with")
                || (self.control && word == b"await"));
        self.after(prev);
        self.control = control;
    }

    fn scan_string(&mut self, quote: u8) -> bool {
        self.at += 1;
        while let Some(&c) = self.src.get(self.at) {
            self.at += 1;
            match c {
                b'\\'
                    if self
                        .src
                        .get(self.at..)
                        .is_some_and(|s| s.starts_with(b"\r\n")) =>
                {
                    self.at += 2;
                }
                b'\\' => self.at += 1,
                b'\n' | b'\r' => return false,
                _ if c == quote => return true,
                _ => {}
            }
        }
        false
    }

    fn scan_template(&mut self) {
        while let Some(&c) = self.src.get(self.at) {
            self.at += 1;
            match c {
                b'\\' => self.at += 1,
                b'`' => {
                    self.after(PREV_VALUE);
                    return;
                }
                b'$' if self.src.get(self.at) == Some(&b'{') => {
                    self.at += 1;
                    self.frames.push(NestingFrame::new(b'$', false));
                    self.after(PREV_START);
                    return;
                }
                _ => {}
            }
        }
    }

    fn scan_regex(&mut self) -> bool {
        self.at += 1;
        let mut in_class = false;
        loop {
            let Some(&c) = self.src.get(self.at) else {
                return false;
            };
            if matches!(c, b'\n' | b'\r') || is_unicode_line_sep(self.src, self.at) {
                return false;
            }
            self.at += 1;
            match c {
                b'\\' => {
                    let next = self.src.get(self.at);
                    if next.is_none_or(|&n| matches!(n, b'\n' | b'\r'))
                        || is_unicode_line_sep(self.src, self.at)
                    {
                        return false;
                    }
                    self.at += 1;
                }
                b'[' => in_class = true,
                b']' => in_class = false,
                b'/' if !in_class => break,
                _ => {}
            }
        }
        while self.src.get(self.at).is_some_and(|&c| is_ident_start(c)) {
            self.at += 1;
        }
        true
    }

    fn scan_number(&mut self) {
        let radix_prefix = self.src.get(self.at) == Some(&b'0')
            && matches!(self.peek(1), Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O'));
        if radix_prefix {
            self.at += 2;
            while self
                .src
                .get(self.at)
                .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
            {
                self.at += 1;
            }
            return;
        }
        let mut seen_dot = false;
        let mut seen_exp = false;
        if self.src.get(self.at) == Some(&b'.') {
            seen_dot = true;
            self.at += 1;
        }
        while let Some(&c) = self.src.get(self.at) {
            if c.is_ascii_digit() || c == b'_' {
                self.at += 1;
            } else if c == b'.' && !seen_dot && !seen_exp {
                seen_dot = true;
                self.at += 1;
            } else if matches!(c, b'e' | b'E') && !seen_exp {
                seen_exp = true;
                self.at += 1;
                if matches!(self.src.get(self.at), Some(b'+' | b'-')) {
                    self.at += 1;
                }
            } else if c == b'n' && !seen_dot && !seen_exp {
                self.at += 1;
                break;
            } else {
                break;
            }
        }
    }
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_js_whitespace(ch: char) -> bool {
    ch.is_whitespace() || ch == '\u{FEFF}'
}

fn is_unicode_line_sep(src: &[u8], at: usize) -> bool {
    src.get(at..)
        .is_some_and(|s| s.starts_with(&[0xe2, 0x80, 0xa8]) || s.starts_with(&[0xe2, 0x80, 0xa9]))
}

fn find_line_end(src: &[u8], at: usize) -> usize {
    (at..src.len())
        .find(|&i| matches!(src[i], b'\n' | b'\r') || is_unicode_line_sep(src, i))
        .unwrap_or(src.len())
}

fn is_ts_type_word(word: &[u8]) -> bool {
    matches!(
        word,
        b"abstract"
            | b"as"
            | b"asserts"
            | b"infer"
            | b"is"
            | b"keyof"
            | b"readonly"
            | b"satisfies"
            | b"unique"
    )
}

fn is_expr_keyword(word: &[u8]) -> bool {
    matches!(
        word,
        b"break"
            | b"case"
            | b"catch"
            | b"class"
            | b"const"
            | b"continue"
            | b"debugger"
            | b"default"
            | b"delete"
            | b"do"
            | b"else"
            | b"export"
            | b"extends"
            | b"finally"
            | b"for"
            | b"function"
            | b"if"
            | b"import"
            | b"in"
            | b"instanceof"
            | b"new"
            | b"return"
            | b"switch"
            | b"throw"
            | b"try"
            | b"typeof"
            | b"var"
            | b"void"
            | b"while"
            | b"with"
    )
}
