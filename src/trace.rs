use crate::{Error, Result};
use std::collections::BTreeMap;

const HEADER: &str = "import time: self [us] | cumulative | imported package";
const PREFIX: &[u8] = b"import time:";

pub const V1_MAX_BYTES: usize = 262_144;
pub const V1_MAX_ROWS: usize = 2_048;
pub const V1_MAX_LINE: usize = 512;
pub const V1_MAX_DEPTH: usize = 32;
pub const V1_MAX_NAME: usize = 128;

pub const V2_MAX_BYTES: usize = 16_777_216;
pub const V2_MAX_ROWS: usize = 65_536;
pub const V2_MAX_LINE: usize = 4_096;
pub const V2_MAX_DEPTH: usize = 256;
pub const V2_MAX_NAME: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Cpy314Post,
    Cpy3ImportTime,
}

impl Dialect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cpy314Post => "cpy314-post/1",
            Self::Cpy3ImportTime => "cpy3-importtime/1",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatArg {
    Cpy314Post,
    Cpy3ImportTime,
    Auto,
}

impl FormatArg {
    pub fn parse_flag(s: &str) -> Option<Self> {
        match s {
            "cpy314-post" => Some(Self::Cpy314Post),
            "cpy3-importtime" => Some(Self::Cpy3ImportTime),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }

    pub const fn default_max_bytes(self) -> usize {
        match self {
            Self::Cpy314Post => V1_MAX_BYTES,
            Self::Cpy3ImportTime | Self::Auto => V2_MAX_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub self_us: i64,
    pub inclusive_us: i64,
    pub gap_us: i64,
}

#[derive(Debug)]
pub struct Event<'a> {
    pub id: usize,
    pub line: usize,
    pub parent: Option<usize>,
    pub depth: usize,
    pub name: &'a str,
    pub timing: Option<Timing>,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub timed: usize,
    pub cached: usize,
    pub self_sum_us: Option<i64>,
}

#[derive(Debug)]
pub struct Trace<'a> {
    pub dialect: Dialect,
    pub noise_lines_skipped: usize,
    pub events: Vec<Event<'a>>,
    pub preorder: Vec<usize>, // zero-based positions in events
    pub names: Vec<(&'a str, Counts)>,
    pub totals: Counts,
    pub root_sum_us: Option<i64>,
    pub gap_rows: usize,
}

fn decimal(s: &str) -> bool {
    s == "0" || (!s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_timing(
    first: &str,
    second: &str,
    line: usize,
    allow_cached: bool,
) -> Result<Option<Timing>> {
    if allow_cached && first == "cached" && second == "cached" {
        return Ok(None);
    }
    if !decimal(first) || !decimal(second) {
        return Err(Error::data("E_ROW", line));
    }
    if first.len() > 12 || second.len() > 12 {
        return Err(Error::limit("E_NUMBER", line));
    }
    let self_us: i64 = first.parse().map_err(|_| Error::INTERNAL)?;
    let inclusive_us: i64 = second.parse().map_err(|_| Error::INTERNAL)?;
    if self_us > inclusive_us {
        return Err(Error::data("E_ORDER", line));
    }
    let gap_us = inclusive_us.checked_sub(self_us).ok_or(Error::INTERNAL)?;
    Ok(Some(Timing {
        self_us,
        inclusive_us,
        gap_us,
    }))
}

fn v1_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
        && bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn cpy3_component(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn find_prefix(haystack: &[u8]) -> Option<usize> {
    if haystack.len() < PREFIX.len() {
        return None;
    }
    haystack.windows(PREFIX.len()).position(|w| w == PREFIX)
}

fn parse_v1_row(text: &str, line: usize, id: usize) -> Result<Event<'_>> {
    let malformed = || Error::data("E_ROW", line);
    let fields = text.strip_prefix("import time: ").ok_or_else(malformed)?;
    let (first, rest) = fields.split_once(" | ").ok_or_else(malformed)?;
    let (second, label) = rest.split_once(" | ").ok_or_else(malformed)?;
    if label.contains('|') {
        return Err(malformed());
    }
    let timing = parse_timing(
        first.trim_start_matches(' '),
        second.trim_start_matches(' '),
        line,
        true,
    )?;
    let name = label.trim_start_matches(' ');
    let spaces = label.len().checked_sub(name.len()).ok_or(Error::INTERNAL)?;
    if spaces % 2 != 0 {
        return Err(Error::data("E_INDENT", line));
    }
    let depth = spaces / 2;
    if depth > V1_MAX_DEPTH {
        return Err(Error::limit("E_DEPTH", line));
    }
    if name.len() > V1_MAX_NAME {
        return Err(Error::limit("E_NAME_SIZE", line));
    }
    if !name.split('.').all(v1_identifier) {
        return Err(Error::data("E_NAME", line));
    }
    Ok(Event {
        id,
        line,
        parent: None,
        depth,
        name,
        timing,
    })
}

fn parse_cpy3_row(text: &str, line: usize, id: usize, allow_cached: bool) -> Result<Event<'_>> {
    let malformed = || Error::data("E_ROW", line);
    let fields = text.strip_prefix("import time: ").ok_or_else(malformed)?;
    let (first, rest) = fields.split_once(" | ").ok_or_else(malformed)?;
    let (second, label) = rest.split_once(" | ").ok_or_else(malformed)?;
    if label.contains('|') {
        return Err(malformed());
    }
    let timing = parse_timing(
        first.trim_start_matches(' '),
        second.trim_start_matches(' '),
        line,
        allow_cached,
    )?;
    let name = label.trim_start_matches(' ');
    let spaces = label.len().checked_sub(name.len()).ok_or(Error::INTERNAL)?;
    if spaces % 2 != 0 {
        return Err(Error::data("E_INDENT", line));
    }
    let depth = spaces / 2;
    if depth > V2_MAX_DEPTH {
        return Err(Error::limit("E_DEPTH", line));
    }
    if name.len() > V2_MAX_NAME {
        return Err(Error::limit("E_NAME_SIZE", line));
    }
    if name.is_empty() || !name.split('.').all(cpy3_component) {
        return Err(Error::data("E_NAME", line));
    }
    Ok(Event {
        id,
        line,
        parent: None,
        depth,
        name,
        timing,
    })
}

fn check_v1_line(index: usize, raw: &[u8]) -> Result<()> {
    let line = next(index)?;
    if index > V1_MAX_ROWS {
        return Err(Error::limit("E_ROWS", line));
    }
    let terminated = raw.strip_suffix(b"\n");
    if terminated.unwrap_or(raw).len() > V1_MAX_LINE {
        return Err(Error::limit("E_LINE", line));
    }
    let bytes = terminated.ok_or_else(|| Error::data("E_TRUNCATED", line))?;
    if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(Error::data("E_BYTE", line));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::INTERNAL)?;
    if (line == 1) != (text == HEADER) {
        return Err(Error::data("E_HEADER", line));
    }
    if line != 1 {
        let id = line.checked_sub(1).ok_or(Error::INTERNAL)?;
        let _ = parse_v1_row(text, line, id)?;
    }
    Ok(())
}

fn lex_v1(input: &[u8]) -> Result<(Dialect, usize, Vec<Event<'_>>)> {
    if input.len() > V1_MAX_BYTES {
        return Err(Error::limit("E_BYTES", 0));
    }
    if input.is_empty() {
        return Err(Error::data("E_HEADER", 1));
    }
    let mut events = Vec::new();
    for (index, raw) in input.split_inclusive(|&b| b == b'\n').enumerate() {
        let line = next(index)?;
        if index > V1_MAX_ROWS {
            return Err(Error::limit("E_ROWS", line));
        }
        let terminated = raw.strip_suffix(b"\n");
        if terminated.unwrap_or(raw).len() > V1_MAX_LINE {
            return Err(Error::limit("E_LINE", line));
        }
        let bytes = terminated.ok_or_else(|| Error::data("E_TRUNCATED", line))?;
        if !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(Error::data("E_BYTE", line));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::INTERNAL)?;
        if (line == 1) != (text == HEADER) {
            return Err(Error::data("E_HEADER", line));
        }
        if line != 1 {
            let id = line.checked_sub(1).ok_or(Error::INTERNAL)?;
            events.push(parse_v1_row(text, line, id)?);
        }
    }
    if events.is_empty() {
        return Err(Error::data("E_EMPTY", 2));
    }
    Ok((Dialect::Cpy314Post, 0, events))
}

fn lex_cpy3_or_auto(input: &[u8], auto: bool) -> Result<(Dialect, usize, Vec<Event<'_>>)> {
    if input.len() > V2_MAX_BYTES {
        return Err(Error::limit("E_BYTES", 0));
    }
    if input.is_empty() {
        return Err(Error::data("E_HEADER", 1));
    }

    let v1_bytes_exceeded = auto && input.len() > V1_MAX_BYTES;
    let mut first_non_v1_err: Option<Error> = None;
    let mut saw_cached = false;

    let mut header_seen = false;
    let mut header_line: usize = 0;
    let mut noise_lines_skipped: usize = 0;
    let mut events = Vec::new();

    for (index, raw) in input.split_inclusive(|&b| b == b'\n').enumerate() {
        let line = next(index)?;
        if auto && first_non_v1_err.is_none() {
            if let Err(err) = check_v1_line(index, raw) {
                first_non_v1_err = Some(err);
            }
        }

        let terminated = raw.strip_suffix(b"\n");
        let content = match terminated {
            Some(b) => b.strip_suffix(b"\r").unwrap_or(b),
            None => raw,
        };

        let line_result: Result<()> = (|| {
            if content.len() > V2_MAX_LINE {
                return Err(Error::limit("E_LINE", line));
            }
            if terminated.is_none() {
                return Err(Error::data("E_TRUNCATED", line));
            }
            if content.contains(&0) {
                return Err(Error::data("E_BYTE", line));
            }

            match find_prefix(content) {
                Some(pos) if pos > 0 => {
                    return Err(Error::data("E_ROW", line));
                }
                None => {
                    if content.contains(&b'\r') || std::str::from_utf8(content).is_err() {
                        return Err(Error::data("E_BYTE", line));
                    }
                    noise_lines_skipped = next(noise_lines_skipped)?;
                }
                Some(_) => {
                    if !content.iter().all(|b| (0x20..=0x7e).contains(b)) {
                        return Err(Error::data("E_BYTE", line));
                    }
                    let text = std::str::from_utf8(content).map_err(|_| Error::INTERNAL)?;
                    if text == HEADER {
                        if header_seen {
                            return Err(Error::data("E_HEADER", line));
                        }
                        header_seen = true;
                        header_line = line;
                    } else {
                        if !header_seen {
                            return Err(Error::data("E_HEADER", line));
                        }
                        if events.len() == V2_MAX_ROWS {
                            return Err(Error::limit("E_ROWS", line));
                        }
                        let id = next(events.len())?;
                        let event = parse_cpy3_row(text, line, id, auto)?;
                        if event.timing.is_none() {
                            saw_cached = true;
                        }
                        events.push(event);
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = line_result {
            if auto && saw_cached {
                if v1_bytes_exceeded {
                    return Err(Error::limit("E_BYTES", 0));
                }
                if let Some(v1_err) = first_non_v1_err {
                    return Err(v1_err);
                }
            }
            return Err(err);
        }
    }

    if !header_seen {
        return Err(Error::data("E_HEADER", 1));
    }
    if events.is_empty() {
        return Err(Error::data("E_EMPTY", next(header_line)?));
    }

    if auto && saw_cached {
        if v1_bytes_exceeded {
            return Err(Error::limit("E_BYTES", 0));
        }
        if let Some(v1_err) = first_non_v1_err {
            return Err(v1_err);
        }
        return Ok((Dialect::Cpy314Post, 0, events));
    }

    Ok((Dialect::Cpy3ImportTime, noise_lines_skipped, events))
}

fn next(n: usize) -> Result<usize> {
    n.checked_add(1).ok_or(Error::INTERNAL)
}

fn link(events: &mut [Event<'_>]) -> Result<Vec<usize>> {
    // The chain holds positions of still-open completions, one per depth.
    // Truncating also prevents stale parents from crossing root boundaries.
    let mut chain: Vec<usize> = Vec::with_capacity(V1_MAX_DEPTH + 1);
    for index in (0..events.len()).rev() {
        let child = events.get(index).ok_or(Error::INTERNAL)?;
        let line = child.line;
        chain.truncate(child.depth);
        if chain.len() != child.depth {
            return Err(Error::data("E_ORPHAN", line));
        }
        if let Some(&position) = chain.last() {
            let timing = child.timing;
            let parent = events.get_mut(position).ok_or(Error::INTERNAL)?;
            let parent_id = parent.id;
            let total = parent
                .timing
                .as_mut()
                .ok_or_else(|| Error::data("E_CACHE_PARENT", line))?;
            if let Some(t) = timing {
                // Each direct timed child contributes its original inclusive
                // once. Its own children can still change its gap later.
                total.gap_us = total
                    .gap_us
                    .checked_sub(t.inclusive_us)
                    .ok_or(Error::INTERNAL)?;
            }
            events.get_mut(index).ok_or(Error::INTERNAL)?.parent = Some(parent_id);
        }
        chain.push(index);
    }

    // Bucket positions in increasing ID order. Bucket 0 holds the roots;
    // all other buckets are keyed by the parent's one-based ID.
    let mut children = vec![Vec::new(); next(events.len())?];
    for (index, event) in events.iter().enumerate() {
        children
            .get_mut(event.parent.unwrap_or(0))
            .ok_or(Error::INTERNAL)?
            .push(index);
    }
    let mut pending: Vec<_> = children[0].iter().rev().copied().collect();
    let mut preorder = Vec::with_capacity(events.len());
    while let Some(index) = pending.pop() {
        preorder.push(index);
        let siblings = children.get(next(index)?).ok_or(Error::INTERNAL)?;
        pending.extend(siblings.iter().rev().copied());
    }
    Ok(preorder)
}

fn add(sum: &mut Option<i64>, value: i64) -> Result<()> {
    *sum = Some(sum.unwrap_or(0).checked_add(value).ok_or(Error::INTERNAL)?);
    Ok(())
}

impl Counts {
    fn observe(&mut self, timing: Option<Timing>) -> Result<()> {
        if let Some(t) = timing {
            self.timed = next(self.timed)?;
            add(&mut self.self_sum_us, t.self_us)?;
        } else {
            self.cached = next(self.cached)?;
        }
        Ok(())
    }
}

pub fn parse(input: &[u8]) -> Result<Trace<'_>> {
    parse_with_format(input, FormatArg::Cpy314Post)
}

pub fn parse_with_format(input: &[u8], format: FormatArg) -> Result<Trace<'_>> {
    let (dialect, noise_lines_skipped, mut events) = match format {
        FormatArg::Cpy314Post => lex_v1(input)?,
        FormatArg::Cpy3ImportTime => lex_cpy3_or_auto(input, false)?,
        FormatArg::Auto => lex_cpy3_or_auto(input, true)?,
    };
    let preorder = link(&mut events)?;
    let mut totals = Counts::default();
    let mut groups = BTreeMap::<&str, Counts>::new();
    let mut gap_rows = 0;
    let mut root_sum_us = None;
    for event in &events {
        totals.observe(event.timing)?;
        groups
            .entry(event.name)
            .or_default()
            .observe(event.timing)?;
        if let Some(t) = event.timing {
            if event.parent.is_none() {
                add(&mut root_sum_us, t.inclusive_us)?;
            }
            if t.gap_us != 0 {
                gap_rows = next(gap_rows)?;
            }
        }
    }
    let mut names: Vec<_> = groups.into_iter().collect();
    names.sort_unstable_by(|(a, x), (b, y)| y.self_sum_us.cmp(&x.self_sum_us).then(a.cmp(b)));
    Ok(Trace {
        dialect,
        noise_lines_skipped,
        events,
        preorder,
        names,
        totals,
        root_sum_us,
        gap_rows,
    })
}
