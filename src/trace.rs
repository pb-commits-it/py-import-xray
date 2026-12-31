use crate::limits::{
    Limits, V1_MAX_BYTES, V1_MAX_DEPTH, V1_MAX_LINE_BYTES, V1_MAX_NAME_BYTES, V1_MAX_NODES,
};
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::io::{self, BufRead};

const HEADER: &str = "import time: self [us] | cumulative | imported package";
const PREFIX: &[u8] = b"import time:";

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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    pub self_us: i64,
    pub inclusive_us: i64,
    pub gap_us: i64,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub id: usize,
    pub line: usize,
    pub parent: Option<usize>,
    pub depth: usize,
    pub name_id: u32,
    pub timing: Option<Timing>,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    pub timed: usize,
    pub cached: usize,
    pub self_sum_us: Option<i64>,
}

#[derive(Debug)]
pub struct Trace {
    pub dialect: Dialect,
    pub noise_lines_skipped: usize,
    pub pool: Vec<String>,
    pub events: Vec<Event>,
    pub preorder: Vec<usize>, // zero-based positions in events
    pub names: Vec<(u32, Counts)>,
    pub totals: Counts,
    pub root_sum_us: Option<i64>,
    pub gap_rows: usize,
}

impl Trace {
    pub fn name(&self, name_id: u32) -> &str {
        self.pool.get(name_id as usize).map_or("", String::as_str)
    }

    pub fn event_name(&self, event: &Event) -> &str {
        self.name(event.name_id)
    }
}

#[derive(Default)]
struct NamePool {
    names: Vec<String>,
    index: BTreeMap<String, u32>,
}

impl NamePool {
    fn intern(&mut self, s: &str) -> Result<u32> {
        if let Some(&id) = self.index.get(s) {
            return Ok(id);
        }
        let id = u32::try_from(self.names.len()).map_err(|_| Error::INTERNAL)?;
        let owned = s.to_owned();
        self.names.push(owned.clone());
        self.index.insert(owned, id);
        Ok(id)
    }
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
    if haystack.starts_with(PREFIX) {
        return Some(0);
    }
    if haystack.len() < PREFIX.len() {
        return None;
    }
    haystack.windows(PREFIX.len()).position(|w| w == PREFIX)
}

fn next(n: usize) -> Result<usize> {
    n.checked_add(1).ok_or(Error::INTERNAL)
}

struct ParsedRow<'a> {
    depth: usize,
    name: &'a str,
    timing: Option<Timing>,
}

fn parse_v1_row(
    text: &str,
    line: usize,
    max_depth: usize,
    max_name_bytes: usize,
) -> Result<ParsedRow<'_>> {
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
    if depth > max_depth {
        return Err(Error::limit("E_DEPTH", line));
    }
    if name.len() > max_name_bytes {
        return Err(Error::limit("E_NAME_SIZE", line));
    }
    if !name.split('.').all(v1_identifier) {
        return Err(Error::data("E_NAME", line));
    }
    Ok(ParsedRow {
        depth,
        name,
        timing,
    })
}

fn parse_cpy3_row(
    text: &str,
    line: usize,
    allow_cached: bool,
    limits: Limits,
) -> Result<ParsedRow<'_>> {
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
    if depth > limits.max_depth {
        return Err(Error::limit("E_DEPTH", line));
    }
    if name.len() > limits.max_name_bytes {
        return Err(Error::limit("E_NAME_SIZE", line));
    }
    if name.is_empty() || !name.split('.').all(cpy3_component) {
        return Err(Error::data("E_NAME", line));
    }
    Ok(ParsedRow {
        depth,
        name,
        timing,
    })
}

fn check_v1_line_bytes(
    line_index: usize,
    raw_without_lf: &[u8],
    terminated: bool,
    max_nodes: usize,
    max_line_bytes: usize,
    max_depth: usize,
    max_name_bytes: usize,
) -> Result<()> {
    let line = next(line_index)?;
    if line_index > max_nodes {
        return Err(Error::limit("E_ROWS", line));
    }
    if raw_without_lf.len() > max_line_bytes {
        return Err(Error::limit("E_LINE", line));
    }
    if !terminated {
        return Err(Error::data("E_TRUNCATED", line));
    }
    if !raw_without_lf.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(Error::data("E_BYTE", line));
    }
    let text = std::str::from_utf8(raw_without_lf).map_err(|_| Error::INTERNAL)?;
    if (line == 1) != (text == HEADER) {
        return Err(Error::data("E_HEADER", line));
    }
    if line != 1 {
        let _ = parse_v1_row(text, line, max_depth, max_name_bytes)?;
    }
    Ok(())
}

struct StreamLexer {
    format: FormatArg,
    limits: Limits,
    v1_max_bytes: usize,
    v1_max_nodes: usize,
    v1_max_line_bytes: usize,
    v1_max_depth: usize,
    v1_max_name_bytes: usize,
    line_index: usize,
    header_seen: bool,
    header_line: usize,
    noise_lines_skipped: usize,
    saw_cached: bool,
    first_non_v1_err: Option<Error>,
    first_err: Option<Error>,
    pool: NamePool,
    events: Vec<Event>,
}

impl StreamLexer {
    fn new(format: FormatArg, limits: Limits) -> Self {
        Self {
            format,
            limits,
            v1_max_bytes: limits.max_bytes.min(V1_MAX_BYTES),
            v1_max_nodes: limits.max_nodes.min(V1_MAX_NODES),
            v1_max_line_bytes: limits.max_line_bytes.min(V1_MAX_LINE_BYTES),
            v1_max_depth: limits.max_depth.min(V1_MAX_DEPTH),
            v1_max_name_bytes: limits.max_name_bytes.min(V1_MAX_NAME_BYTES),
            line_index: 0,
            header_seen: false,
            header_line: 0,
            noise_lines_skipped: 0,
            saw_cached: false,
            first_non_v1_err: None,
            first_err: None,
            pool: NamePool::default(),
            events: Vec::new(),
        }
    }

    fn record_line_overflow(&mut self) {
        if self.first_err.is_some() {
            return;
        }
        let Ok(line) = next(self.line_index) else {
            self.first_err = Some(Error::INTERNAL);
            return;
        };
        match self.format {
            FormatArg::Cpy314Post => {
                if self.line_index > self.limits.max_nodes {
                    self.first_err = Some(Error::limit("E_ROWS", line));
                } else {
                    self.first_err = Some(Error::limit("E_LINE", line));
                }
            }
            FormatArg::Cpy3ImportTime => {
                self.first_err = Some(Error::limit("E_LINE", line));
            }
            FormatArg::Auto => {
                if self.first_non_v1_err.is_none() {
                    if self.line_index > self.v1_max_nodes {
                        self.first_non_v1_err = Some(Error::limit("E_ROWS", line));
                    } else {
                        self.first_non_v1_err = Some(Error::limit("E_LINE", line));
                    }
                }
                self.first_err = Some(Error::limit("E_LINE", line));
            }
        }
    }

    fn process_line(&mut self, raw_without_lf: &[u8], terminated: bool) {
        if self.first_err.is_some() {
            return;
        }
        let idx = self.line_index;
        let Ok(line) = next(idx) else {
            self.first_err = Some(Error::INTERNAL);
            return;
        };
        self.line_index = line;

        match self.format {
            FormatArg::Cpy314Post => {
                if let Err(err) = self.process_v1_line(idx, line, raw_without_lf, terminated) {
                    self.first_err = Some(err);
                }
            }
            FormatArg::Cpy3ImportTime => {
                if let Err(err) = self.process_cpy3_line(line, raw_without_lf, terminated, false) {
                    self.first_err = Some(err);
                }
            }
            FormatArg::Auto => {
                if self.first_non_v1_err.is_none() {
                    if let Err(v1_err) = check_v1_line_bytes(
                        idx,
                        raw_without_lf,
                        terminated,
                        self.v1_max_nodes,
                        self.v1_max_line_bytes,
                        self.v1_max_depth,
                        self.v1_max_name_bytes,
                    ) {
                        self.first_non_v1_err = Some(v1_err);
                    }
                }
                if let Err(err) = self.process_cpy3_line(line, raw_without_lf, terminated, true) {
                    self.first_err = Some(err);
                }
            }
        }
    }

    fn process_v1_line(
        &mut self,
        index: usize,
        line: usize,
        raw_without_lf: &[u8],
        terminated: bool,
    ) -> Result<()> {
        if index > self.limits.max_nodes {
            return Err(Error::limit("E_ROWS", line));
        }
        if raw_without_lf.len() > self.limits.max_line_bytes {
            return Err(Error::limit("E_LINE", line));
        }
        if !terminated {
            return Err(Error::data("E_TRUNCATED", line));
        }
        if !raw_without_lf.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(Error::data("E_BYTE", line));
        }
        let text = std::str::from_utf8(raw_without_lf).map_err(|_| Error::INTERNAL)?;
        if (line == 1) != (text == HEADER) {
            return Err(Error::data("E_HEADER", line));
        }
        if line == 1 {
            self.header_seen = true;
            self.header_line = 1;
            return Ok(());
        }
        let parsed = parse_v1_row(
            text,
            line,
            self.limits.max_depth,
            self.limits.max_name_bytes,
        )?;
        let id = line.checked_sub(1).ok_or(Error::INTERNAL)?;
        let name_id = self.pool.intern(parsed.name)?;
        self.events.push(Event {
            id,
            line,
            parent: None,
            depth: parsed.depth,
            name_id,
            timing: parsed.timing,
        });
        Ok(())
    }

    fn process_cpy3_line(
        &mut self,
        line: usize,
        raw_without_lf: &[u8],
        terminated: bool,
        allow_cached: bool,
    ) -> Result<()> {
        let content = if terminated {
            raw_without_lf.strip_suffix(b"\r").unwrap_or(raw_without_lf)
        } else {
            raw_without_lf
        };
        if content.len() > self.limits.max_line_bytes {
            return Err(Error::limit("E_LINE", line));
        }
        if !terminated {
            return Err(Error::data("E_TRUNCATED", line));
        }
        match find_prefix(content) {
            Some(0) => {
                if !content.iter().all(|b| (0x20..=0x7e).contains(b)) {
                    return Err(Error::data("E_BYTE", line));
                }
                let text = std::str::from_utf8(content).map_err(|_| Error::INTERNAL)?;
                if text == HEADER {
                    if self.header_seen {
                        return Err(Error::data("E_HEADER", line));
                    }
                    self.header_seen = true;
                    self.header_line = line;
                } else {
                    if !self.header_seen {
                        return Err(Error::data("E_HEADER", line));
                    }
                    if self.events.len() == self.limits.max_nodes {
                        return Err(Error::limit("E_ROWS", line));
                    }
                    let parsed = parse_cpy3_row(text, line, allow_cached, self.limits)?;
                    if parsed.timing.is_none() {
                        self.saw_cached = true;
                    }
                    let id = next(self.events.len())?;
                    let name_id = self.pool.intern(parsed.name)?;
                    self.events.push(Event {
                        id,
                        line,
                        parent: None,
                        depth: parsed.depth,
                        name_id,
                        timing: parsed.timing,
                    });
                }
            }
            Some(_) => {
                if content.contains(&0) {
                    return Err(Error::data("E_BYTE", line));
                }
                return Err(Error::data("E_ROW", line));
            }
            None => {
                if content.contains(&0)
                    || content.contains(&b'\r')
                    || std::str::from_utf8(content).is_err()
                {
                    return Err(Error::data("E_BYTE", line));
                }
                self.noise_lines_skipped = next(self.noise_lines_skipped)?;
            }
        }
        Ok(())
    }

    fn finish(self, total_bytes: usize) -> Result<(Dialect, usize, Vec<String>, Vec<Event>)> {
        let v1_bytes_exceeded = self.format == FormatArg::Auto && total_bytes > self.v1_max_bytes;

        if let Some(err) = self.first_err {
            if self.format == FormatArg::Auto && self.saw_cached {
                if v1_bytes_exceeded {
                    return Err(Error::limit("E_BYTES", 0));
                }
                if let Some(v1_err) = self.first_non_v1_err {
                    return Err(v1_err);
                }
            }
            return Err(err);
        }

        if total_bytes == 0 || !self.header_seen {
            return Err(Error::data("E_HEADER", 1));
        }
        if self.events.is_empty() {
            return Err(Error::data("E_EMPTY", next(self.header_line)?));
        }

        match self.format {
            FormatArg::Cpy314Post => Ok((Dialect::Cpy314Post, 0, self.pool.names, self.events)),
            FormatArg::Cpy3ImportTime => Ok((
                Dialect::Cpy3ImportTime,
                self.noise_lines_skipped,
                self.pool.names,
                self.events,
            )),
            FormatArg::Auto => {
                if self.saw_cached {
                    if v1_bytes_exceeded {
                        return Err(Error::limit("E_BYTES", 0));
                    }
                    if let Some(v1_err) = self.first_non_v1_err {
                        return Err(v1_err);
                    }
                    Ok((Dialect::Cpy314Post, 0, self.pool.names, self.events))
                } else {
                    Ok((
                        Dialect::Cpy3ImportTime,
                        self.noise_lines_skipped,
                        self.pool.names,
                        self.events,
                    ))
                }
            }
        }
    }
}

fn link(events: &mut [Event]) -> Result<Vec<usize>> {
    // The chain holds positions of still-open completions, one per depth.
    // Truncating also prevents stale parents from crossing root boundaries.
    let mut chain: Vec<usize> = Vec::with_capacity(64);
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

/// Streaming bounded parser enforcing byte limits before lexical/structural errors,
/// O(max_line_bytes) per-line buffering, and O(1)-memory draining once an error occurs.
pub fn parse_reader<R: BufRead>(mut reader: R, format: FormatArg, limits: Limits) -> Result<Trace> {
    let limits = limits.validate_for_format(format)?;
    let mut lexer = StreamLexer::new(format, limits);

    // Heap-allocated 8 KiB chunk buffer keeps stack frame usage tiny (safe on 256 KiB stacks).
    let mut chunk = vec![0u8; 8192];
    let line_buf_cap = limits.max_line_bytes.saturating_add(2);
    let mut line_buf: Vec<u8> = Vec::new();
    let mut total_bytes: usize = 0;

    loop {
        let remaining = limits
            .max_bytes
            .saturating_add(1)
            .saturating_sub(total_bytes);
        if remaining == 0 {
            return Err(Error::limit("E_BYTES", 0));
        }
        let to_read = remaining.min(chunk.len());
        let n = match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::global(5, "E_READ")),
        };

        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > limits.max_bytes {
            return Err(Error::limit("E_BYTES", 0));
        }
        if format == FormatArg::Auto && lexer.saw_cached && total_bytes > lexer.v1_max_bytes {
            return Err(Error::limit("E_BYTES", 0));
        }

        if lexer.first_err.is_some() {
            // Drain into the fixed 8 KiB scratch buffer with zero further allocations.
            continue;
        }

        let mut slice = &chunk[..n];
        while !slice.is_empty() && lexer.first_err.is_none() {
            if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                let seg = &slice[..nl_pos];
                if line_buf.is_empty() {
                    if seg.len() > line_buf_cap {
                        lexer.record_line_overflow();
                    } else {
                        lexer.process_line(seg, true);
                    }
                } else {
                    let allowed = line_buf_cap.saturating_sub(line_buf.len());
                    if seg.len() > allowed {
                        lexer.record_line_overflow();
                        line_buf.clear();
                    } else {
                        line_buf.extend_from_slice(seg);
                        lexer.process_line(&line_buf, true);
                        line_buf.clear();
                    }
                }
                slice = &slice[nl_pos + 1..];
            } else {
                let allowed = line_buf_cap.saturating_sub(line_buf.len());
                if slice.len() > allowed {
                    lexer.record_line_overflow();
                    line_buf.clear();
                    break;
                }
                line_buf.extend_from_slice(slice);
                break;
            }
        }
    }

    if lexer.first_err.is_none() && !line_buf.is_empty() {
        lexer.process_line(&line_buf, false);
        line_buf.clear();
    }

    let (dialect, noise_lines_skipped, pool, mut events) = lexer.finish(total_bytes)?;
    let preorder = link(&mut events)?;

    let mut totals = Counts::default();
    let mut groups = BTreeMap::<u32, Counts>::new();
    let mut gap_rows = 0;
    let mut root_sum_us = None;
    for event in &events {
        totals.observe(event.timing)?;
        groups
            .entry(event.name_id)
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
    let mut names: Vec<(u32, Counts)> = groups.into_iter().collect();
    names.sort_unstable_by(|(a_id, x), (b_id, y)| {
        let a_name = pool.get(*a_id as usize).map_or("", String::as_str);
        let b_name = pool.get(*b_id as usize).map_or("", String::as_str);
        y.self_sum_us.cmp(&x.self_sum_us).then(a_name.cmp(b_name))
    });

    Ok(Trace {
        dialect,
        noise_lines_skipped,
        pool,
        events,
        preorder,
        names,
        totals,
        root_sum_us,
        gap_rows,
    })
}

pub fn parse_slice(input: &[u8], format: FormatArg, limits: Limits) -> Result<Trace> {
    parse_reader(input, format, limits)
}

pub fn parse(input: &[u8]) -> Result<Trace> {
    parse_slice(input, FormatArg::Cpy314Post, Limits::v1())
}
