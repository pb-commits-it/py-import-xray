use crate::{Error, Result};
use std::collections::BTreeMap;

const HEADER: &str = "import time: self [us] | cumulative | imported package";
const MAX_ROWS: usize = 2048;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Copy)]
pub struct Timing {
    pub self_us: i64,
    pub inclusive_us: i64,
    pub gap_us: i64,
}

pub struct Event<'a> {
    pub id: usize,
    pub parent: Option<usize>,
    pub depth: usize,
    pub name: &'a str,
    pub timing: Option<Timing>,
}

#[derive(Default)]
pub struct Counts {
    pub timed: usize,
    pub cached: usize,
    pub self_sum_us: Option<i64>,
}

pub struct Trace<'a> {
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

fn timing(first: &str, second: &str, line: usize) -> Result<Option<Timing>> {
    if first == "cached" && second == "cached" {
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

fn identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b == b'_' || b.is_ascii_alphabetic())
        && bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

fn row(text: &str, line: usize) -> Result<Event<'_>> {
    let malformed = || Error::data("E_ROW", line);
    let fields = text.strip_prefix("import time: ").ok_or_else(malformed)?;
    let (first, rest) = fields.split_once(" | ").ok_or_else(malformed)?;
    let (second, label) = rest.split_once(" | ").ok_or_else(malformed)?;
    if label.contains('|') {
        return Err(malformed());
    }
    let timing = timing(
        first.trim_start_matches(' '),
        second.trim_start_matches(' '),
        line,
    )?;
    let name = label.trim_start_matches(' ');
    let spaces = label.len().checked_sub(name.len()).ok_or(Error::INTERNAL)?;
    if spaces % 2 != 0 {
        return Err(Error::data("E_INDENT", line));
    }
    let depth = spaces / 2;
    if depth > MAX_DEPTH {
        return Err(Error::limit("E_DEPTH", line));
    }
    if name.len() > 128 {
        return Err(Error::limit("E_NAME_SIZE", line));
    }
    if !name.split('.').all(identifier) {
        return Err(Error::data("E_NAME", line));
    }
    Ok(Event {
        id: line.checked_sub(1).ok_or(Error::INTERNAL)?,
        parent: None,
        depth,
        name,
        timing,
    })
}

fn lex(input: &[u8]) -> Result<Vec<Event<'_>>> {
    if input.is_empty() {
        return Err(Error::data("E_HEADER", 1));
    }
    let mut events = Vec::new();
    for (index, raw) in input.split_inclusive(|&b| b == b'\n').enumerate() {
        let line = next(index)?;
        if index > MAX_ROWS {
            return Err(Error::limit("E_ROWS", line));
        }
        let terminated = raw.strip_suffix(b"\n");
        if terminated.unwrap_or(raw).len() > 512 {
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
            events.push(row(text, line)?);
        }
    }
    if events.is_empty() {
        return Err(Error::data("E_EMPTY", 2));
    }
    Ok(events)
}

fn next(n: usize) -> Result<usize> {
    n.checked_add(1).ok_or(Error::INTERNAL)
}

fn link(events: &mut [Event<'_>]) -> Result<Vec<usize>> {
    // The chain holds positions of still-open completions, one per depth.
    // Truncating also prevents stale parents from crossing root boundaries.
    let mut chain: Vec<usize> = Vec::with_capacity(MAX_DEPTH + 1);
    for index in (0..events.len()).rev() {
        let child = events.get(index).ok_or(Error::INTERNAL)?;
        let line = next(child.id)?;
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
    let mut events = lex(input)?;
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
        events,
        preorder,
        names,
        totals,
        root_sum_us,
        gap_rows,
    })
}
