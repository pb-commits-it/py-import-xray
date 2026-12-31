use crate::trace::{Dialect, Event, Trace};
use crate::{Error, Result};
use std::fmt::{self, Write};

pub(crate) const V1_OUTPUT_LIMIT: usize = 2_097_152;
pub(crate) const V2_OUTPUT_LIMIT: usize = 33_554_432;

pub(crate) const fn output_limit_for_dialect(dialect: Dialect) -> usize {
    match dialect {
        Dialect::Cpy314Post => V1_OUTPUT_LIMIT,
        Dialect::Cpy3ImportTime => V2_OUTPUT_LIMIT,
    }
}

pub(crate) struct Buffer {
    inner: String,
    limit: usize,
}

impl Buffer {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            inner: String::new(),
            limit,
        }
    }

    pub(crate) fn into_inner(self) -> String {
        self.inner
    }

    #[allow(dead_code)]
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }
}

impl Write for Buffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self
            .inner
            .len()
            .checked_add(s.len())
            .is_none_or(|n| n > self.limit)
        {
            return Err(fmt::Error);
        }
        self.inner.push_str(s);
        Ok(())
    }
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Error::limit("E_OUTPUT", 0)
    }
}

pub(crate) fn json_escape(out: &mut Buffer, s: &str) -> fmt::Result {
    for ch in s.chars() {
        match ch {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            '\x08' => out.write_str("\\b")?,
            '\x0c' => out.write_str("\\f")?,
            '\n' => out.write_str("\\n")?,
            '\r' => out.write_str("\\r")?,
            '\t' => out.write_str("\\t")?,
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => out.write_char(c)?,
        }
    }
    Ok(())
}

pub(crate) fn number(value: Option<impl ToString>, absent: &str) -> String {
    value.map_or_else(|| absent.to_owned(), |n| n.to_string())
}

fn kind(e: &Event<'_>) -> &'static str {
    if e.timing.is_some() {
        "timed"
    } else {
        "cached"
    }
}

fn text(out: &mut Buffer, trace: &Trace<'_>) -> Result<()> {
    let totals = &trace.totals;
    writeln!(out, "py-import-xray/1 {} us", trace.dialect.as_str())?;
    writeln!(
        out,
        "process_us=unknown coverage=unknown critical_path=unknown"
    )?;
    if trace.dialect == Dialect::Cpy314Post {
        writeln!(
            out,
            "timed={} cached={} self_sum_us={} root_inclusive_sum_us={} gap_rows={}",
            totals.timed,
            totals.cached,
            number(totals.self_sum_us, "-"),
            number(trace.root_sum_us, "-"),
            trace.gap_rows
        )?;
    } else {
        writeln!(
            out,
            "timed={} cached={} self_sum_us={} root_inclusive_sum_us={} gap_rows={} noise_lines_skipped={}",
            totals.timed,
            totals.cached,
            number(totals.self_sum_us, "-"),
            number(trace.root_sum_us, "-"),
            trace.gap_rows,
            trace.noise_lines_skipped
        )?;
    }
    writeln!(out, "id kind self inclusive gap tree")?;
    for &index in &trace.preorder {
        let e = trace.events.get(index).ok_or(Error::INTERNAL)?;
        write!(out, "{} {} ", e.id, kind(e))?;
        if let Some(t) = e.timing {
            write!(out, "{} {} {} ", t.self_us, t.inclusive_us, t.gap_us)?;
        } else {
            out.write_str("- - - ")?;
        }
        for _ in 0..e.depth {
            out.write_str("  ")?;
        }
        writeln!(out, "{}", e.name)?;
    }
    writeln!(out, "self_sum timed cached name")?;
    for (name, group) in &trace.names {
        writeln!(
            out,
            "{} {} {} {name}",
            number(group.self_sum_us, "-"),
            group.timed,
            group.cached
        )?;
    }
    Ok(())
}

fn json(out: &mut Buffer, trace: &Trace<'_>) -> Result<()> {
    let totals = &trace.totals;
    write!(
        out,
        r#"{{"schema":"py-import-xray/1","dialect":"{}","process_us":null,"coverage":"unknown","critical_path":null,"#,
        trace.dialect.as_str()
    )?;
    write!(
        out,
        r#""timed":{},"cached":{},"self_sum_us":{},"root_inclusive_sum_us":{},"gap_rows":{}"#,
        totals.timed,
        totals.cached,
        number(totals.self_sum_us, "null"),
        number(trace.root_sum_us, "null"),
        trace.gap_rows
    )?;
    if trace.dialect == Dialect::Cpy3ImportTime {
        write!(
            out,
            r#","noise_lines_skipped":{}"#,
            trace.noise_lines_skipped
        )?;
    }
    out.write_str(r#","events":["#)?;
    for (i, e) in trace.events.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        write!(
            out,
            r#"{{"id":{},"parent":{},"depth":{},"name":""#,
            e.id,
            number(e.parent, "null"),
            e.depth
        )?;
        json_escape(out, e.name)?;
        write!(out, r#"","kind":"{}","#, kind(e))?;
        if let Some(t) = e.timing {
            write!(
                out,
                r#""self_us":{},"inclusive_us":{},"gap_us":{}}}"#,
                t.self_us, t.inclusive_us, t.gap_us
            )?;
        } else {
            out.write_str(r#""self_us":null,"inclusive_us":null,"gap_us":null}"#)?;
        }
    }
    out.write_str(r#"],"names":["#)?;
    for (i, (name, group)) in trace.names.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"name":""#)?;
        json_escape(out, name)?;
        write!(
            out,
            r#"","timed":{},"cached":{},"self_sum_us":{}}}"#,
            group.timed,
            group.cached,
            number(group.self_sum_us, "null")
        )?;
    }
    out.write_str("]}\n")?;
    Ok(())
}

pub fn render(trace: &Trace<'_>, as_json: bool) -> Result<String> {
    let mut out = Buffer::new(output_limit_for_dialect(trace.dialect));
    if as_json {
        json(&mut out, trace)?;
    } else {
        text(&mut out, trace)?;
    }
    Ok(out.into_inner())
}
