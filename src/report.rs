use crate::trace::{Event, Trace};
use crate::{Error, Result};
use std::fmt::{self, Write};

const OUTPUT_LIMIT: usize = 2_097_152;

#[derive(Default)]
struct Buffer(String);

impl Write for Buffer {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self
            .0
            .len()
            .checked_add(s.len())
            .is_none_or(|n| n > OUTPUT_LIMIT)
        {
            return Err(fmt::Error);
        }
        self.0.push_str(s);
        Ok(())
    }
}

impl From<fmt::Error> for Error {
    fn from(_: fmt::Error) -> Self {
        Error::limit("E_OUTPUT", 0)
    }
}

fn number(value: Option<impl ToString>, absent: &str) -> String {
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
    writeln!(out, "py-import-xray/1 cpy314-post/1 us")?;
    writeln!(
        out,
        "process_us=unknown coverage=unknown critical_path=unknown"
    )?;
    writeln!(
        out,
        "timed={} cached={} self_sum_us={} root_inclusive_sum_us={} gap_rows={}",
        totals.timed,
        totals.cached,
        number(totals.self_sum_us, "-"),
        number(trace.root_sum_us, "-"),
        trace.gap_rows
    )?;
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

// Only validated identifiers vary inside JSON strings. The grammar excludes
// quotes, backslashes and control bytes; the field order is part of v1.
fn json(out: &mut Buffer, trace: &Trace<'_>) -> Result<()> {
    let totals = &trace.totals;
    out.write_str(r#"{"schema":"py-import-xray/1","dialect":"cpy314-post/1","process_us":null,"coverage":"unknown","critical_path":null,"#)?;
    write!(
        out,
        r#""timed":{},"cached":{},"self_sum_us":{},"root_inclusive_sum_us":{},"gap_rows":{},"events":["#,
        totals.timed,
        totals.cached,
        number(totals.self_sum_us, "null"),
        number(trace.root_sum_us, "null"),
        trace.gap_rows
    )?;
    for (i, e) in trace.events.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        write!(
            out,
            r#"{{"id":{},"parent":{},"depth":{},"name":"{}","kind":"{}","#,
            e.id,
            number(e.parent, "null"),
            e.depth,
            e.name,
            kind(e)
        )?;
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
        write!(
            out,
            r#"{{"name":"{name}","timed":{},"cached":{},"self_sum_us":{}}}"#,
            group.timed,
            group.cached,
            number(group.self_sum_us, "null")
        )?;
    }
    out.write_str("]}\n")?;
    Ok(())
}

pub fn render(trace: &Trace<'_>, as_json: bool) -> Result<String> {
    let mut out = Buffer::default();
    if as_json {
        json(&mut out, trace)?;
    } else {
        text(&mut out, trace)?;
    }
    Ok(out.0)
}
