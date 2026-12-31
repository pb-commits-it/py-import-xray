use crate::report::{json_escape, number, output_limit_for_dialect, Buffer};
use crate::trace::{Dialect, Trace};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Debug, Clone)]
struct ModuleStats<'a> {
    timed_count: usize,
    cached_count: usize,
    self_sum_us: Option<i64>,
    max_inclusive_us: Option<i64>,
    min_depth: Option<usize>,
    max_depth: Option<usize>,
    min_depth_parent: Option<&'a str>,
    first_event_index: usize,
}

#[derive(Debug, Clone)]
pub struct ModuleDiff<'a> {
    pub name: &'a str,
    pub status: &'static str,
    pub base_timed: usize,
    pub cand_timed: usize,
    pub base_cached: usize,
    pub cand_cached: usize,
    pub base_self_us: Option<i64>,
    pub cand_self_us: Option<i64>,
    pub delta_self_us: i64,
    pub base_max_inclusive_us: Option<i64>,
    pub cand_max_inclusive_us: Option<i64>,
    pub delta_max_inclusive_us: i64,
    pub base_min_depth: Option<usize>,
    pub cand_min_depth: Option<usize>,
    pub base_max_depth: Option<usize>,
    pub cand_max_depth: Option<usize>,
    pub depth_shift: Option<isize>,
}

#[derive(Debug, Clone)]
pub struct NewTransitiveImport<'a> {
    pub name: &'a str,
    pub first_event_index: usize,
    pub cand_self_us: Option<i64>,
    pub cand_max_inclusive_us: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct NewRootImport<'a> {
    pub name: &'a str,
    pub cand_self_us: Option<i64>,
    pub cand_max_inclusive_us: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct RemovedImport<'a> {
    pub name: &'a str,
    pub base_self_us: Option<i64>,
    pub base_max_inclusive_us: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct DepthShift<'a> {
    pub name: &'a str,
    pub base_min_depth: usize,
    pub cand_min_depth: usize,
    pub depth_shift: isize,
    pub base_parent: Option<&'a str>,
    pub cand_parent: Option<&'a str>,
}

#[derive(Debug)]
pub struct DiffReport<'a> {
    pub base_dialect: Dialect,
    pub cand_dialect: Dialect,
    pub base_noise_lines_skipped: usize,
    pub cand_noise_lines_skipped: usize,
    pub base_self_sum_us: Option<i64>,
    pub cand_self_sum_us: Option<i64>,
    pub delta_self_sum_us: i64,
    pub base_root_inclusive_sum_us: Option<i64>,
    pub cand_root_inclusive_sum_us: Option<i64>,
    pub delta_root_inclusive_sum_us: i64,
    pub modules: Vec<ModuleDiff<'a>>,
    pub new_transitive_imports: Vec<NewTransitiveImport<'a>>,
    pub new_root_imports: Vec<NewRootImport<'a>>,
    pub removed_imports: Vec<RemovedImport<'a>>,
    pub depth_shifts: Vec<DepthShift<'a>>,
}

fn aggregate<'a>(trace: &'a Trace<'a>) -> Result<BTreeMap<&'a str, ModuleStats<'a>>> {
    let mut map: BTreeMap<&'a str, ModuleStats<'a>> = BTreeMap::new();
    for (idx, event) in trace.events.iter().enumerate() {
        let parent_name = match event.parent {
            Some(pid) => {
                let p_idx = pid.checked_sub(1).ok_or(Error::INTERNAL)?;
                Some(trace.events.get(p_idx).ok_or(Error::INTERNAL)?.name)
            }
            None => None,
        };
        let entry = map.entry(event.name).or_insert_with(|| ModuleStats {
            timed_count: 0,
            cached_count: 0,
            self_sum_us: None,
            max_inclusive_us: None,
            min_depth: None,
            max_depth: None,
            min_depth_parent: None,
            first_event_index: idx,
        });
        if let Some(t) = event.timing {
            entry.timed_count = entry.timed_count.checked_add(1).ok_or(Error::INTERNAL)?;
            let next_self = entry
                .self_sum_us
                .unwrap_or(0)
                .checked_add(t.self_us)
                .ok_or(Error::INTERNAL)?;
            entry.self_sum_us = Some(next_self);
            entry.max_inclusive_us = Some(match entry.max_inclusive_us {
                Some(prev) => prev.max(t.inclusive_us),
                None => t.inclusive_us,
            });
        } else {
            entry.cached_count = entry.cached_count.checked_add(1).ok_or(Error::INTERNAL)?;
        }
        if entry.min_depth.is_none_or(|d| event.depth < d) {
            entry.min_depth = Some(event.depth);
            entry.min_depth_parent = parent_name;
        }
        entry.max_depth = Some(match entry.max_depth {
            Some(prev) => prev.max(event.depth),
            None => event.depth,
        });
    }
    Ok(map)
}

pub fn compute<'a>(
    base: &'a Trace<'a>,
    cand: &'a Trace<'a>,
    min_delta_us: i64,
) -> Result<DiffReport<'a>> {
    let base_map = aggregate(base)?;
    let cand_map = aggregate(cand)?;

    let mut all_names: BTreeSet<&'a str> = BTreeSet::new();
    for &name in base_map.keys() {
        all_names.insert(name);
    }
    for &name in cand_map.keys() {
        all_names.insert(name);
    }

    let min_abs = min_delta_us.unsigned_abs();
    let mut modules = Vec::new();
    let mut new_transitive_imports = Vec::new();
    let mut new_root_imports = Vec::new();
    let mut removed_imports = Vec::new();
    let mut depth_shifts = Vec::new();

    for name in all_names {
        let b = base_map.get(name);
        let c = cand_map.get(name);

        let base_self_us = b.and_then(|s| s.self_sum_us);
        let cand_self_us = c.and_then(|s| s.self_sum_us);
        let delta_self_us = cand_self_us
            .unwrap_or(0)
            .checked_sub(base_self_us.unwrap_or(0))
            .ok_or(Error::INTERNAL)?;

        let base_max_inc = b.and_then(|s| s.max_inclusive_us);
        let cand_max_inc = c.and_then(|s| s.max_inclusive_us);
        let delta_max_inc = cand_max_inc
            .unwrap_or(0)
            .checked_sub(base_max_inc.unwrap_or(0))
            .ok_or(Error::INTERNAL)?;

        let (status, depth_shift) = match (b, c) {
            (None, Some(cs)) => {
                if cs.min_depth.unwrap_or(0) == 0 {
                    new_root_imports.push(NewRootImport {
                        name,
                        cand_self_us: cs.self_sum_us,
                        cand_max_inclusive_us: cs.max_inclusive_us,
                    });
                } else {
                    new_transitive_imports.push(NewTransitiveImport {
                        name,
                        first_event_index: cs.first_event_index,
                        cand_self_us: cs.self_sum_us,
                        cand_max_inclusive_us: cs.max_inclusive_us,
                    });
                }
                ("added", None)
            }
            (Some(bs), None) => {
                removed_imports.push(RemovedImport {
                    name,
                    base_self_us: bs.self_sum_us,
                    base_max_inclusive_us: bs.max_inclusive_us,
                });
                ("removed", None)
            }
            (Some(bs), Some(cs)) => {
                let b_min = bs.min_depth.ok_or(Error::INTERNAL)?;
                let c_min = cs.min_depth.ok_or(Error::INTERNAL)?;
                let shift = isize::try_from(c_min)
                    .map_err(|_| Error::INTERNAL)?
                    .checked_sub(isize::try_from(b_min).map_err(|_| Error::INTERNAL)?)
                    .ok_or(Error::INTERNAL)?;
                if shift != 0 {
                    depth_shifts.push(DepthShift {
                        name,
                        base_min_depth: b_min,
                        cand_min_depth: c_min,
                        depth_shift: shift,
                        base_parent: bs.min_depth_parent,
                        cand_parent: cs.min_depth_parent,
                    });
                }
                let changed = delta_self_us != 0
                    || delta_max_inc != 0
                    || bs.timed_count != cs.timed_count
                    || bs.cached_count != cs.cached_count
                    || bs.min_depth != cs.min_depth
                    || bs.max_depth != cs.max_depth;
                (if changed { "changed" } else { "unchanged" }, Some(shift))
            }
            (None, None) => return Err(Error::INTERNAL),
        };

        if delta_self_us.unsigned_abs() >= min_abs || delta_max_inc.unsigned_abs() >= min_abs {
            modules.push(ModuleDiff {
                name,
                status,
                base_timed: b.map_or(0, |s| s.timed_count),
                cand_timed: c.map_or(0, |s| s.timed_count),
                base_cached: b.map_or(0, |s| s.cached_count),
                cand_cached: c.map_or(0, |s| s.cached_count),
                base_self_us,
                cand_self_us,
                delta_self_us,
                base_max_inclusive_us: base_max_inc,
                cand_max_inclusive_us: cand_max_inc,
                delta_max_inclusive_us: delta_max_inc,
                base_min_depth: b.and_then(|s| s.min_depth),
                cand_min_depth: c.and_then(|s| s.min_depth),
                base_max_depth: b.and_then(|s| s.max_depth),
                cand_max_depth: c.and_then(|s| s.max_depth),
                depth_shift,
            });
        }
    }

    modules.sort_unstable_by(|a, b| {
        b.delta_self_us
            .cmp(&a.delta_self_us)
            .then(b.delta_max_inclusive_us.cmp(&a.delta_max_inclusive_us))
            .then(a.name.cmp(b.name))
    });
    new_transitive_imports.sort_unstable_by(|a, b| {
        b.cand_self_us
            .unwrap_or(0)
            .cmp(&a.cand_self_us.unwrap_or(0))
            .then(
                b.cand_max_inclusive_us
                    .unwrap_or(0)
                    .cmp(&a.cand_max_inclusive_us.unwrap_or(0)),
            )
            .then(a.name.cmp(b.name))
    });
    new_root_imports.sort_unstable_by(|a, b| {
        b.cand_self_us
            .unwrap_or(0)
            .cmp(&a.cand_self_us.unwrap_or(0))
            .then(
                b.cand_max_inclusive_us
                    .unwrap_or(0)
                    .cmp(&a.cand_max_inclusive_us.unwrap_or(0)),
            )
            .then(a.name.cmp(b.name))
    });
    removed_imports.sort_unstable_by(|a, b| {
        b.base_self_us
            .unwrap_or(0)
            .cmp(&a.base_self_us.unwrap_or(0))
            .then(
                b.base_max_inclusive_us
                    .unwrap_or(0)
                    .cmp(&a.base_max_inclusive_us.unwrap_or(0)),
            )
            .then(a.name.cmp(b.name))
    });
    depth_shifts.sort_unstable_by(|a, b| {
        b.depth_shift
            .unsigned_abs()
            .cmp(&a.depth_shift.unsigned_abs())
            .then(a.name.cmp(b.name))
    });

    let delta_self_sum_us = cand
        .totals
        .self_sum_us
        .unwrap_or(0)
        .checked_sub(base.totals.self_sum_us.unwrap_or(0))
        .ok_or(Error::INTERNAL)?;
    let delta_root_inclusive_sum_us = cand
        .root_sum_us
        .unwrap_or(0)
        .checked_sub(base.root_sum_us.unwrap_or(0))
        .ok_or(Error::INTERNAL)?;

    Ok(DiffReport {
        base_dialect: base.dialect,
        cand_dialect: cand.dialect,
        base_noise_lines_skipped: base.noise_lines_skipped,
        cand_noise_lines_skipped: cand.noise_lines_skipped,
        base_self_sum_us: base.totals.self_sum_us,
        cand_self_sum_us: cand.totals.self_sum_us,
        delta_self_sum_us,
        base_root_inclusive_sum_us: base.root_sum_us,
        cand_root_inclusive_sum_us: cand.root_sum_us,
        delta_root_inclusive_sum_us,
        modules,
        new_transitive_imports,
        new_root_imports,
        removed_imports,
        depth_shifts,
    })
}

fn collect_parent_chain_indices(
    cand: &Trace<'_>,
    start_idx: usize,
    scratch: &mut Vec<usize>,
) -> Result<()> {
    scratch.clear();
    let mut current = Some(start_idx);
    let max_hops = cand.events.len();
    while let Some(idx) = current {
        if scratch.len() > max_hops {
            return Err(Error::INTERNAL);
        }
        scratch.push(idx);
        let event = cand.events.get(idx).ok_or(Error::INTERNAL)?;
        current = match event.parent {
            Some(pid) => Some(pid.checked_sub(1).ok_or(Error::INTERNAL)?),
            None => None,
        };
    }
    scratch.reverse();
    Ok(())
}

fn render_text(out: &mut Buffer, report: &DiffReport<'_>, cand: &Trace<'_>) -> Result<()> {
    writeln!(out, "py-import-xray-diff/1 us")?;
    writeln!(
        out,
        "base_dialect={} cand_dialect={} base_noise_lines_skipped={} cand_noise_lines_skipped={}",
        report.base_dialect.as_str(),
        report.cand_dialect.as_str(),
        report.base_noise_lines_skipped,
        report.cand_noise_lines_skipped
    )?;
    writeln!(
        out,
        "base_self_sum_us={} cand_self_sum_us={} delta_self_sum_us={} base_root_inclusive_sum_us={} cand_root_inclusive_sum_us={} delta_root_inclusive_sum_us={}",
        number(report.base_self_sum_us, "-"),
        number(report.cand_self_sum_us, "-"),
        report.delta_self_sum_us,
        number(report.base_root_inclusive_sum_us, "-"),
        number(report.cand_root_inclusive_sum_us, "-"),
        report.delta_root_inclusive_sum_us
    )?;
    writeln!(
        out,
        "new_transitive_count={} new_root_count={} removed_count={} depth_shift_count={}",
        report.new_transitive_imports.len(),
        report.new_root_imports.len(),
        report.removed_imports.len(),
        report.depth_shifts.len()
    )?;
    writeln!(
        out,
        "status delta_self delta_max_inclusive base_self cand_self depth_shift name"
    )?;
    for m in &report.modules {
        writeln!(
            out,
            "{} {} {} {} {} {} {}",
            m.status,
            m.delta_self_us,
            m.delta_max_inclusive_us,
            number(m.base_self_us, "-"),
            number(m.cand_self_us, "-"),
            number(m.depth_shift, "-"),
            m.name
        )?;
    }
    writeln!(out, "new_transitive self max_inclusive chain")?;
    let mut chain_scratch = Vec::new();
    for item in &report.new_transitive_imports {
        write!(
            out,
            "{} {} ",
            number(item.cand_self_us, "-"),
            number(item.cand_max_inclusive_us, "-")
        )?;
        collect_parent_chain_indices(cand, item.first_event_index, &mut chain_scratch)?;
        for (i, &ev_idx) in chain_scratch.iter().enumerate() {
            if i != 0 {
                out.write_str(" -> ")?;
            }
            let ev = cand.events.get(ev_idx).ok_or(Error::INTERNAL)?;
            out.write_str(ev.name)?;
        }
        out.write_char('\n')?;
    }
    writeln!(out, "new_roots self max_inclusive name")?;
    for item in &report.new_root_imports {
        writeln!(
            out,
            "{} {} {}",
            number(item.cand_self_us, "-"),
            number(item.cand_max_inclusive_us, "-"),
            item.name
        )?;
    }
    writeln!(out, "removed base_self base_max_inclusive name")?;
    for item in &report.removed_imports {
        writeln!(
            out,
            "{} {} {}",
            number(item.base_self_us, "-"),
            number(item.base_max_inclusive_us, "-"),
            item.name
        )?;
    }
    writeln!(
        out,
        "depth_shifts base_depth cand_depth shift base_parent cand_parent name"
    )?;
    for item in &report.depth_shifts {
        writeln!(
            out,
            "{} {} {} {} {} {}",
            item.base_min_depth,
            item.cand_min_depth,
            item.depth_shift,
            item.base_parent.unwrap_or("-"),
            item.cand_parent.unwrap_or("-"),
            item.name
        )?;
    }
    Ok(())
}

fn render_json(out: &mut Buffer, report: &DiffReport<'_>, cand: &Trace<'_>) -> Result<()> {
    write!(
        out,
        r#"{{"schema":"py-import-xray-diff/1","base_dialect":"{}","cand_dialect":"{}","base_noise_lines_skipped":{},"cand_noise_lines_skipped":{},"base_self_sum_us":{},"cand_self_sum_us":{},"delta_self_sum_us":{},"base_root_inclusive_sum_us":{},"cand_root_inclusive_sum_us":{},"delta_root_inclusive_sum_us":{},"new_transitive_count":{},"new_root_count":{},"removed_count":{},"depth_shift_count":{},"modules":["#,
        report.base_dialect.as_str(),
        report.cand_dialect.as_str(),
        report.base_noise_lines_skipped,
        report.cand_noise_lines_skipped,
        number(report.base_self_sum_us, "null"),
        number(report.cand_self_sum_us, "null"),
        report.delta_self_sum_us,
        number(report.base_root_inclusive_sum_us, "null"),
        number(report.cand_root_inclusive_sum_us, "null"),
        report.delta_root_inclusive_sum_us,
        report.new_transitive_imports.len(),
        report.new_root_imports.len(),
        report.removed_imports.len(),
        report.depth_shifts.len()
    )?;
    for (i, m) in report.modules.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"name":""#)?;
        json_escape(out, m.name)?;
        write!(
            out,
            r#"","status":"{}","base_timed":{},"cand_timed":{},"base_cached":{},"cand_cached":{},"base_self_us":{},"cand_self_us":{},"delta_self_us":{},"base_max_inclusive_us":{},"cand_max_inclusive_us":{},"delta_max_inclusive_us":{},"base_min_depth":{},"cand_min_depth":{},"base_max_depth":{},"cand_max_depth":{},"depth_shift":{}}}"#,
            m.status,
            m.base_timed,
            m.cand_timed,
            m.base_cached,
            m.cand_cached,
            number(m.base_self_us, "null"),
            number(m.cand_self_us, "null"),
            m.delta_self_us,
            number(m.base_max_inclusive_us, "null"),
            number(m.cand_max_inclusive_us, "null"),
            m.delta_max_inclusive_us,
            number(m.base_min_depth, "null"),
            number(m.cand_min_depth, "null"),
            number(m.base_max_depth, "null"),
            number(m.cand_max_depth, "null"),
            number(m.depth_shift, "null")
        )?;
    }
    out.write_str(r#"],"new_transitive_imports":["#)?;
    let mut chain_scratch = Vec::new();
    for (i, item) in report.new_transitive_imports.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"name":""#)?;
        json_escape(out, item.name)?;
        write!(
            out,
            r#"","self_us":{},"max_inclusive_us":{},"parent_chain":["#,
            number(item.cand_self_us, "null"),
            number(item.cand_max_inclusive_us, "null")
        )?;
        collect_parent_chain_indices(cand, item.first_event_index, &mut chain_scratch)?;
        for (j, &ev_idx) in chain_scratch.iter().enumerate() {
            if j != 0 {
                out.write_char(',')?;
            }
            out.write_char('"')?;
            let ev = cand.events.get(ev_idx).ok_or(Error::INTERNAL)?;
            json_escape(out, ev.name)?;
            out.write_char('"')?;
        }
        out.write_str("]}")?;
    }
    out.write_str(r#"],"new_root_imports":["#)?;
    for (i, item) in report.new_root_imports.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"name":""#)?;
        json_escape(out, item.name)?;
        write!(
            out,
            r#"","self_us":{},"max_inclusive_us":{}}}"#,
            number(item.cand_self_us, "null"),
            number(item.cand_max_inclusive_us, "null")
        )?;
    }
    out.write_str(r#"],"removed_imports":["#)?;
    for (i, item) in report.removed_imports.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"name":""#)?;
        json_escape(out, item.name)?;
        write!(
            out,
            r#"","base_self_us":{},"base_max_inclusive_us":{}}}"#,
            number(item.base_self_us, "null"),
            number(item.base_max_inclusive_us, "null")
        )?;
    }
    out.write_str(r#"],"depth_shifts":["#)?;
    for (i, item) in report.depth_shifts.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"name":""#)?;
        json_escape(out, item.name)?;
        write!(
            out,
            r#"","base_min_depth":{},"cand_min_depth":{},"depth_shift":{},"base_parent":"#,
            item.base_min_depth, item.cand_min_depth, item.depth_shift
        )?;
        match item.base_parent {
            Some(p) => {
                out.write_char('"')?;
                json_escape(out, p)?;
                out.write_char('"')?;
            }
            None => out.write_str("null")?,
        }
        out.write_str(r#","cand_parent":"#)?;
        match item.cand_parent {
            Some(p) => {
                out.write_char('"')?;
                json_escape(out, p)?;
                out.write_char('"')?;
            }
            None => out.write_str("null")?,
        }
        out.write_char('}')?;
    }
    out.write_str("]}\n")?;
    Ok(())
}

pub fn render(report: &DiffReport<'_>, cand: &Trace<'_>, as_json: bool) -> Result<String> {
    let limit = output_limit_for_dialect(report.base_dialect)
        .max(output_limit_for_dialect(report.cand_dialect));
    let mut out = Buffer::new(limit);
    if as_json {
        render_json(&mut out, report, cand)?;
    } else {
        render_text(&mut out, report, cand)?;
    }
    Ok(out.into_inner())
}
