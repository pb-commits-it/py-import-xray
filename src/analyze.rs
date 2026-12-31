use crate::report::{json_escape, number, output_limit_for_dialect, Buffer};
use crate::trace::{Dialect, Trace};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Info,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Self::Warning => 0,
            Self::Info => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnomalyKind {
    DuplicateTimedImport,
    ReimportAfterCache,
    AccountingViolation,
    UnattributedGap,
    ExcessiveDepth,
}

impl AnomalyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateTimedImport => "duplicate_timed_import",
            Self::ReimportAfterCache => "reimport_after_cache",
            Self::AccountingViolation => "accounting_violation",
            Self::UnattributedGap => "unattributed_gap",
            Self::ExcessiveDepth => "excessive_depth",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChainHop {
    pub id: usize,
    pub depth: usize,
    pub name: String,
    pub self_us: i64,
    pub inclusive_us: i64,
    pub share_bps: u64,
}

#[derive(Debug, Clone)]
pub struct HeaviestChain {
    pub basis: &'static str,
    pub chain_root_inclusive_us: Option<i64>,
    pub chain_self_sum_us: Option<i64>,
    pub nodes: Vec<ChainHop>,
}

#[derive(Debug, Clone)]
pub struct PackageRollup {
    pub package: String,
    pub module_count: usize,
    pub timed: usize,
    pub cached: usize,
    pub self_sum_us: Option<i64>,
    pub max_inclusive_us: Option<i64>,
    pub self_share_bps: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Anomaly {
    pub severity: Severity,
    pub kind: AnomalyKind,
    pub name: String,
    pub first_event_id: usize,
    pub line: usize,
    pub event_ids: Vec<usize>,
    pub count: Option<usize>,
    pub self_sum_us: Option<i64>,
    pub gap_us: Option<i64>,
    pub direct_timed_children: Option<usize>,
    pub depth: Option<usize>,
}

impl Anomaly {
    pub fn detail_text(&self) -> String {
        match self.kind {
            AnomalyKind::DuplicateTimedImport => format!(
                "count={} self_sum_us={}",
                self.count.unwrap_or(0),
                number(self.self_sum_us, "-")
            ),
            AnomalyKind::ReimportAfterCache => format!("timed_events={}", self.event_ids.len()),
            AnomalyKind::AccountingViolation => format!(
                "gap_us={} direct_timed_children={}",
                number(self.gap_us, "-"),
                self.direct_timed_children.unwrap_or(0)
            ),
            AnomalyKind::UnattributedGap => format!("gap_us={}", number(self.gap_us, "-")),
            AnomalyKind::ExcessiveDepth => format!("depth={}", self.depth.unwrap_or(0)),
        }
    }
}

#[derive(Debug)]
pub struct Analysis {
    pub dialect: Dialect,
    pub timed: usize,
    pub cached: usize,
    pub self_sum_us: Option<i64>,
    pub root_inclusive_sum_us: Option<i64>,
    pub noise_lines_skipped: usize,
    pub heaviest_chain: HeaviestChain,
    pub packages: Vec<PackageRollup>,
    pub anomalies: Vec<Anomaly>,
}

fn ratio_bps(numer: i64, denom: i64) -> Result<u64> {
    if denom <= 0 || numer <= 0 {
        return Ok(0);
    }
    let n = u128::try_from(numer).map_err(|_| Error::INTERNAL)?;
    let d = u128::try_from(denom).map_err(|_| Error::INTERNAL)?;
    let scaled = n.checked_mul(10_000).ok_or(Error::INTERNAL)? / d;
    u64::try_from(scaled).map_err(|_| Error::INTERNAL)
}

fn is_descendant(trace: &Trace<'_>, candidate_idx: usize, ancestor_id: usize) -> Result<bool> {
    let mut cur = trace
        .events
        .get(candidate_idx)
        .ok_or(Error::INTERNAL)?
        .parent;
    let mut hops = 0usize;
    let max_hops = trace.events.len();
    while let Some(pid) = cur {
        if pid == ancestor_id {
            return Ok(true);
        }
        hops = hops.checked_add(1).ok_or(Error::INTERNAL)?;
        if hops > max_hops {
            return Err(Error::INTERNAL);
        }
        let p_idx = pid.checked_sub(1).ok_or(Error::INTERNAL)?;
        cur = trace.events.get(p_idx).ok_or(Error::INTERNAL)?.parent;
    }
    Ok(false)
}

pub fn analyze(trace: &Trace<'_>, top: Option<usize>) -> Result<Analysis> {
    let n = trace.events.len();
    let bucket_count = n.checked_add(1).ok_or(Error::INTERNAL)?;
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); bucket_count];
    let mut direct_timed_children: Vec<usize> = vec![0; n];

    for (idx, event) in trace.events.iter().enumerate() {
        let bucket = event.parent.unwrap_or(0);
        children.get_mut(bucket).ok_or(Error::INTERNAL)?.push(idx);
        if event.timing.is_some() {
            if let Some(pid) = event.parent {
                let p_idx = pid.checked_sub(1).ok_or(Error::INTERNAL)?;
                let slot = direct_timed_children
                    .get_mut(p_idx)
                    .ok_or(Error::INTERNAL)?;
                *slot = slot.checked_add(1).ok_or(Error::INTERNAL)?;
            }
        }
    }

    // 1. Iterative heaviest-chain extraction (max inclusive descent, tie-break lowest id).
    let heaviest_chain = extract_heaviest_chain(trace, &children)?;

    // 2. Top-level package rollup (exact non-overlapping partition of self_sum_us).
    let mut packages = compute_packages(trace)?;
    if let Some(limit) = top {
        packages.truncate(limit);
    }

    // 3. Deterministic anomaly diagnostics.
    let anomalies = detect_anomalies(trace, &direct_timed_children)?;

    Ok(Analysis {
        dialect: trace.dialect,
        timed: trace.totals.timed,
        cached: trace.totals.cached,
        self_sum_us: trace.totals.self_sum_us,
        root_inclusive_sum_us: trace.root_sum_us,
        noise_lines_skipped: trace.noise_lines_skipped,
        heaviest_chain,
        packages,
        anomalies,
    })
}

fn extract_heaviest_chain(trace: &Trace<'_>, children: &[Vec<usize>]) -> Result<HeaviestChain> {
    let mut best_root: Option<(i64, usize, usize)> = None; // (inclusive_us, id, idx)
    for &idx in &children[0] {
        let e = trace.events.get(idx).ok_or(Error::INTERNAL)?;
        if let Some(t) = e.timing {
            let better = match best_root {
                None => true,
                Some((best_inc, best_id, _)) => {
                    t.inclusive_us > best_inc || (t.inclusive_us == best_inc && e.id < best_id)
                }
            };
            if better {
                best_root = Some((t.inclusive_us, e.id, idx));
            }
        }
    }

    let Some((root_inc, _, mut cur_idx)) = best_root else {
        return Ok(HeaviestChain {
            basis: "max_inclusive_descent",
            chain_root_inclusive_us: None,
            chain_self_sum_us: None,
            nodes: Vec::new(),
        });
    };

    let mut nodes = Vec::new();
    let mut chain_self_sum: i64 = 0;
    let max_hops = trace.events.len();

    loop {
        if nodes.len() > max_hops {
            return Err(Error::INTERNAL);
        }
        let e = trace.events.get(cur_idx).ok_or(Error::INTERNAL)?;
        let t = e.timing.ok_or(Error::INTERNAL)?;
        chain_self_sum = chain_self_sum
            .checked_add(t.self_us)
            .ok_or(Error::INTERNAL)?;
        nodes.push(ChainHop {
            id: e.id,
            depth: e.depth,
            name: e.name.to_owned(),
            self_us: t.self_us,
            inclusive_us: t.inclusive_us,
            share_bps: ratio_bps(t.inclusive_us, root_inc)?,
        });

        let mut next_best: Option<(i64, usize, usize)> = None;
        let child_indices = children.get(e.id).ok_or(Error::INTERNAL)?;
        for &c_idx in child_indices {
            let child = trace.events.get(c_idx).ok_or(Error::INTERNAL)?;
            if let Some(ct) = child.timing {
                let better = match next_best {
                    None => true,
                    Some((best_inc, best_id, _)) => {
                        ct.inclusive_us > best_inc
                            || (ct.inclusive_us == best_inc && child.id < best_id)
                    }
                };
                if better {
                    next_best = Some((ct.inclusive_us, child.id, c_idx));
                }
            }
        }

        match next_best {
            Some((_, _, next_idx)) => cur_idx = next_idx,
            None => break,
        }
    }

    Ok(HeaviestChain {
        basis: "max_inclusive_descent",
        chain_root_inclusive_us: Some(root_inc),
        chain_self_sum_us: Some(chain_self_sum),
        nodes,
    })
}

struct PkgAcc<'a> {
    modules: BTreeSet<&'a str>,
    timed: usize,
    cached: usize,
    self_sum_us: Option<i64>,
    max_inclusive_us: Option<i64>,
}

fn compute_packages(trace: &Trace<'_>) -> Result<Vec<PackageRollup>> {
    let mut map: BTreeMap<&str, PkgAcc<'_>> = BTreeMap::new();
    for event in &trace.events {
        let pkg = event.name.split('.').next().unwrap_or(event.name);
        let acc = map.entry(pkg).or_insert_with(|| PkgAcc {
            modules: BTreeSet::new(),
            timed: 0,
            cached: 0,
            self_sum_us: None,
            max_inclusive_us: None,
        });
        acc.modules.insert(event.name);
        if let Some(t) = event.timing {
            acc.timed = acc.timed.checked_add(1).ok_or(Error::INTERNAL)?;
            let next_self = acc
                .self_sum_us
                .unwrap_or(0)
                .checked_add(t.self_us)
                .ok_or(Error::INTERNAL)?;
            acc.self_sum_us = Some(next_self);
            acc.max_inclusive_us = Some(match acc.max_inclusive_us {
                Some(prev) => prev.max(t.inclusive_us),
                None => t.inclusive_us,
            });
        } else {
            acc.cached = acc.cached.checked_add(1).ok_or(Error::INTERNAL)?;
        }
    }

    let total_self = trace.totals.self_sum_us;
    let mut packages = Vec::with_capacity(map.len());
    for (pkg, acc) in map {
        let self_share_bps = match (acc.self_sum_us, total_self) {
            (Some(s), Some(tot)) => Some(ratio_bps(s, tot)?),
            _ => None,
        };
        packages.push(PackageRollup {
            package: pkg.to_owned(),
            module_count: acc.modules.len(),
            timed: acc.timed,
            cached: acc.cached,
            self_sum_us: acc.self_sum_us,
            max_inclusive_us: acc.max_inclusive_us,
            self_share_bps,
        });
    }

    packages.sort_unstable_by(|a, b| {
        b.self_sum_us
            .cmp(&a.self_sum_us)
            .then(a.package.cmp(&b.package))
    });
    Ok(packages)
}

fn detect_anomalies(trace: &Trace<'_>, direct_timed_children: &[usize]) -> Result<Vec<Anomaly>> {
    let mut anomalies = Vec::new();
    let mut timed_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut cached_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();

    let mut deepest: Option<(usize, usize, usize)> = None; // (depth, id, idx)

    for (idx, event) in trace.events.iter().enumerate() {
        if event.depth >= 16 {
            let better = match deepest {
                None => true,
                Some((best_d, best_id, _)) => {
                    event.depth > best_d || (event.depth == best_d && event.id < best_id)
                }
            };
            if better {
                deepest = Some((event.depth, event.id, idx));
            }
        }

        if let Some(t) = event.timing {
            timed_by_name.entry(event.name).or_default().push(idx);
            let n_children = *direct_timed_children.get(idx).ok_or(Error::INTERNAL)?;
            match trace.dialect {
                Dialect::Cpy3ImportTime => {
                    let n_children_i64 = i64::try_from(n_children).map_err(|_| Error::INTERNAL)?;
                    let min_allowed = n_children_i64.checked_neg().ok_or(Error::INTERNAL)?;
                    if t.gap_us > 0 || t.gap_us < min_allowed {
                        anomalies.push(Anomaly {
                            severity: Severity::Warning,
                            kind: AnomalyKind::AccountingViolation,
                            name: event.name.to_owned(),
                            first_event_id: event.id,
                            line: event.line,
                            event_ids: vec![event.id],
                            count: None,
                            self_sum_us: None,
                            gap_us: Some(t.gap_us),
                            direct_timed_children: Some(n_children),
                            depth: None,
                        });
                    }
                }
                Dialect::Cpy314Post => {
                    if t.gap_us.unsigned_abs() >= 100 {
                        anomalies.push(Anomaly {
                            severity: Severity::Warning,
                            kind: AnomalyKind::UnattributedGap,
                            name: event.name.to_owned(),
                            first_event_id: event.id,
                            line: event.line,
                            event_ids: vec![event.id],
                            count: None,
                            self_sum_us: None,
                            gap_us: Some(t.gap_us),
                            direct_timed_children: Some(n_children),
                            depth: None,
                        });
                    }
                }
            }
        } else {
            cached_by_name.entry(event.name).or_default().push(idx);
        }
    }

    // duplicate_timed_import
    for (&name, indices) in &timed_by_name {
        if indices.len() >= 2 {
            let mut ids = Vec::with_capacity(indices.len());
            let mut sum: i64 = 0;
            for &idx in indices {
                let e = trace.events.get(idx).ok_or(Error::INTERNAL)?;
                let t = e.timing.ok_or(Error::INTERNAL)?;
                ids.push(e.id);
                sum = sum.checked_add(t.self_us).ok_or(Error::INTERNAL)?;
            }
            let first = trace.events.get(indices[0]).ok_or(Error::INTERNAL)?;
            anomalies.push(Anomaly {
                severity: Severity::Warning,
                kind: AnomalyKind::DuplicateTimedImport,
                name: name.to_owned(),
                first_event_id: first.id,
                line: first.line,
                event_ids: ids,
                count: Some(indices.len()),
                self_sum_us: Some(sum),
                gap_us: None,
                direct_timed_children: None,
                depth: None,
            });
        }
    }

    // reimport_after_cache (exclude circular-import self-references where cached is a descendant of timed)
    for (&name, cached_indices) in &cached_by_name {
        let Some(timed_indices) = timed_by_name.get(name) else {
            continue;
        };
        let mut offending_timed: Vec<(usize, usize)> = Vec::new(); // (id, line)
        for &t_idx in timed_indices {
            let timed_ev = trace.events.get(t_idx).ok_or(Error::INTERNAL)?;
            let mut triggered = false;
            for &c_idx in cached_indices {
                let cached_ev = trace.events.get(c_idx).ok_or(Error::INTERNAL)?;
                if timed_ev.id > cached_ev.id && !is_descendant(trace, c_idx, timed_ev.id)? {
                    triggered = true;
                    break;
                }
            }
            if triggered {
                offending_timed.push((timed_ev.id, timed_ev.line));
            }
        }
        if let Some(&(first_id, first_line)) = offending_timed.first() {
            anomalies.push(Anomaly {
                severity: Severity::Warning,
                kind: AnomalyKind::ReimportAfterCache,
                name: name.to_owned(),
                first_event_id: first_id,
                line: first_line,
                event_ids: offending_timed.iter().map(|&(id, _)| id).collect(),
                count: Some(offending_timed.len()),
                self_sum_us: None,
                gap_us: None,
                direct_timed_children: None,
                depth: None,
            });
        }
    }

    // excessive_depth (deepest event when depth >= 16)
    if let Some((depth, _, idx)) = deepest {
        let e = trace.events.get(idx).ok_or(Error::INTERNAL)?;
        anomalies.push(Anomaly {
            severity: Severity::Info,
            kind: AnomalyKind::ExcessiveDepth,
            name: e.name.to_owned(),
            first_event_id: e.id,
            line: e.line,
            event_ids: vec![e.id],
            count: None,
            self_sum_us: None,
            gap_us: None,
            direct_timed_children: None,
            depth: Some(depth),
        });
    }

    anomalies.sort_unstable_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then(a.kind.as_str().cmp(b.kind.as_str()))
            .then(a.name.cmp(&b.name))
            .then(a.first_event_id.cmp(&b.first_event_id))
    });
    Ok(anomalies)
}

fn render_text(out: &mut Buffer, analysis: &Analysis) -> Result<()> {
    writeln!(
        out,
        "py-import-xray-analyze/1 {} us",
        analysis.dialect.as_str()
    )?;
    writeln!(
        out,
        "process_us=unknown coverage=unknown critical_path=unknown"
    )?;
    writeln!(
        out,
        "timed={} cached={} self_sum_us={} root_inclusive_sum_us={} noise_lines_skipped={}",
        analysis.timed,
        analysis.cached,
        number(analysis.self_sum_us, "-"),
        number(analysis.root_inclusive_sum_us, "-"),
        analysis.noise_lines_skipped
    )?;
    writeln!(
        out,
        "note: single-threaded imports execute sequentially; every timed import contributes to wall time, not only heaviest_chain. Observations cannot establish cause, wall time, or savings."
    )?;
    writeln!(
        out,
        "heaviest_chain basis={} root_inclusive_us={} chain_self_sum_us={}",
        analysis.heaviest_chain.basis,
        number(analysis.heaviest_chain.chain_root_inclusive_us, "-"),
        number(analysis.heaviest_chain.chain_self_sum_us, "-")
    )?;
    writeln!(out, "id depth self inclusive share_bps name")?;
    for hop in &analysis.heaviest_chain.nodes {
        writeln!(
            out,
            "{} {} {} {} {} {}",
            hop.id, hop.depth, hop.self_us, hop.inclusive_us, hop.share_bps, hop.name
        )?;
    }
    writeln!(
        out,
        "packages self_sum max_inclusive self_share_bps modules timed cached package"
    )?;
    for pkg in &analysis.packages {
        writeln!(
            out,
            "{} {} {} {} {} {} {}",
            number(pkg.self_sum_us, "-"),
            number(pkg.max_inclusive_us, "-"),
            number(pkg.self_share_bps, "-"),
            pkg.module_count,
            pkg.timed,
            pkg.cached,
            pkg.package
        )?;
    }
    writeln!(out, "anomalies severity kind event_id line name detail")?;
    for anom in &analysis.anomalies {
        writeln!(
            out,
            "{} {} {} {} {} {}",
            anom.severity.as_str(),
            anom.kind.as_str(),
            anom.first_event_id,
            anom.line,
            anom.name,
            anom.detail_text()
        )?;
    }
    Ok(())
}

fn render_json(out: &mut Buffer, analysis: &Analysis) -> Result<()> {
    write!(
        out,
        r#"{{"schema":"py-import-xray-analyze/1","dialect":"{}","process_us":null,"coverage":"unknown","critical_path":null,"timed":{},"cached":{},"self_sum_us":{},"root_inclusive_sum_us":{},"noise_lines_skipped":{},"heaviest_chain":{{"basis":"{}","chain_root_inclusive_us":{},"chain_self_sum_us":{},"nodes":["#,
        analysis.dialect.as_str(),
        analysis.timed,
        analysis.cached,
        number(analysis.self_sum_us, "null"),
        number(analysis.root_inclusive_sum_us, "null"),
        analysis.noise_lines_skipped,
        analysis.heaviest_chain.basis,
        number(analysis.heaviest_chain.chain_root_inclusive_us, "null"),
        number(analysis.heaviest_chain.chain_self_sum_us, "null")
    )?;
    for (i, hop) in analysis.heaviest_chain.nodes.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        write!(out, r#"{{"id":{},"depth":{},"name":""#, hop.id, hop.depth)?;
        json_escape(out, &hop.name)?;
        write!(
            out,
            r#"","self_us":{},"inclusive_us":{},"share_bps":{}}}"#,
            hop.self_us, hop.inclusive_us, hop.share_bps
        )?;
    }
    out.write_str(r#"]},"packages":["#)?;
    for (i, pkg) in analysis.packages.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        out.write_str(r#"{"package":""#)?;
        json_escape(out, &pkg.package)?;
        write!(
            out,
            r#"","module_count":{},"timed":{},"cached":{},"self_sum_us":{},"max_inclusive_us":{},"self_share_bps":{}}}"#,
            pkg.module_count,
            pkg.timed,
            pkg.cached,
            number(pkg.self_sum_us, "null"),
            number(pkg.max_inclusive_us, "null"),
            number(pkg.self_share_bps, "null")
        )?;
    }
    out.write_str(r#"],"anomalies":["#)?;
    for (i, anom) in analysis.anomalies.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        write!(
            out,
            r#"{{"severity":"{}","kind":"{}","name":""#,
            anom.severity.as_str(),
            anom.kind.as_str()
        )?;
        json_escape(out, &anom.name)?;
        write!(
            out,
            r#"","event_id":{},"line":{},"event_ids":["#,
            anom.first_event_id, anom.line
        )?;
        for (j, &eid) in anom.event_ids.iter().enumerate() {
            if j != 0 {
                out.write_char(',')?;
            }
            write!(out, "{eid}")?;
        }
        out.write_char(']')?;
        if let Some(c) = anom.count {
            write!(out, r#","count":{c}"#)?;
        }
        if let Some(s) = anom.self_sum_us {
            write!(out, r#","self_sum_us":{s}"#)?;
        }
        if let Some(g) = anom.gap_us {
            write!(out, r#","gap_us":{g}"#)?;
        }
        if let Some(dc) = anom.direct_timed_children {
            write!(out, r#","direct_timed_children":{dc}"#)?;
        }
        if let Some(d) = anom.depth {
            write!(out, r#","depth":{d}"#)?;
        }
        out.write_char('}')?;
    }
    out.write_str("]}\n")?;
    Ok(())
}

pub fn render(analysis: &Analysis, as_json: bool) -> Result<String> {
    let mut out = Buffer::new(output_limit_for_dialect(analysis.dialect));
    if as_json {
        render_json(&mut out, analysis)?;
    } else {
        render_text(&mut out, analysis)?;
    }
    Ok(out.into_inner())
}
