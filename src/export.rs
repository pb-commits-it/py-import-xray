use crate::analyze::{self, AnomalyKind};
use crate::check::{self, CheckConfig};
use crate::report::{json_escape, output_limit_for_dialect, Buffer};
use crate::trace::Trace;
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::fmt::{self, Write};

const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

const SVG_PALETTE: &[&str] = &[
    "#d97757", "#4f86c6", "#5da37b", "#c9963b", "#8a6db5", "#c85d79", "#4b9da3", "#b87a4b",
    "#6d88b5", "#7ea35d", "#b56d8c", "#5d8c8a",
];

#[derive(Debug, Clone)]
pub struct SarifOptions {
    pub artifact_uri: Option<String>,
    pub max_total_us: Option<i64>,
    pub max_module_self_us: Option<i64>,
    pub max_regression_us: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct SvgOptions {
    pub title: String,
    pub width: u32,
    pub min_us: i64,
}

/// Strict relative artifact URI validation:
/// 1..=256 bytes, restricted to `[A-Za-z0-9._~/-]`, no leading/trailing `/`,
/// no empty path segments (`//`), and no `..` path component.
pub fn validate_artifact_uri(uri: &str) -> bool {
    if uri.is_empty() || uri.len() > 256 {
        return false;
    }
    if uri.starts_with('/') || uri.ends_with('/') {
        return false;
    }
    if !uri
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-'))
    {
        return false;
    }
    for segment in uri.split('/') {
        if segment.is_empty() || segment == ".." {
            return false;
        }
    }
    true
}

pub fn validate_svg_title(title: &str) -> bool {
    !title.is_empty() && title.len() <= 120 && title.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

struct SarifFinding {
    rule_id: &'static str,
    level: &'static str,
    module_name: String,
    line: usize,
    message: String,
}

fn write_sarif_rule(
    out: &mut Buffer,
    id: &str,
    name: &str,
    short: &str,
    level: &str,
) -> fmt::Result {
    write!(
        out,
        r#"{{"id":"{id}","name":"{name}","shortDescription":{{"text":"{short}"}},"defaultConfiguration":{{"level":"{level}"}}}}"#
    )
}

pub fn to_sarif(base: Option<&Trace<'_>>, cand: &Trace<'_>, opts: &SarifOptions) -> Result<String> {
    let base_limit = base.map_or(0, |b| output_limit_for_dialect(b.dialect));
    let limit = output_limit_for_dialect(cand.dialect).max(base_limit);
    let mut out = Buffer::new(limit);

    let analysis = analyze::analyze(cand, None)?;
    let mut findings: Vec<SarifFinding> = Vec::new();

    for anom in &analysis.anomalies {
        let (rule_id, level) = match anom.kind {
            AnomalyKind::DuplicateTimedImport => ("XRAY001", "warning"),
            AnomalyKind::ReimportAfterCache => ("XRAY002", "warning"),
            AnomalyKind::AccountingViolation | AnomalyKind::UnattributedGap => {
                ("XRAY003", "warning")
            }
            AnomalyKind::ExcessiveDepth => ("XRAY004", "note"),
        };
        findings.push(SarifFinding {
            rule_id,
            level,
            module_name: anom.name.clone(),
            line: anom.line.max(1),
            message: format!(
                "{}: {} ({})",
                anom.kind.as_str(),
                anom.name,
                anom.detail_text()
            ),
        });
    }

    let check_cfg = CheckConfig {
        max_total_us: opts.max_total_us,
        max_regression_us: opts.max_regression_us,
        max_module_self_us: opts.max_module_self_us,
        fail_on_duplicate: false,
    };
    if check_cfg.has_any_rule() {
        let outcome = check::check(base, cand, check_cfg)?;
        for v in &outcome.violations {
            let rule_id = match v.rule {
                "max_total_us" => "XRAY005",
                "max_module_self_us" => "XRAY006",
                "max_regression_us" => "XRAY007",
                _ => continue,
            };
            findings.push(SarifFinding {
                rule_id,
                level: "error",
                module_name: v.name.clone().unwrap_or_else(|| "<trace>".to_owned()),
                line: v.line.max(1),
                message: v.detail.clone(),
            });
        }
    }

    out.write_str(r#"{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"py-import-xray","version":""#)?;
    json_escape(&mut out, PKG_VERSION)?;
    out.write_str(r#"","rules":["#)?;
    write_sarif_rule(
        &mut out,
        "XRAY001",
        "DuplicateTimedImport",
        "Module recorded multiple timed import completions",
        "warning",
    )?;
    out.write_char(',')?;
    write_sarif_rule(
        &mut out,
        "XRAY002",
        "ReimportAfterCache",
        "Module recorded timed import after an earlier non-descendant cached import",
        "warning",
    )?;
    out.write_char(',')?;
    write_sarif_rule(
        &mut out,
        "XRAY003",
        "AccountingOrGapAnomaly",
        "Parent import duration gap exceeded expected accounting bound",
        "warning",
    )?;
    out.write_char(',')?;
    write_sarif_rule(
        &mut out,
        "XRAY004",
        "ExcessiveImportDepth",
        "Import nesting depth reached 16 or deeper",
        "note",
    )?;
    out.write_char(',')?;
    write_sarif_rule(
        &mut out,
        "XRAY005",
        "MaxTotalBudgetExceeded",
        "Observed total import duration exceeded max-total-us budget",
        "error",
    )?;
    out.write_char(',')?;
    write_sarif_rule(
        &mut out,
        "XRAY006",
        "MaxModuleSelfBudgetExceeded",
        "Module summed self duration exceeded max-module-self-us budget",
        "error",
    )?;
    out.write_char(',')?;
    write_sarif_rule(
        &mut out,
        "XRAY007",
        "MaxRegressionBudgetExceeded",
        "Candidate trace regression exceeded max-regression-us budget",
        "error",
    )?;
    out.write_str(r#"]}},"properties":{"#)?;
    if let Some(b) = base {
        write!(
            out,
            r#""baseDialect":"{}","candDialect":"{}","baseNoiseLinesSkipped":{},"candNoiseLinesSkipped":{}"#,
            b.dialect.as_str(),
            cand.dialect.as_str(),
            b.noise_lines_skipped,
            cand.noise_lines_skipped
        )?;
    } else {
        write!(
            out,
            r#""dialect":"{}","noiseLinesSkipped":{}"#,
            cand.dialect.as_str(),
            cand.noise_lines_skipped
        )?;
    }
    out.write_str(r#"},"results":["#)?;

    for (i, finding) in findings.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        write!(
            out,
            r#"{{"ruleId":"{}","level":"{}","message":{{"text":""#,
            finding.rule_id, finding.level
        )?;
        json_escape(&mut out, &finding.message)?;
        out.write_str(r#""},"locations":[{"#)?;
        if let Some(uri) = &opts.artifact_uri {
            out.write_str(r#""physicalLocation":{"artifactLocation":{"uri":""#)?;
            json_escape(&mut out, uri)?;
            write!(out, r#""}},"region":{{"startLine":{}}}}},"#, finding.line)?;
        }
        out.write_str(r#""logicalLocations":[{"name":""#)?;
        json_escape(&mut out, &finding.module_name)?;
        out.write_str(r#"","fullyQualifiedName":""#)?;
        json_escape(&mut out, &finding.module_name)?;
        write!(
            out,
            r#"","kind":"module"}}]}}],"properties":{{"traceLine":{}}}}}"#,
            finding.line
        )?;
    }

    out.write_str("]}]}\n")?;
    Ok(out.into_inner())
}

pub fn to_folded(trace: &Trace<'_>, min_us: i64) -> Result<String> {
    let limit = output_limit_for_dialect(trace.dialect);
    let mut stacks: BTreeMap<String, i64> = BTreeMap::new();
    let mut path_stack: Vec<usize> = Vec::new();
    let mut folded_key_bytes: usize = 0;

    for &idx in &trace.preorder {
        let ev = trace.events.get(idx).ok_or(Error::INTERNAL)?;
        path_stack.truncate(ev.depth);
        path_stack.push(idx);
        let Some(t) = ev.timing else {
            continue;
        };
        if t.self_us < min_us {
            continue;
        }

        let mut key_len: usize = 0;
        for (pos, &anc_idx) in path_stack.iter().enumerate() {
            let anc = trace.events.get(anc_idx).ok_or(Error::INTERNAL)?;
            let extra = if pos == 0 { 0 } else { 1 };
            key_len = key_len
                .checked_add(extra)
                .and_then(|v| v.checked_add(anc.name.len()))
                .ok_or_else(|| Error::limit("E_OUTPUT", 0))?;
            if key_len > limit {
                return Err(Error::limit("E_OUTPUT", 0));
            }
        }

        let mut key = String::with_capacity(key_len);
        for (pos, &anc_idx) in path_stack.iter().enumerate() {
            if pos != 0 {
                key.push(';');
            }
            let anc = trace.events.get(anc_idx).ok_or(Error::INTERNAL)?;
            key.push_str(anc.name);
        }

        if let Some(weight) = stacks.get_mut(&key) {
            *weight = weight.checked_add(t.self_us).ok_or(Error::INTERNAL)?;
        } else {
            let next_bytes = folded_key_bytes
                .checked_add(key.len())
                .ok_or_else(|| Error::limit("E_OUTPUT", 0))?;
            if next_bytes > limit {
                return Err(Error::limit("E_OUTPUT", 0));
            }
            folded_key_bytes = next_bytes;
            stacks.insert(key, t.self_us);
        }
    }

    let mut out = Buffer::new(limit);
    for (stack, weight) in stacks {
        writeln!(out, "{stack} {weight}")?;
    }
    Ok(out.into_inner())
}

fn fnv1a_32(s: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn xml_escape(out: &mut Buffer, s: &str) -> fmt::Result {
    for ch in s.chars() {
        match ch {
            '&' => out.write_str("&amp;")?,
            '<' => out.write_str("&lt;")?,
            '>' => out.write_str("&gt;")?,
            '"' => out.write_str("&quot;")?,
            '\'' => out.write_str("&apos;")?,
            c => out.write_char(c)?,
        }
    }
    Ok(())
}

fn scale_x(val: i64, usable_width: u32, total: i64) -> Result<u32> {
    if total <= 0 || val <= 0 {
        return Ok(0);
    }
    let v = u128::try_from(val).map_err(|_| Error::INTERNAL)?;
    let w = u128::from(usable_width);
    let t = u128::try_from(total).map_err(|_| Error::INTERNAL)?;
    let scaled = v.checked_mul(w).ok_or(Error::INTERNAL)? / t;
    u32::try_from(scaled).map_err(|_| Error::INTERNAL)
}

fn truncate_ascii_label(name: &str, max_chars: usize) -> String {
    if name.len() <= max_chars {
        return name.to_owned();
    }
    if max_chars <= 2 {
        return name[..max_chars].to_owned();
    }
    let keep = max_chars - 2;
    format!("{}..", &name[..keep])
}

pub fn to_svg(trace: &Trace<'_>, opts: &SvgOptions) -> Result<String> {
    let limit = output_limit_for_dialect(trace.dialect);
    let n = trace.events.len();
    let bucket_count = n.checked_add(1).ok_or(Error::INTERNAL)?;
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); bucket_count];
    for (idx, ev) in trace.events.iter().enumerate() {
        children
            .get_mut(ev.parent.unwrap_or(0))
            .ok_or(Error::INTERNAL)?
            .push(idx);
    }

    // Iterative bottom-up subtree_self_sum_us using reverse preorder so children precede parents.
    let mut subtree_self: Vec<i64> = vec![0; n];
    for &idx in trace.preorder.iter().rev() {
        let ev = trace.events.get(idx).ok_or(Error::INTERNAL)?;
        let mut sum = ev.timing.map_or(0, |t| t.self_us);
        for &c_idx in children.get(ev.id).ok_or(Error::INTERNAL)? {
            let cw = *subtree_self.get(c_idx).ok_or(Error::INTERNAL)?;
            sum = sum.checked_add(cw).ok_or(Error::INTERNAL)?;
        }
        *subtree_self.get_mut(idx).ok_or(Error::INTERNAL)? = sum;
    }

    let mut total_weight: i64 = 0;
    for &r_idx in &children[0] {
        let rw = *subtree_self.get(r_idx).ok_or(Error::INTERNAL)?;
        total_weight = total_weight.checked_add(rw).ok_or(Error::INTERNAL)?;
    }

    let width = opts.width;
    let pad_x: u32 = 16;
    let usable_width = width.checked_sub(pad_x * 2).ok_or(Error::INTERNAL)?;
    let header_h: u32 = 58;
    let row_h: u32 = 22;
    let bottom_pad: u32 = 16;

    // Guard zero total duration (cache-only or all-zero traces) to avoid division by zero.
    if total_weight <= 0 {
        let height = header_h + row_h + bottom_pad;
        let mut out = Buffer::new(limit);
        writeln!(
            out,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">"#
        )?;
        out.write_str("<desc>py-import-xray icicle chart dialect=")?;
        out.write_str(trace.dialect.as_str())?;
        writeln!(
            out,
            " noise_lines_skipped={} total_self_us=0</desc>",
            trace.noise_lines_skipped
        )?;
        writeln!(
            out,
            r##"<rect x="0" y="0" width="{width}" height="{height}" fill="#f8f9fb"/>"##
        )?;
        out.write_str(r##"<text x="16" y="24" font-family="monospace" font-size="15" font-weight="bold" fill="#1f2937">"##)?;
        xml_escape(&mut out, &opts.title)?;
        writeln!(out, "</text>")?;
        writeln!(
            out,
            r##"<text x="16" y="44" font-family="monospace" font-size="11" fill="#4b5563">dialect={} noise_lines_skipped={} total_self_us=0 timed={} cached={}</text>"##,
            trace.dialect.as_str(),
            trace.noise_lines_skipped,
            trace.totals.timed,
            trace.totals.cached
        )?;
        writeln!(
            out,
            r##"<text x="16" y="74" font-family="monospace" font-size="12" fill="#6b7280">No timed duration recorded (total_self_us=0)</text>"##
        )?;
        writeln!(out, "</svg>")?;
        return Ok(out.into_inner());
    }

    let min_draw = opts.min_us.max(1);
    let mut max_drawn_depth: usize = 0;
    for (idx, ev) in trace.events.iter().enumerate() {
        if subtree_self[idx] >= min_draw && ev.depth > max_drawn_depth {
            max_drawn_depth = ev.depth;
        }
    }

    let levels = u32::try_from(max_drawn_depth)
        .map_err(|_| Error::INTERNAL)?
        .checked_add(1)
        .ok_or(Error::INTERNAL)?;
    let chart_h = levels.checked_mul(row_h).ok_or(Error::INTERNAL)?;
    let height = header_h
        .checked_add(chart_h)
        .and_then(|h| h.checked_add(bottom_pad))
        .ok_or(Error::INTERNAL)?;

    let mut out = Buffer::new(limit);
    writeln!(
        out,
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">"#
    )?;
    out.write_str("<desc>py-import-xray icicle chart dialect=")?;
    out.write_str(trace.dialect.as_str())?;
    writeln!(
        out,
        " noise_lines_skipped={} total_self_us={}</desc>",
        trace.noise_lines_skipped, total_weight
    )?;
    writeln!(
        out,
        r##"<rect x="0" y="0" width="{width}" height="{height}" fill="#f8f9fb"/>"##
    )?;
    out.write_str(r##"<text x="16" y="24" font-family="monospace" font-size="15" font-weight="bold" fill="#1f2937">"##)?;
    xml_escape(&mut out, &opts.title)?;
    writeln!(out, "</text>")?;
    writeln!(
        out,
        r##"<text x="16" y="44" font-family="monospace" font-size="11" fill="#4b5563">dialect={} noise_lines_skipped={} total_self_us={} timed={} cached={}</text>"##,
        trace.dialect.as_str(),
        trace.noise_lines_skipped,
        total_weight,
        trace.totals.timed,
        trace.totals.cached
    )?;

    // Iterative top-down placement with exact cumulative weight offsets so boxes never overlap.
    let mut stack: Vec<(usize, i64)> = Vec::new();
    let mut root_offset: i64 = 0;
    let mut root_items: Vec<(usize, i64)> = Vec::with_capacity(children[0].len());
    for &r_idx in &children[0] {
        let rw = subtree_self[r_idx];
        if rw >= min_draw {
            root_items.push((r_idx, root_offset));
        }
        root_offset = root_offset.checked_add(rw).ok_or(Error::INTERNAL)?;
    }
    for item in root_items.into_iter().rev() {
        stack.push(item);
    }

    while let Some((idx, offset)) = stack.pop() {
        let ev = trace.events.get(idx).ok_or(Error::INTERNAL)?;
        let weight = subtree_self[idx];
        if weight < min_draw {
            continue;
        }
        let end_offset = offset.checked_add(weight).ok_or(Error::INTERNAL)?;
        let x0 = pad_x + scale_x(offset, usable_width, total_weight)?;
        let x1 = pad_x + scale_x(end_offset, usable_width, total_weight)?;
        let box_w = x1.saturating_sub(x0);
        let depth_u32 = u32::try_from(ev.depth).map_err(|_| Error::INTERNAL)?;
        let y = header_h + depth_u32 * row_h;
        let top_pkg = ev.name.split('.').next().unwrap_or(ev.name);
        let color = SVG_PALETTE[(fnv1a_32(top_pkg) as usize) % SVG_PALETTE.len()];

        if box_w > 0 {
            out.write_str("<g><title>")?;
            xml_escape(&mut out, ev.name)?;
            if let Some(t) = ev.timing {
                write!(
                    out,
                    " (self: {} us, inclusive: {} us, gap: {} us)",
                    t.self_us, t.inclusive_us, t.gap_us
                )?;
            } else {
                out.write_str(" (cached)")?;
            }
            writeln!(
                out,
                r##"</title><rect x="{x0}" y="{y}" width="{box_w}" height="{}" rx="2" fill="{color}" stroke="#ffffff" stroke-width="1"/>"##,
                row_h - 2
            )?;
            if box_w >= 42 {
                let max_chars = ((box_w - 8) / 7) as usize;
                let label = truncate_ascii_label(ev.name, max_chars.max(1));
                write!(
                    out,
                    r##"<text x="{}" y="{}" font-family="monospace" font-size="11" fill="#ffffff">"##,
                    x0 + 4,
                    y + 14
                )?;
                xml_escape(&mut out, &label)?;
                out.write_str("</text>")?;
            }
            writeln!(out, "</g>")?;
        }

        let kids = children.get(ev.id).ok_or(Error::INTERNAL)?;
        if !kids.is_empty() {
            let mut child_offset = offset;
            let mut pending_kids: Vec<(usize, i64)> = Vec::with_capacity(kids.len());
            for &c_idx in kids {
                let cw = subtree_self[c_idx];
                if cw >= min_draw {
                    pending_kids.push((c_idx, child_offset));
                }
                child_offset = child_offset.checked_add(cw).ok_or(Error::INTERNAL)?;
            }
            for item in pending_kids.into_iter().rev() {
                stack.push(item);
            }
        }
    }

    writeln!(out, "</svg>")?;
    Ok(out.into_inner())
}
