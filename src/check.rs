use crate::analyze::{self, AnomalyKind};
use crate::report::{json_escape, output_limit_for_dialect, Buffer};
use crate::trace::{Dialect, Trace};
use crate::{Error, Result};
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, Default)]
pub struct CheckConfig {
    pub max_total_us: Option<i64>,
    pub max_regression_us: Option<i64>,
    pub max_module_self_us: Option<i64>,
    pub fail_on_duplicate: bool,
}

impl CheckConfig {
    pub const fn has_any_rule(self) -> bool {
        self.max_total_us.is_some()
            || self.max_regression_us.is_some()
            || self.max_module_self_us.is_some()
            || self.fail_on_duplicate
    }
}

#[derive(Debug, Clone)]
pub struct CheckViolation {
    pub rule: &'static str,
    pub name: Option<String>,
    pub observed: i64,
    pub limit: i64,
    pub line: usize,
    pub detail: String,
}

#[derive(Debug)]
pub struct CheckOutcome {
    pub passed: bool,
    pub paired: bool,
    pub dialect: Dialect,
    pub base_dialect: Option<Dialect>,
    pub noise_lines_skipped: usize,
    pub base_noise_lines_skipped: Option<usize>,
    pub metric: &'static str,
    pub total_us: i64,
    pub base_total_us: Option<i64>,
    pub regression_us: Option<i64>,
    pub violations: Vec<CheckViolation>,
}

pub(crate) fn observed_total(trace: &Trace<'_>) -> (i64, &'static str) {
    if let Some(root) = trace.root_sum_us {
        (root, "root_inclusive_sum_us")
    } else if let Some(self_sum) = trace.totals.self_sum_us {
        (self_sum, "self_sum_us")
    } else {
        (0, "self_sum_us")
    }
}

fn first_line_by_name<'a>(trace: &'a Trace<'a>) -> BTreeMap<&'a str, usize> {
    let mut map = BTreeMap::new();
    for event in &trace.events {
        map.entry(event.name).or_insert(event.line);
    }
    map
}

pub fn check(
    base: Option<&Trace<'_>>,
    cand: &Trace<'_>,
    config: CheckConfig,
) -> Result<CheckOutcome> {
    let (cand_total, metric) = observed_total(cand);
    let (base_total, regression) = match base {
        Some(b) => {
            let (bt, _) = observed_total(b);
            let reg = cand_total.checked_sub(bt).ok_or(Error::INTERNAL)?;
            (Some(bt), Some(reg))
        }
        None => (None, None),
    };

    let mut violations = Vec::new();

    if let Some(limit) = config.max_total_us {
        if cand_total > limit {
            violations.push(CheckViolation {
                rule: "max_total_us",
                name: None,
                observed: cand_total,
                limit,
                line: 1,
                detail: format!("{metric}={cand_total} exceeds max_total_us={limit}"),
            });
        }
    }

    if let (Some(limit), Some(reg)) = (config.max_regression_us, regression) {
        if reg > limit {
            violations.push(CheckViolation {
                rule: "max_regression_us",
                name: None,
                observed: reg,
                limit,
                line: 1,
                detail: format!("regression_us={reg} ({metric}) exceeds max_regression_us={limit}"),
            });
        }
    }

    if let Some(limit) = config.max_module_self_us {
        let first_lines = first_line_by_name(cand);
        // cand.names is already deterministically sorted by self_sum_us desc, name asc.
        for &(name, counts) in &cand.names {
            if let Some(self_sum) = counts.self_sum_us {
                if self_sum > limit {
                    let line = first_lines.get(name).copied().unwrap_or(1);
                    violations.push(CheckViolation {
                        rule: "max_module_self_us",
                        name: Some(name.to_owned()),
                        observed: self_sum,
                        limit,
                        line,
                        detail: format!(
                            "module {name} self_sum_us={self_sum} exceeds max_module_self_us={limit}"
                        ),
                    });
                }
            }
        }
    }

    if config.fail_on_duplicate {
        let analysis = analyze::analyze(cand, None)?;
        for anom in &analysis.anomalies {
            if anom.kind == AnomalyKind::DuplicateTimedImport {
                let count = i64::try_from(anom.count.unwrap_or(0)).map_err(|_| Error::INTERNAL)?;
                violations.push(CheckViolation {
                    rule: "fail_on_duplicate",
                    name: Some(anom.name.clone()),
                    observed: count,
                    limit: 1,
                    line: anom.line,
                    detail: format!(
                        "module {} imported timed {} times (self_sum_us={})",
                        anom.name,
                        count,
                        anom.self_sum_us.unwrap_or(0)
                    ),
                });
            }
        }
    }

    Ok(CheckOutcome {
        passed: violations.is_empty(),
        paired: base.is_some(),
        dialect: cand.dialect,
        base_dialect: base.map(|b| b.dialect),
        noise_lines_skipped: cand.noise_lines_skipped,
        base_noise_lines_skipped: base.map(|b| b.noise_lines_skipped),
        metric,
        total_us: cand_total,
        base_total_us: base_total,
        regression_us: regression,
        violations,
    })
}

fn render_text(out: &mut Buffer, outcome: &CheckOutcome) -> Result<()> {
    let verdict = if outcome.passed { "PASS" } else { "FAIL" };
    writeln!(out, "py-import-xray-check/1 {verdict}")?;
    if outcome.paired {
        writeln!(
            out,
            "base_dialect={} cand_dialect={} base_noise_lines_skipped={} cand_noise_lines_skipped={} metric={} base_total_us={} cand_total_us={} regression_us={} violations={}",
            outcome.base_dialect.unwrap_or(outcome.dialect).as_str(),
            outcome.dialect.as_str(),
            outcome.base_noise_lines_skipped.unwrap_or(0),
            outcome.noise_lines_skipped,
            outcome.metric,
            outcome.base_total_us.unwrap_or(0),
            outcome.total_us,
            outcome.regression_us.unwrap_or(0),
            outcome.violations.len()
        )?;
    } else {
        writeln!(
            out,
            "dialect={} noise_lines_skipped={} metric={} total_us={} violations={}",
            outcome.dialect.as_str(),
            outcome.noise_lines_skipped,
            outcome.metric,
            outcome.total_us,
            outcome.violations.len()
        )?;
    }
    writeln!(out, "rule observed limit name detail")?;
    for v in &outcome.violations {
        writeln!(
            out,
            "{} {} {} {} {}",
            v.rule,
            v.observed,
            v.limit,
            v.name.as_deref().unwrap_or("-"),
            v.detail
        )?;
    }
    Ok(())
}

fn render_json(out: &mut Buffer, outcome: &CheckOutcome) -> Result<()> {
    let status = if outcome.passed { "PASS" } else { "FAIL" };
    write!(
        out,
        r#"{{"schema":"py-import-xray-check/1","passed":{},"status":"{}","metric":"{}","#,
        outcome.passed, status, outcome.metric
    )?;
    if outcome.paired {
        write!(
            out,
            r#""base_dialect":"{}","cand_dialect":"{}","base_noise_lines_skipped":{},"cand_noise_lines_skipped":{},"base_total_us":{},"cand_total_us":{},"regression_us":{},"#,
            outcome.base_dialect.unwrap_or(outcome.dialect).as_str(),
            outcome.dialect.as_str(),
            outcome.base_noise_lines_skipped.unwrap_or(0),
            outcome.noise_lines_skipped,
            outcome.base_total_us.unwrap_or(0),
            outcome.total_us,
            outcome.regression_us.unwrap_or(0)
        )?;
    } else {
        write!(
            out,
            r#""dialect":"{}","noise_lines_skipped":{},"total_us":{},"#,
            outcome.dialect.as_str(),
            outcome.noise_lines_skipped,
            outcome.total_us
        )?;
    }
    out.write_str(r#""violations":["#)?;
    for (i, v) in outcome.violations.iter().enumerate() {
        if i != 0 {
            out.write_char(',')?;
        }
        write!(
            out,
            r#"{{"rule":"{}","observed":{},"limit":{},"line":{},"name":"#,
            v.rule, v.observed, v.limit, v.line
        )?;
        match &v.name {
            Some(n) => {
                out.write_char('"')?;
                json_escape(out, n)?;
                out.write_char('"')?;
            }
            None => out.write_str("null")?,
        }
        out.write_str(r#","detail":""#)?;
        json_escape(out, &v.detail)?;
        out.write_str(r#""}"#)?;
    }
    out.write_str("]}\n")?;
    Ok(())
}

pub fn render(outcome: &CheckOutcome, as_json: bool) -> Result<String> {
    let base_limit = outcome.base_dialect.map_or(0, output_limit_for_dialect);
    let limit = output_limit_for_dialect(outcome.dialect).max(base_limit);
    let mut out = Buffer::new(limit);
    if as_json {
        render_json(&mut out, outcome)?;
    } else {
        render_text(&mut out, outcome)?;
    }
    Ok(out.into_inner())
}
