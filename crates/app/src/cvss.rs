//! Finding score calculators: CVSS v3.1 (FIRST spec section 7.1 & Appendix A),
//! 5x5 Likelihood x Impact Risk Matrix, OWASP Risk Rating, and DREAD.
//! Shared by the server (validation & normalization) and the browser (live
//! interactive calculators).

use crate::model::Severity;

/// Which scoring calculator produced a stored vector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CalcKind {
    Cvss31,
    RiskMatrix,
    Owasp,
    Dread,
}

impl CalcKind {
    pub const ALL: [CalcKind; 4] = [
        CalcKind::Cvss31,
        CalcKind::RiskMatrix,
        CalcKind::Owasp,
        CalcKind::Dread,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Cvss31 => "cvss31",
            Self::RiskMatrix => "risk",
            Self::Owasp => "owasp",
            Self::Dread => "dread",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Cvss31 => "CVSS",
            Self::RiskMatrix => "Risk",
            Self::Owasp => "OWASP",
            Self::Dread => "DREAD",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cvss31 => "CVSS 3.1",
            Self::RiskMatrix => "Risk Matrix",
            Self::Owasp => "OWASP Risk",
            Self::Dread => "DREAD",
        }
    }
}

/// A parsed finding score vector from any supported calculator.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Cvss {
    pub kind: CalcKind,
    pub score: f64,
    pub rating: Option<Severity>,
}

/// Structured CVSS v3.1 base metrics for two-way interactive UI binding.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CvssMetrics {
    pub av: char,
    pub ac: char,
    pub pr: char,
    pub ui: char,
    pub s: char,
    pub c: char,
    pub i: char,
    pub a: char,
}

impl Default for CvssMetrics {
    fn default() -> Self {
        Self {
            av: 'N',
            ac: 'L',
            pr: 'N',
            ui: 'N',
            s: 'U',
            c: 'L',
            i: 'L',
            a: 'N',
        }
    }
}

impl CvssMetrics {
    pub fn to_vector(self) -> String {
        format!(
            "CVSS:3.1/AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}",
            self.av, self.ac, self.pr, self.ui, self.s, self.c, self.i, self.a
        )
    }

    pub fn from_vector(vector: &str) -> Option<Self> {
        parse_cvss_metrics(vector.trim()).ok()
    }
}

/// Structured 5x5 Likelihood x Impact Risk Matrix values (`1..=5`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RiskMatrixMetrics {
    pub likelihood: u8,
    pub impact: u8,
}

impl Default for RiskMatrixMetrics {
    fn default() -> Self {
        Self {
            likelihood: 3,
            impact: 3,
        }
    }
}

impl RiskMatrixMetrics {
    pub fn to_vector(self) -> String {
        format!(
            "RISK:1.0/L:{}/I:{}",
            self.likelihood.clamp(1, 5),
            self.impact.clamp(1, 5)
        )
    }

    pub fn from_vector(vector: &str) -> Option<Self> {
        parse_risk_matrix(vector.trim()).ok().map(|(m, _, _)| m)
    }
}

/// Structured OWASP Risk Rating factor averages (`0..=9`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwaspMetrics {
    pub threat_agent: u8,
    pub vulnerability: u8,
    pub technical_impact: u8,
    pub business_impact: u8,
}

impl Default for OwaspMetrics {
    fn default() -> Self {
        Self {
            threat_agent: 5,
            vulnerability: 5,
            technical_impact: 5,
            business_impact: 5,
        }
    }
}

impl OwaspMetrics {
    pub fn likelihood(self) -> f64 {
        (f64::from(self.threat_agent) + f64::from(self.vulnerability)) / 2.0
    }

    pub fn impact(self) -> f64 {
        (f64::from(self.technical_impact) + f64::from(self.business_impact)) / 2.0
    }

    pub fn to_vector(self) -> String {
        format!(
            "OWASP:1.0/TA:{}/VF:{}/TI:{}/BI:{}",
            self.threat_agent.min(9),
            self.vulnerability.min(9),
            self.technical_impact.min(9),
            self.business_impact.min(9)
        )
    }

    pub fn from_vector(vector: &str) -> Option<Self> {
        parse_owasp(vector.trim()).ok().map(|(m, _, _)| m)
    }
}

/// Structured DREAD metrics (`0..=10`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DreadMetrics {
    pub damage: u8,
    pub reproducibility: u8,
    pub exploitability: u8,
    pub affected_users: u8,
    pub discoverability: u8,
}

impl Default for DreadMetrics {
    fn default() -> Self {
        Self {
            damage: 5,
            reproducibility: 5,
            exploitability: 5,
            affected_users: 5,
            discoverability: 5,
        }
    }
}

impl DreadMetrics {
    pub fn to_vector(self) -> String {
        format!(
            "DREAD:1.0/D:{}/R:{}/E:{}/A:{}/DV:{}",
            self.damage.min(10),
            self.reproducibility.min(10),
            self.exploitability.min(10),
            self.affected_users.min(10),
            self.discoverability.min(10)
        )
    }

    pub fn from_vector(vector: &str) -> Option<Self> {
        parse_dread(vector.trim()).ok().map(|(m, _)| m)
    }
}

/// Parses any supported score vector (`CVSS:3.1/...`, `RISK:1.0/...`,
/// `OWASP:1.0/...`, `DREAD:1.0/...`, or bare `AV:.../AC:...`).
pub fn parse(vector: &str) -> Result<Cvss, String> {
    let v = vector.trim();
    if v.starts_with("RISK:") {
        let (_, score, sev) = parse_risk_matrix(v)?;
        return Ok(Cvss {
            kind: CalcKind::RiskMatrix,
            score,
            rating: sev,
        });
    }
    if v.starts_with("OWASP:") {
        let (_, score, sev) = parse_owasp(v)?;
        return Ok(Cvss {
            kind: CalcKind::Owasp,
            score,
            rating: sev,
        });
    }
    if v.starts_with("DREAD:") {
        let (_, score) = parse_dread(v)?;
        return Ok(Cvss {
            kind: CalcKind::Dread,
            score,
            rating: rating(score),
        });
    }
    let m = parse_cvss_metrics(v)?;
    let score = score_cvss_metrics(m)?;
    Ok(Cvss {
        kind: CalcKind::Cvss31,
        score,
        rating: rating(score),
    })
}

/// Validates and normalizes a stored score vector (empty stays empty).
pub fn normalize(vector: &str) -> Result<String, String> {
    let v = vector.trim();
    if v.is_empty() {
        return Ok(String::new());
    }
    if v.starts_with("RISK:") {
        let (m, _, _) = parse_risk_matrix(v)?;
        return Ok(m.to_vector());
    }
    if v.starts_with("OWASP:") {
        let (m, _, _) = parse_owasp(v)?;
        return Ok(m.to_vector());
    }
    if v.starts_with("DREAD:") {
        let (m, _) = parse_dread(v)?;
        return Ok(m.to_vector());
    }
    let m = parse_cvss_metrics(v)?;
    score_cvss_metrics(m)?;
    Ok(if v.starts_with("CVSS:3.") {
        v.to_owned()
    } else {
        m.to_vector()
    })
}

fn parse_cvss_metrics(v: &str) -> Result<CvssMetrics, String> {
    let body = v
        .strip_prefix("CVSS:3.1/")
        .or_else(|| v.strip_prefix("CVSS:3.0/"))
        .unwrap_or(v);
    let mut metrics: [Option<char>; 8] = [None; 8];
    const KEYS: [&str; 8] = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
    for part in body.split('/') {
        let (key, value) = part
            .split_once(':')
            .ok_or_else(|| format!("\"{part}\" is not a metric like AV:N."))?;
        let index = KEYS
            .iter()
            .position(|k| *k == key)
            .ok_or_else(|| format!("Unknown metric {key}. Use base metrics only."))?;
        let mut chars = value.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else {
            return Err(format!("{key} needs a one-letter value."));
        };
        if metrics[index].replace(c).is_some() {
            return Err(format!("{key} appears more than once."));
        }
    }
    let get = |i: usize| metrics[i].ok_or_else(|| format!("Missing {}.", KEYS[i]));
    let m = CvssMetrics {
        av: get(0)?,
        ac: get(1)?,
        pr: get(2)?,
        ui: get(3)?,
        s: get(4)?,
        c: get(5)?,
        i: get(6)?,
        a: get(7)?,
    };
    score_cvss_metrics(m)?;
    Ok(m)
}

fn score_cvss_metrics(m: CvssMetrics) -> Result<f64, String> {
    let bad = |k: &str, c: char| format!("{k}:{c} is not a valid value.");
    let av = match m.av {
        'N' => 0.85,
        'A' => 0.62,
        'L' => 0.55,
        'P' => 0.2,
        c => return Err(bad("AV", c)),
    };
    let ac = match m.ac {
        'L' => 0.77,
        'H' => 0.44,
        c => return Err(bad("AC", c)),
    };
    let changed = match m.s {
        'U' => false,
        'C' => true,
        c => return Err(bad("S", c)),
    };
    let pr = match (m.pr, changed) {
        ('N', _) => 0.85,
        ('L', false) => 0.62,
        ('L', true) => 0.68,
        ('H', false) => 0.27,
        ('H', true) => 0.5,
        (c, _) => return Err(bad("PR", c)),
    };
    let ui = match m.ui {
        'N' => 0.85,
        'R' => 0.62,
        c => return Err(bad("UI", c)),
    };
    let cia = |val: char, k: &str| match val {
        'H' => Ok(0.56),
        'L' => Ok(0.22),
        'N' => Ok(0.0),
        c => Err(bad(k, c)),
    };
    let (c, i, a) = (cia(m.c, "C")?, cia(m.i, "I")?, cia(m.a, "A")?);

    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    let score = if impact <= 0.0 {
        0.0
    } else if changed {
        round_up((1.08 * (impact + exploitability)).min(10.0))
    } else {
        round_up((impact + exploitability).min(10.0))
    };
    Ok(score)
}

fn parse_u8_kv<'a>(
    body: &'a str,
    keys: &[&str],
    min: u8,
    max: u8,
) -> Result<Vec<u8>, String> {
    let mut vals: Vec<Option<u8>> = vec![None; keys.len()];
    for part in body.split('/') {
        let (k, v) = part
            .split_once(':')
            .ok_or_else(|| format!("\"{part}\" is not a key:value metric."))?;
        let idx = keys
            .iter()
            .position(|x| *x == k)
            .ok_or_else(|| format!("Unknown metric {k}."))?;
        let num: u8 = v
            .parse()
            .map_err(|_| format!("{k}:{v} must be a number between {min} and {max}."))?;
        if num < min || num > max {
            return Err(format!("{k}:{num} must be between {min} and {max}."));
        }
        if vals[idx].replace(num).is_some() {
            return Err(format!("{k} appears more than once."));
        }
    }
    keys.iter()
        .enumerate()
        .map(|(i, k)| vals[i].ok_or_else(|| format!("Missing {k}.")))
        .collect()
}

fn parse_risk_matrix(v: &str) -> Result<(RiskMatrixMetrics, f64, Option<Severity>), String> {
    let body = v
        .strip_prefix("RISK:1.0/")
        .or_else(|| v.strip_prefix("RISK:/"))
        .ok_or_else(|| "Risk vector must start with RISK:1.0/.".to_owned())?;
    let vals = parse_u8_kv(body, &["L", "I"], 1, 5)?;
    let (l, i) = (vals[0], vals[1]);
    let product = u16::from(l) * u16::from(i);
    let score = f64::from(product * 4) / 10.0;
    let sev = match product {
        20..=25 => Some(Severity::Critical),
        12..=19 => Some(Severity::High),
        6..=11 => Some(Severity::Medium),
        1..=5 => Some(Severity::Low),
        _ => None,
    };
    Ok((
        RiskMatrixMetrics {
            likelihood: l,
            impact: i,
        },
        score,
        sev,
    ))
}

fn parse_owasp(v: &str) -> Result<(OwaspMetrics, f64, Option<Severity>), String> {
    let body = v
        .strip_prefix("OWASP:1.0/")
        .ok_or_else(|| "OWASP vector must start with OWASP:1.0/.".to_owned())?;
    let vals = parse_u8_kv(body, &["TA", "VF", "TI", "BI"], 0, 9)?;
    let m = OwaspMetrics {
        threat_agent: vals[0],
        vulnerability: vals[1],
        technical_impact: vals[2],
        business_impact: vals[3],
    };
    let l = m.likelihood();
    let i = m.impact();
    let score = (((l + i) / 18.0) * 100.0).round() / 10.0;
    // OWASP 3x3 Likelihood x Impact matrix (Low <3, Medium 3..<6, High >=6).
    let band = |x: f64| -> u8 {
        if x >= 6.0 {
            2
        } else if x >= 3.0 {
            1
        } else {
            0
        }
    };
    let sev = if score <= 0.0 {
        None
    } else {
        match (band(l), band(i)) {
            (2, 2) => Some(Severity::Critical),
            (2, 1) | (1, 2) => Some(Severity::High),
            (2, 0) | (1, 1) | (0, 2) => Some(Severity::Medium),
            (1, 0) | (0, 1) => Some(Severity::Low),
            _ => Some(Severity::Info),
        }
    };
    Ok((m, score, sev))
}

fn parse_dread(v: &str) -> Result<(DreadMetrics, f64), String> {
    let body = v
        .strip_prefix("DREAD:1.0/")
        .ok_or_else(|| "DREAD vector must start with DREAD:1.0/.".to_owned())?;
    let vals = parse_u8_kv(body, &["D", "R", "E", "A", "DV"], 0, 10)?;
    let m = DreadMetrics {
        damage: vals[0],
        reproducibility: vals[1],
        exploitability: vals[2],
        affected_users: vals[3],
        discoverability: vals[4],
    };
    let sum = u16::from(m.damage)
        + u16::from(m.reproducibility)
        + u16::from(m.exploitability)
        + u16::from(m.affected_users)
        + u16::from(m.discoverability);
    let score = f64::from(sum * 2) / 10.0;
    Ok((m, score))
}

/// CVSS 3.1 Roundup: smallest one-decimal number >= x, robust to float error.
fn round_up(x: f64) -> f64 {
    let int_input = (x * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.0
    }
}

/// The qualitative rating for a 0.0-10.0 score (CVSS 3.1 table 14). `None` for 0.0.
pub fn rating(score: f64) -> Option<Severity> {
    match score {
        s if s >= 9.0 => Some(Severity::Critical),
        s if s >= 7.0 => Some(Severity::High),
        s if s >= 4.0 => Some(Severity::Medium),
        s if s > 0.0 => Some(Severity::Low),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_match_the_specification_examples() {
        for (vector, expected) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:3.0/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ] {
            let parsed = parse(vector).unwrap();
            assert_eq!(parsed.kind, CalcKind::Cvss31);
            assert_eq!(parsed.score, expected, "{vector}");
        }
    }

    #[test]
    fn multi_calculator_vectors_round_trip() {
        let risk = RiskMatrixMetrics {
            likelihood: 4,
            impact: 5,
        };
        let p = parse(&risk.to_vector()).unwrap();
        assert_eq!(p.kind, CalcKind::RiskMatrix);
        assert_eq!(p.score, 8.0);
        assert_eq!(p.rating, Some(Severity::Critical));

        let owasp = OwaspMetrics {
            threat_agent: 7,
            vulnerability: 7,
            technical_impact: 6,
            business_impact: 4,
        };
        let p2 = parse(&owasp.to_vector()).unwrap();
        assert_eq!(p2.kind, CalcKind::Owasp);
        assert_eq!(p2.rating, Some(Severity::High));

        let dread = DreadMetrics {
            damage: 8,
            reproducibility: 7,
            exploitability: 6,
            affected_users: 9,
            discoverability: 5,
        };
        let p3 = parse(&dread.to_vector()).unwrap();
        assert_eq!(p3.kind, CalcKind::Dread);
        assert_eq!(p3.score, 7.0);
        assert_eq!(p3.rating, Some(Severity::High));
    }

    #[test]
    fn rejects_malformed_vectors() {
        assert!(
            parse("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")
                .unwrap_err()
                .contains("Missing A")
        );
        assert!(
            parse("AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
                .unwrap_err()
                .contains("more than once")
        );
        assert!(
            parse("AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
                .unwrap_err()
                .contains("AV:X")
        );
        assert!(
            parse("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P")
                .unwrap_err()
                .contains("Unknown metric E")
        );
        assert!(parse("RISK:1.0/L:6/I:3").is_err());
        assert!(parse("OWASP:1.0/TA:10/VF:1/TI:1/BI:1").is_err());
        assert!(parse("DREAD:1.0/D:11/R:1/E:1/A:1/DV:1").is_err());
    }

    #[test]
    fn ratings() {
        assert_eq!(rating(9.8), Some(Severity::Critical));
        assert_eq!(rating(6.5), Some(Severity::Medium));
        assert_eq!(rating(0.0), None);
    }
}
