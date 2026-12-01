//! Finding score calculators: CVSS v3.1 (FIRST spec section 7.1 & Appendix A),
//! 5x5 Likelihood x Impact Risk Matrix, OWASP Risk Assessment (3 Levels &
//! 5 Levels across all 16 factors), and DREAD.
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

/// Level granularity for the OWASP Risk Assessment Calculator.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum OwaspScale {
    /// 3-level classification (`Low`, `Medium`, `High` -> `Very Low`..`Critical`).
    Three,
    /// 5-level classification (`Low`, `Rather Low`, `Medium`, `Rather High`, `High`).
    #[default]
    Five,
}

impl OwaspScale {
    pub const ALL: [OwaspScale; 2] = [OwaspScale::Five, OwaspScale::Three];

    pub fn prefix(self) -> &'static str {
        match self {
            Self::Three => "OWASP:3L/",
            Self::Five => "OWASP:5L/",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Three => "3 Levels",
            Self::Five => "5 Levels",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Three => "OWASP 3L",
            Self::Five => "OWASP 5L",
        }
    }

    pub fn full_label(self) -> &'static str {
        match self {
            Self::Three => "OWASP Risk (3 Levels)",
            Self::Five => "OWASP Risk (5 Levels)",
        }
    }

    pub fn bands(self) -> &'static [OwaspBand] {
        match self {
            Self::Three => &[OwaspBand::Low, OwaspBand::Medium, OwaspBand::High],
            Self::Five => &[
                OwaspBand::Low,
                OwaspBand::RatherLow,
                OwaspBand::Medium,
                OwaspBand::RatherHigh,
                OwaspBand::High,
            ],
        }
    }
}

/// Qualitative band for OWASP Likelihood or Impact scores (`0.000..=9.000`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OwaspBand {
    Low,
    RatherLow,
    Medium,
    RatherHigh,
    High,
}

impl OwaspBand {
    /// Classifies a `0.000..=9.000` Likelihood or Impact score using the exact
    /// thresholds from `riskcalculator.pages.dev`.
    pub fn from_score(score: f64, scale: OwaspScale) -> Self {
        let s = (score * 1000.0).round() / 1000.0;
        match scale {
            OwaspScale::Three => {
                if s < 3.0 {
                    Self::Low
                } else if s < 6.0 {
                    Self::Medium
                } else {
                    Self::High
                }
            }
            OwaspScale::Five => {
                let ratio = s / 1.8;
                if ratio <= 1.0 {
                    Self::Low
                } else if ratio <= 2.0 {
                    Self::RatherLow
                } else if ratio <= 3.0 {
                    Self::Medium
                } else if ratio <= 4.0 {
                    Self::RatherHigh
                } else {
                    Self::High
                }
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::RatherLow => "Rather Low",
            Self::Medium => "Medium",
            Self::RatherHigh => "Rather High",
            Self::High => "High",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::RatherLow => "R. Low",
            Self::Medium => "Med",
            Self::RatherHigh => "R. High",
            Self::High => "High",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::RatherLow => "rather-low",
            Self::Medium => "medium",
            Self::RatherHigh => "rather-high",
            Self::High => "high",
        }
    }
}

/// Overall OWASP criticality rating produced by the 3x3 or 5x5 risk matrix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OwaspRisk {
    VeryLow,
    Low,
    RatherLow,
    Medium,
    RatherHigh,
    High,
    Critical,
}

impl OwaspRisk {
    /// Computes the exact OWASP Overall Risk Score for `(Likelihood, Impact)`
    /// in either 3-level or 5-level mode.
    pub fn from_bands(likelihood: OwaspBand, impact: OwaspBand, scale: OwaspScale) -> Self {
        use OwaspBand::{High, Low, Medium, RatherHigh, RatherLow};
        match scale {
            OwaspScale::Three => match (likelihood, impact) {
                (Low, Low) => Self::VeryLow,
                (Low, Medium) | (Medium, Low) => Self::Low,
                (Low, High) | (Medium, Medium) | (High, Low) => Self::Medium,
                (Medium, High) | (High, Medium) => Self::High,
                _ => Self::Critical,
            },
            OwaspScale::Five => match (likelihood, impact) {
                (Low, Low) | (Low, RatherLow) | (RatherLow, Low) => Self::Low,
                (Low, Medium)
                | (Medium, Low)
                | (Low, RatherHigh)
                | (RatherHigh, Low)
                | (RatherLow, RatherLow) => Self::RatherLow,
                (Low, High)
                | (High, Low)
                | (RatherLow, Medium)
                | (Medium, RatherLow)
                | (RatherLow, RatherHigh)
                | (RatherHigh, RatherLow)
                | (Medium, Medium) => Self::Medium,
                (RatherLow, High)
                | (High, RatherLow)
                | (Medium, RatherHigh)
                | (RatherHigh, Medium)
                | (Medium, High)
                | (High, Medium)
                | (RatherHigh, RatherHigh) => Self::RatherHigh,
                (RatherHigh, High) | (High, RatherHigh) | (High, High) => Self::High,
            },
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::VeryLow => "Very Low",
            Self::Low => "Low",
            Self::RatherLow => "Rather Low",
            Self::Medium => "Medium",
            Self::RatherHigh => "Rather High",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::VeryLow => "V. Low",
            Self::Low => "Low",
            Self::RatherLow => "R. Low",
            Self::Medium => "Med",
            Self::RatherHigh => "R. High",
            Self::High => "High",
            Self::Critical => "Crit",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::VeryLow => "very-low",
            Self::Low => "low",
            Self::RatherLow => "rather-low",
            Self::Medium => "medium",
            Self::RatherHigh => "rather-high",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Maps the OWASP overall risk onto RFWT's 5-level finding [`Severity`].
    pub fn severity(self) -> Severity {
        match self {
            Self::VeryLow => Severity::Info,
            Self::Low | Self::RatherLow => Severity::Low,
            Self::Medium => Severity::Medium,
            Self::RatherHigh | Self::High => Severity::High,
            Self::Critical => Severity::Critical,
        }
    }
}

/// Detailed OWASP Risk Assessment breakdown attached to a parsed [`Cvss`].
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct OwaspSummary {
    pub scale: OwaspScale,
    pub likelihood: f64,
    pub likelihood_band: OwaspBand,
    pub impact: f64,
    pub impact_band: OwaspBand,
    pub overall: OwaspRisk,
}

/// A parsed finding score vector from any supported calculator.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Cvss {
    pub kind: CalcKind,
    pub score: f64,
    pub rating: Option<Severity>,
    pub owasp: Option<OwaspSummary>,
}

impl Cvss {
    pub fn short_label(&self) -> &'static str {
        match self.owasp {
            Some(o) => o.scale.short_label(),
            None => self.kind.short_label(),
        }
    }

    pub fn label(&self) -> &'static str {
        match self.owasp {
            Some(o) => o.scale.full_label(),
            None => self.kind.label(),
        }
    }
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

/// Metadata for each of the 16 OWASP Risk Assessment factors.
pub struct OwaspFactorSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub radar_label: &'static str,
    pub description: &'static str,
    pub min: u8,
    pub options: &'static [(u8, &'static str)],
}

pub const OWASP_FACTORS: [OwaspFactorSpec; 16] = [
    // Threat Agent Factors (0..4)
    OwaspFactorSpec {
        key: "SL",
        label: "Skill level",
        radar_label: "Skills level",
        description: "How technically skilled is this group of threat agents?",
        min: 1,
        options: &[
            (1, "No technical skills (1)"),
            (2, "(2)"),
            (3, "Some technical skills (3)"),
            (4, "(4)"),
            (5, "Advanced computer user (5)"),
            (6, "Network and programming skills (6)"),
            (7, "(7)"),
            (8, "(8)"),
            (9, "Security penetration skills (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "M",
        label: "Motive",
        radar_label: "Motive",
        description: "How motivated is this group of threat agents to find and exploit this vulnerability?",
        min: 1,
        options: &[
            (1, "Low or no reward (1)"),
            (2, "(2)"),
            (3, "(3)"),
            (4, "Possible reward (4)"),
            (5, "(5)"),
            (6, "(6)"),
            (7, "(7)"),
            (8, "(8)"),
            (9, "High reward (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "O",
        label: "Opportunity",
        radar_label: "Opportunity",
        description: "What resources and opportunities are required for this group of threat agents to find and exploit this vulnerability?",
        min: 0,
        options: &[
            (0, "Full access or expensive resources required (0)"),
            (1, "(1)"),
            (2, "(2)"),
            (3, "(3)"),
            (4, "Special access or resources required (4)"),
            (5, "(5)"),
            (6, "(6)"),
            (7, "Some access or resources required (7)"),
            (8, "(8)"),
            (9, "No access or resources required (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "S",
        label: "Size",
        radar_label: "Population Size",
        description: "How large is this group of threat agents?",
        min: 0,
        options: &[
            (0, "(0)"),
            (1, "(1)"),
            (2, "Developers, System administrators (2)"),
            (3, "(3)"),
            (4, "Intranet users (4)"),
            (5, "Partners (5)"),
            (6, "Authenticated users (6)"),
            (7, "(7)"),
            (8, "(8)"),
            (9, "Anonymous Internet users (9)"),
        ],
    },
    // Vulnerability Factors (4..8)
    OwaspFactorSpec {
        key: "ED",
        label: "Ease of discovery",
        radar_label: "Ease of Discovery",
        description: "How easy is it for this group of threat agents to discover this vulnerability?",
        min: 1,
        options: &[
            (1, "Practically impossible (1)"),
            (2, "(2)"),
            (3, "Difficult (3)"),
            (4, "(4)"),
            (5, "(5)"),
            (6, "(6)"),
            (7, "Easy (7)"),
            (8, "(8)"),
            (9, "Automated tools available (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "EE",
        label: "Ease of exploit",
        radar_label: "Ease of Exploit",
        description: "How easy is it for this group of threat agents to actually exploit this vulnerability?",
        min: 1,
        options: &[
            (1, "Theoretical (1)"),
            (2, "(2)"),
            (3, "Difficult (3)"),
            (4, "(4)"),
            (5, "Easy (5)"),
            (6, "(6)"),
            (7, "(7)"),
            (8, "(8)"),
            (9, "Automated tools available (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "A",
        label: "Awareness",
        radar_label: "Awareness",
        description: "How well known is this vulnerability to this group of threat agents?",
        min: 1,
        options: &[
            (1, "Unknown (1)"),
            (2, "(2)"),
            (3, "(3)"),
            (4, "Hidden (4)"),
            (5, "(5)"),
            (6, "Obvious (6)"),
            (7, "(7)"),
            (8, "(8)"),
            (9, "Public knowledge (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "ID",
        label: "Intrusion detection",
        radar_label: "Intrusion Detection",
        description: "How likely is an exploit to be detected?",
        min: 1,
        options: &[
            (1, "Active detection in application (1)"),
            (2, "(2)"),
            (3, "Logged and reviewed (3)"),
            (4, "(4)"),
            (5, "(5)"),
            (6, "(6)"),
            (7, "(7)"),
            (8, "Logged without review (8)"),
            (9, "Not logged (9)"),
        ],
    },
    // Technical Impact Factors (8..12)
    OwaspFactorSpec {
        key: "LC",
        label: "Loss of confidentiality",
        radar_label: "Loss of confidentiality",
        description: "How much data could be disclosed and how sensitive is it?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "(1)"),
            (2, "Minimal non-sensitive data disclosed (2)"),
            (3, "(3)"),
            (4, "(4)"),
            (5, "(5)"),
            (
                6,
                "Minimal critical / extensive non-sensitive data disclosed (6)",
            ),
            (7, "Extensive critical data disclosed (7)"),
            (8, "(8)"),
            (9, "All data disclosed (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "LI",
        label: "Loss of integrity",
        radar_label: "Loss of Integrity",
        description: "How much data could be corrupted and how damaged is it?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "Minimal slightly corrupt data (1)"),
            (2, "(2)"),
            (3, "Minimal seriously corrupt data (3)"),
            (4, "(4)"),
            (5, "Extensive slightly corrupt data (5)"),
            (6, "(6)"),
            (7, "Extensive seriously corrupt data (7)"),
            (8, "(8)"),
            (9, "All data totally corrupt (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "LAV",
        label: "Loss of availability",
        radar_label: "Loss of Availability",
        description: "How much service could be lost and how vital is it?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "Minimal secondary services interrupted (1)"),
            (2, "(2)"),
            (3, "(3)"),
            (4, "(4)"),
            (
                5,
                "Minimal primary / extensive secondary services interrupted (5)",
            ),
            (6, "(6)"),
            (7, "Extensive primary services interrupted (7)"),
            (8, "(8)"),
            (9, "All services completely lost (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "LAC",
        label: "Loss of accountability",
        radar_label: "Loss of Accountability",
        description: "Are the threat agents' actions traceable to an individual?",
        min: 1,
        options: &[
            (1, "Fully traceable (1)"),
            (2, "(2)"),
            (3, "(3)"),
            (4, "(4)"),
            (5, "(5)"),
            (6, "(6)"),
            (7, "Possibly traceable (7)"),
            (8, "(8)"),
            (9, "Completely anonymous (9)"),
        ],
    },
    // Business Impact Factors (12..16)
    OwaspFactorSpec {
        key: "FD",
        label: "Financial damage",
        radar_label: "Financial damage",
        description: "How much financial damage will result from an exploit?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "Less than the cost to fix the vulnerability (1)"),
            (2, "(2)"),
            (3, "Minor effect on annual profit (3)"),
            (4, "(4)"),
            (5, "(5)"),
            (6, "(6)"),
            (7, "Significant effect on annual profit (7)"),
            (8, "(8)"),
            (9, "Bankruptcy (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "RD",
        label: "Reputation damage",
        radar_label: "Reputation damage",
        description: "Would an exploit result in reputation damage that would harm the business?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "Minimal damage (1)"),
            (2, "(2)"),
            (3, "(3)"),
            (4, "Loss of major accounts (4)"),
            (5, "Loss of goodwill (5)"),
            (6, "(6)"),
            (7, "(7)"),
            (8, "(8)"),
            (9, "Brand damage (9)"),
        ],
    },
    OwaspFactorSpec {
        key: "NC",
        label: "Non-compliance",
        radar_label: "Non-Compliance",
        description: "How much exposure does non-compliance introduce?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "(1)"),
            (2, "Minor violation (2)"),
            (3, "(3)"),
            (4, "(4)"),
            (5, "Clear violation (5)"),
            (6, "(6)"),
            (7, "High profile violation (7)"),
            (8, "(8)"),
            (9, "(9)"),
        ],
    },
    OwaspFactorSpec {
        key: "PV",
        label: "Privacy violation",
        radar_label: "Privacy violation",
        description: "How much personally identifiable information could be disclosed?",
        min: 0,
        options: &[
            (0, "N/A (0)"),
            (1, "(1)"),
            (2, "(2)"),
            (3, "One individual (3)"),
            (4, "(4)"),
            (5, "Hundreds of people (5)"),
            (6, "(6)"),
            (7, "Thousands of people (7)"),
            (8, "(8)"),
            (9, "Millions of people (9)"),
        ],
    },
];

/// Structured 16-factor OWASP Risk Assessment metrics (`3 Levels` or `5 Levels`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwaspMetrics {
    pub scale: OwaspScale,
    // Threat Agent Factors
    pub sl: u8,
    pub m: u8,
    pub o: u8,
    pub s: u8,
    // Vulnerability Factors
    pub ed: u8,
    pub ee: u8,
    pub a: u8,
    pub id: u8,
    // Technical Impact Factors
    pub lc: u8,
    pub li: u8,
    pub lav: u8,
    pub lac: u8,
    // Business Impact Factors
    pub fd: u8,
    pub rd: u8,
    pub nc: u8,
    pub pv: u8,
}

impl Default for OwaspMetrics {
    fn default() -> Self {
        Self {
            scale: OwaspScale::Five,
            sl: 1,
            m: 1,
            o: 0,
            s: 0,
            ed: 1,
            ee: 1,
            a: 1,
            id: 1,
            lc: 0,
            li: 0,
            lav: 0,
            lac: 1,
            fd: 0,
            rd: 0,
            nc: 0,
            pv: 0,
        }
    }
}

impl OwaspMetrics {
    pub fn values(self) -> [u8; 16] {
        [
            self.sl, self.m, self.o, self.s, self.ed, self.ee, self.a, self.id, self.lc, self.li,
            self.lav, self.lac, self.fd, self.rd, self.nc, self.pv,
        ]
    }

    pub fn get(self, index: usize) -> u8 {
        self.values()[index]
    }

    pub fn set(&mut self, index: usize, value: u8) {
        let min = OWASP_FACTORS.get(index).map_or(0, |f| f.min);
        let v = value.clamp(min, 9);
        match index {
            0 => self.sl = v,
            1 => self.m = v,
            2 => self.o = v,
            3 => self.s = v,
            4 => self.ed = v,
            5 => self.ee = v,
            6 => self.a = v,
            7 => self.id = v,
            8 => self.lc = v,
            9 => self.li = v,
            10 => self.lav = v,
            11 => self.lac = v,
            12 => self.fd = v,
            13 => self.rd = v,
            14 => self.nc = v,
            15 => self.pv = v,
            _ => {}
        }
    }

    pub fn threat_agent_avg(self) -> f64 {
        f64::from(u16::from(self.sl) + u16::from(self.m) + u16::from(self.o) + u16::from(self.s))
            / 4.0
    }

    pub fn vulnerability_avg(self) -> f64 {
        f64::from(u16::from(self.ed) + u16::from(self.ee) + u16::from(self.a) + u16::from(self.id))
            / 4.0
    }

    pub fn technical_impact_avg(self) -> f64 {
        f64::from(
            u16::from(self.lc) + u16::from(self.li) + u16::from(self.lav) + u16::from(self.lac),
        ) / 4.0
    }

    pub fn business_impact_avg(self) -> f64 {
        f64::from(u16::from(self.fd) + u16::from(self.rd) + u16::from(self.nc) + u16::from(self.pv))
            / 4.0
    }

    /// Exact OWASP Likelihood score (`(SL + M + O + S + ED + EE + A + ID) / 8`).
    pub fn likelihood(self) -> f64 {
        f64::from(
            u16::from(self.sl)
                + u16::from(self.m)
                + u16::from(self.o)
                + u16::from(self.s)
                + u16::from(self.ed)
                + u16::from(self.ee)
                + u16::from(self.a)
                + u16::from(self.id),
        ) / 8.0
    }

    /// Exact OWASP Impact score (`(LC + LI + LAV + LAC + FD + RD + NC + PV) / 8`).
    pub fn impact(self) -> f64 {
        f64::from(
            u16::from(self.lc)
                + u16::from(self.li)
                + u16::from(self.lav)
                + u16::from(self.lac)
                + u16::from(self.fd)
                + u16::from(self.rd)
                + u16::from(self.nc)
                + u16::from(self.pv),
        ) / 8.0
    }

    /// Combined `0.0..=9.0` mean of Likelihood and Impact.
    pub fn mean_score(self) -> f64 {
        ((self.likelihood() + self.impact()) * 500.0).round() / 1000.0
    }

    pub fn summary(self) -> OwaspSummary {
        let likelihood = self.likelihood();
        let impact = self.impact();
        let likelihood_band = OwaspBand::from_score(likelihood, self.scale);
        let impact_band = OwaspBand::from_score(impact, self.scale);
        let overall = OwaspRisk::from_bands(likelihood_band, impact_band, self.scale);
        OwaspSummary {
            scale: self.scale,
            likelihood,
            likelihood_band,
            impact,
            impact_band,
            overall,
        }
    }

    /// Bare 16-factor vector string identical to `https://riskcalculator.pages.dev`.
    pub fn to_bare_vector(self) -> String {
        let mut out = String::with_capacity(80);
        for (idx, val) in self.values().into_iter().enumerate() {
            if idx > 0 {
                out.push('/');
            }
            let spec = &OWASP_FACTORS[idx];
            out.push_str(spec.key);
            out.push(':');
            out.push_str(&val.clamp(spec.min, 9).to_string());
        }
        out
    }

    /// Canonical RFWT vector preserving both the 3-level / 5-level mode and all 16 factors.
    pub fn to_vector(self) -> String {
        format!("{}{}", self.scale.prefix(), self.to_bare_vector())
    }

    pub fn from_vector(vector: &str) -> Option<Self> {
        parse_owasp_with_default(vector.trim(), OwaspScale::Five)
            .ok()
            .map(|(m, _, _)| m)
    }

    /// Parses an interactive vector input (bare `SL:...`, `(SL:...)`, `OWASP:3L/...`,
    /// `OWASP:5L/...`, or a `riskcalculator.pages.dev` URL), keeping `fallback_scale`
    /// when the pasted string does not specify a level scale.
    pub fn from_input(input: &str, fallback_scale: OwaspScale) -> Result<Self, String> {
        parse_owasp_with_default(input.trim(), fallback_scale).map(|(m, _, _)| m)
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

fn looks_like_owasp(v: &str) -> bool {
    v.starts_with("OWASP:")
        || v.starts_with("SL:")
        || v.starts_with("(SL:")
        || v.starts_with("(OWASP:")
        || v.contains("vector=SL:")
}

/// Parses any supported score vector (`CVSS:3.1/...`, `RISK:1.0/...`,
/// `OWASP:5L/SL:...`, `OWASP:3L/SL:...`, bare `SL:...`, `DREAD:1.0/...`,
/// or bare `AV:.../AC:...`).
pub fn parse(vector: &str) -> Result<Cvss, String> {
    let v = vector.trim();
    if v.starts_with("RISK:") {
        let (_, score, sev) = parse_risk_matrix(v)?;
        return Ok(Cvss {
            kind: CalcKind::RiskMatrix,
            score,
            rating: sev,
            owasp: None,
        });
    }
    if looks_like_owasp(v) {
        let (_, score, summary) = parse_owasp_with_default(v, OwaspScale::Five)?;
        return Ok(Cvss {
            kind: CalcKind::Owasp,
            score,
            rating: Some(summary.overall.severity()),
            owasp: Some(summary),
        });
    }
    if v.starts_with("DREAD:") {
        let (_, score) = parse_dread(v)?;
        return Ok(Cvss {
            kind: CalcKind::Dread,
            score,
            rating: rating(score),
            owasp: None,
        });
    }
    let m = parse_cvss_metrics(v)?;
    let score = score_cvss_metrics(m)?;
    Ok(Cvss {
        kind: CalcKind::Cvss31,
        score,
        rating: rating(score),
        owasp: None,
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
    if looks_like_owasp(v) {
        let (m, _, _) = parse_owasp_with_default(v, OwaspScale::Five)?;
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

fn parse_u8_kv(body: &str, keys: &[&str], min: u8, max: u8) -> Result<Vec<u8>, String> {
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

fn extract_owasp_query(raw: &str) -> Option<(String, Option<OwaspScale>)> {
    let query = match raw.split_once('?') {
        Some((_, q)) => q,
        None if raw.starts_with("vector=") => raw,
        None => return None,
    };
    let query = query.split('#').next().unwrap_or(query);
    let mut vec_param = None;
    let mut level_param = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "vector" => vec_param = Some(v.replace("%3A", ":").replace("%2F", "/")),
                "level" => {
                    level_param = match v {
                        "3" => Some(OwaspScale::Three),
                        "5" => Some(OwaspScale::Five),
                        _ => None,
                    };
                }
                _ => {}
            }
        }
    }
    vec_param.map(|v| (v, level_param))
}

fn parse_owasp_with_default(
    raw: &str,
    default_scale: OwaspScale,
) -> Result<(OwaspMetrics, f64, OwaspSummary), String> {
    let trimmed = raw.trim();
    if let Some((q_vec, q_scale)) = extract_owasp_query(trimmed) {
        return parse_owasp_body(&q_vec, q_scale.unwrap_or(default_scale));
    }
    let unwrapped = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed)
        .trim();

    if let Some(legacy) = unwrapped.strip_prefix("OWASP:1.0/") {
        let vals = parse_u8_kv(legacy, &["TA", "VF", "TI", "BI"], 0, 9)?;
        let (ta, vf, ti, bi) = (vals[0], vals[1], vals[2], vals[3]);
        let m = OwaspMetrics {
            scale: OwaspScale::Three,
            sl: ta.max(1),
            m: ta.max(1),
            o: ta,
            s: ta,
            ed: vf.max(1),
            ee: vf.max(1),
            a: vf.max(1),
            id: vf.max(1),
            lc: ti,
            li: ti,
            lav: ti,
            lac: ti.max(1),
            fd: bi,
            rd: bi,
            nc: bi,
            pv: bi,
        };
        let summary = m.summary();
        return Ok((m, m.mean_score(), summary));
    }

    if let Some(body) = unwrapped.strip_prefix("OWASP:3L/") {
        return parse_owasp_body(body, OwaspScale::Three);
    }
    if let Some(body) = unwrapped.strip_prefix("OWASP:5L/") {
        return parse_owasp_body(body, OwaspScale::Five);
    }
    if let Some(rest) = unwrapped.strip_prefix("OWASP:") {
        return Err(format!(
            "Unsupported OWASP header in \"OWASP:{rest}\". Expected OWASP:5L/ or OWASP:3L/."
        ));
    }
    parse_owasp_body(unwrapped, default_scale)
}

fn parse_owasp_body(
    body: &str,
    scale: OwaspScale,
) -> Result<(OwaspMetrics, f64, OwaspSummary), String> {
    let cleaned = body
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(body.trim());
    let mut vals: [Option<u8>; 16] = [None; 16];
    for part in cleaned.split('/') {
        let (k, v) = part
            .split_once(':')
            .ok_or_else(|| format!("\"{part}\" is not an OWASP factor like SL:1."))?;
        let idx = OWASP_FACTORS
            .iter()
            .position(|spec| spec.key == k)
            .ok_or_else(|| format!("Unknown OWASP factor {k}."))?;
        let min = OWASP_FACTORS[idx].min;
        let num: u8 = v
            .parse()
            .map_err(|_| format!("{k}:{v} must be a number between {min} and 9."))?;
        if num < min || num > 9 {
            return Err(format!("{k}:{num} must be between {min} and 9."));
        }
        if vals[idx].replace(num).is_some() {
            return Err(format!("{k} appears more than once."));
        }
    }
    let get = |i: usize| {
        vals[i].ok_or_else(|| {
            format!(
                "Missing {} ({}).",
                OWASP_FACTORS[i].key, OWASP_FACTORS[i].label
            )
        })
    };
    let m = OwaspMetrics {
        scale,
        sl: get(0)?,
        m: get(1)?,
        o: get(2)?,
        s: get(3)?,
        ed: get(4)?,
        ee: get(5)?,
        a: get(6)?,
        id: get(7)?,
        lc: get(8)?,
        li: get(9)?,
        lav: get(10)?,
        lac: get(11)?,
        fd: get(12)?,
        rd: get(13)?,
        nc: get(14)?,
        pv: get(15)?,
    };
    let summary = m.summary();
    Ok((m, m.mean_score(), summary))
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
    fn owasp_default_and_bare_vector_match_pages_dev() {
        let def = OwaspMetrics::default();
        assert_eq!(
            def.to_bare_vector(),
            "SL:1/M:1/O:0/S:0/ED:1/EE:1/A:1/ID:1/LC:0/LI:0/LAV:0/LAC:1/FD:0/RD:0/NC:0/PV:0"
        );
        assert_eq!(def.likelihood(), 0.75);
        assert_eq!(def.impact(), 0.125);

        let s5 = def.summary();
        assert_eq!(s5.likelihood_band, OwaspBand::Low);
        assert_eq!(s5.impact_band, OwaspBand::Low);
        assert_eq!(s5.overall, OwaspRisk::Low);

        let mut def3 = def;
        def3.scale = OwaspScale::Three;
        let s3 = def3.summary();
        assert_eq!(s3.likelihood_band, OwaspBand::Low);
        assert_eq!(s3.impact_band, OwaspBand::Low);
        assert_eq!(s3.overall, OwaspRisk::VeryLow);
        assert_eq!(s3.overall.severity(), Severity::Info);

        // Bare vector, parenthesized vector, and full pages.dev URL all parse cleanly.
        let bare = "SL:6/M:4/O:7/S:6/ED:7/EE:5/A:6/ID:8/LC:6/LI:5/LAV:5/LAC:7/FD:3/RD:5/NC:2/PV:5";
        let p_bare = parse(bare).unwrap();
        assert_eq!(p_bare.kind, CalcKind::Owasp);
        assert_eq!(p_bare.owasp.unwrap().scale, OwaspScale::Five);
        assert_eq!(normalize(bare).unwrap(), format!("OWASP:5L/{bare}"));

        let p_paren = parse(&format!("({bare})")).unwrap();
        assert_eq!(p_paren, p_bare);

        let url = format!("https://riskcalculator.pages.dev/?vector={bare}&level=3");
        let p_url = parse(&url).unwrap();
        assert_eq!(p_url.owasp.unwrap().scale, OwaspScale::Three);
        assert_eq!(normalize(&url).unwrap(), format!("OWASP:3L/{bare}"));
    }

    #[test]
    fn owasp_3_levels_and_5_levels_thresholds_and_matrices() {
        // 3 Levels thresholds: <3 Low, 3..<6 Medium, >=6 High
        assert_eq!(
            OwaspBand::from_score(2.875, OwaspScale::Three),
            OwaspBand::Low
        );
        assert_eq!(
            OwaspBand::from_score(3.000, OwaspScale::Three),
            OwaspBand::Medium
        );
        assert_eq!(
            OwaspBand::from_score(5.875, OwaspScale::Three),
            OwaspBand::Medium
        );
        assert_eq!(
            OwaspBand::from_score(6.000, OwaspScale::Three),
            OwaspBand::High
        );

        // 3 Levels matrix (3x3 -> Very Low, Low, Medium, High, Critical)
        use OwaspBand as B;
        use OwaspRisk as R;
        assert_eq!(R::from_bands(B::Low, B::Low, OwaspScale::Three), R::VeryLow);
        assert_eq!(R::from_bands(B::Low, B::Medium, OwaspScale::Three), R::Low);
        assert_eq!(R::from_bands(B::Medium, B::Low, OwaspScale::Three), R::Low);
        assert_eq!(R::from_bands(B::Low, B::High, OwaspScale::Three), R::Medium);
        assert_eq!(
            R::from_bands(B::Medium, B::Medium, OwaspScale::Three),
            R::Medium
        );
        assert_eq!(R::from_bands(B::High, B::Low, OwaspScale::Three), R::Medium);
        assert_eq!(
            R::from_bands(B::Medium, B::High, OwaspScale::Three),
            R::High
        );
        assert_eq!(
            R::from_bands(B::High, B::Medium, OwaspScale::Three),
            R::High
        );
        assert_eq!(
            R::from_bands(B::High, B::High, OwaspScale::Three),
            R::Critical
        );

        // 5 Levels thresholds: <=1.8 Low, <=3.6 Rather Low, <=5.4 Medium, <=7.2 Rather High, >7.2 High
        assert_eq!(OwaspBand::from_score(1.750, OwaspScale::Five), B::Low);
        assert_eq!(OwaspBand::from_score(1.875, OwaspScale::Five), B::RatherLow);
        assert_eq!(OwaspBand::from_score(3.500, OwaspScale::Five), B::RatherLow);
        assert_eq!(OwaspBand::from_score(3.625, OwaspScale::Five), B::Medium);
        assert_eq!(OwaspBand::from_score(5.375, OwaspScale::Five), B::Medium);
        assert_eq!(
            OwaspBand::from_score(5.500, OwaspScale::Five),
            B::RatherHigh
        );
        assert_eq!(
            OwaspBand::from_score(7.125, OwaspScale::Five),
            B::RatherHigh
        );
        assert_eq!(OwaspBand::from_score(7.250, OwaspScale::Five), B::High);

        // 5 Levels non-trivial matrix cells from script.js:
        // (Low, RatherHigh) -> RatherLow while (RatherLow, Medium) -> Medium
        assert_eq!(
            R::from_bands(B::Low, B::RatherHigh, OwaspScale::Five),
            R::RatherLow
        );
        assert_eq!(
            R::from_bands(B::RatherHigh, B::Low, OwaspScale::Five),
            R::RatherLow
        );
        assert_eq!(
            R::from_bands(B::RatherLow, B::Medium, OwaspScale::Five),
            R::Medium
        );
        assert_eq!(
            R::from_bands(B::Medium, B::RatherLow, OwaspScale::Five),
            R::Medium
        );
        assert_eq!(
            R::from_bands(B::RatherLow, B::High, OwaspScale::Five),
            R::RatherHigh
        );
        assert_eq!(R::from_bands(B::High, B::High, OwaspScale::Five), R::High);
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
            scale: OwaspScale::Three,
            sl: 7,
            m: 7,
            o: 7,
            s: 7,
            ed: 7,
            ee: 7,
            a: 7,
            id: 7,
            lc: 6,
            li: 6,
            lav: 6,
            lac: 6,
            fd: 4,
            rd: 4,
            nc: 4,
            pv: 4,
        };
        let p2 = parse(&owasp.to_vector()).unwrap();
        assert_eq!(p2.kind, CalcKind::Owasp);
        assert_eq!(p2.owasp.unwrap().overall, OwaspRisk::High);
        assert_eq!(p2.rating, Some(Severity::High));

        // Legacy OWASP:1.0 vectors continue to parse and upgrade cleanly.
        let p_legacy = parse("OWASP:1.0/TA:7/VF:7/TI:6/BI:4").unwrap();
        assert_eq!(p_legacy.kind, CalcKind::Owasp);
        assert_eq!(p_legacy.rating, Some(Severity::High));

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
        assert!(parse("OWASP:5L/SL:0/M:1/O:0/S:0/ED:1/EE:1/A:1/ID:1/LC:0/LI:0/LAV:0/LAC:1/FD:0/RD:0/NC:0/PV:0").is_err());
        assert!(parse("SL:1/M:1/O:0").unwrap_err().contains("Missing S"));
        assert!(parse("DREAD:1.0/D:11/R:1/E:1/A:1/DV:1").is_err());
    }

    #[test]
    fn ratings() {
        assert_eq!(rating(9.8), Some(Severity::Critical));
        assert_eq!(rating(6.5), Some(Severity::Medium));
        assert_eq!(rating(0.0), None);
    }
}
