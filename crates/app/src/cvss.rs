//! Finding score calculators: CVSS v3.1 (FIRST spec section 7.1 & Appendix A),
//! CVSS v4.0 (a port of FIRST's reference calculator), 5x5 Likelihood x Impact Risk Matrix, OWASP Risk Assessment (3 Levels &
//! 5 Levels across all 16 factors), and DREAD.
//! Shared by the server (validation & normalization) and the browser (live
//! interactive calculators).

use crate::model::Severity;

/// Which scoring calculator produced a stored vector.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CalcKind {
    Cvss31,
    Cvss40,
    RiskMatrix,
    Owasp,
    Dread,
}

impl CalcKind {
    pub const ALL: [CalcKind; 5] = [
        CalcKind::Cvss31,
        CalcKind::Cvss40,
        CalcKind::RiskMatrix,
        CalcKind::Owasp,
        CalcKind::Dread,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Cvss31 => "cvss31",
            Self::Cvss40 => "cvss40",
            Self::RiskMatrix => "risk",
            Self::Owasp => "owasp",
            Self::Dread => "dread",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Cvss31 => "CVSS",
            Self::Cvss40 => "CVSS 4.0",
            Self::RiskMatrix => "Risk",
            Self::Owasp => "OWASP",
            Self::Dread => "DREAD",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Cvss31 => "CVSS 3.1",
            Self::Cvss40 => "CVSS 4.0",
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

/// Parses any supported score vector (`CVSS:3.1/...`, `CVSS:4.0/...`, `RISK:1.0/...`,
/// `OWASP:5L/SL:...`, `OWASP:3L/SL:...`, bare `SL:...`, `DREAD:1.0/...`,
/// or bare `AV:.../AC:...`).
pub fn parse(vector: &str) -> Result<Cvss, String> {
    let v = vector.trim();
    if v.starts_with("CVSS:4.0/") {
        let score = parse_cvss4(v)?.score();
        return Ok(Cvss {
            kind: CalcKind::Cvss40,
            score,
            rating: rating(score),
            owasp: None,
        });
    }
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
    if v.starts_with("CVSS:4.0/") {
        return Ok(parse_cvss4(v)?.to_vector());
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

// CVSS v4.0 --------------------------------------------------------------
//
// The scoring rules and the tables below are ported from FIRST's reference
// calculator, https://github.com/FIRSTdotorg/cvss-v4-calculator, at commit
// c5b0d409ae9f57c44264c6ce5f27d89298e1d32a (files cvss_score.js,
// cvss_lookup.js, max_composed.js, max_severity.js and metrics.js). The tables
// were generated from those files by a script, not typed by hand. The
// reference is distributed under the BSD-2-Clause license:
//
// Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

/// One CVSS v4.0 metric and its allowed values as `(code, name)`.
pub struct Cvss4MetricSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub values: &'static [(&'static str, &'static str)],
}

const fn spec(
    key: &'static str,
    label: &'static str,
    values: &'static [(&'static str, &'static str)],
) -> Cvss4MetricSpec {
    Cvss4MetricSpec { key, label, values }
}

type Values = &'static [(&'static str, &'static str)];

const V4_AV: Values = &[
    ("N", "Network"),
    ("A", "Adjacent"),
    ("L", "Local"),
    ("P", "Physical"),
];
const V4_AC: Values = &[("L", "Low"), ("H", "High")];
const V4_AT: Values = &[("N", "None"), ("P", "Present")];
const V4_PR: Values = &[("N", "None"), ("L", "Low"), ("H", "High")];
const V4_UI: Values = &[("N", "None"), ("P", "Passive"), ("A", "Active")];
const V4_IMPACT: Values = &[("H", "High"), ("L", "Low"), ("N", "None")];
const V4_E: Values = &[
    ("X", "Not defined"),
    ("A", "Attacked"),
    ("P", "Proof of concept"),
    ("U", "Unreported"),
];
const V4_REQ: Values = &[
    ("X", "Not defined"),
    ("H", "High"),
    ("M", "Medium"),
    ("L", "Low"),
];
const V4_MAV: Values = &[
    ("X", "Not defined"),
    ("N", "Network"),
    ("A", "Adjacent"),
    ("L", "Local"),
    ("P", "Physical"),
];
const V4_MAC: Values = &[("X", "Not defined"), ("L", "Low"), ("H", "High")];
const V4_MAT: Values = &[("X", "Not defined"), ("N", "None"), ("P", "Present")];
const V4_MPR: Values = &[
    ("X", "Not defined"),
    ("N", "None"),
    ("L", "Low"),
    ("H", "High"),
];
const V4_MUI: Values = &[
    ("X", "Not defined"),
    ("N", "None"),
    ("P", "Passive"),
    ("A", "Active"),
];
const V4_MIMPACT: Values = &[
    ("X", "Not defined"),
    ("H", "High"),
    ("L", "Low"),
    ("N", "None"),
];
const V4_MSAFETY: Values = &[
    ("X", "Not defined"),
    ("S", "Safety"),
    ("H", "High"),
    ("L", "Low"),
    ("N", "None"),
];

/// Number of mandatory base metrics at the start of [`CVSS4_METRICS`].
pub const CVSS4_BASE: usize = 11;

/// Every CVSS v4.0 metric in the order a vector must list them: 11 base, 1
/// threat, 14 environmental, 6 supplemental. Optional metrics list `X` first.
pub const CVSS4_METRICS: [Cvss4MetricSpec; 32] = [
    spec("AV", "Attack Vector", V4_AV),
    spec("AC", "Attack Complexity", V4_AC),
    spec("AT", "Attack Requirements", V4_AT),
    spec("PR", "Privileges Required", V4_PR),
    spec("UI", "User Interaction", V4_UI),
    spec("VC", "Vulnerable System Confidentiality", V4_IMPACT),
    spec("VI", "Vulnerable System Integrity", V4_IMPACT),
    spec("VA", "Vulnerable System Availability", V4_IMPACT),
    spec("SC", "Subsequent System Confidentiality", V4_IMPACT),
    spec("SI", "Subsequent System Integrity", V4_IMPACT),
    spec("SA", "Subsequent System Availability", V4_IMPACT),
    spec("E", "Exploit Maturity", V4_E),
    spec("CR", "Confidentiality Requirement", V4_REQ),
    spec("IR", "Integrity Requirement", V4_REQ),
    spec("AR", "Availability Requirement", V4_REQ),
    spec("MAV", "Modified Attack Vector", V4_MAV),
    spec("MAC", "Modified Attack Complexity", V4_MAC),
    spec("MAT", "Modified Attack Requirements", V4_MAT),
    spec("MPR", "Modified Privileges Required", V4_MPR),
    spec("MUI", "Modified User Interaction", V4_MUI),
    spec("MVC", "Modified Vulnerable Confidentiality", V4_MIMPACT),
    spec("MVI", "Modified Vulnerable Integrity", V4_MIMPACT),
    spec("MVA", "Modified Vulnerable Availability", V4_MIMPACT),
    spec("MSC", "Modified Subsequent Confidentiality", V4_MIMPACT),
    spec("MSI", "Modified Subsequent Integrity", V4_MSAFETY),
    spec("MSA", "Modified Subsequent Availability", V4_MSAFETY),
    spec(
        "S",
        "Safety",
        &[("X", "Not defined"), ("N", "Negligible"), ("P", "Present")],
    ),
    spec(
        "AU",
        "Automatable",
        &[("X", "Not defined"), ("N", "No"), ("Y", "Yes")],
    ),
    spec(
        "R",
        "Recovery",
        &[
            ("X", "Not defined"),
            ("A", "Automatic"),
            ("U", "User"),
            ("I", "Irrecoverable"),
        ],
    ),
    spec(
        "V",
        "Value Density",
        &[
            ("X", "Not defined"),
            ("D", "Diffuse"),
            ("C", "Concentrated"),
        ],
    ),
    spec(
        "RE",
        "Response Effort",
        &[
            ("X", "Not defined"),
            ("L", "Low"),
            ("M", "Moderate"),
            ("H", "High"),
        ],
    ),
    spec(
        "U",
        "Provider Urgency",
        &[
            ("X", "Not defined"),
            ("Clear", "Clear"),
            ("Green", "Green"),
            ("Amber", "Amber"),
            ("Red", "Red"),
        ],
    ),
];

/// Structured CVSS v4.0 metrics. Each entry is a position in the value list of
/// the matching [`CVSS4_METRICS`] entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cvss4Metrics {
    picked: [u8; 32],
}

impl Default for Cvss4Metrics {
    /// The same starting point as the 3.1 calculator: reachable over the
    /// network with low confidentiality and integrity impact.
    fn default() -> Self {
        let mut m = Self { picked: [0; 32] };
        for key in ["VC", "VI"] {
            m.set_key(key, "L");
        }
        for key in ["VA", "SC", "SI", "SA"] {
            m.set_key(key, "N");
        }
        m
    }
}

impl Cvss4Metrics {
    /// The code chosen for the metric at `index`.
    pub fn code(&self, index: usize) -> &'static str {
        CVSS4_METRICS[index].values[usize::from(self.picked[index])].0
    }

    /// Chooses `code` for the metric at `index`. Unknown codes change nothing.
    pub fn set(&mut self, index: usize, code: &str) {
        if let Some(p) = CVSS4_METRICS[index].values.iter().position(|v| v.0 == code) {
            self.picked[index] = p as u8;
        }
    }

    fn set_key(&mut self, key: &str, code: &str) {
        if let Some(index) = CVSS4_METRICS.iter().position(|s| s.key == key) {
            self.set(index, code);
        }
    }

    /// The canonical vector, leaving out metrics that are not defined.
    pub fn to_vector(self) -> String {
        let mut out = String::from("CVSS:4.0");
        for (index, spec) in CVSS4_METRICS.iter().enumerate() {
            let code = self.code(index);
            if code != "X" {
                out.push('/');
                out.push_str(spec.key);
                out.push(':');
                out.push_str(code);
            }
        }
        out
    }

    pub fn from_vector(vector: &str) -> Option<Self> {
        parse_cvss4(vector.trim()).ok()
    }

    fn named(&self, key: &str) -> &'static str {
        CVSS4_METRICS
            .iter()
            .position(|s| s.key == key)
            .map_or("X", |index| self.code(index))
    }

    /// The value that counts for scoring (`m()` in the reference): a modified
    /// metric replaces its base metric, and undefined threat and requirement
    /// metrics take their worst case.
    fn effective(&self, key: &str) -> &'static str {
        let selected = self.named(key);
        match (key, selected) {
            ("E", "X") => "A",
            ("CR" | "IR" | "AR", "X") => "H",
            _ => match CVSS4_METRICS
                .iter()
                .position(|s| s.key.strip_prefix('M') == Some(key))
                .map(|index| self.code(index))
            {
                Some(modified) if modified != "X" => modified,
                _ => selected,
            },
        }
    }

    /// The MacroVector as the levels of EQ1 to EQ6.
    fn macro_vector(&self) -> [u8; 6] {
        let is = |key: &str, code: &str| self.effective(key) == code;
        let network = [is("AV", "N"), is("PR", "N"), is("UI", "N")];
        let eq1 = if network.iter().all(|x| *x) {
            0
        } else if network.iter().any(|x| *x) && !is("AV", "P") {
            1
        } else {
            2
        };
        let eq2 = u8::from(!(is("AC", "L") && is("AT", "N")));
        let eq3 = if is("VC", "H") && is("VI", "H") {
            0
        } else if is("VC", "H") || is("VI", "H") || is("VA", "H") {
            1
        } else {
            2
        };
        let eq4 = if is("MSI", "S") || is("MSA", "S") {
            0
        } else if is("SC", "H") || is("SI", "H") || is("SA", "H") {
            1
        } else {
            2
        };
        let eq5 = match self.effective("E") {
            "A" => 0,
            "P" => 1,
            _ => 2,
        };
        let eq6 = u8::from(
            !((is("CR", "H") && is("VC", "H"))
                || (is("IR", "H") && is("VI", "H"))
                || (is("AR", "H") && is("VA", "H"))),
        );
        [eq1, eq2, eq3, eq4, eq5, eq6]
    }

    /// The 0.0 to 10.0 score (`cvss_score` in the reference). The arithmetic
    /// keeps the reference's order of operations so rounding agrees with it.
    pub fn score(&self) -> f64 {
        if ["VC", "VI", "VA", "SC", "SI", "SA"]
            .iter()
            .all(|key| self.effective(key) == "N")
        {
            return 0.0;
        }
        let eqs = self.macro_vector();
        let [eq1, eq2, eq3, eq4, eq5, eq6] = eqs.map(usize::from);
        // Every MacroVector that `macro_vector` can produce is in the table.
        let Some(value) = v4_lookup(eqs) else {
            return 0.0;
        };

        // Score of the next lower MacroVector for each equivalence set.
        let lower = |index: usize| {
            let mut next = eqs;
            next[index] += 1;
            v4_lookup(next)
        };
        let lower_eq3eq6 = match (eq3, eq6) {
            (0, 0) => {
                let (left, right) = (lower(5), lower(2));
                match (left, right) {
                    (Some(l), Some(r)) if l > r => left,
                    _ => right,
                }
            }
            (1, 0) => lower(5),
            (0 | 1, _) => lower(2),
            _ => {
                let mut next = eqs;
                next[2] += 1;
                next[5] += 1;
                v4_lookup(next)
            }
        };

        // Severity distance from the first highest vector of this MacroVector
        // that is at least as severe in every metric.
        const ORDER: [&str; 14] = [
            "AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR",
        ];
        let own = ORDER.map(|key| v4_level(key, self.effective(key)));
        let mut distance = [0.0_f64; 14];
        'search: for a in V4_MAX_EQ1[eq1] {
            for b in V4_MAX_EQ2[eq2] {
                for c in V4_MAX_EQ3EQ6[eq3][eq6] {
                    for d in V4_MAX_EQ4[eq4] {
                        for e in V4_MAX_EQ5[eq5] {
                            let parts = [*a, *b, *c, *d, *e];
                            for (n, key) in ORDER.iter().enumerate() {
                                let max = parts
                                    .iter()
                                    .flat_map(|p| p.split('/'))
                                    .filter_map(|p| p.split_once(':'))
                                    .find(|(k, _)| k == key)
                                    .map_or("", |(_, v)| v);
                                distance[n] = own[n] - v4_level(key, max);
                            }
                            if distance.iter().all(|d| *d >= 0.0) {
                                break 'search;
                            }
                        }
                    }
                }
            }
        }
        let [av, pr, ui, ac, at, vc, vi, va, sc, si, sa, cr, ir, ar] = distance;

        const STEP: f64 = 0.1;
        // (next lower score, current distance, depth). EQ5 never moves the
        // score but still counts towards the mean.
        let sets = [
            (lower(0), av + pr + ui, V4_DEPTH_EQ1[eq1] * STEP),
            (lower(1), ac + at, V4_DEPTH_EQ2[eq2] * STEP),
            (
                lower_eq3eq6,
                vc + vi + va + cr + ir + ar,
                V4_DEPTH_EQ3EQ6[eq3][eq6] * STEP,
            ),
            (lower(3), sc + si + sa, V4_DEPTH_EQ4[eq4] * STEP),
            (lower(4), 0.0, 1.0),
        ];
        let mut existing = 0_u8;
        let mut total = 0.0;
        for (next, current, depth) in sets {
            if let Some(next) = next {
                existing += 1;
                total += (value - next) * (current / depth);
            }
        }
        let mean = if existing == 0 {
            0.0
        } else {
            total / f64::from(existing)
        };
        ((value - mean).clamp(0.0, 10.0) * 10.0).round() / 10.0
    }
}

/// How far a metric value sits below the most severe one (the `*_levels`
/// tables in the reference).
fn v4_level(key: &str, code: &str) -> f64 {
    match (key, code) {
        ("AV", "A") | ("PR", "L") | ("UI", "P") | ("AC", "H") | ("AT", "P") => 0.1,
        ("AV", "L") | ("PR", "H") | ("UI", "A") => 0.2,
        ("AV", "P") => 0.3,
        ("VC" | "VI" | "VA", "L") | ("CR" | "IR" | "AR", "M") => 0.1,
        ("VC" | "VI" | "VA", "N") | ("CR" | "IR" | "AR", "L") => 0.2,
        ("SC" | "SI" | "SA", "H") => 0.1,
        ("SC" | "SI" | "SA", "L") => 0.2,
        ("SC" | "SI" | "SA", "N") => 0.3,
        _ => 0.0,
    }
}

fn v4_lookup(eqs: [u8; 6]) -> Option<f64> {
    let key = eqs.map(|d| b'0' + d);
    V4_LOOKUP
        .binary_search_by(|(k, _)| k.as_bytes().cmp(&key[..]))
        .ok()
        .map(|i| V4_LOOKUP[i].1)
}

/// Parses a `CVSS:4.0/` vector with the rules of the specification: the 11 base
/// metrics are required and every metric keeps its place in the order.
fn parse_cvss4(v: &str) -> Result<Cvss4Metrics, String> {
    let body = v
        .strip_prefix("CVSS:4.0/")
        .ok_or_else(|| "CVSS 4.0 vector must start with CVSS:4.0/.".to_owned())?;
    let mut metrics = Cvss4Metrics { picked: [0; 32] };
    let mut next = 0;
    for part in body.split('/') {
        let (key, value) = part
            .split_once(':')
            .ok_or_else(|| format!("\"{part}\" is not a metric like AV:N."))?;
        let index = CVSS4_METRICS
            .iter()
            .position(|s| s.key == key)
            .ok_or_else(|| format!("Unknown CVSS 4.0 metric {key}."))?;
        if index < next {
            return Err(format!("{key} is repeated or out of order."));
        }
        if index > next && next < CVSS4_BASE {
            return Err(format!("Missing {}.", CVSS4_METRICS[next].key));
        }
        let picked = CVSS4_METRICS[index]
            .values
            .iter()
            .position(|x| x.0 == value)
            .ok_or_else(|| format!("{key}:{value} is not a valid value."))?;
        metrics.picked[index] = picked as u8;
        next = index + 1;
    }
    if next < CVSS4_BASE {
        return Err(format!("Missing {}.", CVSS4_METRICS[next].key));
    }
    Ok(metrics)
}

/// Score of the most severe vector in each of the 270 MacroVectors, sorted by
/// MacroVector (`cvss_lookup.js`).
const V4_LOOKUP: [(&str, f64); 270] = [
    ("000000", 10.0),
    ("000001", 9.9),
    ("000010", 9.8),
    ("000011", 9.5),
    ("000020", 9.5),
    ("000021", 9.2),
    ("000100", 10.0),
    ("000101", 9.6),
    ("000110", 9.3),
    ("000111", 8.7),
    ("000120", 9.1),
    ("000121", 8.1),
    ("000200", 9.3),
    ("000201", 9.0),
    ("000210", 8.9),
    ("000211", 8.0),
    ("000220", 8.1),
    ("000221", 6.8),
    ("001000", 9.8),
    ("001001", 9.5),
    ("001010", 9.5),
    ("001011", 9.2),
    ("001020", 9.0),
    ("001021", 8.4),
    ("001100", 9.3),
    ("001101", 9.2),
    ("001110", 8.9),
    ("001111", 8.1),
    ("001120", 8.1),
    ("001121", 6.5),
    ("001200", 8.8),
    ("001201", 8.0),
    ("001210", 7.8),
    ("001211", 7.0),
    ("001220", 6.9),
    ("001221", 4.8),
    ("002001", 9.2),
    ("002011", 8.2),
    ("002021", 7.2),
    ("002101", 7.9),
    ("002111", 6.9),
    ("002121", 5.0),
    ("002201", 6.9),
    ("002211", 5.5),
    ("002221", 2.7),
    ("010000", 9.9),
    ("010001", 9.7),
    ("010010", 9.5),
    ("010011", 9.2),
    ("010020", 9.2),
    ("010021", 8.5),
    ("010100", 9.5),
    ("010101", 9.1),
    ("010110", 9.0),
    ("010111", 8.3),
    ("010120", 8.4),
    ("010121", 7.1),
    ("010200", 9.2),
    ("010201", 8.1),
    ("010210", 8.2),
    ("010211", 7.1),
    ("010220", 7.2),
    ("010221", 5.3),
    ("011000", 9.5),
    ("011001", 9.3),
    ("011010", 9.2),
    ("011011", 8.5),
    ("011020", 8.5),
    ("011021", 7.3),
    ("011100", 9.2),
    ("011101", 8.2),
    ("011110", 8.0),
    ("011111", 7.2),
    ("011120", 7.0),
    ("011121", 5.9),
    ("011200", 8.4),
    ("011201", 7.0),
    ("011210", 7.1),
    ("011211", 5.2),
    ("011220", 5.0),
    ("011221", 3.0),
    ("012001", 8.6),
    ("012011", 7.5),
    ("012021", 5.2),
    ("012101", 7.1),
    ("012111", 5.2),
    ("012121", 2.9),
    ("012201", 6.3),
    ("012211", 2.9),
    ("012221", 1.7),
    ("100000", 9.8),
    ("100001", 9.5),
    ("100010", 9.4),
    ("100011", 8.7),
    ("100020", 9.1),
    ("100021", 8.1),
    ("100100", 9.4),
    ("100101", 8.9),
    ("100110", 8.6),
    ("100111", 7.4),
    ("100120", 7.7),
    ("100121", 6.4),
    ("100200", 8.7),
    ("100201", 7.5),
    ("100210", 7.4),
    ("100211", 6.3),
    ("100220", 6.3),
    ("100221", 4.9),
    ("101000", 9.4),
    ("101001", 8.9),
    ("101010", 8.8),
    ("101011", 7.7),
    ("101020", 7.6),
    ("101021", 6.7),
    ("101100", 8.6),
    ("101101", 7.6),
    ("101110", 7.4),
    ("101111", 5.8),
    ("101120", 5.9),
    ("101121", 5.0),
    ("101200", 7.2),
    ("101201", 5.7),
    ("101210", 5.7),
    ("101211", 5.2),
    ("101220", 5.2),
    ("101221", 2.5),
    ("102001", 8.3),
    ("102011", 7.0),
    ("102021", 5.4),
    ("102101", 6.5),
    ("102111", 5.8),
    ("102121", 2.6),
    ("102201", 5.3),
    ("102211", 2.1),
    ("102221", 1.3),
    ("110000", 9.5),
    ("110001", 9.0),
    ("110010", 8.8),
    ("110011", 7.6),
    ("110020", 7.6),
    ("110021", 7.0),
    ("110100", 9.0),
    ("110101", 7.7),
    ("110110", 7.5),
    ("110111", 6.2),
    ("110120", 6.1),
    ("110121", 5.3),
    ("110200", 7.7),
    ("110201", 6.6),
    ("110210", 6.8),
    ("110211", 5.9),
    ("110220", 5.2),
    ("110221", 3.0),
    ("111000", 8.9),
    ("111001", 7.8),
    ("111010", 7.6),
    ("111011", 6.7),
    ("111020", 6.2),
    ("111021", 5.8),
    ("111100", 7.4),
    ("111101", 5.9),
    ("111110", 5.7),
    ("111111", 5.7),
    ("111120", 4.7),
    ("111121", 2.3),
    ("111200", 6.1),
    ("111201", 5.2),
    ("111210", 5.7),
    ("111211", 2.9),
    ("111220", 2.4),
    ("111221", 1.6),
    ("112001", 7.1),
    ("112011", 5.9),
    ("112021", 3.0),
    ("112101", 5.8),
    ("112111", 2.6),
    ("112121", 1.5),
    ("112201", 2.3),
    ("112211", 1.3),
    ("112221", 0.6),
    ("200000", 9.3),
    ("200001", 8.7),
    ("200010", 8.6),
    ("200011", 7.2),
    ("200020", 7.5),
    ("200021", 5.8),
    ("200100", 8.6),
    ("200101", 7.4),
    ("200110", 7.4),
    ("200111", 6.1),
    ("200120", 5.6),
    ("200121", 3.4),
    ("200200", 7.0),
    ("200201", 5.4),
    ("200210", 5.2),
    ("200211", 4.0),
    ("200220", 4.0),
    ("200221", 2.2),
    ("201000", 8.5),
    ("201001", 7.5),
    ("201010", 7.4),
    ("201011", 5.5),
    ("201020", 6.2),
    ("201021", 5.1),
    ("201100", 7.2),
    ("201101", 5.7),
    ("201110", 5.5),
    ("201111", 4.1),
    ("201120", 4.6),
    ("201121", 1.9),
    ("201200", 5.3),
    ("201201", 3.6),
    ("201210", 3.4),
    ("201211", 1.9),
    ("201220", 1.9),
    ("201221", 0.8),
    ("202001", 6.4),
    ("202011", 5.1),
    ("202021", 2.0),
    ("202101", 4.7),
    ("202111", 2.1),
    ("202121", 1.1),
    ("202201", 2.4),
    ("202211", 0.9),
    ("202221", 0.4),
    ("210000", 8.8),
    ("210001", 7.5),
    ("210010", 7.3),
    ("210011", 5.3),
    ("210020", 6.0),
    ("210021", 5.0),
    ("210100", 7.3),
    ("210101", 5.5),
    ("210110", 5.9),
    ("210111", 4.0),
    ("210120", 4.1),
    ("210121", 2.0),
    ("210200", 5.4),
    ("210201", 4.3),
    ("210210", 4.5),
    ("210211", 2.2),
    ("210220", 2.0),
    ("210221", 1.1),
    ("211000", 7.5),
    ("211001", 5.5),
    ("211010", 5.8),
    ("211011", 4.5),
    ("211020", 4.0),
    ("211021", 2.1),
    ("211100", 6.1),
    ("211101", 5.1),
    ("211110", 4.8),
    ("211111", 1.8),
    ("211120", 2.0),
    ("211121", 0.9),
    ("211200", 4.6),
    ("211201", 1.8),
    ("211210", 1.7),
    ("211211", 0.7),
    ("211220", 0.8),
    ("211221", 0.2),
    ("212001", 5.3),
    ("212011", 2.4),
    ("212021", 1.4),
    ("212101", 2.4),
    ("212111", 1.2),
    ("212121", 0.5),
    ("212201", 1.0),
    ("212211", 0.3),
    ("212221", 0.1),
];

/// Highest severity vectors of EQ1 per level (`max_composed.js`).
const V4_MAX_EQ1: [&[&str]; 3] = [
    &["AV:N/PR:N/UI:N/"],
    &["AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"],
    &["AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"],
];

/// Highest severity vectors of EQ2 per level (`max_composed.js`).
const V4_MAX_EQ2: [&[&str]; 2] = [&["AC:L/AT:N/"], &["AC:H/AT:N/", "AC:L/AT:P/"]];

/// Highest severity vectors of EQ4 per level (`max_composed.js`).
const V4_MAX_EQ4: [&[&str]; 3] = [
    &["SC:H/SI:S/SA:S/"],
    &["SC:H/SI:H/SA:H/"],
    &["SC:L/SI:L/SA:L/"],
];

/// Highest severity vectors of EQ5 per level (`max_composed.js`).
const V4_MAX_EQ5: [&[&str]; 3] = [&["E:A/"], &["E:P/"], &["E:U/"]];

/// Highest severity vectors of the joint EQ3 and EQ6, indexed `[eq3][eq6]`.
/// EQ3 = 2 with EQ6 = 0 cannot occur.
const V4_MAX_EQ3EQ6: [[&[&str]; 2]; 3] = [
    [
        &["VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"],
        &[
            "VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/",
            "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/",
        ],
    ],
    [
        &[
            "VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/",
            "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/",
        ],
        &[
            "VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/",
            "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/",
            "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/",
            "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/",
            "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/",
        ],
    ],
    [&[], &["VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"]],
];

/// Depth of each MacroVector level in severity steps (`max_severity.js`).
const V4_DEPTH_EQ1: [f64; 3] = [1.0, 4.0, 5.0];
const V4_DEPTH_EQ2: [f64; 2] = [1.0, 2.0];
const V4_DEPTH_EQ4: [f64; 3] = [6.0, 5.0, 4.0];
const V4_DEPTH_EQ3EQ6: [[f64; 2]; 3] = [[7.0, 6.0], [8.0, 8.0], [0.0, 10.0]];

/// The qualitative rating for a 0.0-10.0 score (CVSS 3.1 table 14; CVSS 4.0
/// uses the same bands). `None` for 0.0.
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

    /// Scores in the fixture were computed by FIRST's reference calculator. It
    /// covers every MacroVector, plus threat, environmental, supplemental and
    /// no-impact cases.
    #[test]
    fn cvss4_scores_match_the_reference_calculator() {
        let fixture = include_str!("../tests/fixtures/cvss4_reference.tsv");
        let mut seen = std::collections::BTreeSet::new();
        for line in fixture.lines() {
            let (vector, expected) = line.split_once('\t').unwrap();
            let parsed = parse(vector).unwrap();
            assert_eq!(parsed.kind, CalcKind::Cvss40);
            assert_eq!(format!("{:.1}", parsed.score), expected, "{vector}");
            assert_eq!(normalize(vector).unwrap(), vector);
            seen.insert(Cvss4Metrics::from_vector(vector).unwrap().macro_vector());
        }
        assert_eq!(seen.len(), V4_LOOKUP.len());
        assert!(V4_LOOKUP.is_sorted_by(|a, b| a.0 < b.0));
    }

    #[test]
    fn cvss4_ratings_labels_and_canonical_form() {
        let none = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N";
        let parsed = parse(none).unwrap();
        assert_eq!((parsed.score, parsed.rating), (0.0, None));
        assert_eq!(parsed.label(), "CVSS 4.0");
        assert_eq!(parsed.short_label(), "CVSS 4.0");

        let explicit =
            "  CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/U:Amber ";
        assert_eq!(
            normalize(explicit).unwrap(),
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Amber"
        );
        assert_eq!(parse(explicit).unwrap().rating, Some(Severity::Critical));

        let start = Cvss4Metrics::default();
        assert_eq!(Cvss4Metrics::from_vector(&start.to_vector()), Some(start));
    }

    #[test]
    fn rejects_malformed_cvss4_vectors() {
        let base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N";
        let full = format!("{base}/SA:N");
        for (vector, message) in [
            (base.to_owned(), "Missing SA"),
            (full.replace("/AT:N", ""), "Missing AT"),
            (full.replace("AV:N/AC:L", "AC:L/AV:N"), "Missing AV"),
            (format!("{full}/AV:N"), "repeated or out of order"),
            (format!("{full}/CR:H/E:A"), "repeated or out of order"),
            (format!("{full}/MSC:S"), "MSC:S"),
            (full.replace("UI:N", "UI:R"), "UI:R"),
            (format!("{full}/RL:O"), "Unknown CVSS 4.0 metric RL"),
            (format!("{full}/"), "not a metric"),
        ] {
            let error = parse(&vector).unwrap_err();
            assert!(error.contains(message), "{vector}: {error}");
            assert!(normalize(&vector).is_err());
        }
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
