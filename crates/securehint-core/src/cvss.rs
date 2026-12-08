use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CvssSeverity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CvssEvaluation {
    pub version: String,
    pub base_score: f64,
    pub severity: CvssSeverity,
}

pub fn evaluate_cvss_vector(vector: &str) -> Option<CvssEvaluation> {
    if vector.starts_with("CVSS:3.") {
        let parsed = cvss::v3::Base::from_str(vector).ok()?;
        let score = parsed.score().value();
        return Some(CvssEvaluation {
            version: "3.x".to_string(),
            base_score: score,
            severity: score_to_severity(score),
        });
    }
    if vector.starts_with("CVSS:4.0") {
        let parsed = cvss::v4::Vector::from_str(vector).ok()?;
        let score = parsed.score().value();
        return Some(CvssEvaluation {
            version: "4.0".to_string(),
            base_score: score,
            severity: score_to_severity(score),
        });
    }
    None
}

pub fn score_to_severity(score: f64) -> CvssSeverity {
    if score >= 9.0 {
        CvssSeverity::Critical
    } else if score >= 7.0 {
        CvssSeverity::High
    } else if score >= 4.0 {
        CvssSeverity::Medium
    } else {
        CvssSeverity::Low
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_cvss_v3() {
        let res = evaluate_cvss_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            .expect("should parse CVSS 3.1");
        assert_eq!(res.version, "3.x");
        assert!((res.base_score - 9.8).abs() < 0.01);
        assert_eq!(res.severity, CvssSeverity::Critical);
    }

    #[test]
    fn evaluates_cvss_v4() {
        let res = evaluate_cvss_vector(
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        )
        .expect("should parse CVSS 4.0");
        assert_eq!(res.version, "4.0");
        assert!(res.base_score >= 9.0);
        assert_eq!(res.severity, CvssSeverity::Critical);
    }
}
