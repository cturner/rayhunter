use chrono::{DateTime, FixedOffset};

use super::analyzer::{Analyzer, AnalyzerMetadata, Event, EventType};
use super::information_element::{InformationElement, LteInformationElement};

/// The maximum valid timing advance (N_TA) value defined by 3GPP.
///
/// Per TS 36.213 §4.2.3, the timing advance N_TA (in units of 16 Ts) ranges
/// from 0 to 1282, corresponding to a maximum cell radius of ~100 km. The
/// 11-bit "Timing Advance Command" field of a MAC Random Access Response
/// (TS 36.321 §6.1.5) therefore carries a value in [0, 1282]; 1283..=2047 are
/// reserved and must never be emitted by a compliant eNodeB.
const MAX_VALID_TA: u16 = 1282;

/// Detects evidence of a rogue, fake, or non-compliant base station from the
/// timing advance reported in the MAC Random Access Response (diag log 0xB062).
///
/// A legitimate eNodeB commands a timing advance proportional to the UE's
/// propagation delay (round-trip distance). Two anomalies are broadly
/// associated with IMSI catchers and other SDR-based rogue cells:
///
///   * an out-of-range (reserved) N_TA value, which a standards-compliant cell
///     cannot emit; and
///   * a zero timing advance, a common fingerprint of a catcher that reports a
///     fixed/zero TA independent of the UE's actual distance.
pub struct TimingAdvanceAnalyzer;

impl Default for TimingAdvanceAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl TimingAdvanceAnalyzer {
    pub fn new() -> Self {
        Self
    }
}

impl Analyzer for TimingAdvanceAnalyzer {
    fn metadata() -> AnalyzerMetadata
    where
        Self: Sized,
    {
        AnalyzerMetadata {
            key: "timing_advance".into(),
            default_enabled: true,
            name: "Timing advance anomaly".into(),
            description: "Flags MAC Random Access Responses whose timing advance (N_TA) is \
                         out of the 3GPP valid range (reserved values 1283..=2047), or \
                         unexpectedly zero — both are fingerprints associated with fake or \
                         non-compliant base stations. A zero timing advance also occurs \
                         legitimately when the UE is very close to a real cell, so treat \
                         zero-TA alerts as a weaker signal than reserved-range alerts."
                .into(),
            version: 1,
        }
    }

    fn analyze_information_element(
        &mut self,
        ie: &InformationElement,
        _packet_num: usize,
        _timestamp: DateTime<FixedOffset>,
    ) -> Option<Event> {
        let ta = match ie {
            InformationElement::LTE(lte_ie) => match &**lte_ie {
                LteInformationElement::TimingAdvance { ta } => *ta,
                _ => return None,
            },
            _ => return None,
        };

        if ta > MAX_VALID_TA {
            // Reserved/invalid N_TA: a compliant eNodeB cannot emit this.
            return Some(Event {
                event_type: EventType::High,
                message: format!(
                    "Cell sent invalid timing advance N_TA = {ta} (valid range 0..=1282)"
                ),
            });
        }

        if ta == 0 {
            // Zero timing advance: common fake-BTS fingerprint, but also
            // legitimate for a very close cell.
            return Some(Event {
                event_type: EventType::Medium,
                message: "Cell reported zero timing advance".to_string(),
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::information_element::LteInformationElement;

    fn make_ie(ta: u16) -> InformationElement {
        InformationElement::LTE(Box::new(LteInformationElement::TimingAdvance { ta }))
    }

    #[test]
    fn flags_invalid_reserved_ta_as_high() {
        let mut analyzer = TimingAdvanceAnalyzer::new();
        let ev = analyzer
            .analyze_information_element(&make_ie(1283), 0, DateTime::default())
            .unwrap();
        assert_eq!(ev.event_type, EventType::High);
    }

    #[test]
    fn flags_zero_ta_as_medium() {
        let mut analyzer = TimingAdvanceAnalyzer::new();
        let ev = analyzer
            .analyze_information_element(&make_ie(0), 0, DateTime::default())
            .unwrap();
        assert_eq!(ev.event_type, EventType::Medium);
    }

    #[test]
    fn ignores_valid_ta_and_non_ta_elements() {
        let mut analyzer = TimingAdvanceAnalyzer::new();
        assert!(
            analyzer
                .analyze_information_element(&make_ie(1282), 0, DateTime::default())
                .is_none()
        );
        assert!(
            analyzer
                .analyze_information_element(&make_ie(37), 0, DateTime::default())
                .is_none()
        );
    }
}
