//! The term "information element" is used by 3GPP to describe "structural
//! elements containing single or multiple fields" in 2G/3G/4G/5G. We use
//! the term to refer to a structured, fully parsed message in any telcom
//! standard.

use crate::gsmtap::mac as gsmtap_mac;
use crate::gsmtap::{GsmtapMessage, GsmtapType, LteNasSubtype, LteRrcSubtype};
use deku::DekuContainerRead;
use pycrate_rs::nas::NASMessage;
use telcom_parser::{decode, lte_rrc};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum InformationElementError {
    #[error("Failed decoding RRC message")]
    RRCDecodingError(#[from] telcom_parser::ParsingError),
    #[error("Failed decoding NAS message")]
    NASDecodingError(#[from] pycrate_rs::nas::ParseError),
    #[error("Unsupported LTE RRC subtype {0:?}")]
    UnsupportedGsmtapType(GsmtapType),
}

#[derive(Debug)]
pub enum InformationElement {
    GSM,
    UMTS,
    // This element of the enum is substantially larger than the others,
    // so we box it to prevent the size of the enum (any variant) from blowing up.
    LTE(Box<LteInformationElement>),
    FiveG,
}

#[derive(Debug)]
pub enum LteInformationElement {
    DlCcch(lte_rrc::DL_CCCH_Message),
    // This element of the enum is substantially larger than the others,
    // so we box it to prevent the size of the enum (any variant) from blowing up.
    DlDcch(Box<lte_rrc::DL_DCCH_Message>),
    UlCcch(lte_rrc::UL_CCCH_Message),
    UlDcch(lte_rrc::UL_DCCH_Message),
    BcchBch(lte_rrc::BCCH_BCH_Message),
    BcchDlSch(lte_rrc::BCCH_DL_SCH_Message),
    PCCH(lte_rrc::PCCH_Message),
    MCCH(lte_rrc::MCCH_Message),
    ScMcch(lte_rrc::SC_MCCH_Message_r13),
    BcchBchMbms(lte_rrc::BCCH_BCH_Message_MBMS),
    BcchDlSchBr(lte_rrc::BCCH_DL_SCH_Message_BR),
    BcchDlSchMbms(lte_rrc::BCCH_DL_SCH_Message_MBMS),
    SbcchSlBch(lte_rrc::SBCCH_SL_BCH_Message),
    SbcchSlBchV2x(lte_rrc::SBCCH_SL_BCH_Message_V2X_r14),

    NAS(NASMessage),
    /// Timing advance (N_TA) extracted from the LTE MAC Random Access Response
    /// (log 0xB062), in units of 16 Ts (range 0..=1282).
    TimingAdvance {
        ta: u16,
    },
    // FIXME: unclear which message these "NB" types map to
    //DlCcchNb(),
    //DlDcchNb(),
    //UlCcchNb(),
    //UlDcchNb(),
    //BcchBchNb(),
    //BcchBchTddNb(),
    //BcchDlSchNb(),
    //PcchNb(),
    //ScMcchNb(),
}

impl TryFrom<&GsmtapMessage> for InformationElement {
    type Error = InformationElementError;

    fn try_from(gsmtap_msg: &GsmtapMessage) -> Result<Self, Self::Error> {
        match gsmtap_msg.header.gsmtap_type {
            GsmtapType::LteRrc(lte_rrc_subtype) => {
                use LteInformationElement as R;
                use LteRrcSubtype as L;
                let lte = match lte_rrc_subtype {
                    L::DlCcch => R::DlCcch(decode(&gsmtap_msg.payload)?),
                    L::DlDcch => R::DlDcch(Box::new(decode(&gsmtap_msg.payload)?)),
                    L::UlCcch => R::UlCcch(decode(&gsmtap_msg.payload)?),
                    L::UlDcch => R::UlDcch(decode(&gsmtap_msg.payload)?),
                    L::BcchBch => R::BcchBch(decode(&gsmtap_msg.payload)?),
                    L::BcchDlSch => R::BcchDlSch(decode(&gsmtap_msg.payload)?),
                    L::PCCH => R::PCCH(decode(&gsmtap_msg.payload)?),
                    L::MCCH => R::MCCH(decode(&gsmtap_msg.payload)?),
                    L::ScMcch => R::ScMcch(decode(&gsmtap_msg.payload)?),
                    L::BcchBchMbms => R::BcchBchMbms(decode(&gsmtap_msg.payload)?),
                    L::BcchDlSchBr => R::BcchDlSchBr(decode(&gsmtap_msg.payload)?),
                    L::BcchDlSchMbms => R::BcchDlSchMbms(decode(&gsmtap_msg.payload)?),
                    L::SbcchSlBch => R::SbcchSlBch(decode(&gsmtap_msg.payload)?),
                    L::SbcchSlBchV2x => R::SbcchSlBchV2x(decode(&gsmtap_msg.payload)?),
                    _ => {
                        return Err(InformationElementError::UnsupportedGsmtapType(
                            gsmtap_msg.header.gsmtap_type,
                        ));
                    }
                };
                Ok(InformationElement::LTE(Box::new(lte)))
            }
            GsmtapType::LteNas(LteNasSubtype::Plain) => {
                let msg = NASMessage::parse(&gsmtap_msg.payload)?;
                Ok(InformationElement::LTE(Box::new(
                    LteInformationElement::NAS(msg),
                )))
            }
            GsmtapType::LteMacFramed => {
                // The MAC GSMTAP payload for a RACH attempt is
                // `Header (3B) | tag 0x01 | ETRAPIDSubheader | RACHResponse`.
                // Extract the 11-bit timing advance (N_TA) from the RACHResponse.
                let ta = extract_rach_timing_advance(&gsmtap_msg.payload).ok_or_else(|| {
                    InformationElementError::UnsupportedGsmtapType(gsmtap_msg.header.gsmtap_type)
                })?;
                Ok(InformationElement::LTE(Box::new(
                    LteInformationElement::TimingAdvance { ta },
                )))
            }
            _ => Err(InformationElementError::UnsupportedGsmtapType(
                gsmtap_msg.header.gsmtap_type,
            )),
        }
    }
}

/// Parse the timing advance (N_TA) out of a MAC RACH GSMTAP payload.
///
/// The payload produced by [`crate::gsmtap::mac::mac_subpacket_to_gsmtap`] for a
/// RACH attempt is: `Header (3B) | tag 0x01 | ETRAPIDSubheader | RACHResponse`.
/// We re-parse the trailing `RACHResponse` and return its 11-bit `tac`.
fn extract_rach_timing_advance(payload: &[u8]) -> Option<u16> {
    use gsmtap_mac::{ETRAPIDSubheader, RACHResponse};

    // 3-byte Header + 1-byte tag.
    let after_header = 4;
    // Validate the ETRAPIDSubheader parses (bit-packed: extended 1 + type 1 +
    // rapid 6 = 8 bits, i.e. exactly 1 byte) before reading the RACHResponse.
    ETRAPIDSubheader::from_bytes((payload, after_header * 8)).ok()?;

    // ETRAPIDSubheader is bit-packed (extended 1 + type 1 + rapid 6 = 8 bits),
    // so it consumes exactly 1 byte.
    let rach_offset = (after_header + 1) * 8;
    let rach = RACHResponse::from_bytes((payload, rach_offset)).ok()?.1;
    Some(rach.tac)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::diag::diaglog::mac::Packet;
    use crate::diag::diaglog::mac::test::mac_rach_test_packets_from_scat;
    use crate::gsmtap::mac::mac_subpacket_to_gsmtap;

    fn tac_from_packet(packet: &Packet) -> Option<u16> {
        let subpacket = packet.subpackets.first()?;
        let msg = mac_subpacket_to_gsmtap(&subpacket.body).ok()??;
        extract_rach_timing_advance(&msg.payload)
    }

    #[test]
    fn extracts_timing_advance_from_rach_gsmtap() {
        // SCAT's RACH test packets 0 and 1 carry ta = 4 and 11 and include all
        // of msg1/msg2/msg3, so they produce a GSMTAP message. (Later packets
        // have msg_bitmask excluding msg3 and yield no GSMTAP frame.)
        let packets = mac_rach_test_packets_from_scat();
        assert_eq!(tac_from_packet(&packets[0]), Some(4));
        assert_eq!(tac_from_packet(&packets[1]), Some(11));
    }

    #[test]
    fn timing_advance_information_element_round_trip() {
        // A full Message::Log -> gsmtap parse -> InformationElement trip should
        // land TimingAdvance rather than UnsupportedGsmtapType.
        let packets = mac_rach_test_packets_from_scat();
        let subpacket = &packets[0].subpackets[0];
        let msg = mac_subpacket_to_gsmtap(&subpacket.body).unwrap().unwrap();
        let ie = InformationElement::try_from(&msg).unwrap();
        match ie {
            InformationElement::LTE(inner) => {
                assert!(matches!(
                    &*inner,
                    LteInformationElement::TimingAdvance { ta: 4 }
                ));
            }
            _ => panic!("expected LTE TimingAdvance element"),
        }
    }
}
