//! Diag protocol serialization/deserialization

use crc::{Algorithm, Crc};
use deku::prelude::*;

use crate::hdlc::{self, hdlc_decapsulate};
use log::warn;
use thiserror::Error;

pub mod diaglog;

pub mod qrtr;

use diaglog::{LogBody, Timestamp};

pub const MESSAGE_TERMINATOR: u8 = 0x7e;
pub const MESSAGE_ESCAPE_CHAR: u8 = 0x7d;

pub const ESCAPED_MESSAGE_TERMINATOR: u8 = 0x5e;
pub const ESCAPED_MESSAGE_ESCAPE_CHAR: u8 = 0x5d;

#[derive(Debug, Clone, DekuWrite)]
pub struct RequestContainer {
    pub data_type: DataType,
    #[deku(skip)]
    pub use_mdm: bool,
    #[deku(skip, cond = "!*use_mdm")]
    pub mdm_field: i32,
    pub hdlc_encapsulated_request: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, DekuWrite)]
#[deku(id_type = "u32")]
pub enum Request {
    #[deku(id = "115")]
    LogConfig(LogConfigRequest),

    // DIAG_CMD_DIAG_SUBSYS (0x4B) / DIAG_SS_DIAG (0x12) / DIAG_CMD_OP_HDLC_DISABLE (0x218).
    // The 4-byte diag_pkt_header_t encodes as a single little-endian u32:
    //   cmd_code(0x4B) | subsys_id(0x12)<<8 | subsys_cmd_code(0x218)<<16
    // = 0x0218124B, i.e. bytes 4B 12 18 02. No trailing payload.
    //
    // Newer Qualcomm diag drivers (4.14/4.19, X55-class over MHI/PCIe) HDLC
    // encode responses by default (diagfwd.c encode_rsp_and_send). Sending this
    // switches the session to the plain 0x7e diag_pkt_frame_t framing
    // (pack_rsp_and_send) that rayhunter/QCSuper know how to parse.
    #[deku(id = "0x0218124B")]
    HdlcDisable,
}

#[derive(Debug, Clone, PartialEq, DekuWrite)]
#[deku(id_type = "u32", endian = "little")]
pub enum LogConfigRequest {
    #[deku(id = "1")]
    RetrieveIdRanges,

    #[deku(id = "3")]
    SetMask {
        log_type: u32,
        log_mask_bitsize: u32,
        log_mask: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(id_type = "u32", endian = "little")]
pub enum DataType {
    #[deku(id = "32")]
    UserSpace,
    #[deku(id_pat = "_")]
    Other(u32),
}

#[derive(Debug, Clone, PartialEq, Error)]
pub enum DiagParsingError {
    #[error("Failed to parse Message: {0}, data: {1:?}")]
    MessageParsingError(deku::DekuError, Vec<u8>),
    #[error("HDLC decapsulation of message failed: {0}, data: {1:?}")]
    HdlcDecapsulationError(hdlc::HdlcError, Vec<u8>),
}

// this is sorta based on the params qcsuper uses, plus what seems to be used in
// https://github.com/fgsect/scat/blob/f1538b397721df3ab8ba12acd26716abcf21f78b/util.py#L47
pub const CRC_CCITT_ALG: Algorithm<u16> = Algorithm {
    poly: 0x1021,
    init: 0xffff,
    refin: true,
    refout: true,
    width: 16,
    xorout: 0xffff,
    check: 0x2189,
    residue: 0x0000,
};

pub const CRC_CCITT: Crc<u16> = Crc::<u16>::new(&CRC_CCITT_ALG);
#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
pub struct MessagesContainer {
    pub data_type: DataType,
    pub num_messages: u32,
    #[deku(count = "num_messages")]
    pub messages: Vec<HdlcEncapsulatedMessage>,
}

/// `diag_get_remote()` returns the negated bridge index for modem-ish procs
/// (`MDM=-1`, `MDM2=-2`, `QSC=-5`), otherwise `0`. As a `u32` this is >= 0xFFFF
/// 0000, which can never be a valid tuple length for a delivered diag item.
/// This is the per-item discriminator between a proc-0 entry `[u32 len][data]`
/// and a remote-proc entry `[u32 remote_token][u32 len][data]`.
const REMOTE_TOKEN_MIN: u32 = 0xFFFF_0000;

impl MessagesContainer {
    /// Parse a memory-device read container by hand, bounded by the buffer.
    ///
    /// The kernel diag driver (`diag_md_copy_to_user`) emits `[u32 data_type]
    /// [u32 num_data]` followed by `num_data` entries of `[u32 len][data]`
    /// (proc 0) or `[u32 remote_token][u32 len][data]` (remote proc). The
    /// derived `DekuRead` path is unsafe for hostile-length inputs: some
    /// containers (notably `DCI_LOG_MASKS` 0x100 / `DCI_EVENT_MASKS` 0x200)
    /// store mask-table data where `num_data` lives, so the derived parser
    /// read a garbage count and overflowed the `Vec` capacity (panic). We
    /// parse incrementally, capping the entry count and each item length by
    /// the bytes actually remaining, and skipping any leading remote token.
    pub fn parse(buf: &[u8]) -> Result<Self, deku::DekuError> {
        use deku::DekuError;
        const W: usize = std::mem::size_of::<u32>();

        if buf.len() < 2 * W {
            return Err(DekuError::Incomplete(deku::error::NeedSize::new(
                (2 * W) * 8,
            )));
        }

        let dt = u32::from_le_bytes(buf[0..W].try_into().unwrap());
        let data_type = if dt == 32 {
            DataType::UserSpace
        } else {
            DataType::Other(dt)
        };

        let num_messages = u32::from_le_bytes(buf[W..2 * W].try_into().unwrap());
        // A message entry is at least its own `u32` length prefix, so the
        // count can never exceed the remaining buffer divided by 4.
        let max_messages = ((buf.len() - 2 * W) / W) as u32;
        let num_messages = num_messages.min(max_messages);

        let mut off = 2 * W;
        let mut messages = Vec::with_capacity(num_messages as usize);
        for _ in 0..num_messages {
            if off + W > buf.len() {
                break;
            }
            let mut word = u32::from_le_bytes(buf[off..off + W].try_into().unwrap());
            off += W;

            // A leading remote_token (a small negative int, e.g. -1/-2/-5 for
            // the modem procs) precedes the real length on remote-proc items.
            if word >= REMOTE_TOKEN_MIN {
                if off + W > buf.len() {
                    break;
                }
                word = u32::from_le_bytes(buf[off..off + W].try_into().unwrap());
                off += W;
            }

            let len = (word as usize).min(buf.len() - off);
            let data = buf[off..off + len].to_vec();
            off += len;
            messages.push(HdlcEncapsulatedMessage {
                len: len as u32,
                data,
            });
        }

        Ok(MessagesContainer {
            data_type,
            num_messages,
            messages,
        })
    }

    pub fn messages(&self) -> Vec<Result<Message, DiagParsingError>> {
        let mut result = Vec::new();
        for msg in &self.messages {
            for sub_msg in msg.data.split_inclusive(|&b| b == MESSAGE_TERMINATOR) {
                result.push(Message::from_hdlc(sub_msg));
            }
        }
        result
    }
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
pub struct HdlcEncapsulatedMessage {
    pub len: u32,
    #[deku(count = "len")]
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(id_type = "u8")]
pub enum Message {
    #[deku(id = "16")]
    Log {
        pending_msgs: u8,
        outer_length: u16,
        inner_length: u16,
        log_type: u16,
        timestamp: Timestamp,
        // pass the log type and log length (inner_length - (sizeof(log_type) + sizeof(timestamp)))
        #[deku(ctx = "*log_type, inner_length.saturating_sub(12)")]
        body: LogBody,
    },

    // kinda unpleasant deku hackery here. deku expects an enum's variant to be
    // right before its data, but in this case, a status value comes between the
    // variants and the data. so we need to use deku's context (ctx) feature to
    // pass those opcodes down to their respective parsers.
    #[deku(id_pat = "_")]
    Response {
        opcode1: u8, // the "id" (from deku's POV) gets parsed into this field
        opcode2: u8,
        opcode3: u8,
        opcode4: u8,
        subopcode: u32,
        status: u32,
        #[deku(ctx = "u32::from_le_bytes([*opcode1, *opcode2, *opcode3, *opcode4]), *subopcode")]
        payload: ResponsePayload,
    },
}

impl Message {
    pub fn from_hdlc(data: &[u8]) -> Result<Message, DiagParsingError> {
        match hdlc_decapsulate(data, &CRC_CCITT) {
            Ok(data) => match Message::from_bytes((&data, 0)) {
                Ok(((leftover_bytes, _), res)) => {
                    if !leftover_bytes.is_empty() {
                        warn!(
                            "warning: {} leftover bytes when parsing Message",
                            leftover_bytes.len()
                        );
                    }
                    Ok(res)
                }
                Err(e) => Err(DiagParsingError::MessageParsingError(e, data)),
            },
            Err(err) => Err(DiagParsingError::HdlcDecapsulationError(err, data.to_vec())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(ctx = "opcode: u32, subopcode: u32", id = "opcode")]
pub enum ResponsePayload {
    #[deku(id = "115")]
    LogConfig(#[deku(ctx = "subopcode")] LogConfigResponse),
}

#[derive(Debug, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(ctx = "subopcode: u32", id = "subopcode")]
pub enum LogConfigResponse {
    #[deku(id = "1")]
    RetrieveIdRanges { log_mask_sizes: [u32; 16] },

    #[deku(id = "3")]
    SetMask,
}

pub fn build_log_mask_request(
    log_type: u32,
    log_mask_bitsize: u32,
    accepted_log_codes: &[u32],
) -> Request {
    let mut current_byte: u8 = 0;
    let mut num_bits_written: u8 = 0;
    let mut log_mask: Vec<u8> = vec![];
    for i in 0..log_mask_bitsize {
        let log_code: u32 = (log_type << 12) | i;
        if accepted_log_codes.contains(&log_code) {
            current_byte |= 1 << num_bits_written;
        }
        num_bits_written += 1;

        if num_bits_written == 8 || i == log_mask_bitsize - 1 {
            log_mask.push(current_byte);
            current_byte = 0;
            num_bits_written = 0;
        }
    }

    Request::LogConfig(LogConfigRequest::SetMask {
        log_type,
        log_mask_bitsize,
        log_mask,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u32s(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn proc0_container_single_item() {
        // [dt=0x20][num=1][len=3]["abc"]
        let mut buf = u32s(&[0x20, 1, 3]);
        buf.extend_from_slice(b"abc");
        let c = MessagesContainer::parse(&buf).unwrap();
        assert_eq!(c.data_type, DataType::UserSpace);
        assert_eq!(c.num_messages, 1);
        assert_eq!(c.messages.len(), 1);
        assert_eq!(&c.messages[0].data[..], b"abc");
    }

    #[test]
    fn remote_item_with_token_is_stripped() {
        // [dt=0x20][num=1][remote_token=0xFFFFFFFF][len=3]["abc"]
        let mut buf = u32s(&[0x20, 1, 0xFFFF_FFFF, 3]);
        buf.extend_from_slice(b"abc");
        let c = MessagesContainer::parse(&buf).unwrap();
        assert_eq!(c.messages.len(), 1);
        assert_eq!(&c.messages[0].data[..], b"abc");
    }

    #[test]
    fn hostile_count_does_not_panic() {
        // 0x100 DCI_LOG_MASKS container: 8232 bytes of mask data — the word
        // after data_type is mask data, not a real message count. The old
        // derived parser read it as num_messages and overflowed Vec capacity.
        let mut buf = u32s(&[0x100, 0xFFFF_FFFF]);
        buf.extend_from_slice(&vec![0xAAu8; 8232]);
        let c = MessagesContainer::parse(&buf);
        assert!(c.is_ok());
        let c = c.unwrap();
        assert_eq!(c.data_type, DataType::Other(0x100));
        // count is capped to what the buffer can hold, so no huge allocation.
        assert!(c.messages.len() <= buf.len() / 4);
    }

    #[test]
    fn short_buffer_is_incomplete() {
        let buf = u32s(&[0x20]);
        assert!(MessagesContainer::parse(&buf).is_err());
    }

    #[test]
    fn item_len_is_bounded_to_buffer() {
        // [dt=0x20][num=1][len=0x00FFFFFF][...] — len exceeds the buffer but
        // is below the remote-token threshold, so it is treated as a length
        // and must be clamped rather than over-read.
        let mut buf = u32s(&[0x20, 1, 0x00FF_FFFF]);
        buf.extend_from_slice(&[1, 2, 3]);
        let c = MessagesContainer::parse(&buf).unwrap();
        // len is clamped to remaining bytes, never over-read.
        assert_eq!(c.messages[0].data.len(), 3);
    }
}
