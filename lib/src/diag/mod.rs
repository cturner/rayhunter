//! Diag protocol serialization/deserialization

use crc::{Algorithm, Crc};
use deku::prelude::*;

use crate::hdlc::{self, hdlc_decapsulate};
use log::warn;
use thiserror::Error;

pub mod diaglog;

pub mod dci;

pub mod qrtr;

use diaglog::{LogBody, Timestamp};

/// Byte length of the argument run in a QSR4 terse message, derived from the
/// packed `num_size_args` byte (high nibble = bytes per arg, low = arg count).
fn qsr4_arg_byte_len(num_size_args: u8) -> usize {
    let arg_count = (num_size_args & 0x0f) as usize;
    let arg_size = ((num_size_args >> 4) & 0x0f) as usize;
    arg_count * arg_size
}

/// Byte length of the argument run in a Qsh trace payload. The `arg_count` byte
/// carries `num_args + 0x13` in the reference implementation; decode it back.
fn qsh_trace_arg_len(arg_count: u8) -> usize {
    let num_args = arg_count.saturating_sub(0x13) as usize;
    num_args * 4
}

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

    // DIAG_MULTI_RADIO_CMD_F (0x98): a multi-radio (dual-SIM) wrapper. An 8-byte
    // header `[cmd][B][H][L]` (subscription id) precedes a NESTED diag packet;
    // the nested body is itself a diag message (`0x10` log, `0x99` QSR4, etc.).
    // See the reference `parse_diag_multisim` in qmdl-offline-parser.
    //
    // The inner message is decoded recursively in `from_raw` (deku cannot
    // self-reference an enum variant), so this variant only carries the header
    // fields plus the nested message result.
    #[deku(id = "0x98")]
    MultiRadio {
        unk1: u8,
        unk2: u16,
        subscription_id: u32,
        #[deku(skip)]
        inner: Vec<u8>,
        #[deku(skip)]
        inner_message: Option<Box<Result<Message, DiagParsingError>>>,
    },

    // QSR4 (Qualcomm Smart Reporting 4) compressed printf-style messages. These
    // carry a hash referencing an entry in a side-channel `.qdb` hash database;
    // the arguments follow the 18-byte header as fixed-width little-endian words
    // (width/count packed into `num_size_args`). See `crate::qsr4`.
    #[deku(id = "0x99")]
    Qsr4ExtMsgTerse {
        ts_type: u8,
        num_size_args: u8,
        drop_count: u8,
        timestamp: u64,
        hash: u32,
        unk: u16,
        // remainder is the argument run; width/count derived from num_size_args
        #[deku(count = "qsr4_arg_byte_len(*num_size_args)")]
        args_data: Vec<u8>,
    },

    // Qsh trace payload (0x9d): similar terse trace message with a client id and
    // hash into the `MtraceContent` section of the `.qdb`.
    #[deku(id = "0x9d")]
    QshTracePayload {
        unk1: u8,
        client_id: u8,
        unk3: u8,
        arg_count: u8,
        unk5: u8,
        unk6: u8,
        unk7: u8,
        unk_inc: u8,
        hash: u32,
        #[deku(count = "qsh_trace_arg_len(*arg_count)")]
        args_data: Vec<u8>,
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
            Ok(data) => Self::from_raw(&data),
            Err(err) => Err(DiagParsingError::HdlcDecapsulationError(err, data.to_vec())),
        }
    }

    /// Parse a diag `Message` directly from an unescaped payload, without HDLC
    /// framing or CRC validation. Some transports (notably the SDX65 QRTR CMD
    /// channel) deliver responses whose `0x7e`-framed interior is NOT
    /// CRC-signed, so the strict `from_hdlc` path rejects them. This skips the
    /// CRC check and hands the raw bytes to the Deku parser.
    ///
    /// The SDX65 diag-router prepends a response marker byte `0x13` (also seen
    /// as a `01 <u16 len>` QRTR wrapper) ahead of the top-level command echo.
    /// Strip a single leading `0x13` so the `Response` enum's `id_type = u8`
    /// discriminator sees the real command opcode.
    pub fn from_raw(data: &[u8]) -> Result<Message, DiagParsingError> {
        let data = if data.first() == Some(&0x13) && data.len() > 1 && data[1] == 0x73 {
            &data[1..]
        } else {
            data
        };
        match Message::from_bytes((data, 0)) {
            Ok(((leftover_bytes, _), res)) => {
                let mut msg = res;
                // A `MultiRadio` (0x98) wrapper leaves its nested packet in
                // `leftover_bytes` (the skip fields consume nothing). Decode it.
                if let Message::MultiRadio {
                    inner,
                    inner_message,
                    ..
                } = &mut msg
                {
                    if !leftover_bytes.is_empty() && inner.is_empty() {
                        *inner = leftover_bytes.to_vec();
                        *inner_message = Some(Box::new(Self::from_raw(&leftover_bytes)));
                    }
                }
                if !leftover_bytes.is_empty() && !matches!(msg, Message::MultiRadio { .. }) {
                    warn!(
                        "warning: {} leftover bytes when parsing Message",
                        leftover_bytes.len()
                    );
                }
                Ok(msg)
            }
            Err(e) => Err(DiagParsingError::MessageParsingError(e, data.to_vec())),
        }
    }

    /// Recursively decode the nested packet of a `MultiRadio` (0x98) wrapper.
    /// The inner bytes (after the 8-byte `[cmd][B][H][L]` header) are themselves
    /// a diag message; `from_raw` re-enters the Deku parser on them. This mirrors
    /// the reference `parse_diag_multisim` recursion.
    pub fn unwrap_multi_radio(msg: Message) -> Message {
        if let Message::MultiRadio {
            unk1,
            unk2,
            subscription_id,
            inner,
            inner_message,
        } = msg
        {
            if inner_message.is_none() && !inner.is_empty() {
                let nested = Self::from_raw(&inner);
                return Message::MultiRadio {
                    unk1,
                    unk2,
                    subscription_id,
                    inner,
                    inner_message: Some(Box::new(nested)),
                };
            }
            Message::MultiRadio {
                unk1,
                unk2,
                subscription_id,
                inner,
                inner_message,
            }
        } else {
            msg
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
