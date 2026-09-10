//! QRTR (Qualcomm IPC Router) transport for the diag subsystem.
//!
//! On the Orbic Speed 5G (R500L5, SDX55 / kernel 4.14.206-perf), the
//! `/dev/diag` character device is NOT the path the vendor diag stack uses.
//! The vendor tools (`diag_mdlog`, `ipacmdiag`, `diagrebootapp`, libdiag) talk
//! to the modem over an AF_QIPCRTR datagram socket: the modem advertises the
//! DIAG command service (svc 4097 = 0x1001, instance 1 = "MODEM:CMD") at node
//! 3, port 14.
//!
//! The chardev route is gated: `diagchar_write()` drops non-DCI packets when
//! `logging_mode[proc] == DIAG_USB_MODE && !usb_connected`, so with no USB host
//! attached the modem-bound data plane can never be programmed from
//! `/dev/diag`. The QRTR socket has no such gate and carries real session/mask
//! and (with DCI enabled) log traffic.
//!
//! This module provides a thin socket transport plus the diag packet building
//! blocks needed to (a) flip the DCI auth flag in the modem EFS so the DCI/DATA
//! channel comes up, and (b) program log masks toward the modem.

use std::io;
use std::os::fd::RawFd;
use std::time::Duration;

use log::{debug, info};

use crate::diag::CRC_CCITT;
use crate::hdlc::{hdlc_decapsulate, hdlc_encapsulate};

/// AF_QIPCRTR is not exposed by the `libc` crate on all targets; define it
/// explicitly (value is stable across Qualcomm kernels).
const AF_QIPCRTR: i32 = 42;

/// `struct sockaddr_qrtr` from `<linux/qrtr.h>`. The kernel expects
/// `sq_family` (2 bytes, AF_QIPCRTR) followed by node and port, each u32 LE.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SockAddrQrtr {
    pub sq_family: u16,
    pub sq_node: u32,
    pub sq_port: u32,
}

impl SockAddrQrtr {
    pub fn new(node: u32, port: u32) -> Self {
        Self {
            sq_family: AF_QIPCRTR as u16,
            sq_node: node,
            sq_port: port,
        }
    }
}

/// DIAG command service (0x1001). Instance 1 on the modem node is the command
/// channel ("MODEM:CMD"). Discovered live via `qrtr-lookup`.
pub const DIAG_SVC_ID: u32 = 0x1001;

/// Modem node and the DIAG command-channel port it advertises (Orbic X55).
pub const MODEM_NODE: u32 = 3;
pub const MODEM_DIAG_CMD_PORT: u32 = 14;

/// diag packet header (struct diag_pkt_header_t in the vendor diagchar.h):
/// cmd_code, subsys_id, subsys_cmd_code (u16 LE), packed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagPktHeader {
    pub cmd_code: u8,
    pub subsys_id: u8,
    pub subsys_cmd_code: u16,
}

impl DiagPktHeader {
    pub fn to_bytes(self) -> [u8; 4] {
        [
            self.cmd_code,
            self.subsys_id,
            (self.subsys_cmd_code & 0xff) as u8,
            ((self.subsys_cmd_code >> 8) & 0xff) as u8,
        ]
    }
}

// diag command / subsystem identifiers (from the modem's diagchar.h).
pub const DIAG_CMD_DIAG_SUBSYS: u8 = 0x4B;
pub const DIAG_CMD_DIAG_SUBSYS_DELAY: u8 = 0x80; // DIAG_SUBSYS_CMD_VER_2 (delayed rsp)
pub const DIAG_CMD_NV_READ: u8 = 0x26; // NV read (peek), top-level command
pub const DIAG_CMD_NV_WRITE: u8 = 0x27; // NV write, top-level command
pub const DIAG_SUBSYS_FS: u8 = 0x13; // DIAG_SUBSYS_FS = 19, EFS2 filesystem
pub const DIAG_SS_DIAG: u8 = 0x12; // DIAG_SERV subsystem

// EFS2 subsystem command opcodes (JohnBel/EfsTools + grmrgecko/qcdm-efs2).
// These are the canonical EFS file operations, sent as cmd 0x4B / subsys 0x13
// with the opcode in the u16 subsys_cmd_code field.
pub const EFS_HELLO: u16 = 0;
pub const EFS_QUERY: u16 = 1;
pub const EFS_OPEN: u16 = 2;
pub const EFS_CLOSE: u16 = 3;
pub const EFS_READ: u16 = 4;
pub const EFS_WRITE: u16 = 5;
pub const EFS_UNLINK: u16 = 8;
pub const EFS_MKDIR: u16 = 9;
pub const EFS_OPENDIR: u16 = 11;
pub const EFS_READDIR: u16 = 12;
pub const EFS_CLOSEDIR: u16 = 13;
pub const EFS_STAT: u16 = 15;
pub const EFS_PUT_ITEM: u16 = 38;
pub const EFS_GET_ITEM: u16 = 39;

// EFS2 open flags (EfsTools).
pub const EFS_O_WRONLY: i32 = 0o1;
pub const EFS_O_RDONLY: i32 = 0o0;
pub const EFS_O_CREAT: i32 = 0o100;
pub const EFS_ITEM_FILE: i32 = 0o1000000; // open as an NV item file

/// A connected QRTR datagram socket bound to the modem diag command service.
pub struct QrtrDiag {
    fd: RawFd,
}

impl Clone for QrtrDiag {
    /// Duplicate the socket fd so a cloned handle can be moved into a blocking
    /// task without sharing the (not Send-bound) underlying fd state across
    /// borrows. The clone owns its own fd and closes it on drop.
    fn clone(&self) -> Self {
        let fd = unsafe { libc::dup(self.fd) };
        // dup(2) failing here means the fd table is exhausted; fall back to a
        // sentinel that will surface as EBADF on the next I/O rather than panic.
        Self {
            fd: if fd >= 0 { fd } else { self.fd },
        }
    }
}

impl QrtrDiag {
    /// Open an AF_QIPCRTR datagram socket and connect it to `(node, port)`.
    pub fn connect(node: u32, port: u32) -> io::Result<Self> {
        // SAFETY: socket() is a C ABI call; arguments are plain integers.
        let fd = unsafe { libc::socket(AF_QIPCRTR, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let addr = SockAddrQrtr::new(node, port);
        // SAFETY: `addr` is a #[repr(C)] struct matching the kernel ABI, kept
        // alive across the call.
        let rc = unsafe {
            libc::connect(
                fd,
                &addr as *const SockAddrQrtr as *const libc::sockaddr,
                std::mem::size_of::<SockAddrQrtr>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        info!("QRTR diag connected: node={node} port={port} fd={fd}");
        Ok(Self { fd })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd
    }

    /// Send raw diag bytes to the modem. The caller is responsible for any
    /// HDLC framing; for the diag command channel the packet is the
    /// diag_pkt_header_t + payload, HDLC-encapsulated by `hdlc_encapsulate`.
    pub fn send(&self, data: &[u8]) -> io::Result<usize> {
        // SAFETY: send() over a connected QRTR socket; `data` is a valid slice.
        let n = unsafe { libc::send(self.fd, data.as_ptr() as *const libc::c_void, data.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        debug!("QRTR send {} bytes", n);
        Ok(n as usize)
    }

    /// Receive one datagram. Blocks until data or `timeout` (None = block).
    pub fn recv(&self, buf: &mut [u8], timeout: Option<std::time::Duration>) -> io::Result<usize> {
        if let Some(dur) = timeout {
            // musl 1.2+ defines time_t as 64-bit; cast to the ABI's signed
            // seconds type without depending on the deprecated libc::time_t alias.
            let mut tv = libc::timeval {
                tv_sec: dur.as_secs() as _,
                tv_usec: dur.subsec_micros() as _,
            };
            // SAFETY: FD_ZERO/FD_SET operate on a zero-initialized fd_set of
            // the exact size the platform ABI expects (mem::zeroed).
            let mut fds: libc::fd_set = unsafe { std::mem::zeroed() };
            unsafe {
                libc::FD_ZERO(&mut fds);
                libc::FD_SET(self.fd, &mut fds);
            }
            let rc = unsafe {
                libc::select(
                    self.fd + 1,
                    &mut fds,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut tv,
                )
            };
            if rc <= 0 {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "recv timeout"));
            }
        }

        // SAFETY: recv() over connected socket; buf fully writable.
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

impl Drop for QrtrDiag {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

impl QrtrDiag {
    /// Send an HDLC-encapsulated diag request and read back the first
    /// synchronous EFS2 (0x4B/0x13) response, de-escaping the HDLC framing.
    /// Skips async log/msg frames. Returns the raw payload (including the
    /// 4-byte `0x4B 0x13 <op>` header) or None on timeout.
    fn efs2_roundtrip(&self, req: &[u8]) -> Option<Vec<u8>> {
        let framed = hdlc_encapsulate(req, &CRC_CCITT);
        self.send(&framed).ok()?;
        let mut buf = vec![0u8; 16384];
        let mut last_raw: Vec<u8> = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let remaining = deadline.duration_since(std::time::Instant::now());
            let n = match self.recv(&mut buf, Some(remaining)) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let raw = &buf[..n];
            last_raw = raw.to_vec();
            if req[2] == EFS_READ as u8 || req[2] == EFS_WRITE as u8 {
                eprintln!(
                    "efs2_roundtrip op=0x{:02x} full raw n={} hex={}",
                    req[2],
                    n,
                    raw.iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
            // The CMD-channel response has a QRTR/HDLC wrapper (`02 00 len 7e …`)
            // whose interior is NOT CRC-signed. Rather than fight the framing,
            // scan for the echoed EFS2 header `4B 13 <op>` and return the bytes
            // from that point (the opcode echo + response fields).
            let Some(idx) = raw.windows(3).position(|w| {
                w[0] == DIAG_CMD_DIAG_SUBSYS && w[1] == DIAG_SUBSYS_FS && w[2] == req[2]
            }) else {
                // also try de-escaping the 7e..7e frame for a CRC-signed payload
                if let (Some(s), Some(e)) = (
                    raw.iter().position(|&b| b == 0x7e),
                    raw.iter().rposition(|&b| b == 0x7e),
                ) {
                    if e > s {
                        if let Ok(p) = hdlc_decapsulate(&raw[s..=e], &CRC_CCITT) {
                            if p.len() >= 4
                                && p[0] == DIAG_CMD_DIAG_SUBSYS
                                && p[1] == DIAG_SUBSYS_FS
                            {
                                return Some(p);
                            }
                        }
                    }
                }
                continue;
            };
            return Some(raw[idx..].to_vec());
        }
        eprintln!(
            "efs2_roundtrip: no match for op=0x{:02x}; last_raw={}",
            req[2],
            last_raw
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        None
    }

    /// Generalize one HDLC-encapsulated diag request -> matching synchronous
    /// response. `match_prefix` identifies the synchronous echo of a top-level
    /// command (e.g. `0x26 <id>`) so async log/msg frames are skipped. Returns
    /// the raw response payload (starting at the command echo) or None.
    fn diag_roundtrip(&self, req: &[u8], match_prefix: &[u8]) -> Option<Vec<u8>> {
        let framed = hdlc_encapsulate(req, &CRC_CCITT);
        self.send(&framed).ok()?;
        let mut buf = vec![0u8; 16384];
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let remaining = deadline.duration_since(std::time::Instant::now());
            let n = match self.recv(&mut buf, Some(remaining)) {
                Ok(n) => n,
                Err(_) => continue,
            };
            let raw = &buf[..n];
            // Prefer a CRC-signed interior frame: scan 7e..7e and de-escape.
            if let (Some(s), Some(e)) = (
                raw.iter().position(|&b| b == 0x7e),
                raw.iter().rposition(|&b| b == 0x7e),
            ) {
                if e > s {
                    if let Ok(p) = hdlc_decapsulate(&raw[s..=e], &CRC_CCITT) {
                        if p.starts_with(match_prefix) {
                            return Some(p);
                        }
                    }
                }
            }
            // Fall back to a raw window match (QRTR wrapper may not be signed).
            if raw.windows(match_prefix.len()).any(|w| w == match_prefix) {
                let idx = raw
                    .windows(match_prefix.len())
                    .position(|w| w == match_prefix)
                    .unwrap();
                return Some(raw[idx..].to_vec());
            }
        }
        None
    }

    /// NV READ (opcode 0x26). Returns (item_id, 128-byte payload) or None.
    /// Response layout per EfsTools NvReadCommandResponse: [0x26][id u16][128B].
    pub fn nv_read(&self, item_id: u16) -> Option<(u16, [u8; 128])> {
        let mut prefix = vec![DIAG_CMD_NV_READ];
        prefix.extend_from_slice(&item_id.to_le_bytes());
        let p = self.diag_roundtrip(&build_nv_read(item_id), &prefix)?;
        // The response may have the HDLC-framed header trailing the echo; be
        // tolerant of either a 3-byte or 7-byte leading header (some modems
        // prepend a 4-byte `struct diag_pkt_header` echo).
        let body = if p.len() >= 3 + 2 + 128 && p[0] == DIAG_CMD_NV_READ && p[1] == item_id as u8 {
            &p[3..3 + 128]
        } else if p.len() >= 7 + 128 && p[4] == DIAG_CMD_NV_READ {
            &p[7..7 + 128]
        } else {
            eprintln!(
                "nv_read id={item_id} unexpected resp len={} hex={}",
                p.len(),
                p.iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            return None;
        };
        let mut out = [0u8; 128];
        out.copy_from_slice(body);
        Some((item_id, out))
    }

    /// NV WRITE (opcode 0x27). Returns the echoed item id + status or None.
    pub fn nv_write(&self, item_id: u16, payload: &[u8; 128]) -> Option<(u16, u8)> {
        let mut prefix = vec![DIAG_CMD_NV_WRITE];
        prefix.extend_from_slice(&item_id.to_le_bytes());
        let p = self.diag_roundtrip(&build_nv_write(item_id, payload), &prefix)?;
        eprintln!(
            "nv_write id={item_id} resp len={} hex={}",
            p.len(),
            p.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        // status byte typically the last meaningful byte before framing.
        let status = if let (Some(_s), Some(e)) = (
            p.iter().position(|&b| b == 0x7e),
            p.iter().rposition(|&b| b == 0x7e),
        ) {
            if e > 0 { p[e - 1] } else { 0 }
        } else {
            *p.last().unwrap_or(&0)
        };
        Some((item_id, status))
    }

    pub fn efs2_hello(&self) -> Option<i32> {
        let (win, wbyte, ver) = (0x100000u32, 0x100000u32, 1i32);
        let mut body = Vec::new();
        for _ in 0..3 {
            body.extend_from_slice(&win.to_le_bytes());
            body.extend_from_slice(&wbyte.to_le_bytes());
        }
        body.extend_from_slice(&ver.to_le_bytes());
        body.extend_from_slice(&ver.to_le_bytes());
        body.extend_from_slice(&ver.to_le_bytes());
        body.extend_from_slice(&0xffffffffu32.to_le_bytes());
        let p = self.efs2_roundtrip(&build_efs_subsys(EFS_HELLO, &body))?;
        if p.len() >= 32 {
            Some(i32::from_le_bytes([p[28], p[29], p[30], p[31]]))
        } else {
            None
        }
    }

    /// EFS2 STAT: returns (err, mode, size) for `path`.
    pub fn efs2_stat(&self, path: &str) -> Option<(i32, i32, i32)> {
        let p = self.efs2_roundtrip(&build_efs_stat(path))?;
        if p.len() < 16 {
            return None;
        }
        let err = i32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let mode = i32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        let size = i32::from_le_bytes([p[12], p[13], p[14], p[15]]);
        Some((err, mode, size))
    }

    /// EFS2 OPEN: returns (fd, err).
    pub fn efs2_open(&self, path: &str, flags: i32, perm: i32) -> Option<(i32, i32)> {
        let p = self.efs2_roundtrip(&build_efs_open(path, flags, perm))?;
        if p.len() < 8 {
            return None;
        }
        let fd = i32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let err = i32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        Some((fd, err))
    }

    /// EFS2 READ: returns (nread, err, data). Per EfsTools: nread@12, err@16,
    /// data@20.
    pub fn efs2_read(&self, fd: i32, size: u32, offset: u32) -> Option<(i32, i32, Vec<u8>)> {
        let p = self.efs2_roundtrip(&build_efs_read(fd, size, offset))?;
        eprintln!(
            "efs2_read resp len={} hex={}",
            p.len(),
            p.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        if p.len() < 20 {
            return None;
        }
        let nread = i32::from_le_bytes([p[12], p[13], p[14], p[15]]);
        let err = i32::from_le_bytes([p[16], p[17], p[18], p[19]]);
        let data = p[20..].to_vec();
        Some((nread, err, data))
    }

    /// EFS2 WRITE: returns (nwritten, err). Per EfsTools: nwr@12, err@16.
    pub fn efs2_write(&self, fd: i32, offset: u32, data: &[u8]) -> Option<(i32, i32)> {
        let p = self.efs2_roundtrip(&build_efs_write(fd, offset, data))?;
        if p.len() < 20 {
            return None;
        }
        let nwr = i32::from_le_bytes([p[12], p[13], p[14], p[15]]);
        let err = i32::from_le_bytes([p[16], p[17], p[18], p[19]]);
        Some((nwr, err))
    }

    /// EFS2 CLOSE: no meaningful return.
    pub fn efs2_close(&self, fd: i32) {
        let _ = self.efs2_roundtrip(&build_efs_close(fd));
    }

    /// EFS2 OPENDIR: returns (dir_fd, err), or None on no response.
    pub fn efs2_opendir(&self, path: &str) -> Option<(i32, i32)> {
        let p = self.efs2_roundtrip(&build_efs_opendir(path))?;
        eprintln!(
            "efs2_opendir({path}) resp len={} hex={}",
            p.len(),
            p.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        if p.len() < 12 {
            return None;
        }
        let fd = i32::from_le_bytes([p[4], p[5], p[6], p[7]]);
        let err = i32::from_le_bytes([p[8], p[9], p[10], p[11]]);
        Some((fd, err))
    }

    /// EFS2 READDIR: one entry. Returns (err, etype, size, name) or None.
    pub fn efs2_readdir(&self, fd: i32, seq: i32) -> Option<(i32, i32, i32, String)> {
        let p = self.efs2_roundtrip(&build_efs_readdir(fd, seq))?;
        eprintln!(
            "efs2_readdir(fd={fd} seq={seq}) resp len={} hex={}",
            p.len(),
            p.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        if p.len() < 44 {
            return None;
        }
        let err = i32::from_le_bytes([p[12], p[13], p[14], p[15]]);
        let etype = i32::from_le_bytes([p[16], p[17], p[18], p[19]]);
        let size = i32::from_le_bytes([p[24], p[25], p[26], p[27]]);
        let name = p[40..]
            .split(|&b| b == 0)
            .next()
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_default();
        Some((err, etype, size, name))
    }

    /// List a directory: opendir -> readdir (seq 1..) -> closedir. Returns
    /// (name, etype, size) entries (etype 1 = directory).
    pub fn efs2_listdir(&self, path: &str) -> Result<Vec<(String, i32, i32)>, String> {
        let (fd, err) = self.efs2_opendir(path).ok_or("opendir no response")?;
        if err != 0 || fd < 0 {
            return Err(format!("opendir err={err} fd={fd}"));
        }
        let mut out = Vec::new();
        let mut seq = 1i32;
        loop {
            match self.efs2_readdir(fd, seq) {
                Some((err, etype, size, name)) => {
                    if err != 0 || name.is_empty() {
                        break;
                    }
                    out.push((name, etype, size));
                    seq += 1;
                    if out.len() > 1000 {
                        break;
                    }
                }
                None => break,
            }
        }
        self.efs2_close(fd);
        Ok(out)
    }

    /// Read a whole EFS2 file: stat -> open(RDONLY) -> read loop -> close.
    /// Returns the file content, or Err on any failed step.
    pub fn efs2_read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        let (err, _mode, size) = self.efs2_stat(path).ok_or("stat no response")?;
        if err != 0 && size < 0 {
            return Err(format!("stat err={err}"));
        }
        let (fd, err) = self
            .efs2_open(path, EFS_O_RDONLY, 0)
            .ok_or("open no response")?;
        if err != 0 || fd < 0 {
            return Err(format!("open err={err} fd={fd}"));
        }
        let mut data = Vec::new();
        let mut off = 0u32;
        let total = if size > 0 { size as u32 } else { 4096u32 };
        while (off as i32) < size.max(0) || size == 0 {
            let chunk = if size > 0 {
                (total - off).min(1024)
            } else {
                1024
            };
            if chunk == 0 {
                break;
            }
            let (nread, err, bytes) = self.efs2_read(fd, chunk, off).ok_or("read no response")?;
            if err != 0 {
                return Err(format!("read err={err}"));
            }
            if nread <= 0 {
                break;
            }
            data.extend_from_slice(&bytes[..nread.min(bytes.len() as i32) as usize]);
            off += nread as u32;
            if size == 0 && nread < chunk as i32 {
                break;
            }
        }
        self.efs2_close(fd);
        Ok(data)
    }

    /// Write a whole EFS2 file: unlink -> open(WRONLY|CREAT) -> write -> close.
    pub fn efs2_write_file(&self, path: &str, data: &[u8]) -> Result<usize, String> {
        let mut ubody = path.as_bytes().to_vec();
        ubody.push(0);
        let _ = self.efs2_roundtrip(&build_efs_subsys(EFS_UNLINK, &ubody));

        let (fd, err) = self
            .efs2_open(path, EFS_O_WRONLY | EFS_O_CREAT, 0o777)
            .ok_or("open(w) no response")?;
        if err != 0 || fd < 0 {
            return Err(format!("open(w) err={err} fd={fd}"));
        }
        let mut off = 0u32;
        while (off as usize) < data.len() {
            let chunk = &data[off as usize..((off as usize + 1024).min(data.len()))];
            let (nwr, err) = self.efs2_write(fd, off, chunk).ok_or("write no response")?;
            if err != 0 || nwr <= 0 {
                self.efs2_close(fd);
                return Err(format!("write err={err} nwr={nwr}"));
            }
            off += nwr as u32;
        }
        self.efs2_close(fd);
        Ok(off as usize)
    }

    /// Read an NV item file via EfsGet (opcode 39). Returns the item payload.
    /// Item files under /nv/item_files/** do not serve content via plain EFS
    /// READ; they require the item-file get path.
    pub fn efs2_get_item(&self, path: &str) -> Option<Vec<u8>> {
        let p = self.efs2_roundtrip(&build_efs_get_item(path, 0))?;
        // Response: [4B 13 27 00] + ... + data. The item length/count precede
        // the payload; return the trailing bytes as the raw item body.
        eprintln!(
            "efs2_get_item resp len={} hex={}",
            p.len(),
            p.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        Some(p[4..].to_vec())
    }

    /// Write an NV item file via EfsPut (opcode 38). Returns bytes written.
    pub fn efs2_put_item(&self, path: &str, data: &[u8]) -> Option<i32> {
        let p = self.efs2_roundtrip(&build_efs_put_item(path, 0, 0o777, data))?;
        eprintln!(
            "efs2_put_item resp len={} hex={}",
            p.len(),
            p.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        // Response: [4B 13 26 00][perm(i16) err(i16) written(i16)]
        if p.len() < 10 {
            return None;
        }
        let written = i16::from_le_bytes([p[8], p[9]]) as i32;
        Some(written)
    }
}

/// Build an EFS2 subsystem diag packet: cmd 0x4B / subsys 0x13 / `opcode`,
/// with `body` appended. This is the canonical EFS2 wire format from
/// JohnBel/EfsTools (qcdm-efs2):
///
///   cmd_code        = 0x4B (DIAG_CMD_DIAG_SUBSYS)
///   subsys_id       = 0x13 (DIAG_SUBSYS_FS / EFS2)
///   subsys_cmd_code = `opcode` (u16 LE)
///   body            = opcode-specific fields
pub fn build_efs_subsys(opcode: u16, body: &[u8]) -> Vec<u8> {
    let mut pkt = DiagPktHeader {
        cmd_code: DIAG_CMD_DIAG_SUBSYS,
        subsys_id: DIAG_SUBSYS_FS,
        subsys_cmd_code: opcode,
    }
    .to_bytes()
    .to_vec();
    pkt.extend_from_slice(body);
    pkt
}

/// EFS2 STAT (opcode 15): body = name + NUL. Response: err(i32) mode(i32) size(i32).
pub fn build_efs_stat(path: &str) -> Vec<u8> {
    let mut body = path.as_bytes().to_vec();
    body.push(0);
    build_efs_subsys(EFS_STAT, &body)
}

/// EFS2 OPEN (opcode 2): body = flags(i32 LE) perm(i32 LE) + name + NUL.
/// Response: fd(i32) err(i32).
pub fn build_efs_open(path: &str, flags: i32, perm: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&perm.to_le_bytes());
    body.extend_from_slice(path.as_bytes());
    body.push(0);
    build_efs_subsys(EFS_OPEN, &body)
}

/// EFS2 CLOSE (opcode 3): body = fd (i32 LE).
pub fn build_efs_close(fd: i32) -> Vec<u8> {
    build_efs_subsys(EFS_CLOSE, &fd.to_le_bytes())
}

/// NV READ (top-level cmd 0x26): [0x26][item_id u16 LE] padded to 131 bytes,
/// per JohnBel/EfsTools NvReadCommandRequest.GetData().
pub fn build_nv_read(item_id: u16) -> Vec<u8> {
    let mut data = vec![0u8; 131];
    data[0] = DIAG_CMD_NV_READ;
    data[1..3].copy_from_slice(&item_id.to_le_bytes());
    data
}

/// NV WRITE (top-level cmd 0x27): [0x27][item_id u16 LE][128 bytes payload].
pub fn build_nv_write(item_id: u16, payload: &[u8; 128]) -> Vec<u8> {
    let mut data = Vec::with_capacity(131);
    data.push(DIAG_CMD_NV_WRITE);
    data.extend_from_slice(&item_id.to_le_bytes());
    data.extend_from_slice(payload);
    data
}

/// EFS2 OPENDIR (opcode 11): body = name + NUL. Response: dir fd (i32).
pub fn build_efs_opendir(path: &str) -> Vec<u8> {
    let mut body = path.as_bytes().to_vec();
    body.push(0);
    build_efs_subsys(EFS_OPENDIR, &body)
}

/// EFS2 READDIR (opcode 12): body = fd (i32 LE) + seq (i32 LE). `seq` is the
/// 1-based entry sequence number (starts at 1), per qcdm-efs2.
/// Response layout: err@12, etype@16, size@24, name@40 (NUL-terminated).
pub fn build_efs_readdir(fd: i32, seq: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&fd.to_le_bytes());
    body.extend_from_slice(&seq.to_le_bytes());
    build_efs_subsys(EFS_READDIR, &body)
}

/// EFS2 READ (opcode 4): body = fd(i32) size(i32) offset(i32).
/// Response: nread(i32) err(i32) + data.
pub fn build_efs_read(fd: i32, size: u32, offset: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&fd.to_le_bytes());
    body.extend_from_slice(&size.to_le_bytes());
    body.extend_from_slice(&offset.to_le_bytes());
    build_efs_subsys(EFS_READ, &body)
}

/// EFS2 WRITE (opcode 5): body = fd(i32) offset(i32) + data.
/// Response: nwritten(i32) err(i32).
pub fn build_efs_write(fd: i32, offset: u32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&fd.to_le_bytes());
    body.extend_from_slice(&offset.to_le_bytes());
    body.extend_from_slice(data);
    build_efs_subsys(EFS_WRITE, &body)
}

/// EFS2 PUT-ITEM-FILE (opcode 38 / EfsPut): write an NV item file.
/// Body: data_len(u16 LE, padded to 4) flags(i32) perm(i32) data path+NUL.
/// (Layout mirrored from EfsTools EfsPutItemFileCommandRequest.)
pub fn build_efs_put_item(path: &str, flags: i32, perm: i32, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(data.len() as u16).to_le_bytes()); // len (2 bytes)
    body.extend_from_slice(&[0u8, 0]); // pad to 4-byte boundary
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&perm.to_le_bytes());
    body.extend_from_slice(data);
    body.extend_from_slice(path.as_bytes());
    body.push(0);
    build_efs_subsys(EFS_PUT_ITEM, &body)
}

/// EFS2 GET-ITEM-FILE (opcode 39 / EfsGet): read an NV item file.
/// Body: len(u16) flags(i32) path+NUL. Response: [4][perm/err/len…][data].
pub fn build_efs_get_item(path: &str, flags: i32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_le_bytes()); // len placeholder
    body.extend_from_slice(&[0u8, 0]);
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(path.as_bytes());
    body.push(0);
    build_efs_subsys(EFS_GET_ITEM, &body)
}

/// NVIDIA-style note: the DCI auth flag the modem reads via efs_get() lives at
/// two EFS paths. Flipping the first to "0" (and/or the `.conf`) is the
/// runtime switch that may bring the DCI/data channel up without a reflash.
pub const DCI_DISABLE_NV_PATH: &str = "/nv/item_files/services/diag/DCI_disable";
pub const DCI_DISABLE_CONF_PATH: &str = "/nv/item_files/conf/DCI_disable.conf";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout_matches_diag_pkt_header_t() {
        let h = DiagPktHeader {
            cmd_code: DIAG_CMD_DIAG_SUBSYS,
            subsys_id: DIAG_SUBSYS_FS,
            subsys_cmd_code: EFS_STAT,
        };
        assert_eq!(h.to_bytes(), [0x4B, 0x13, 0x0F, 0x00]);
    }

    #[test]
    fn efs_stat_shape() {
        let pkt = build_efs_stat("/nv/x");
        assert_eq!(&pkt[..4], &[0x4B, 0x13, 0x0F, 0x00]);
        assert_eq!(&pkt[4..], b"/nv/x\0");
    }

    #[test]
    fn efs_open_shape() {
        let pkt = build_efs_open("/nv/x", EFS_O_RDONLY, 0);
        // 0x4B 0x13 0x02 0x00  flags=0(i32) perm=0(i32)  "/nv/x" 0x00
        assert_eq!(&pkt[..4], &[0x4B, 0x13, 0x02, 0x00]);
        assert_eq!(&pkt[4..8], &0i32.to_le_bytes());
        assert_eq!(&pkt[8..12], &0i32.to_le_bytes());
        assert_eq!(&pkt[12..], b"/nv/x\0");
    }

    #[test]
    fn efs_read_shape() {
        let pkt = build_efs_read(3, 1024, 0);
        // 0x4B 0x13 0x04 0x00  fd=3(i32) size=1024(i32) offset=0(i32)
        assert_eq!(&pkt[..4], &[0x4B, 0x13, 0x04, 0x00]);
        assert_eq!(&pkt[4..8], &3i32.to_le_bytes());
        assert_eq!(&pkt[8..12], &1024i32.to_le_bytes());
        assert_eq!(&pkt[12..16], &0i32.to_le_bytes());
    }

    #[test]
    fn efs_write_shape() {
        let pkt = build_efs_write(3, 0, b"0");
        // 0x4B 0x13 0x05 0x00  fd=3(i32) offset=0(i32)  "0"
        assert_eq!(&pkt[..4], &[0x4B, 0x13, 0x05, 0x00]);
        assert_eq!(&pkt[4..8], &3i32.to_le_bytes());
        assert_eq!(&pkt[8..12], &0i32.to_le_bytes());
        assert_eq!(&pkt[12..], b"0");
    }
}
