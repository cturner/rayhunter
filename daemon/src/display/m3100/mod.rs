//! Inseego MiFi X Pro M3100 (SDX65) framebuffer display — native rayhunter UI.
//!
//! Replaces the stock Qt `devuiappd`/`devuid` UI with a native Rust
//! immediate-mode renderer on `/dev/fb0` (320x240 RGB888), driven by evdev
//! touch/button/power input. Reproduces the stock menu tree 1:1 (from
//! `devui/config.xml`), themed with the rayhunter palette, and overlays live
//! rayhunter recording/warning status.

mod canvas;
mod data;
mod font;
mod icons;
mod input;
mod menus;
mod screens;
mod theme;

use std::time::Duration;

use tokio::sync::mpsc::Receiver;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config;
use crate::display::DisplayState;

use canvas::Canvas;
use screens::Ui;

const FB_PATH: &str = "/dev/fb0";
const FB_W: u32 = 320;
const FB_H: u32 = 240;
const REFRESH_MS: u64 = 100;

/// The input devices we read (power/gpio/touch).
const INPUT_DEVICES: [&str; 3] = [
    "/dev/input/event0", // power
    "/dev/input/event1", // gpio button
    "/dev/input/event2", // touch
];

/// Custom `nvtl_lcd` framebuffer commit ioctl. The ST7789V3 panel is driven
/// through a parallel EBI2 DAMAGE/partial-update framebuffer: a plain
/// `write()` only dirties the kernel shadow buffer; nothing reaches the panel
/// until the driver's `nvtl_lcd_ioctl` handler is invoked with a dirty
/// rectangle to copy out. The stock Qt app (`devuiappd`, linuxfb) issues
/// exactly this ioctl after each frame.
///
/// Command encodes `_IOC(_IOC_NONE, 0x99, 0x99, 0)`; the argument is a
/// pointer to `struct { u32 x0, y0, width, height; }` (little-endian, 16B),
/// verified by strace of `devuiappd` and live register-window traces.
const NVTL_LCD_IOCTL_COMMIT: u64 = 0x9999;

/// The dirty-rectangle argument for the commit ioctl.
#[repr(C)]
struct DirtyRect {
    x0: u32,
    y0: u32,
    width: u32,
    height: u32,
}

/// Write the full RGB888 frame to `/dev/fb0` and commit it to the panel.
///
/// Runs synchronously on the async worker (cheap: one 230400-byte write at
/// 10 Hz), leveraging `libc` for the custom ioctl since the panel driver does
/// not flush on write. A full-screen dirty rect is used on every frame — the
/// panel has no backlight-independent damage tracking to exploit at 320x240,
/// and the driver rejects zero/invalid dimensions.
async fn write_framebuffer(frame: &[u8]) -> std::io::Result<()> {
    let frame = frame.to_vec();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::io::AsRawFd;

        let mut f = OpenOptions::new().write(true).open(FB_PATH)?;
        f.write_all(&frame)?;
        f.flush()?;

        // Commit the full-screen dirty rectangle to the panel.
        let rect = DirtyRect {
            x0: 0,
            y0: 0,
            width: FB_W,
            height: FB_H,
        };
        let ret = unsafe { libc::ioctl(f.as_raw_fd(), NVTL_LCD_IOCTL_COMMIT as _, &rect as *const DirtyRect) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })
    .await
    .map_err(|e| std::io::Error::other(e))?
}

/// Spawn a blocking reader for one input device into a channel of raw events.
fn spawn_input_reader(
    task_tracker: &TaskTracker,
    path: &'static str,
    tx: tokio::sync::mpsc::UnboundedSender<(u16, u16, i32)>,
    shutdown: CancellationToken,
) {
    task_tracker.spawn_blocking(move || {
        use std::io::Read;
        let mut f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                log::warn!("m3100: cannot open {path}: {e}");
                return;
            }
        };
        let mut buf = [0u8; 16];
        loop {
            if shutdown.is_cancelled() {
                return;
            }
            match f.read_exact(&mut buf) {
                Ok(()) => {
                    let ev = input::parse_event(&buf);
                    if tx.send(ev).is_err() {
                        return;
                    }
                }
                Err(_) => {
                    // EAGAIN or device gone: brief pause and retry.
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });
}

pub fn update_ui(
    task_tracker: &TaskTracker,
    _config: &config::Config,
    shutdown_token: CancellationToken,
    mut ui_update_rx: Receiver<DisplayState>,
) {
    let (raw_tx, mut raw_rx) = tokio::sync::mpsc::unbounded_channel::<(u16, u16, i32)>();

    for dev in INPUT_DEVICES {
        spawn_input_reader(task_tracker, dev, raw_tx.clone(), shutdown_token.clone());
    }

    task_tracker.spawn(async move {
        let mut ui = Ui::new();
        let mut gate = data::RefreshGate::new();

        let mut frame = Canvas::new();
        ui.render(&mut frame);
        if let Err(e) = write_framebuffer(frame.as_bytes()).await {
            log::warn!("m3100 framebuffer initial render failed: {e}");
        }

        let mut ticker = tokio::time::interval(Duration::from_millis(REFRESH_MS));
        let mut repaint = false;

        loop {
            tokio::select! {
                _ = shutdown_token.cancelled() => {
                    log::info!("m3100 display: shutdown");
                    break;
                }
                state = ui_update_rx.recv() => {
                    match state {
                        Some(s) => { ui.set_state(s); repaint = true; }
                        None => break,
                    }
                }
                Some(raw) = raw_rx.recv() => {
                    if ui.feed_raw(raw) {
                        repaint = true;
                    }
                }
                _ = ticker.tick() => {
                    // cheap fields every tick
                    ui.data_mut().refresh_fast().await;
                    // expensive modem fields ~5s
                    if gate.modem_due() {
                        ui.data_mut().refresh_modem();
                        gate.mark_modem();
                    }
                    repaint = true;
                }
            }

            if repaint {
                ui.render(&mut frame);
                if let Err(e) = write_framebuffer(frame.as_bytes()).await {
                    log::warn!("m3100 framebuffer render failed: {e}");
                }
                repaint = false;
            }
        }
    });
}
