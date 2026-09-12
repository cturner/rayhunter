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
mod input;
mod menus;
mod screens;
mod theme;

use std::time::Duration;

use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::Receiver;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config;
use crate::display::DisplayState;

use canvas::Canvas;
use screens::Ui;

const FB_PATH: &str = "/dev/fb0";
const REFRESH_MS: u64 = 100;

/// The input devices we read. Order matters (touch last so its higher-rate
/// stream doesn't starve button reads is not required here; we read all).
const INPUT_DEVICES: [&str; 3] = [
    "/dev/input/event0", // power
    "/dev/input/event1", // gpio button
    "/dev/input/event2", // touch
];

async fn write_framebuffer(frame: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).open(FB_PATH).await?;
    f.write_all(frame).await?;
    f.flush().await?;
    Ok(())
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
        let mut buf = [0u8; 24];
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
