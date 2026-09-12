//! Live device data for the M3100 LCD UI.
//!
//! Populates UI fields from the on-device sources verified during hardware
//! recon. No data is fabricated: every field is read from a real sysfs path,
//! a stable vendor CLI, or a well-known runtime file.
//!
//! Sources:
//!   - battery        -> /sys/class/power_supply/battery/{capacity,status}
//!   - SSID / channel -> `hostapd_cli -p /var/run/hostapd -i wlan0 get_config|status`
//!   - connected devs -> /var/run/data/dnsmasq.leases
//!   - LAN/WAN IP     -> bridge0 / rmnet_data0
//!   - modem identity -> `modem2_cli get_diag_info` (IMSI, MCC/MNC, RSSI, bands)
//!   - active band    -> `modem2_cli active_band_get`
//!   - model/version  -> device-tree model + /opt/nvtl/etc/mifios-version
//!
//! The modem CLI is heavy (it round-trips to the Qualcomm baseband), so it is
//! read at a low cadence and cached; battery/net counters refresh every tick.
//!
//! Security note: the Wi-Fi passphrase is deliberately NOT surfaced here. The
//! stock firmware shows it on the Wi-Fi page, but we keep the LCD read-only on
//! that secret by default.

use std::collections::BTreeMap;
use std::process::Command;
use std::time::Instant;

use crate::battery;
use rayhunter::Device;

const NVTL_LIB_PATH: &str = "/opt/nvtl/lib:/opt/nvtl/lib/settings:/lib:/usr/lib";

/// Snapshot of everything the UI can show.
#[derive(Debug, Clone, Default)]
pub struct LiveData {
    // battery
    pub battery_pct: Option<u8>,
    pub plugged_in: bool,
    // wifi
    pub ssid: String,
    pub channel: String,
    pub wifi_state: String,
    // connected devices (client ip -> hostname)
    pub clients: BTreeMap<String, String>,
    // network identity
    pub lan_ip: String,
    pub wan_ip: String,
    pub model: String,
    pub fw_version: String,
    // modem
    pub imsi: String,
    pub mcc_mnc: String,
    pub active_band: String,
    pub rssi: String,
    pub lte_bands: String,
    pub supported_tech: String,
}

impl LiveData {
    /// Refresh the cheap (sysfs + runtime-file) fields.
    pub async fn refresh_fast(&mut self) {
        self.refresh_battery().await;
        self.refresh_wifi();
        self.refresh_clients();
        self.refresh_network();
    }

    /// Refresh the expensive (modem CLI) fields. Throttle externally via
    /// `RefreshGate`.
    pub fn refresh_modem(&mut self) {
        self.refresh_model();
        if let Ok(diag) = run_modem2(&["get_diag_info"]) {
            self.imsi = field(&diag, "IMSI_S:");
            self.rssi = clean_rssi(&diag);
            // The modem prints "Mobile [Country|Network] Code (MCC): N", so we
            // match on the parenthesized tag rather than a bare "MCC:".
            let mcc = field_loose(&diag, "(MCC):");
            let mnc = field_loose(&diag, "(MNC):");
            if !mcc.is_empty() {
                self.mcc_mnc = format!("{mcc}/{mnc}");
            }
            self.lte_bands = cleanup_bands(&diag, "LTE Band Class:");
        }
        if let Ok(band) = run_modem2(&["active_band_get"]) {
            self.active_band = field(&band, "Active band:").trim_matches(['[', ']']).to_string();
        }
        if let Ok(tech) = run_modem2(&["get_sup_tech"]) {
            self.supported_tech = tech
                .lines()
                .find(|l| l.contains("Available tech modes"))
                .and_then(|l| l.split(':').nth(1))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
        }
    }

    async fn refresh_battery(&mut self) {
        if let Ok(state) = battery::get_battery_status(&Device::M3100).await {
            self.battery_pct = Some(state.level);
            self.plugged_in = state.is_plugged_in;
        }
    }

    fn refresh_wifi(&mut self) {
        if let Ok(cfg) = run(&["hostapd_cli", "-p", "/var/run/hostapd", "-i", "wlan0", "get_config"])
        {
            self.ssid = field(&cfg, "ssid=");
        }
        if let Ok(status) =
            run(&["hostapd_cli", "-p", "/var/run/hostapd", "-i", "wlan0", "status"])
        {
            self.wifi_state = field(&status, "state=");
            self.channel = field(&status, "channel=");
        }
    }

    fn refresh_clients(&mut self) {
        self.clients.clear();
        if let Ok(leases) = read("/var/run/data/dnsmasq.leases") {
            for line in leases.lines() {
                let mut it = line.split_whitespace();
                // format: <expiry> <mac> <ip> <hostname> [clientid]
                let _expiry = it.next();
                let _mac = it.next();
                let ip = it.next().unwrap_or("").to_string();
                let host = it.next().unwrap_or("").to_string();
                if !ip.is_empty() {
                    let registered = if host.is_empty() { ip.clone() } else { host };
                    self.clients.insert(ip, registered);
                }
            }
        }
    }

    fn refresh_network(&mut self) {
        self.wan_ip = if read("/sys/class/net/rmnet_data0/operstate")
            .map(|v| v.trim() == "up")
            .unwrap_or(false)
        {
            ip_of("rmnet_data0")
        } else {
            String::new()
        };
        self.lan_ip = ip_of("bridge0");
    }

    fn refresh_model(&mut self) {
        if let Ok(m) = read("/proc/device-tree/model") {
            self.model = m.trim_matches('\0').trim().to_string();
        }
        if let Ok(v) = read("/opt/nvtl/etc/mifios-version") {
            self.fw_version = v.trim().to_string();
        }
    }
}

/// Extract one `KEY: value` field from CLI output.
fn field(out: &str, key: &str) -> String {
    out.lines()
        .find_map(|l| l.trim().strip_prefix(key).map(|v| v.trim().to_string()))
        .unwrap_or_default()
}

/// Like `field`, but matches a substring ending in `key` (for parenthesized
/// tags such as `Mobile Country Code (MCC): 311`).
fn field_loose(out: &str, key: &str) -> String {
    out.lines()
        .find_map(|l| {
            let l = l.trim();
            l.find(key)
                .map(|idx| l[idx + key.len()..].trim().to_string())
        })
        .unwrap_or_default()
}

/// Extract the RSSI value, dropping the ISPC `[0]:` list prefix that the
/// modem prepends (e.g. `RSSI: [0]:-74 ` -> `-74`).
fn clean_rssi(out: &str) -> String {
    let raw = field(out, "RSSI:");
    raw.split(']')
        .nth(1)
        .map(|s| s.trim_start_matches(':').trim().to_string())
        .unwrap_or(raw)
}

/// Clean the verbose band-class list into a compact comma string.
fn cleanup_bands(out: &str, key: &str) -> String {
    field(out, key)
        .split(']')
        .filter_map(|seg| seg.split('[').nth(1))
        .filter(|s| !s.is_empty())
        .map(|s| s.rsplit('_').next().unwrap_or(s).to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Best-effort IPv4 address for an interface name (via `ip`).
fn ip_of(iface: &str) -> String {
    match run(&["ip", "-4", "addr", "show", iface]) {
        Ok(out) => out
            .lines()
            .find(|l| l.trim_start().starts_with("inet "))
            .and_then(|l| l.trim().split_whitespace().nth(1))
            .map(|cidr| cidr.split('/').next().unwrap_or(cidr).to_string())
            .unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// Run an arbitrary command, returning raw stdout (or Err).
fn run(args: &[&str]) -> Result<String, ()> {
    let out = Command::new(args[0])
        .args(&args[1..])
        .env("LD_LIBRARY_PATH", NVTL_LIB_PATH)
        .output()
        .map_err(|_| ())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(())
    }
}

/// Run a modem2_cli subcommand.
fn run_modem2(args: &[&str]) -> Result<String, ()> {
    let mut full = vec!["/opt/nvtl/bin/modem2_cli"];
    full.extend_from_slice(args);
    run(&full)
}

/// Read a file to a trimmed String.
fn read(path: &str) -> Result<String, ()> {
    std::fs::read_to_string(path).map_err(|_| ())
}

/// A refresh scheduler so the modem CLI is not hammered on the UI tick.
pub struct RefreshGate {
    last_modem: Option<Instant>,
}

impl RefreshGate {
    pub fn new() -> Self {
        RefreshGate { last_modem: None }
    }

    /// True when it's time to refresh the expensive modem fields (~5s).
    pub fn modem_due(&mut self) -> bool {
        match self.last_modem {
            Some(t) => t.elapsed().as_secs() >= 5,
            None => true,
        }
    }

    pub fn mark_modem(&mut self) {
        self.last_modem = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_extracts_suffix() {
        let out = "ssid=Verizon-M3100-B781\nwpa=2\n";
        assert_eq!(field(out, "ssid="), "Verizon-M3100-B781");
    }

    #[test]
    fn field_missing_returns_empty() {
        assert_eq!(field("abc=1\n", "xyz="), "");
    }

    #[test]
    fn cleanup_bands_collapses() {
        let out = "LTE Band Class: [E_UTRA_BAND_13] [E_UTRA_BAND_4]\n";
        assert_eq!(cleanup_bands(out, "LTE Band Class:"), "13,4");
    }

    #[test]
    fn field_loose_matches_parenthesized_tag() {
        let out = "Mobile Country Code (MCC): 311\nMobile Network Code (MNC): 480\n";
        assert_eq!(field_loose(out, "(MCC):"), "311");
        assert_eq!(field_loose(out, "(MNC):"), "480");
    }

    #[test]
    fn clean_rssi_drops_ispc_prefix() {
        assert_eq!(clean_rssi("RSSI: [0]:-74 \n"), "-74");
    }
}
