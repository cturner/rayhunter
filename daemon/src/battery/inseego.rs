use std::path::Path;

use crate::{
    battery::{BatteryState, get_level_from_percentage_file},
    error::RayhunterError,
};

const BATTERY_CAPACITY_FILE: &str = "/sys/class/power_supply/battery/capacity";
const BATTERY_STATUS_FILE: &str = "/sys/class/power_supply/battery/status";

/// Inseego MiFi (M3100 and similar SDX65 devices) exposes a standard Linux
/// power_supply class node. There is no bool "online" flag on the battery
/// node, so plug-in state is derived from the `status` string:
/// "Charging" or "Full" means on external power, "Discharging" means on battery.
pub async fn get_battery_state() -> Result<BatteryState, RayhunterError> {
    let is_plugged_in = match tokio::fs::read_to_string(BATTERY_STATUS_FILE)
        .await
        .map_err(RayhunterError::TokioError)?
        .trim()
    {
        "Charging" | "Full" => true,
        "Discharging" | "Not charging" => false,
        _ => return Err(RayhunterError::BatteryPluggedInStatusParseError),
    };

    Ok(BatteryState {
        level: get_level_from_percentage_file(Path::new(BATTERY_CAPACITY_FILE)).await?,
        is_plugged_in,
    })
}
