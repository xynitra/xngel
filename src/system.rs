use serde::{Deserialize, Serialize};
use windows::{
    Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW},
    core::PWSTR,
};
use windows_registry::LOCAL_MACHINE;
use wmi::WMIConnection;

const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const CI_POLICY_KEY: &str = r"SYSTEM\CurrentControlSet\Control\CI\Policy";
const SMART_APP_CONTROL_VALUE: &str = "VerifiedAndReputablePolicyState";
const SECURITY_CENTER: &str = r"ROOT\SecurityCenter2";
const ANTIVIRUS_QUERY: &str = "SELECT displayName, productState FROM AntiVirusProduct";
const FIRST_WINDOWS_11_BUILD: u32 = 22000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MachineInfo {
    pub hostname: String,
    pub windows: WindowsVersion,
    pub antivirus: Option<Vec<Antivirus>>,
    pub smart_app_control: SmartAppControl,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct WindowsVersion {
    pub product: String,
    pub display_version: String,
    pub build: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Antivirus {
    pub name: String,
    pub enabled: bool,
    pub up_to_date: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SmartAppControl {
    Off,
    On,
    Evaluation,
    Unknown,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AntiVirusProduct {
    display_name: String,
    product_state: u32,
}

pub fn collect() -> MachineInfo {
    MachineInfo {
        hostname: hostname(),
        windows: windows_version(),
        antivirus: antivirus(),
        smart_app_control: smart_app_control_from(LOCAL_MACHINE.open(CI_POLICY_KEY).and_then(|key| key.get_u32(SMART_APP_CONTROL_VALUE)).ok()),
    }
}

pub fn decode_product_state(state: u32) -> (bool, bool) {
    ((state >> 12) & 1 == 1, state & 0xFF == 0)
}

pub fn smart_app_control_from(value: Option<u32>) -> SmartAppControl {
    match value {
        Some(0) => SmartAppControl::Off,
        Some(1) => SmartAppControl::On,
        Some(2) => SmartAppControl::Evaluation,
        _ => SmartAppControl::Unknown,
    }
}

pub fn product_name(registry_name: &str, build: u32) -> String {
    if build >= FIRST_WINDOWS_11_BUILD {
        registry_name.replacen("Windows 10", "Windows 11", 1)
    } else {
        registry_name.to_owned()
    }
}

fn hostname() -> String {
    let mut size = 0u32;
    let _ = unsafe { GetComputerNameExW(ComputerNameDnsHostname, None, &mut size) };
    let mut buffer = vec![0u16; size as usize];
    match unsafe { GetComputerNameExW(ComputerNameDnsHostname, Some(PWSTR(buffer.as_mut_ptr())), &mut size) } {
        Ok(()) => String::from_utf16_lossy(&buffer[..size as usize]),
        Err(_) => String::new(),
    }
}

fn windows_version() -> WindowsVersion {
    let Ok(key) = LOCAL_MACHINE.open(CURRENT_VERSION_KEY) else {
        return WindowsVersion::default();
    };
    let current_build = key.get_string("CurrentBuild").unwrap_or_default();
    WindowsVersion {
        product: product_name(&key.get_string("ProductName").unwrap_or_default(), current_build.parse().unwrap_or(0)),
        display_version: key.get_string("DisplayVersion").unwrap_or_default(),
        build: match key.get_u32("UBR") {
            Ok(ubr) => format!("{current_build}.{ubr}"),
            Err(_) => current_build,
        },
    }
}

fn antivirus() -> Option<Vec<Antivirus>> {
    let products: Vec<AntiVirusProduct> = WMIConnection::with_namespace_path(SECURITY_CENTER).ok()?.raw_query(ANTIVIRUS_QUERY).ok()?;
    Some(
        products
            .into_iter()
            .map(|product| {
                let (enabled, up_to_date) = decode_product_state(product.product_state);
                Antivirus { name: product.display_name, enabled, up_to_date }
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_state_decodes() {
        assert_eq!(decode_product_state(397568), (true, true));
        assert_eq!(decode_product_state(393472), (false, true));
        assert_eq!(decode_product_state(397584), (true, false));
    }

    #[test]
    fn smart_app_control_values() {
        assert_eq!(smart_app_control_from(Some(0)), SmartAppControl::Off);
        assert_eq!(smart_app_control_from(Some(1)), SmartAppControl::On);
        assert_eq!(smart_app_control_from(Some(2)), SmartAppControl::Evaluation);
        assert_eq!(smart_app_control_from(Some(7)), SmartAppControl::Unknown);
        assert_eq!(smart_app_control_from(None), SmartAppControl::Unknown);
    }

    #[test]
    fn product_name_fixes_windows_11() {
        assert_eq!(product_name("Windows 10 Pro", 26100), "Windows 11 Pro");
        assert_eq!(product_name("Windows 10 Home", 19045), "Windows 10 Home");
    }

    #[test]
    #[ignore]
    fn collect_smoke() {
        println!("{:#?}", collect());
    }
}