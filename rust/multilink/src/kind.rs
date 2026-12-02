//! What kind of link an interface is (HEI-88). Best mode uses a phone's mobile data only when no other link is good, so a
//! phone has to be told from Wi-Fi and Ethernet. All of it comes from sysfs (`/sys/class/net/IF`), read again at each look
//! at the links; the owner can mark a link as a phone, or as not one, in the config (`"phone": true|false`).

use std::path::Path;

/// Where the kernel lists the network interfaces.
pub const SYSFS_NET: &str = "/sys/class/net";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    Wifi,
    /// A phone sharing its mobile data: over USB (an iPhone, an Android phone) or Bluetooth.
    Phone,
    Ethernet,
    /// Anything else (a virtual interface, a DSL or mobile modem's own interface).
    #[default]
    Other,
}

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Kind::Wifi => "wifi",
            Kind::Phone => "phone",
            Kind::Ethernet => "ethernet",
            Kind::Other => "other",
        }
    }

    /// How the reasons in the status name a link: "the Wi-Fi (wlan0)", "the phone (usb0)", "Ethernet (eth0)", "ppp0".
    pub fn label(self, name: &str) -> String {
        match self {
            Kind::Wifi => format!("the Wi-Fi ({name})"),
            Kind::Phone => format!("the phone ({name})"),
            Kind::Ethernet => format!("Ethernet ({name})"),
            Kind::Other => name.to_string(),
        }
    }
}

/// The interface names Linux's USB gadget functions give themselves: what an Android phone shows when it shares its mobile
/// data over USB with NCM or ECM. An adapter or a dock on the same drivers (cdc_ncm, cdc_ether) names its interface itself,
/// or not at all.
const GADGET_INTERFACES: [&str; 2] = ["CDC Network Control Model (NCM)", "CDC Ethernet Control Model (ECM)"];

/// The kind of interface `name`, from the sysfs folder `root` (SYSFS_NET; tests give a made-up one):
/// - a phone: an iPhone's USB link (driver ipheth), an Android phone's (rndis_host; cdc_ncm or cdc_ether with a USB gadget's
///   interface name), or a phone's Bluetooth tethering (bnep*);
/// - Wi-Fi: it has a `wireless` folder (or a `phy80211` link);
/// - Ethernet: any other interface on hardware (a driver) with Ethernet framing;
/// - other: a virtual interface, or one that is gone.
pub fn detect(root: &Path, name: &str) -> Kind {
    if name.starts_with("bnep") {
        return Kind::Phone;
    }
    let dir = root.join(name);
    let driver = std::fs::read_link(dir.join("device/driver")).ok().and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()));
    match driver.as_deref() {
        Some("ipheth" | "rndis_host") => return Kind::Phone,
        Some("cdc_ncm" | "cdc_ether") => {
            let s = std::fs::read_to_string(dir.join("device/interface")).unwrap_or_default();
            if GADGET_INTERFACES.contains(&s.trim()) {
                return Kind::Phone;
            }
        }
        _ => {}
    }
    if dir.join("wireless").exists() || dir.join("phy80211").exists() {
        return Kind::Wifi;
    }
    // type 1: ARPHRD_ETHER
    if driver.is_some() && std::fs::read_to_string(dir.join("type")).is_ok_and(|t| t.trim() == "1") {
        return Kind::Ethernet;
    }
    Kind::Other
}

/// `detect`, unless the owner said whether it is a phone (a link marked as not one counts as Ethernet).
pub fn of(phone: Option<bool>, root: &Path, name: &str) -> Kind {
    match (phone, detect(root, name)) {
        (Some(true), _) => Kind::Phone,
        (Some(false), Kind::Phone) => Kind::Ethernet,
        (_, k) => k,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A made-up /sys/class/net: each interface's folder, its device's driver as a link to a folder named after it, the
    /// USB interface's own name when it has one.
    struct FakeSys(PathBuf);

    impl FakeSys {
        fn new(tag: &str) -> FakeSys {
            let d = std::env::temp_dir().join(format!("multilink-sysfs-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(d.join("drivers")).unwrap();
            std::fs::create_dir_all(d.join("net")).unwrap();
            FakeSys(d)
        }
        fn net(&self) -> PathBuf {
            self.0.join("net")
        }
        fn iface(&self, name: &str, driver: Option<&str>, usb_interface: Option<&str>, wireless: bool) {
            let i = self.net().join(name);
            std::fs::create_dir_all(&i).unwrap();
            std::fs::write(i.join("type"), "1\n").unwrap();
            if let Some(drv) = driver {
                let dev = self.0.join("devices").join(name);
                std::fs::create_dir_all(&dev).unwrap();
                std::fs::create_dir_all(self.0.join("drivers").join(drv)).unwrap();
                std::os::unix::fs::symlink(self.0.join("drivers").join(drv), dev.join("driver")).unwrap();
                if let Some(s) = usb_interface {
                    std::fs::write(dev.join("interface"), format!("{s}\n")).unwrap();
                }
                std::os::unix::fs::symlink(&dev, i.join("device")).unwrap();
            }
            if wireless {
                std::fs::create_dir_all(i.join("wireless")).unwrap();
            }
        }
    }

    impl Drop for FakeSys {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn phones_wifi_and_ethernet_from_sysfs() {
        let s = FakeSys::new("kinds");
        s.iface("enp0s20f0u1c4i2", Some("ipheth"), None, false);
        s.iface("usb0", Some("rndis_host"), Some("RNDIS Communications Control"), false);
        s.iface("usb1", Some("cdc_ncm"), Some("CDC Network Control Model (NCM)"), false);
        s.iface("usb2", Some("cdc_ether"), Some("CDC Ethernet Control Model (ECM)"), false);
        // a dock's or an adapter's Ethernet on the same drivers: its own interface name, or none
        s.iface("enx1", Some("cdc_ncm"), Some("USB 2.5G LAN"), false);
        s.iface("enx2", Some("cdc_ether"), None, false);
        s.iface("wlan0", Some("iwlwifi"), None, true);
        s.iface("enp3s0", Some("r8169"), None, false);
        s.iface("bnep0", None, None, false);
        s.iface("veth1", None, None, false);
        let n = s.net();
        for (name, want) in [
            ("enp0s20f0u1c4i2", Kind::Phone),
            ("usb0", Kind::Phone),
            ("usb1", Kind::Phone),
            ("usb2", Kind::Phone),
            ("enx1", Kind::Ethernet),
            ("enx2", Kind::Ethernet),
            ("wlan0", Kind::Wifi),
            ("enp3s0", Kind::Ethernet),
            ("bnep0", Kind::Phone),
            ("veth1", Kind::Other),
            ("gone0", Kind::Other),
        ] {
            assert_eq!(detect(&n, name), want, "{name}");
        }
    }

    #[test]
    fn the_owner_can_say_whether_a_link_is_a_phone() {
        let s = FakeSys::new("mark");
        s.iface("enp0s20f0u1c4i2", Some("ipheth"), None, false);
        s.iface("eth1", Some("r8169"), None, false);
        let n = s.net();
        assert_eq!(of(None, &n, "enp0s20f0u1c4i2"), Kind::Phone);
        assert_eq!(of(Some(false), &n, "enp0s20f0u1c4i2"), Kind::Ethernet);
        assert_eq!(of(Some(true), &n, "eth1"), Kind::Phone);
        assert_eq!(of(Some(false), &n, "eth1"), Kind::Ethernet);
        assert_eq!(of(Some(true), &n, "p2"), Kind::Phone, "a test's veth, marked in the config");
    }

    #[test]
    fn labels() {
        assert_eq!(Kind::Wifi.label("wlan0"), "the Wi-Fi (wlan0)");
        assert_eq!(Kind::Phone.label("usb0"), "the phone (usb0)");
        assert_eq!(Kind::Other.label("p1"), "p1");
        assert_eq!(Kind::Phone.id(), "phone");
    }
}
