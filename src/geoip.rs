use maxminddb::{geoip2, Reader};
use serde::Serialize;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Default)]
pub struct GeoInfo {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub asn_org: Option<String>,
    pub asn: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoIpStatus {
    pub loaded: bool,
    pub city_db_path: Option<String>,
    pub asn_db_path: Option<String>,
    pub message: String,
}

pub struct GeoIpService {
    city_reader: Option<Reader<Vec<u8>>>,
    asn_reader: Option<Reader<Vec<u8>>>,
    pub status: GeoIpStatus,
}

impl GeoIpService {
    /// Scans `%APPDATA%\NetPulse\` for local MMDB files (DB-IP Lite or MaxMind GeoLite2).
    /// Never invents locations if files are missing.
    pub fn load_from_dir(data_dir: &Path) -> Self {
        let mut city_path: Option<PathBuf> = None;
        let mut asn_path: Option<PathBuf> = None;

        if let Ok(entries) = std::fs::read_dir(data_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("mmdb")).unwrap_or(false) {
                    let fname = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if fname.contains("asn") {
                        if asn_path.is_none() {
                            asn_path = Some(path);
                        }
                    } else if city_path.is_none() {
                        city_path = Some(path);
                    }
                }
            }
        }

        let city_reader = city_path.as_ref().and_then(|p| Reader::open_readfile(p).ok());
        let asn_reader = asn_path.as_ref().and_then(|p| Reader::open_readfile(p).ok());

        let loaded = city_reader.is_some() || asn_reader.is_some();
        let message = if loaded {
            "Offline GeoIP database loaded".to_string()
        } else {
            format!(
                "No MMDB GeoIP database found in {}. Drop a DB-IP Lite or GeoLite2 .mmdb file there to enable locations.",
                data_dir.display()
            )
        };

        Self {
            city_reader,
            asn_reader,
            status: GeoIpStatus {
                loaded,
                city_db_path: city_path.map(|p| p.display().to_string()),
                asn_db_path: asn_path.map(|p| p.display().to_string()),
                message,
            },
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<GeoInfo> {
        if !self.status.loaded || is_non_public_ip(ip) {
            return None;
        }

        let mut info = GeoInfo::default();
        let mut found_any = false;

        if let Some(ref reader) = self.city_reader {
            if let Ok(city) = reader.lookup::<geoip2::City>(ip) {
                if let Some(country) = city.country {
                    info.country_code = country.iso_code.map(|s| s.to_string());
                    info.country_name = country
                        .names
                        .and_then(|n| n.get("en").map(|s| s.to_string()));
                    if info.country_code.is_some() {
                        found_any = true;
                    }
                }
                if let Some(c) = city.city {
                    info.city = c.names.and_then(|n| n.get("en").map(|s| s.to_string()));
                }
                if let Some(loc) = city.location {
                    info.latitude = loc.latitude;
                    info.longitude = loc.longitude;
                }
            }
        }

        if let Some(ref reader) = self.asn_reader {
            if let Ok(asn) = reader.lookup::<geoip2::Asn>(ip) {
                info.asn = asn.autonomous_system_number;
                info.asn_org = asn.autonomous_system_organization.map(|s| s.to_string());
                if info.asn_org.is_some() {
                    found_any = true;
                }
            }
        }

        if found_any {
            Some(info)
        } else {
            None
        }
    }
}

pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_multicast() || v6.is_unspecified(),
    }
}
