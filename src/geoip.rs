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

        if info.latitude.is_none() || info.longitude.is_none() {
            if let Some(ref cc) = info.country_code {
                if let Some((lat, lon)) = country_centroid(cc) {
                    info.latitude = Some(lat);
                    info.longitude = Some(lon);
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

/// Built-in ISO 3166-1 alpha-2 country centroid coordinates (lat, lon).
/// Used when only a Country MMDB (e.g. dbip-country-lite) is present.
fn country_centroid(code: &str) -> Option<(f64, f64)> {
    match code.to_ascii_uppercase().as_str() {
        "AD" => Some((42.5, 1.5)),
        "AE" => Some((23.4, 53.8)),
        "AF" => Some((33.9, 67.7)),
        "AG" => Some((17.1, -61.8)),
        "AL" => Some((41.2, 20.2)),
        "AM" => Some((40.1, 45.0)),
        "AO" => Some((-11.2, 17.9)),
        "AR" => Some((-38.4, -63.6)),
        "AT" => Some((47.5, 14.6)),
        "AU" => Some((-25.3, 133.8)),
        "AZ" => Some((40.1, 47.6)),
        "BA" => Some((43.9, 17.7)),
        "BB" => Some((13.2, -59.5)),
        "BD" => Some((23.7, 90.4)),
        "BE" => Some((50.5, 4.5)),
        "BF" => Some((12.2, -1.6)),
        "BG" => Some((42.7, 25.5)),
        "BH" => Some((26.0, 50.6)),
        "BI" => Some((-3.4, 29.9)),
        "BJ" => Some((9.3, 2.3)),
        "BN" => Some((4.5, 114.7)),
        "BO" => Some((-16.3, -63.6)),
        "BR" => Some((-14.2, -51.9)),
        "BS" => Some((25.0, -77.4)),
        "BT" => Some((27.5, 90.4)),
        "BW" => Some((-22.3, 24.7)),
        "BY" => Some((53.7, 27.9)),
        "BZ" => Some((17.2, -88.5)),
        "CA" => Some((56.1, -106.3)),
        "CD" => Some((-4.0, 21.8)),
        "CF" => Some((6.6, 20.9)),
        "CG" => Some((-0.2, 15.8)),
        "CH" => Some((46.8, 8.2)),
        "CI" => Some((7.5, -5.5)),
        "CL" => Some((-35.7, -71.5)),
        "CM" => Some((7.4, 12.4)),
        "CN" => Some((35.9, 104.2)),
        "CO" => Some((4.6, -74.3)),
        "CR" => Some((9.7, -83.8)),
        "CU" => Some((21.5, -77.8)),
        "CV" => Some((16.5, -23.0)),
        "CY" => Some((35.1, 33.4)),
        "CZ" => Some((49.8, 15.5)),
        "DE" => Some((51.2, 10.5)),
        "DJ" => Some((11.8, 42.6)),
        "DK" => Some((56.3, 9.5)),
        "DM" => Some((15.4, -61.4)),
        "DO" => Some((18.7, -70.2)),
        "DZ" => Some((28.0, 1.7)),
        "EC" => Some((-1.8, -78.2)),
        "EE" => Some((58.6, 25.0)),
        "EG" => Some((26.8, 30.8)),
        "ER" => Some((15.2, 39.8)),
        "ES" => Some((40.5, -3.7)),
        "ET" => Some((9.1, 40.5)),
        "FI" => Some((61.9, 25.7)),
        "FJ" => Some((-17.7, 178.1)),
        "FR" => Some((46.2, 2.2)),
        "GA" => Some((-0.8, 11.6)),
        "GB" => Some((55.4, -3.4)),
        "GD" => Some((12.1, -61.7)),
        "GE" => Some((42.3, 43.4)),
        "GH" => Some((7.9, -1.0)),
        "GM" => Some((13.4, -15.3)),
        "GN" => Some((9.9, -9.7)),
        "GQ" => Some((1.7, 10.3)),
        "GR" => Some((39.1, 21.8)),
        "GT" => Some((15.8, -90.2)),
        "GW" => Some((11.8, -15.2)),
        "GY" => Some((4.9, -58.9)),
        "HK" => Some((22.3, 114.2)),
        "HN" => Some((15.2, -86.2)),
        "HR" => Some((45.1, 15.2)),
        "HT" => Some((19.0, -72.3)),
        "HU" => Some((47.2, 19.5)),
        "ID" => Some((-0.8, 113.9)),
        "IE" => Some((53.1, -7.7)),
        "IL" => Some((31.0, 34.9)),
        "IN" => Some((20.6, 79.0)),
        "IQ" => Some((33.2, 43.7)),
        "IR" => Some((32.4, 53.7)),
        "IS" => Some((65.0, -19.0)),
        "IT" => Some((41.9, 12.6)),
        "JM" => Some((18.1, -77.3)),
        "JO" => Some((30.6, 36.2)),
        "JP" => Some((36.2, 138.3)),
        "KE" => Some((-0.0, 37.9)),
        "KG" => Some((41.2, 74.8)),
        "KH" => Some((12.6, 105.0)),
        "KR" => Some((35.9, 127.8)),
        "KW" => Some((29.3, 47.5)),
        "KZ" => Some((48.0, 66.9)),
        "LA" => Some((19.9, 102.5)),
        "LB" => Some((33.9, 35.9)),
        "LI" => Some((47.2, 9.6)),
        "LK" => Some((7.9, 80.8)),
        "LR" => Some((6.4, -9.4)),
        "LS" => Some((-29.6, 28.2)),
        "LT" => Some((55.2, 23.9)),
        "LU" => Some((49.8, 6.1)),
        "LV" => Some((56.9, 24.6)),
        "LY" => Some((26.3, 17.2)),
        "MA" => Some((31.8, -7.1)),
        "MC" => Some((43.7, 7.4)),
        "MD" => Some((47.4, 28.4)),
        "ME" => Some((42.7, 19.4)),
        "MG" => Some((-18.8, 46.9)),
        "MK" => Some((41.6, 21.7)),
        "ML" => Some((17.6, -4.0)),
        "MM" => Some((21.9, 96.0)),
        "MN" => Some((46.9, 103.8)),
        "MO" => Some((22.2, 113.5)),
        "MR" => Some((21.0, -10.9)),
        "MT" => Some((35.9, 14.4)),
        "MU" => Some((-20.3, 57.6)),
        "MV" => Some((3.2, 73.2)),
        "MW" => Some((-13.3, 34.3)),
        "MX" => Some((23.6, -102.6)),
        "MY" => Some((4.2, 102.0)),
        "MZ" => Some((-18.7, 35.5)),
        "NA" => Some((-22.9, 18.5)),
        "NE" => Some((17.6, 8.1)),
        "NG" => Some((9.1, 8.7)),
        "NI" => Some((12.9, -85.2)),
        "NL" => Some((52.1, 5.3)),
        "NO" => Some((60.5, 8.5)),
        "NP" => Some((28.4, 84.1)),
        "NZ" => Some((-40.9, 174.9)),
        "OM" => Some((21.5, 55.9)),
        "PA" => Some((8.5, -80.8)),
        "PE" => Some((-9.2, -75.0)),
        "PG" => Some((-6.3, 143.9)),
        "PH" => Some((12.9, 121.8)),
        "PK" => Some((30.4, 69.3)),
        "PL" => Some((51.9, 19.1)),
        "PR" => Some((18.2, -66.6)),
        "PT" => Some((39.4, -8.2)),
        "PY" => Some((-23.4, -58.4)),
        "QA" => Some((25.4, 51.2)),
        "RO" => Some((45.9, 25.0)),
        "RS" => Some((44.0, 21.0)),
        "RU" => Some((61.5, 105.3)),
        "RW" => Some((-1.9, 29.9)),
        "SA" => Some((23.9, 45.1)),
        "SD" => Some((12.9, 30.2)),
        "SE" => Some((60.1, 18.6)),
        "SG" => Some((1.4, 103.8)),
        "SI" => Some((46.2, 15.0)),
        "SK" => Some((48.7, 19.7)),
        "SL" => Some((8.5, -11.8)),
        "SN" => Some((14.5, -14.5)),
        "SO" => Some((5.2, 46.2)),
        "SR" => Some((3.9, -56.0)),
        "SV" => Some((13.8, -88.9)),
        "SY" => Some((34.8, 39.0)),
        "SZ" => Some((-26.5, 31.5)),
        "TD" => Some((15.5, 18.7)),
        "TG" => Some((8.6, 0.8)),
        "TH" => Some((15.9, 100.9)),
        "TJ" => Some((38.9, 71.3)),
        "TM" => Some((38.9, 59.6)),
        "TN" => Some((33.9, 9.5)),
        "TR" => Some((39.0, 35.2)),
        "TT" => Some((10.7, -61.2)),
        "TW" => Some((23.7, 121.0)),
        "TZ" => Some((-6.4, 34.9)),
        "UA" => Some((48.4, 31.2)),
        "UG" => Some((1.4, 32.3)),
        "US" => Some((39.8, -98.6)),
        "UY" => Some((-32.5, -55.8)),
        "UZ" => Some((41.4, 64.6)),
        "VE" => Some((6.4, -66.6)),
        "VN" => Some((14.1, 108.3)),
        "YE" => Some((15.6, 48.5)),
        "ZA" => Some((-30.6, 22.9)),
        "ZM" => Some((-13.1, 27.8)),
        "ZW" => Some((-19.0, 29.2)),
        _ => None,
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
