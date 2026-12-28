use anyhow::{bail, Context, Result};
use rand::RngCore;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use crate::link::Node;

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRuleset {
    pub url: String,
    pub outbound: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub route_only: bool,
}

impl CustomRuleset {
    /// Validates an HTTPS ruleset URL and rewrites GitHub web `/blob/` links
    /// to their raw download URLs so sing-box fetches the ruleset instead of HTML.
    pub fn normalize_url(raw: &str) -> Result<String> {
        let raw = raw.trim();
        if raw.is_empty() || raw.chars().any(char::is_whitespace) {
            bail!("规则集链接不能为空或包含空白字符");
        }
        let mut url = url::Url::parse(raw).context("规则集链接无效")?;
        if url.scheme() != "https" {
            bail!("规则集链接必须以 https:// 开头（明文 HTTP 下规则集可被篡改）");
        }
        if url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port() == Some(0)
        {
            bail!("规则集链接应包含有效主机和端口，不支持用户名或密码");
        }
        url.set_fragment(None);
        if url.host_str() == Some("github.com") && url.port().is_none() {
            let segments: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
            if segments.len() >= 4 && segments[2] == "blob" {
                let raw_path = format!(
                    "/{}/{}/{}",
                    segments[0],
                    segments[1],
                    segments[3..].join("/")
                );
                url.set_host(Some("raw.githubusercontent.com"))
                    .context("转换 GitHub 规则集链接失败")?;
                url.set_path(&raw_path);
            }
        }
        let path_lower = url.path().to_ascii_lowercase();
        if !path_lower.ends_with(".srs") && !path_lower.ends_with(".json") {
            bail!("规则集链接应指向 .srs 或 .json 文件（支持自动转换 GitHub blob 链接）");
        }
        Ok(url.into())
    }
    pub fn format(&self) -> &'static str {
        let path = url::Url::parse(&self.url)
            .map(|u| u.path().to_ascii_lowercase())
            .unwrap_or_else(|_| self.url.to_ascii_lowercase());
        if path.ends_with(".json") {
            "source"
        } else {
            "binary"
        }
    }
    pub fn uses_github(&self) -> bool {
        let normalized = Self::normalize_url(&self.url).unwrap_or_else(|_| self.url.clone());
        normalized.starts_with("https://raw.githubusercontent.com/")
            || normalized.starts_with("https://github.com/")
    }
    /// Pure IP rulesets fail sing-box 1.14 DNS rule validation (legacy address
    /// filter fields). Skip DNS rules for obvious IP-only rulesets.
    pub fn looks_like_ip(&self) -> bool {
        let path = url::Url::parse(&self.url)
            .map(|u| u.path().to_ascii_lowercase())
            .unwrap_or_else(|_| self.url.to_ascii_lowercase());
        if path.contains("/geoip/") {
            return true;
        }
        let file = path.rsplit('/').next().unwrap_or_default();
        if file.starts_with("geoip-") || file.starts_with("geoip_") {
            return true;
        }
        let stem = file
            .strip_suffix(".srs")
            .or_else(|| file.strip_suffix(".json"))
            .unwrap_or(file);
        stem == "ip"
            || stem == "geoip"
            || stem.ends_with("-ip")
            || stem.ends_with("_ip")
            || matches!(
                stem,
                "cnip"
                    | "privateip"
                    | "telegramip"
                    | "netflixip"
                    | "mediaip"
                    | "gamesip"
                    | "trackerslistip"
                    | "lanip"
                    | "appleip"
                    | "googleip"
                    | "facebookip"
                    | "twitterip"
                    | "youtubeip"
                    | "discordip"
                    | "openaiip"
                    | "cloudip"
            )
    }
    pub fn short_name(&self) -> String {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| {
                u.path_segments()
                    .and_then(|mut s| s.next_back())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            })
            .unwrap_or_else(|| self.url.clone())
    }
    pub fn format_text(&self) -> String {
        if self.route_only {
            format!("{} {} ip", self.url, self.outbound)
        } else {
            format!("{} {}", self.url, self.outbound)
        }
    }
}

pub fn normalize_ruleset_outbound(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" | "reject" => Ok("block".into()),
        "proxy" => Ok("PROXY".into()),
        "direct" => Ok("direct".into()),
        _ => bail!("无效出口 {:?}，仅支持 block / PROXY / direct", raw.trim()),
    }
}

pub fn parse_custom_rulesets(text: &str) -> Result<Vec<CustomRuleset>> {
    let mut rulesets = vec![];
    for segment in text.split(|c: char| ",，;；\n\r".contains(c)) {
        let tokens: Vec<&str> = segment.split_whitespace().collect();
        let mut i = 0;
        while i < tokens.len() {
            let raw_url = tokens[i];
            i += 1;
            let Some(&raw_outbound) = tokens.get(i) else {
                bail!(
                    "格式应为“https://... <出口>”（出口可选 block / PROXY / direct），多条用逗号或换行分隔"
                );
            };
            i += 1;
            let url = CustomRuleset::normalize_url(raw_url)?;
            let outbound = normalize_ruleset_outbound(raw_outbound)?;
            let mut route_only = false;
            if let Some(&opt) = tokens.get(i) {
                if matches!(opt.to_ascii_lowercase().as_str(), "ip" | "route") {
                    route_only = true;
                    i += 1;
                }
            }
            rulesets.push(CustomRuleset {
                url,
                outbound,
                route_only,
            });
        }
    }
    Ok(rulesets)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub route_mode: String,
    pub tun_enabled: bool,
    pub tun_address: String,
    pub ipv6: String,
    pub auto_redirect: bool,
    pub mixed_enabled: bool,
    pub mixed_port: u16,
    pub api_listen: String,
    pub api_secret: String,
    pub dashboard_off: bool,
    pub mirror_prefix: String,
    pub fakeip: bool,
    pub download_detour: String,
    pub ruleset_source: String,
    pub dns_cn: String,
    pub dns_proxy: String,
    pub singbox_path: String,
    pub log_level: String,
    pub advanced_routing: bool,
    #[serde(deserialize_with = "null_vec")]
    pub custom_proxy: Vec<String>,
    #[serde(deserialize_with = "null_vec")]
    pub custom_direct: Vec<String>,
    #[serde(deserialize_with = "null_vec")]
    pub custom_rulesets: Vec<CustomRuleset>,
}

pub fn random_secret() -> String {
    let mut bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            route_mode: "rule".into(),
            tun_enabled: true,
            tun_address: "10.255.0.1/30".into(),
            ipv6: "auto".into(),
            auto_redirect: false,
            mixed_enabled: true,
            mixed_port: 2080,
            api_listen: "127.0.0.1:9090".into(),
            api_secret: random_secret(),
            dashboard_off: true,
            mirror_prefix: String::new(),
            fakeip: true,
            download_detour: "direct".into(),
            ruleset_source: "jsdelivr".into(),
            dns_cn: "223.5.5.5".into(),
            dns_proxy: "8.8.8.8".into(),
            singbox_path: String::new(),
            log_level: "warn".into(),
            advanced_routing: false,
            custom_proxy: vec![],
            custom_direct: vec![],
            custom_rulesets: vec![],
        }
    }
}

pub fn null_vec<'de, D, T>(d: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    // Go encodes nil slices as null, including slices containing nil pointers.
    Ok(Option::<Vec<Option<T>>>::deserialize(d)?
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Userinfo {
    pub upload: i64,
    pub download: i64,
    pub total: i64,
    pub expire: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Subscription {
    pub name: String,
    pub url: String,
    pub updated_at: String,
    pub format: String,
    pub userinfo: Option<Userinfo>,
    #[serde(deserialize_with = "null_vec")]
    pub nodes: Vec<Node>,
    /// Entries the last successful fetch could not import, with reasons.
    #[serde(deserialize_with = "null_vec", skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(deserialize_with = "null_vec")]
    pub subscriptions: Vec<Subscription>,
    #[serde(deserialize_with = "null_vec")]
    pub manual_nodes: Vec<Node>,
    pub settings: Settings,
}

#[derive(Debug, Clone)]
pub struct Dirs {
    pub base: PathBuf,
}
impl Dirs {
    pub fn new(base: impl AsRef<Path>) -> Result<Self> {
        let base = base.as_ref();
        Ok(Self {
            base: if base.is_absolute() {
                base.into()
            } else {
                std::env::current_dir()?.join(base)
            },
        })
    }
    pub fn data(&self) -> PathBuf {
        self.base.join("data")
    }
    pub fn state(&self) -> PathBuf {
        self.data().join("state.json")
    }
    pub fn config(&self) -> PathBuf {
        self.data().join("config.json")
    }
    pub fn backup(&self) -> PathBuf {
        self.data().join("config.json.bak")
    }
    /// Nodes the current config.json leaves out because the core rejected them.
    pub fn skipped(&self) -> PathBuf {
        self.data().join("skipped.json")
    }
    pub fn binary(&self) -> PathBuf {
        self.data().join(if cfg!(windows) {
            "sing-box.exe"
        } else {
            "sing-box"
        })
    }
    pub fn dashboard(&self) -> PathBuf {
        self.data().join("dashboard")
    }
    pub fn cache(&self) -> PathBuf {
        self.data().join("cache.db")
    }
    pub fn log(&self) -> PathBuf {
        self.base.join("logs/sing-box.log")
    }
    pub fn pid(&self) -> PathBuf {
        self.base.join("run/sing-box.pid")
    }
    pub fn ensure(&self) -> Result<()> {
        for p in [
            self.data(),
            self.dashboard(),
            self.base.join("logs"),
            self.base.join("run"),
        ] {
            fs::create_dir_all(p)?;
        }
        // sing-box creates cache.db (DNS answers, FakeIP map) and ssb the log
        // under the umask, so close the directories to other local users.
        // Best effort: a directory another user owns is only theirs to use.
        #[cfg(unix)]
        for p in [self.data(), self.base.join("logs"), self.base.join("run")] {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&p).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }
}

impl State {
    pub fn load(d: &Dirs) -> Result<Self> {
        let bytes = match fs::read(d.state()) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.into()),
        };
        let mut st: Self = serde_json::from_slice(&bytes).context("state.json 损坏，请恢复备份")?;
        // Older Go state files explicitly stored empty strings and zero ports.
        let defaults = serde_json::to_value(Settings::default())?;
        let mut settings = serde_json::to_value(&st.settings)?;
        for (key, value) in defaults.as_object().unwrap() {
            if settings[key] == "" || (key == "mixed_port" && settings[key] == 0) {
                settings[key] = value.clone();
            }
        }
        st.settings = serde_json::from_value(settings)?;
        Ok(st)
    }
    pub fn save(&self, d: &Dirs) -> Result<()> {
        d.ensure()?;
        atomic_write(&d.state(), &serde_json::to_vec_pretty(self)?, false)
    }
    /// Exposure the generated config cannot rule out. `gen` and `doctor`
    /// repeat these reminders until the cause is removed.
    pub fn risks(&self) -> Vec<String> {
        let tags: Vec<String> = self
            .all_nodes()
            .into_iter()
            .filter(|n| crate::link::unencrypted(&n.outbound))
            .map(|n| n.tag)
            .collect();
        let mut out = vec![];
        if !tags.is_empty() {
            out.push(format!(
                "{} 个节点未加密，内容与目标对链路可见（{}{}）",
                tags.len(),
                tags[..tags.len().min(3)].join("、"),
                if tags.len() > 3 { " 等" } else { "" }
            ));
        }
        for s in &self.subscriptions {
            if url::Url::parse(&s.url).is_ok_and(|u| u.scheme() == "http") {
                out.push(format!(
                    "订阅 {} 使用明文 HTTP，节点可被链路上的人替换，请改用 HTTPS",
                    s.name
                ));
            }
        }
        out.extend(self.settings.risks());
        out
    }
    pub fn all_nodes(&self) -> Vec<Node> {
        // Reserve built-ins, and check suffixed names too ("x", "x #2", "x").
        let mut seen: HashSet<String> = ["PROXY", "auto", "direct"]
            .into_iter()
            .map(String::from)
            .collect();
        self.manual_nodes
            .iter()
            .chain(self.subscriptions.iter().flat_map(|s| &s.nodes))
            .filter(|n| n.outbound.is_object())
            .map(|n| {
                let base = if n.tag.is_empty() { "node" } else { &n.tag };
                let mut tag = base.to_string();
                let mut i = 2;
                while !seen.insert(tag.clone()) {
                    tag = format!("{base} #{i}");
                    i += 1;
                }
                let mut n = n.clone();
                n.tag = tag.clone();
                n.outbound["tag"] = tag.into();
                n
            })
            .collect()
    }
}

pub fn atomic_write(path: &Path, bytes: &[u8], executable: bool) -> Result<()> {
    let parent = path.parent().context("文件缺少父目录")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(if executable {
                0o755
            } else {
                0o600
            }))?;
    }
    #[cfg(not(unix))]
    let _ = executable;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("写入 {} 失败", path.display()))?;
    Ok(())
}

pub fn set_setting(s: &mut Settings, key: &str, text: &str) -> Result<()> {
    if key == "custom_rulesets" {
        let mut next = s.clone();
        next.custom_rulesets = parse_custom_rulesets(text)?;
        next.validate()?;
        *s = next;
        return Ok(());
    }
    if key == "mirror_prefix" {
        let mut next = s.clone();
        next.mirror_prefix = normalize_mirror_prefix(text)?;
        next.validate()?;
        *s = next;
        return Ok(());
    }
    let mut value = serde_json::to_value(&*s)?;
    let current = value.get(key).context("未知设置")?;
    value[key] = match current {
        Value::Bool(_) => match text {
            "true" | "on" | "开" => true.into(),
            "false" | "off" | "关" => false.into(),
            _ => bail!("请输入 true/false"),
        },
        Value::Number(_) => Value::from(text.parse::<u16>().context("端口应为 1–65535")?),
        Value::Array(_) => {
            let domains: Vec<String> = text
                .split(|c: char| c.is_whitespace() || ",，;；".contains(c))
                .filter(|s| !s.is_empty())
                .map(str::to_lowercase)
                .collect();
            if domains.iter().any(|d| d.contains(['/', ':']) || d == ".") {
                bail!("请输入裸域名（不带协议、端口或路径）");
            }
            serde_json::to_value(domains)?
        }
        _ => Value::from(text.trim()),
    };
    let mut next: Settings = serde_json::from_value(value)?;
    if next.api_secret.is_empty() {
        next.api_secret = random_secret();
    }
    next.validate()?;
    *s = next;
    Ok(())
}

impl Settings {
    pub fn validate(&self) -> Result<()> {
        for (name, value, opts) in [
            (
                "路由模式",
                self.route_mode.as_str(),
                &["rule", "global"][..],
            ),
            ("IPv6", &self.ipv6, &["auto", "on", "off"][..]),
            ("下载出站", &self.download_detour, &["direct", "PROXY"][..]),
            (
                "规则集源",
                &self.ruleset_source,
                &["jsdelivr", "github"][..],
            ),
            (
                "日志级别",
                &self.log_level,
                &["trace", "debug", "info", "warn", "error", "fatal", "panic"][..],
            ),
        ] {
            if !opts.contains(&value) {
                bail!("{name} 无效: {value}");
            }
        }
        if self.mixed_port == 0 {
            bail!("mixed 端口应为 1–65535");
        }
        self.dns_cn
            .parse::<std::net::IpAddr>()
            .context("国内 DNS 应为 UDP DNS 的 IP 地址，例如 223.5.5.5")?;
        proxy_dns_url(&self.dns_proxy)?;
        split_listen(&self.api_listen)?;
        let (ip, prefix) = self
            .tun_address
            .split_once('/')
            .context("TUN 地址应为 IPv4 CIDR")?;
        ip.parse::<std::net::Ipv4Addr>()
            .context("TUN 地址应为 IPv4 CIDR")?;
        if prefix.parse::<u8>().context("TUN 前缀无效")? > 32 {
            bail!("TUN 前缀应为 0–32");
        }
        normalize_mirror_prefix(&self.mirror_prefix)?;
        let mut seen_rulesets = HashSet::new();
        for rs in &self.custom_rulesets {
            let normalized = CustomRuleset::normalize_url(&rs.url)?;
            if !matches!(rs.outbound.as_str(), "block" | "PROXY" | "direct") {
                bail!(
                    "自定义规则集出口无效: {}（仅支持 block / PROXY / direct）",
                    rs.outbound
                );
            }
            if !seen_rulesets.insert(normalized) {
                bail!("自定义规则集链接重复: {}", rs.url);
            }
        }
        Ok(())
    }
    pub fn risks(&self) -> Vec<String> {
        let mut out = vec![];
        if split_listen(&self.api_listen).is_ok_and(|a| !a.ip().is_loopback()) {
            out.push(format!(
                "API 监听 {} 不限本机，明文 HTTP 的 secret 可被局域网嗅探并用于切换出口；仅本机使用请设为 127.0.0.1:端口",
                self.api_listen
            ));
        }
        let mirrored = !self.dashboard_off
            || (self.route_mode != "global" && self.ruleset_source == "github")
            || self.custom_rulesets.iter().any(CustomRuleset::uses_github);
        if !self.mirror_prefix.is_empty() && mirrored {
            out.push(format!(
                "镜像 {} 提供的规则集/面板无法校验，被篡改可让指定域名直连或窃取 API secret；仅使用可信镜像",
                self.mirror_prefix
            ));
        }
        out
    }
}

/// Validates an HTTPS GitHub mirror prefix and ensures it ends with `/`
/// so prefixing a full URL never concatenates into an invalid hostname.
pub fn normalize_mirror_prefix(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.chars().any(char::is_whitespace) {
        bail!("镜像前缀应以 https:// 开头（明文 HTTP 下内核、规则集和面板可被篡改）");
    }
    let url = url::Url::parse(raw)
        .context("镜像前缀无效，应为 https:// 开头的 URL，例如 https://ghproxy.net/")?;
    if url.scheme() != "https" {
        bail!("镜像前缀应以 https:// 开头（明文 HTTP 下内核、规则集和面板可被篡改）");
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        bail!("镜像前缀应包含有效主机和端口，不支持用户名、密码、查询参数或片段");
    }
    let mut normalized: String = url.into();
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    Ok(normalized)
}

pub fn apply_mirror(prefix: &str, url: &str) -> String {
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return url.to_owned();
    }
    if prefix.ends_with('/') {
        format!("{prefix}{url}")
    } else {
        format!("{prefix}/{url}")
    }
}

/// Normalize the supported DoH shorthand without accepting other URL schemes.
pub fn proxy_dns_url(text: &str) -> Result<url::Url> {
    let url = if text.starts_with("https://") {
        url::Url::parse(text)
    } else if let Ok(ip) = text.parse::<std::net::IpAddr>() {
        let host = match ip {
            std::net::IpAddr::V4(ip) => ip.to_string(),
            std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        };
        url::Url::parse(&format!("https://{host}"))
    } else {
        if text.is_empty()
            || text.contains(['/', ':', '?', '#', '@'])
            || text.chars().any(char::is_whitespace)
        {
            bail!("代理 DNS 应为 IP、域名或完整 HTTPS URL");
        }
        url::Url::parse(&format!("https://{text}"))
    }
    .context("代理 DNS 地址无效")?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
    {
        bail!("代理 DNS 应包含有效主机和端口，不支持用户名、密码或片段");
    }
    Ok(url)
}

pub fn split_listen(addr: &str) -> Result<std::net::SocketAddr> {
    let normalized = if addr.starts_with(':') {
        format!("0.0.0.0{addr}")
    } else {
        addr.into()
    };
    let addr: std::net::SocketAddr = normalized
        .parse()
        .context("API 监听应为 IP:端口（IPv6 用 [::1]:9090）")?;
    if addr.port() == 0 {
        bail!("API 端口应为 1–65535");
    }
    Ok(addr)
}
