//! sing-box 1.14 configuration. Keep API services and explicit HTTP clients;
//! clash_api and implicit download clients are deliberately not used.
use crate::{
    link,
    platform::{self, Ipv6Kernel},
    profile::{apply_mirror, split_listen, CustomRuleset, Dirs, Settings, State},
};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashSet;

pub const DASHBOARD_URL: &str =
    "https://github.com/SagerNet/sing-box-dashboard/archive/refs/heads/gh-pages.zip";
pub const RULESET_CDN: &str =
    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/";
pub const RULESET_GITHUB: &str =
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/";

pub fn ruleset_source(s: &Settings) -> String {
    let custom = if s.custom_rulesets.is_empty() {
        String::new()
    } else {
        format!(" + {} 条自定义", s.custom_rulesets.len())
    };
    if s.route_mode == "global" {
        if s.custom_rulesets.is_empty() {
            return "global 模式不使用规则集".into();
        }
        return format!(
            "global 模式{}（{}）",
            custom,
            if s.download_detour == "PROXY" {
                "PROXY 出站"
            } else {
                "直连"
            }
        );
    }
    let mut text = if s.ruleset_source == "github" {
        "GitHub（raw.githubusercontent.com）"
    } else {
        "jsdelivr（testingcf.jsdelivr.net）"
    }
    .to_owned();
    if s.ruleset_source == "github" && !s.mirror_prefix.is_empty() {
        text.push_str(&format!("，镜像 {}", s.mirror_prefix));
    }
    text.push_str(if s.download_detour == "PROXY" {
        "，PROXY 出站"
    } else {
        "，直连"
    });
    text.push_str(&custom);
    text
}

struct RenderedRuleset {
    tag: String,
    url: String,
    format: &'static str,
    outbound: String,
    dns_enabled: bool,
}

fn render_custom_rulesets(s: &Settings) -> Result<Vec<RenderedRuleset>> {
    let mut used = HashSet::new();
    let mut out = Vec::with_capacity(s.custom_rulesets.len());
    for rs in &s.custom_rulesets {
        let normalized = CustomRuleset::normalize_url(&rs.url)?;
        let url = if !s.mirror_prefix.is_empty()
            && (normalized.starts_with("https://raw.githubusercontent.com/")
                || normalized.starts_with("https://github.com/"))
        {
            apply_mirror(&s.mirror_prefix, &normalized)
        } else {
            normalized
        };
        let short = rs.short_name();
        let stem = short
            .strip_suffix(".srs")
            .or_else(|| short.strip_suffix(".json"))
            .or_else(|| short.strip_suffix(".SRS"))
            .or_else(|| short.strip_suffix(".JSON"))
            .unwrap_or(&short);
        let slug: String = stem
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let slug = slug.trim_matches('-');
        let base = if slug.is_empty() {
            "custom-rs".to_owned()
        } else {
            format!("custom-{slug}")
        };
        let mut tag = base.clone();
        let mut n = 2;
        while !used.insert(tag.clone()) {
            tag = format!("{base}-{n}");
            n += 1;
        }
        out.push(RenderedRuleset {
            tag,
            url,
            format: rs.format(),
            outbound: rs.outbound.clone(),
            dns_enabled: !rs.route_only && !rs.looks_like_ip(),
        });
    }
    Ok(out)
}
fn custom_rule(domains: &[String], key: &str, value: &str) -> Value {
    let exact: Vec<&String> = domains.iter().filter(|d| !d.starts_with('.')).collect();
    let suffix: Vec<String> = domains
        .iter()
        .map(|d| {
            if d.starts_with('.') {
                d.clone()
            } else {
                format!(".{d}")
            }
        })
        .collect();
    let mut r = json!({key:value});
    if !exact.is_empty() {
        r["domain"] = json!(exact);
    }
    if !suffix.is_empty() {
        r["domain_suffix"] = json!(suffix);
    }
    r
}

/// Host capabilities the config depends on. Explicit values make config tests
/// independent of the host and permit checking Windows output from Linux
/// without changing process-global state.
#[derive(Debug, Clone, Copy)]
pub struct Host {
    /// IPv6 is usable; `ipv6 = auto` follows it.
    pub ipv6: bool,
    pub ipv6_kernel: Ipv6Kernel,
    pub linux: bool,
}
impl Host {
    pub fn detect() -> Self {
        Self {
            ipv6: platform::host_has_ipv6(),
            ipv6_kernel: platform::ipv6_kernel(),
            linux: cfg!(target_os = "linux"),
        }
    }
    /// Whether the TUN takes over IPv6 rather than keeping to IPv4.
    fn uses_ipv6(&self, s: &Settings) -> bool {
        match s.ipv6.as_str() {
            "on" => true,
            "off" => false,
            _ => self.ipv6,
        }
    }
    /// With no IPv6 TUN address, strict_route installs an IPv6 unreachable
    /// rule on Linux / a blocking WFP filter on Windows. Keep it enabled
    /// independently of DNS/IPv6 preferences; AAAA filtering is not a firewall.
    /// On Linux that rule is all strict_route adds, so it is left out where the
    /// kernel would refuse the rule and fail startup. `ipv6 = on` needs such
    /// rules for its own routes and still fails visibly there.
    fn strict_route(&self, s: &Settings) -> bool {
        if !self.linux || self.uses_ipv6(s) {
            return true;
        }
        match self.ipv6_kernel {
            Ipv6Kernel::Full => true,
            // auto_redirect rejects IPv6 with nftables instead of that rule.
            Ipv6Kernel::NoRules => s.auto_redirect,
            Ipv6Kernel::Absent => false,
        }
    }
    /// Whether the kernel has IPv6 but the TUN cannot block it, so that its
    /// traffic may bypass the proxy. `start` and `doctor` warn about it.
    pub fn leaves_ipv6_open(&self, s: &Settings) -> bool {
        s.tun_enabled && self.ipv6_kernel == Ipv6Kernel::NoRules && !self.strict_route(s)
    }
}

pub fn build(st: &State, d: &Dirs) -> Result<Value> {
    build_host(st, d, Host::detect())
}
/// A host whose kernel can block IPv6, whether or not IPv6 is usable.
pub fn build_for(st: &State, d: &Dirs, host_ipv6: bool, linux: bool) -> Result<Value> {
    build_host(
        st,
        d,
        Host {
            ipv6: host_ipv6,
            ipv6_kernel: Ipv6Kernel::Full,
            linux,
        },
    )
}
pub fn build_host(st: &State, d: &Dirs, host: Host) -> Result<Value> {
    build_filtered(st, d, host, &HashSet::new())
}
/// Renders without the nodes in `exclude` (tags as `State::all_nodes` reports
/// them). Every node also passes `link::sanitize`, so outbounds stored before
/// that check existed cannot reach the core either; `App::generate` reports them.
pub fn build_filtered(
    st: &State,
    d: &Dirs,
    host: Host,
    exclude: &HashSet<String>,
) -> Result<Value> {
    let s = &st.settings;
    s.validate()?;
    let v6 = host.uses_ipv6(s);
    let nodes: Vec<_> = st
        .all_nodes()
        .into_iter()
        .filter(|n| !exclude.contains(&n.tag))
        .filter_map(|mut n| {
            n.outbound = link::sanitize(&n.outbound).ok()?.0;
            Some(n)
        })
        .collect();
    let bad_detours: HashSet<String> = link::invalid_detours(&nodes)
        .into_iter()
        .map(|(tag, _)| tag)
        .collect();
    let nodes: Vec<_> = nodes
        .into_iter()
        .filter(|n| !bad_detours.contains(&n.tag))
        .collect();
    let no_nodes = nodes.is_empty();
    let tags: Vec<&str> = nodes.iter().map(|n| n.tag.as_str()).collect();
    let mut members = vec![];
    if !nodes.is_empty() {
        members.push("auto");
    }
    members.extend(&tags);
    members.push("direct");
    let mut selector = json!({"type":"selector","tag":"PROXY","outbounds":members,"interrupt_exist_connections":true});
    if !nodes.is_empty() {
        selector["default"] = "auto".into();
    }
    let mut outbounds = vec![selector];
    if !nodes.is_empty() {
        outbounds.push(json!({"type":"urltest","tag":"auto","outbounds":tags,"url":"https://www.gstatic.com/generate_204","interval":"3m","tolerance":50}));
    }
    outbounds.push(json!({"type":"direct","tag":"direct"}));
    outbounds.extend(nodes.into_iter().map(|n| n.outbound));

    let mut dns_servers = vec![
        json!({"type":"udp","tag":"dns-cn","server":s.dns_cn}),
        proxy_dns(&s.dns_proxy)?,
    ];
    let mut dns_rules = vec![];
    if !v6 {
        dns_rules.push(json!({"query_type":["AAAA"],"action":"predefined","rcode":"NOERROR"}));
    }
    if !s.custom_proxy.is_empty() {
        let mut rule = custom_rule(
            &s.custom_proxy,
            "server",
            if s.fakeip { "dns-fakeip" } else { "dns-proxy" },
        );
        if s.fakeip {
            // FakeIP only answers address queries. Let TXT/MX/HTTPS use real DoH.
            rule["query_type"] = if v6 {
                json!(["A", "AAAA"])
            } else {
                json!(["A"])
            };
        }
        dns_rules.push(rule);
        if s.fakeip {
            dns_rules.push(custom_rule(&s.custom_proxy, "server", "dns-proxy"));
        }
    }
    let custom_rulesets = render_custom_rulesets(s)?;
    if !s.custom_direct.is_empty() {
        dns_rules.push(custom_rule(&s.custom_direct, "server", "dns-cn"));
    }
    for rs in custom_rulesets.iter().filter(|r| r.dns_enabled) {
        match rs.outbound.as_str() {
            "block" => dns_rules.push(json!({"rule_set": rs.tag, "action": "reject"})),
            "direct" => dns_rules.push(json!({"rule_set": rs.tag, "server": "dns-cn"})),
            "PROXY" => {
                if s.fakeip {
                    dns_rules.push(json!({
                        "rule_set": rs.tag,
                        "query_type": if v6 { json!(["A", "AAAA"]) } else { json!(["A"]) },
                        "server": "dns-fakeip"
                    }));
                }
                dns_rules.push(json!({"rule_set": rs.tag, "server": "dns-proxy"}));
            }
            _ => {}
        }
    }
    if s.route_mode != "global" {
        dns_rules.push(json!({"rule_set":"geosite-cn","server":"dns-cn"}));
    }
    if s.fakeip {
        let mut fake = json!({"type":"fakeip","tag":"dns-fakeip","inet4_range":"198.18.0.0/15"});
        let mut types = vec!["A"];
        if v6 {
            fake["inet6_range"] = "fc00::/18".into();
            types.push("AAAA");
        }
        dns_servers.push(fake);
        dns_rules.push(json!({"query_type":types,"server":"dns-fakeip"}));
    }
    let mut inbounds = vec![];
    if s.tun_enabled {
        let mut addresses = vec![s.tun_address.as_str()];
        if v6 {
            addresses.push("fdfe:dcba:9876::1/126");
        }
        let mut tun = json!({"type":"tun","tag":"tun-in","address":addresses,"mtu":9000,"auto_route":true,"strict_route":host.strict_route(s),"stack":"mixed"});
        if !v6 {
            tun["route_address"] = json!(["0.0.0.0/0"]);
        }
        if host.linux && s.auto_redirect {
            tun["auto_redirect"] = true.into();
        }
        inbounds.push(tun);
    }
    if s.mixed_enabled || !s.tun_enabled {
        inbounds.push(json!({"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":s.mixed_port}));
    }
    let mut rules = vec![];
    if no_nodes {
        // A selector needs a member even in an inactive configuration. Reject
        // traffic and DNS before any direct rule, including native TUN DNS.
        rules.push(json!({"action":"reject"}));
        dns_rules.insert(0, json!({"action":"reject"}));
    }
    if !v6 {
        // Also covers literal/cached IPv6 addresses submitted to mixed, which
        // do not go through the DNS AAAA policy or the TUN's system routes.
        rules.push(json!({"ip_version":6,"action":"reject"}));
    }
    rules.extend([
        json!({"action":"sniff"}),
        json!({"protocol":"dns","action":"hijack-dns"}),
        json!({"ip_is_private":true,"outbound":"direct"}),
    ]);
    if !s.custom_proxy.is_empty() {
        rules.push(custom_rule(&s.custom_proxy, "outbound", "PROXY"));
    }
    if !s.custom_direct.is_empty() {
        rules.push(custom_rule(&s.custom_direct, "outbound", "direct"));
    }
    let mut rule_sets = vec![];
    for rs in &custom_rulesets {
        match rs.outbound.as_str() {
            "block" => rules.push(json!({"rule_set": [rs.tag], "action": "reject"})),
            "PROXY" => rules.push(json!({"rule_set": [rs.tag], "outbound": "PROXY"})),
            "direct" => rules.push(json!({"rule_set": [rs.tag], "outbound": "direct"})),
            _ => {}
        }
        rule_sets.push(json!({
            "type": "remote",
            "tag": rs.tag,
            "format": rs.format,
            "url": rs.url,
            "http_client": "http-download",
            "update_interval": "1d"
        }));
    }
    let resolver = if v6 {
        json!({"server":"dns-cn"})
    } else {
        json!({"server":"dns-cn","strategy":"ipv4_only"})
    };
    let mut route =
        json!({"final":"PROXY","auto_detect_interface":true,"default_domain_resolver":resolver});
    if s.route_mode != "global" {
        rules.push(json!({"rule_set":["geosite-cn"],"outbound":"direct"}));
        rules.push(json!({"rule_set":["geoip-cn"],"outbound":"direct"}));
        let base = if s.ruleset_source == "github" {
            apply_mirror(&s.mirror_prefix, RULESET_GITHUB)
        } else {
            RULESET_CDN.into()
        };
        rule_sets.push(json!({"type":"remote","tag":"geosite-cn","format":"binary","url":format!("{base}geosite/cn.srs"),"http_client":"http-download","update_interval":"1d"}));
        rule_sets.push(json!({"type":"remote","tag":"geoip-cn","format":"binary","url":format!("{base}geoip/cn.srs"),"http_client":"http-download","update_interval":"1d"}));
    }
    if !rule_sets.is_empty() {
        route["rule_set"] = json!(rule_sets);
    }
    route["rules"] = json!(rules);
    let addr = split_listen(&s.api_listen)?;
    let mut api = json!({"type":"api","tag":"api","listen":addr.ip().to_string(),"listen_port":addr.port(),"secret":s.api_secret});
    if !s.dashboard_off {
        api["dashboard"] = json!({"enabled":true,"path":d.dashboard(),"download_url":apply_mirror(&s.mirror_prefix, DASHBOARD_URL),"http_client":"http-download","update_interval":"1d"});
    }
    let mut config = json!({
        "log":{"level":s.log_level,"timestamp":true},
        "dns":{"servers":dns_servers,"final":"dns-proxy"},
        "inbounds":inbounds,"outbounds":outbounds,"route":route,"services":[api],
        "experimental":{"cache_file":{"enabled":true,"path":d.cache(),"store_fakeip":true,"store_dns":true}}
    });
    if !dns_rules.is_empty() {
        config["dns"]["rules"] = json!(dns_rules);
    }
    if !s.fakeip {
        config["dns"]["reverse_mapping"] = true.into();
    }
    if s.route_mode != "global" || !s.dashboard_off || !custom_rulesets.is_empty() {
        let mut client = json!({"tag":"http-download"});
        if s.download_detour == "PROXY" {
            client["detour"] = "PROXY".into();
        }
        config["http_clients"] = json!([client]);
    }
    Ok(config)
}

fn proxy_dns(server: &str) -> Result<Value> {
    let u = crate::profile::proxy_dns_url(server)?;
    let host = match u.host().expect("validated DNS host") {
        url::Host::Ipv6(ip) => ip.to_string(),
        host => host.to_string(),
    };
    let mut v = json!({"type":"https","tag":"dns-proxy","server":host,"detour":"PROXY"});
    if let Some(port) = u.port() {
        v["server_port"] = port.into();
    }
    if u.path() != "/" || u.query().is_some() {
        v["path"] = if let Some(query) = u.query() {
            format!("{}?{query}", u.path())
        } else {
            u.path().into()
        }
        .into();
    }
    Ok(v)
}
