//! Share links to sing-box outbound objects. Outbounds from JSON subscriptions
//! keep unknown fields, but pass [`sanitize`] first: proxy types only, and no
//! fields that reference local files, programs or network namespaces.
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose as b64, Engine};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub tag: String,
    pub raw: String,
    pub outbound: Value,
}

pub fn decode64(s: &str) -> Option<String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    [
        &b64::STANDARD,
        &b64::STANDARD_NO_PAD,
        &b64::URL_SAFE,
        &b64::URL_SAFE_NO_PAD,
    ]
    .iter()
    .find_map(|engine| {
        engine
            .decode(&s)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
    })
}
fn unescape(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}
pub fn csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}
pub fn string(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(s) => s.clone(),
        Value::Number(_) | Value::Bool(_) => v[k].to_string(),
        _ => String::new(),
    }
}
pub fn number(v: &Value, k: &str) -> i64 {
    v[k].as_i64()
        .unwrap_or_else(|| string(v, k).parse().unwrap_or_default())
}
pub fn put(o: &mut Value, k: &str, v: impl Into<Value>) {
    let v = v.into();
    if !v.is_null() && v != "" && v.as_array().is_none_or(|a| !a.is_empty()) {
        o[k] = v;
    }
}
pub fn base(typ: &str, tag: &str, server: &str, port: u16) -> Value {
    json!({"type":typ,"tag":tag,"server":server,"server_port":port})
}

#[derive(Default)]
pub struct Tls {
    pub sni: String,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub fp: String,
    pub public_key: String,
    pub short_id: String,
}
impl Tls {
    pub fn build(&self) -> Value {
        let mut t = json!({"enabled":true});
        put(&mut t, "server_name", self.sni.clone());
        if self.insecure {
            t["insecure"] = true.into();
        }
        put(&mut t, "alpn", json!(self.alpn));
        if !self.fp.is_empty() {
            t["utls"] = json!({"enabled":true,"fingerprint":self.fp});
        }
        if !self.public_key.is_empty() {
            t["reality"] =
                json!({"enabled":true,"public_key":self.public_key,"short_id":self.short_id});
        }
        t
    }
}

pub fn transport(net: &str, path: &str, host: &str, service: &str) -> Value {
    let mut t = json!({});
    match net {
        "ws" | "websocket" => {
            t["type"] = "ws".into();
            let (path, ed) = path
                .split_once("?ed=")
                .map(|(p, n)| {
                    (
                        p,
                        n.chars()
                            .take_while(char::is_ascii_digit)
                            .collect::<String>()
                            .parse::<u64>()
                            .unwrap_or_default(),
                    )
                })
                .unwrap_or((path, 0));
            put(&mut t, "path", path);
            if !host.is_empty() {
                t["headers"] = json!({"Host":host});
            }
            if ed > 0 {
                t["max_early_data"] = ed.into();
                t["early_data_header_name"] = "Sec-WebSocket-Protocol".into();
            }
        }
        "grpc" | "gun" => {
            t["type"] = "grpc".into();
            put(&mut t, "service_name", service);
        }
        "httpupgrade" => {
            t["type"] = "httpupgrade".into();
            put(&mut t, "path", path);
            put(&mut t, "host", host);
        }
        "http" | "h2" | "tcp-http" => {
            t["type"] = "http".into();
            put(&mut t, "path", path);
            if !host.is_empty() {
                t["host"] = json!([host]);
            }
        }
        _ => return Value::Null,
    }
    t
}

pub fn port_ranges(s: &str) -> Vec<String> {
    csv(s)
        .iter()
        .map(|p| {
            p.split_once('-')
                .map(|(a, b)| format!("{a}:{b}"))
                .unwrap_or_else(|| format!("{p}:{p}"))
        })
        .collect()
}

fn host_port(u: &Url) -> Result<(String, u16)> {
    let host = u
        .host_str()
        .context("缺少服务器地址")?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = u
        .port()
        .filter(|p| *p > 0)
        .context("缺少端口或端口无效（1–65535）")?;
    Ok((host, port))
}

pub fn parse(raw: &str) -> Result<Node> {
    let raw = raw.trim();
    let (scheme, body) = raw.split_once("://").context("不是分享链接")?;
    let scheme = scheme.to_ascii_lowercase();
    let mut node = match scheme.as_str() {
        "ss" => parse_ss(body)?,
        "vmess" => parse_vmess(body)?,
        "vless" | "anytls" | "trojan" | "hysteria2" | "hy2" | "tuic" => {
            let u = Url::parse(raw).context("链接格式错误")?;
            let (host, port) = host_port(&u)?;
            let tag = unescape(u.fragment().unwrap_or_default()).trim().to_owned();
            let typ = if scheme == "hy2" {
                "hysteria2"
            } else {
                &scheme
            };
            let mut o = base(typ, &tag, &host, port);
            let mut q: HashMap<String, String> = HashMap::new();
            for (key, value) in u.query_pairs().into_owned() {
                // Match Go url.Values.Get: the first repeated parameter wins.
                q.entry(key).or_insert(value);
            }
            let get = |keys: &[&str]| {
                keys.iter()
                    .find_map(|k| q.get(*k).filter(|v| !v.is_empty()))
                    .cloned()
                    .unwrap_or_default()
            };
            let flag = |keys: &[&str]| {
                keys.iter().any(|k| {
                    q.get(*k)
                        .is_some_and(|s| matches!(s.to_lowercase().as_str(), "true" | "1" | "yes"))
                })
            };
            let user = unescape(u.username());
            let pass = u.password().map(unescape).unwrap_or_default();
            let auth = if pass.is_empty() {
                user.clone()
            } else {
                format!("{user}:{pass}")
            };
            let mut tls = Tls {
                sni: get(&["sni", "peer"]),
                insecure: flag(&["insecure", "allowInsecure", "allow_insecure"]),
                alpn: csv(&get(&["alpn"])),
                fp: get(&["fp"]),
                ..Tls::default()
            };
            if tls.sni.is_empty() {
                tls.sni = host;
            }
            match typ {
                "vless" => {
                    if user.is_empty() {
                        bail!("vless: 缺少 UUID");
                    }
                    o["uuid"] = user.into();
                    put(&mut o, "flow", get(&["flow"]));
                    let sec = get(&["security"]).to_ascii_lowercase();
                    if sec == "reality" {
                        tls.public_key = get(&["pbk"]);
                        tls.short_id = get(&["sid"]);
                        if tls.fp.is_empty() {
                            tls.fp = "chrome".into();
                        }
                    }
                    if matches!(sec.as_str(), "tls" | "xtls" | "reality") {
                        o["tls"] = tls.build();
                    }
                }
                "anytls" | "trojan" => {
                    if auth.is_empty() {
                        bail!("{typ}: 缺少 password");
                    }
                    o["password"] = auth.into();
                    if typ != "trojan" || !get(&["security"]).eq_ignore_ascii_case("none") {
                        o["tls"] = tls.build();
                    }
                }
                "hysteria2" => {
                    put(&mut o, "password", auth);
                    let obfs = get(&["obfs"]);
                    if !obfs.is_empty() && obfs != "none" {
                        o["obfs"] = json!({"type":obfs,"password":get(&["obfs-password"])});
                    }
                    let ports = get(&["mport", "ports"]);
                    if !ports.is_empty() {
                        o["server_ports"] = json!(port_ranges(&ports));
                        let mut interval = get(&["hop-interval"]);
                        if interval.parse::<u64>().is_ok() {
                            interval.push('s');
                        }
                        put(&mut o, "hop_interval", interval);
                    }
                    tls.alpn = vec!["h3".into()];
                    tls.fp.clear();
                    o["tls"] = tls.build();
                }
                "tuic" => {
                    if user.is_empty() {
                        bail!("tuic: 缺少 UUID");
                    }
                    o["uuid"] = user.into();
                    put(&mut o, "password", pass);
                    put(
                        &mut o,
                        "congestion_control",
                        get(&["congestion_control", "congestion_controller"]),
                    );
                    put(&mut o, "udp_relay_mode", get(&["udp_relay_mode"]));
                    if tls.alpn.is_empty() {
                        tls.alpn = vec!["h3".into()];
                    }
                    tls.fp.clear();
                    o["tls"] = tls.build();
                }
                _ => unreachable!(),
            }
            if matches!(typ, "vless" | "trojan") {
                put(
                    &mut o,
                    "transport",
                    transport(
                        &get(&["type"]),
                        &get(&["path"]),
                        &get(&["host"]),
                        &get(&["serviceName", "path"]),
                    ),
                );
            }
            Node {
                tag,
                outbound: o,
                raw: String::new(),
            }
        }
        _ => bail!("暂不支持的协议 {scheme}://"),
    };
    if node.tag.is_empty() {
        node.tag = format!(
            "{}:{}",
            string(&node.outbound, "server"),
            node.outbound["server_port"]
        );
    }
    node.outbound["tag"] = node.tag.clone().into();
    node.raw = raw.into();
    Ok(node)
}

fn parse_ss(body: &str) -> Result<Node> {
    let (body, tag) = body
        .split_once('#')
        .map(|(b, t)| (b, unescape(t).trim().to_owned()))
        .unwrap_or((body, String::new()));
    let body = if body.contains('@') {
        body.to_string()
    } else {
        decode64(body).context("无法解码 legacy base64")?
    };
    let u = Url::parse(&format!("ss://{body}"))?;
    let (host, port) = host_port(&u)?;
    let user = unescape(u.username());
    let (method, password) = if let Some(p) = u.password() {
        (user, unescape(p))
    } else {
        let decoded = decode64(&user).unwrap_or(user);
        let (m, p) = decoded
            .split_once(':')
            .context("无法解析 method:password")?;
        (m.to_owned(), p.to_owned())
    };
    if method.is_empty() || password.is_empty() {
        bail!("method/password 为空");
    }
    let mut o = base("shadowsocks", &tag, &host, port);
    o["method"] = method.into();
    o["password"] = password.into();
    if let Some((_, plugin)) = u.query_pairs().find(|(k, _)| k == "plugin") {
        let (name, opts) = plugin.split_once(';').unwrap_or((&plugin, ""));
        let name = if name == "simple-obfs" {
            "obfs-local"
        } else {
            name
        };
        // sing-box implements only these two SIP003 plugins; any other name
        // fails `sing-box check` and would block the whole configuration.
        if !matches!(name, "obfs-local" | "v2ray-plugin") {
            bail!("sing-box 不支持 SIP003 插件 {name}");
        }
        o["plugin"] = name.into();
        put(&mut o, "plugin_opts", opts);
    }
    Ok(Node {
        tag,
        outbound: o,
        raw: String::new(),
    })
}

fn parse_vmess(body: &str) -> Result<Node> {
    let decoded = decode64(body).context("vmess: 无法解码 base64")?;
    let v: Value = serde_json::from_str(&decoded).context("vmess: JSON 无效")?;
    let host = string(&v, "add");
    let tag = string(&v, "ps");
    let uuid = string(&v, "id");
    let port = u16::try_from(number(&v, "port"))
        .ok()
        .filter(|p| *p > 0)
        .context("vmess: 端口无效")?;
    if host.is_empty() || uuid.is_empty() {
        bail!("vmess: 缺少 add/id");
    }
    let mut o = base("vmess", &tag, &host, port);
    o["uuid"] = uuid.into();
    o["security"] = nonempty(string(&v, "scy"), "auto").into();
    o["alter_id"] = number(&v, "aid").into();
    if matches!(
        string(&v, "tls").to_ascii_lowercase().as_str(),
        "tls" | "reality"
    ) {
        o["tls"] = Tls {
            sni: nonempty(string(&v, "sni"), &nonempty(string(&v, "host"), &host)),
            alpn: csv(&string(&v, "alpn")),
            fp: string(&v, "fp"),
            ..Tls::default()
        }
        .build();
    }
    let mut net = string(&v, "net");
    if net == "tcp" && v["type"] == "http" {
        net = "http".into();
    }
    put(
        &mut o,
        "transport",
        transport(
            &net,
            &string(&v, "path"),
            &string(&v, "host"),
            &string(&v, "path"),
        ),
    );
    Ok(Node {
        tag,
        outbound: o,
        raw: String::new(),
    })
}
pub fn nonempty(s: String, default: &str) -> String {
    if s.is_empty() {
        default.into()
    } else {
        s
    }
}

fn ci_values<'a>(v: &'a Value, key: &str) -> Vec<&'a Value> {
    let Some(map) = v.as_object() else {
        return vec![];
    };
    map.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, val)| val)
        .collect()
}
fn value_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(_) | Value::Bool(_) => v.to_string(),
        _ => String::new(),
    }
}
/// Case-insensitive string lookup matching Go's `encoding/json` field matching.
/// `serde_json::Map` serializes keys in ASCII order, so the last match wins
/// when Go decodes the rendered config.
pub fn ci_string(v: &Value, key: &str) -> String {
    ci_values(v, key)
        .last()
        .map(|val| value_string(val))
        .unwrap_or_default()
}

/// Whether an outbound has no transport encryption at all, exposing its traffic
/// to on-path observers. Disabled certificate checks are deliberately not
/// reported: many providers require them, so the reminder never goes away.
pub fn unencrypted(o: &Value) -> bool {
    let tls = ci_values(o, "tls")
        .last()
        .is_some_and(|t| ci_values(t, "enabled").last().is_some_and(|e| *e == true));
    match string(o, "type").as_str() {
        "vless" | "trojan" | "socks" | "http" => !tls,
        "vmess" => {
            !tls && matches!(
                ci_string(o, "security").to_ascii_lowercase().as_str(),
                "none" | "zero"
            )
        }
        "shadowsocks" => {
            let plugin_tls = ci_string(o, "plugin").eq_ignore_ascii_case("v2ray-plugin")
                && ci_string(o, "plugin_opts").split(';').any(|p| p == "tls");
            matches!(
                ci_string(o, "method").to_ascii_lowercase().as_str(),
                "none" | "plain"
            ) && !plugin_tls
        }
        _ => false,
    }
}

/// Outbound types accepted from untrusted input (sing-box JSON subscriptions,
/// stored state). The core runs as root/Administrator for TUN, so types that
/// start local programs (`tor`) or read local key files (`ssh`) are refused.
pub const OUTBOUND_TYPES: &[&str] = &[
    "shadowsocks",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "anytls",
    "shadowtls",
    "socks",
    "http",
    "naive",
];

/// Makes an outbound safe to hand to the core: a proxy protocol from
/// [`OUTBOUND_TYPES`], without fields that point sing-box at local files,
/// programs, network namespaces, host interface bindings or custom resolvers
/// (`*_path`, `netns`, `bind_interface`, `routing_mark`, `domain_resolver`,
/// ...). Field matching is case-insensitive to match Go's `encoding/json`.
/// Returns the cleaned outbound and the dotted paths of the removed fields.
pub fn sanitize(o: &Value) -> Result<(Value, Vec<String>)> {
    let typ = string(o, "type");
    if !OUTBOUND_TYPES.contains(&typ.as_str()) {
        bail!("不支持的出站类型 {typ}（只导入代理协议）");
    }
    let mut clean = o.clone();
    let mut removed = vec![];
    strip_local(&mut clean, "", &mut removed);
    Ok((clean, removed))
}
fn strip_local(v: &mut Value, at: &str, removed: &mut Vec<String>) {
    let join = |k: &str| {
        if at.is_empty() {
            k.to_string()
        } else {
            format!("{at}.{k}")
        }
    };
    match v {
        Value::Object(map) => {
            map.retain(|k, _| {
                // Go's encoding/json matches struct fields case-insensitively, so
                // inspect lower-cased keys to prevent parser-differential bypasses.
                let lower = k.to_ascii_lowercase();
                let local = lower.ends_with("_path")
                    || matches!(
                        lower.as_str(),
                        "netns"
                            | "data_directory"
                            | "extra_args"
                            | "torrc"
                            | "bind_interface"
                            | "inet4_bind_address"
                            | "inet6_bind_address"
                            | "routing_mark"
                            | "domain_resolver"
                    );
                if local {
                    removed.push(join(k));
                }
                !local
            });
            for (k, child) in map.iter_mut() {
                strip_local(child, &join(k), removed);
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                strip_local(item, &format!("{at}[{i}]"), removed);
            }
        }
        _ => {}
    }
}

/// Finds nodes whose `detour` target cannot start in sing-box (targets a
/// built-in group/outbound, a missing/excluded node, or forms a cycle).
/// `sing-box check` does not validate the detour graph, so catching these
/// before installation prevents `sing-box run` startup crashes.
pub fn invalid_detours(nodes: &[Node]) -> Vec<(String, String)> {
    let mut active: HashMap<&str, String> = nodes
        .iter()
        .map(|n| (n.tag.as_str(), ci_string(&n.outbound, "detour")))
        .collect();
    let mut invalid: HashMap<&str, String> = HashMap::new();
    loop {
        let bad: Vec<(&str, String)> = active
            .iter()
            .filter_map(|(&tag, target)| {
                if target.is_empty() {
                    return None;
                }
                if matches!(target.as_str(), "PROXY" | "auto" | "direct") {
                    return Some((tag, format!("detour 不能指向内置出站 {target}")));
                }
                if target == tag {
                    return Some((tag, "detour 存在循环依赖".into()));
                }
                if !active.contains_key(target.as_str()) {
                    return Some((tag, format!("detour 目标 {target} 不存在")));
                }
                None
            })
            .collect();
        if bad.is_empty() {
            break;
        }
        for (tag, reason) in bad {
            active.remove(tag);
            invalid.insert(tag, reason);
        }
    }
    let cyclic: Vec<&str> = active
        .keys()
        .copied()
        .filter(|&start| {
            let mut cur = start;
            let mut seen = std::collections::HashSet::new();
            while let Some(next) = active.get(cur).filter(|s| !s.is_empty()) {
                if !seen.insert(cur) {
                    return true;
                }
                cur = next.as_str();
            }
            false
        })
        .collect();
    for tag in cyclic {
        invalid.insert(tag, "detour 存在循环依赖".into());
    }
    nodes
        .iter()
        .filter_map(|n| {
            invalid
                .get(n.tag.as_str())
                .map(|reason| (n.tag.clone(), reason.clone()))
        })
        .collect()
}

fn split_links_in_line(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut starts = vec![];
    let mut i = 0;
    while i < bytes.len() {
        let at_boundary = i == 0
            || line[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if at_boundary && bytes[i].is_ascii_alphabetic() {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'-' | b'.'))
            {
                j += 1;
            }
            if line[j..].starts_with("://") {
                starts.push(i);
                i = j + 3;
                continue;
            }
        }
        i += line[i..].chars().next().map_or(1, char::len_utf8);
    }
    let mut out = Vec::with_capacity(starts.len());
    for (idx, &start) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).copied().unwrap_or(line.len());
        let slice = line[start..end].trim();
        if !slice.is_empty() {
            out.push(slice);
        }
    }
    out
}

pub fn parse_mixed(text: &str) -> (Vec<Node>, Vec<String>) {
    let decoded;
    let text = if !text.contains("://") {
        decoded = decode64(text).unwrap_or_else(|| text.into());
        &decoded
    } else {
        text
    };
    let mut nodes = vec![];
    let mut errors = vec![];
    for line in text.lines().filter(|l| !l.trim().starts_with(['#'])) {
        for raw in split_links_in_line(line) {
            match parse(raw) {
                Ok(n) => nodes.push(n),
                Err(e) => errors.push(e.to_string()),
            }
        }
    }
    (nodes, errors)
}

// Longer keywords win, so 印度尼西亚 is not read as 印度 and 澳门 not as 澳洲.
const COUNTRIES: &[(&str, &[&str])] = &[
    ("HK", &["香港", "hong kong", "hongkong"]),
    (
        "TW",
        &["台湾", "臺灣", "台北", "新北", "彰化", "taiwan", "taipei"],
    ),
    ("MO", &["澳门", "澳門", "macau", "macao"]),
    ("CN", &["中国", "回国", "china"]),
    (
        "JP",
        &["日本", "东京", "東京", "大阪", "japan", "tokyo", "osaka"],
    ),
    ("KR", &["韩国", "韓國", "首尔", "春川", "korea", "seoul"]),
    ("SG", &["新加坡", "狮城", "singapore"]),
    (
        "US",
        &[
            "美国",
            "美國",
            "洛杉矶",
            "硅谷",
            "纽约",
            "西雅图",
            "圣何塞",
            "芝加哥",
            "达拉斯",
            "凤凰城",
            "united states",
            "america",
            "los angeles",
            "san jose",
            "seattle",
            "new york",
            "chicago",
            "dallas",
        ],
    ),
    (
        "CA",
        &[
            "加拿大",
            "多伦多",
            "温哥华",
            "canada",
            "toronto",
            "vancouver",
        ],
    ),
    (
        "GB",
        &[
            "英国",
            "英國",
            "伦敦",
            "united kingdom",
            "britain",
            "london",
        ],
    ),
    ("DE", &["德国", "德國", "法兰克福", "germany", "frankfurt"]),
    ("FR", &["法国", "法國", "巴黎", "france", "paris"]),
    (
        "NL",
        &["荷兰", "荷蘭", "阿姆斯特丹", "netherlands", "amsterdam"],
    ),
    ("RU", &["俄罗斯", "俄羅斯", "莫斯科", "russia", "moscow"]),
    ("AU", &["澳大利亚", "澳洲", "悉尼", "australia", "sydney"]),
    ("NZ", &["新西兰", "new zealand"]),
    ("IN", &["印度", "孟买", "india", "mumbai"]),
    (
        "ID",
        &["印度尼西亚", "印尼", "雅加达", "indonesia", "jakarta"],
    ),
    ("MY", &["马来西亚", "吉隆坡", "malaysia", "kuala lumpur"]),
    ("TH", &["泰国", "曼谷", "thailand", "bangkok"]),
    ("VN", &["越南", "vietnam"]),
    ("PH", &["菲律宾", "马尼拉", "philippines", "manila"]),
    ("TR", &["土耳其", "伊斯坦布尔", "turkey", "istanbul"]),
    ("AE", &["阿联酋", "迪拜", "dubai", "emirates"]),
    ("IL", &["以色列", "israel"]),
    ("IT", &["意大利", "米兰", "italy", "milan"]),
    ("ES", &["西班牙", "马德里", "spain", "madrid"]),
    ("CH", &["瑞士", "苏黎世", "switzerland", "zurich"]),
    ("SE", &["瑞典", "斯德哥尔摩", "sweden", "stockholm"]),
    ("NO", &["挪威", "norway"]),
    ("FI", &["芬兰", "finland", "helsinki"]),
    ("PL", &["波兰", "华沙", "poland", "warsaw"]),
    ("UA", &["乌克兰", "ukraine"]),
    ("IE", &["爱尔兰", "ireland", "dublin"]),
    ("BR", &["巴西", "圣保罗", "brazil", "sao paulo"]),
    ("AR", &["阿根廷", "argentina"]),
    ("MX", &["墨西哥", "mexico"]),
    ("CL", &["智利", "chile"]),
    ("ZA", &["南非", "south africa"]),
    ("EG", &["埃及", "egypt"]),
    ("KZ", &["哈萨克斯坦", "kazakhstan"]),
    ("PK", &["巴基斯坦", "pakistan"]),
    ("BD", &["孟加拉", "bangladesh"]),
    ("KH", &["柬埔寨", "cambodia"]),
    ("MN", &["蒙古", "mongolia"]),
];

/// Best-effort ISO 3166 alpha-2 code for a node name: a flag emoji wins, then
/// Chinese/English place names, then a standalone upper-case code such as `HK`.
pub fn country(name: &str) -> Option<&'static str> {
    let code = |s: &str| {
        let s = match s {
            "UK" => "GB",
            "USA" => "US",
            _ => s,
        };
        COUNTRIES.iter().map(|(c, _)| *c).find(|c| *c == s)
    };
    let indicators: Vec<char> = name
        .chars()
        .filter(|c| ('\u{1F1E6}'..='\u{1F1FF}').contains(c))
        .take(2)
        .collect();
    if let [a, b] = indicators[..] {
        let letter = |c: char| char::from(b'A' + (c as u32 - 0x1F1E6) as u8);
        let flag: String = [letter(a), letter(b)].iter().collect();
        // Many providers label Taiwan nodes with the CN flag; trust the name then.
        if flag != "CN" || !name.contains('台') {
            if let Some(c) = code(&flag) {
                return Some(c);
            }
        }
    }
    let lower = name.to_lowercase();
    if let Some((c, _)) = COUNTRIES
        .iter()
        .flat_map(|(c, words)| words.iter().map(move |w| (*c, *w)))
        .filter(|(_, w)| lower.contains(w))
        .max_by_key(|(_, w)| w.chars().count())
    {
        return Some(c);
    }
    name.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| (2..=3).contains(&w.len()) && w.chars().all(|c| c.is_ascii_uppercase()))
        .find_map(code)
}
