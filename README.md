# ssb

基于 sing-box 1.14 的轻量节点与订阅管理器，支持 VLESS、AnyTLS、Shadowsocks、VMess、Trojan、Hysteria2、TUIC 节点，以及 sing-box、Clash、明文/Base64 订阅。

## 设计理念

- **简洁克制**：单二进制，聚焦节点订阅、分流与内核托管；默认国内直连、其余走代理，支持 TUN、SOCKS5/HTTP、自动测速与自定义分流；更适合自建节点用户。
- **不污染系统**：解压到独立目录即可运行，内核、配置、状态与日志全留在同目录，不改动系统文件，删目录即卸载。
- **TUI 优先**：直接运行即进入终端界面，纯键盘管理订阅、切换节点、测速、改设置和看日志，退出后内核仍在后台运行；同时提供命令行与可选网页面板。
- **配置严格，防 IP / DNS 泄漏**：默认启用 TUN 严格路由、DNS 劫持、FakeIP 与代理侧 DoH，未启用 IPv6 时直接阻断 IPv6 与 AAAA 查询；无可用节点时拒绝启动并全阻断；配置经 `sing-box check` 校验后才落地（坏节点自动隔离、失败回滚旧配置），订阅出站仅导入代理协议并剥离本机路径等字段，支持 `ssb doctor` 安全自检。

## 快速开始

从 [Releases](https://github.com/onlyghb/ssb/releases/latest) 下载压缩包（Linux `.tar.gz`、Windows `.zip`，均有 amd64 / arm64），解压到独立目录。带 `with-singbox` 的完整包已内置发布时官方最新稳定版 sing-box；精简包先运行 `ssb install` 下载（后续也可用于更新内核）。

```bash
./ssb install   # 完整包可跳过
sudo ./ssb      # Windows：以管理员身份运行 .\ssb.exe
```

进入 TUI 后在订阅或节点页按 `a` 添加订阅 / 节点，按 `s` 启动内核即可（界面内按 `?` 查看快捷键）。

- **不用 TUN**（无需管理员权限）：运行 `./ssb settings set tun_enabled false`，改用 `socks5://127.0.0.1:2080` 或 `http://127.0.0.1:2080`。
- **升级与备份**：升级时替换可执行文件、保留 `data/`；`data/state.json` 含节点凭据、订阅地址和 API 密钥，请妥善保管。

## 命令行

```text
ssb                             进入 TUI
ssb sub add <URL> [名称]        添加订阅（另有 sub update / ls / rm）
ssb add "vless://…"             添加节点（支持 stdin）
ssb start | stop | restart      启停内核
ssb status | logs [-f]          状态与日志
ssb select <tag>                切换出口
ssb settings [set <键> <值>]    查看或修改设置
ssb install | doctor            安装或更新内核 / 环境与安全检查
```

完整命令见 `ssb help`。如需网页面板，运行 `ssb settings set dashboard_off false` 重启后用 `ssb dashboard` 查看地址与密钥。

## 自定义规则集（高级）

可在 TUI 设置页开启「高级 / 自定义分流」后编辑「高级 / 自定义规则集」，或通过命令行配置。格式为 `<HTTPS 链接> <出口>`（出口支持 `block` / `PROXY` / `direct`，多条用逗号或换行分隔，支持 `.srs` / `.json`，自动转换 GitHub `blob` 链接），优先级低于自定义域名、高于内置中国规则。

推荐规则库：[DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata)。以拦截广告为例：

```bash
./ssb settings set custom_rulesets "https://github.com/DustinWin/ruleset_geodata/blob/sing-box-ruleset/ads.srs block"
```

> 使用此功能需了解 sing-box 规则集配置并注意风险：远程规则集无法校验内容，请仅使用可信来源；首次下载失败会阻止内核启动（访问 GitHub 受限时可配置 `mirror_prefix`、将 `download_detour` 设为 `PROXY` 或改用 CDN 链接）。纯 IP 规则集会自动跳过 DNS 规则（非常规命名可在末尾加 `ip`）。

## 从源码构建

需要 Rust 1.88+ 和 C 编译器：

```bash
cargo build --release --locked
docker compose build && docker compose up -d  # 或使用 Docker
```

## 许可

[MIT](LICENSE)。完整包附带的 [sing-box](https://github.com/SagerNet/sing-box) 遵循 GPL-3.0，版权归 SagerNet；对应源码链接随包提供。
