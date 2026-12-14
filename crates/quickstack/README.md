# QuickStack — 一键安装编排器

QuickStack 是仿 TiUP 的**两步一键安装**编排器，用于同时部署
[QuickRelay](https://github.com/yejinlei/QuickRelay)（TURN/STUN 转发）、
[QuickMeet](https://github.com/yejinlei/QuickMeet)（Signaling/SFU）两个业务组件，
以及 Prometheus + Grafana 的**可观测栈**。

```
Step 1  安装编排器本身（无需版本号，永远装最新版）
            curl -fsSL https://github.com/yejinlei/QuickRelay/releases/latest/download/install.sh | sh

Step 2a 安装组件二进制（不写版本号 = 装最新版）
                                quickstack component install quickrelay
                                quickstack component install quickmeet
                                quickstack component install prometheus
                                quickstack component install grafana
                                # 一次装齐全部四个组件（各自取最新版）：
                                quickstack component install all
                                # 锁特定版本：
                                quickstack component install quickrelay v0.4.0
Step 2b 部署集群（拓扑+配置+systemd）  quickstack cluster deploy -f topology.toml
```

想锁定特定版本（而不是 latest）：

```sh
QUICKSTACK_VERSION=v0.4.0 sh -c "$(curl -fsSL https://github.com/yejinlei/QuickRelay/releases/latest/download/install.sh)"
```

QuickStack **不链接** QuickRelay/QuickMeet 的 crate，只编排它们的预编译二进制，
因此与两个组件仓库保持解耦。

## 命令

| 命令 | 作用 |
|---|---|
| `quickstack doctor` | 检查依赖（curl / root / systemd / 单元目录） |
| `quickstack install` | 确认编排器自身安装位置（Step 1，一般由 install.sh 完成） |
| `quickstack component install <name> [<version>] [--file \| --url \| --sha256]` | 安装组件到版本化存储（省略版本号 = 装最新版；`name = all` 一次装齐全部组件，各取最新版） |
| `quickstack component list` | 列出已安装组件版本 |
| `quickstack cluster deploy -f topology.toml [--dry-run]` | 渲染配置+systemd 并启动集群 |
| `quickstack cluster status [name]` | 查看集群状态（幂等记录） |
| `quickstack cluster destroy [name]` | 停止、移除单元与状态 |

## 目录布局（目标机）

```
/opt/quickstack/
  components/<name>/<version>/bin/<binary>   # 组件二进制
  current/<name> -> ../components/<name>/<ver>/bin/<binary>   # 软链
/opt/quickrelay/etc/config.toml              # QuickRelay 配置（单文件）
/opt/quickmeet/etc/default.toml + local.json # QuickMeet 配置（目录）
/opt/quickstack/etc/prometheus.yml           # Prometheus 抓取配置（单文件）
/opt/grafana/etc/defaults.ini                # Grafana 主配置
/opt/grafana/etc/provisioning/               # datasource + dashboard 供给器
/opt/grafana/etc/dashboards/                 # quickrelay-dashboard.json（随包内嵌）
/etc/systemd/system/quickstack-<cluster>-<node>-<role>.service
~/.quickstack/cluster/<name>/state.json      # 状态机（幂等）
```

## 组件模型

`component install` 支持 `quickrelay`、`quickmeet`、`prometheus`、`grafana` 四个组件，
**省略版本号即自动解析最新版**（每个组件从自己的发布源取 latest）。`component install all`
一次装齐全部四个组件（各取最新版）。按顺序解析来源：
1. `--file <local>` — 本地拷贝（开发/离线）
2. `--url <url>` — 下载 + 可选 `--sha256` 校验
3. 内置默认源 — 按组件特化（见下）

各组件的发布源与二进制名：

| 组件 | latest 解析 | 默认下载 URL | tarball 内二进制 |
|---|---|---|---|
| `quickrelay` | GitHub API `yejinlei/QuickRelay` | `github.com/yejinlei/QuickRelay/releases/download/<ver>/quickrelay-<ver>-x86_64-unknown-linux-gnu.tar.gz` | `quickrelay` |
| `quickmeet` | GitHub API `yejinlei/QuickMeet` | `github.com/yejinlei/QuickMeet/releases/download/<ver>/quickmeet-<ver>-x86_64-unknown-linux-gnu.tar.gz` | `qm-demo`（另含 `web/`+`config/` 资产，装入 `assets/`） |
| `prometheus` | GitHub API `prometheus/prometheus` | `github.com/prometheus/prometheus/releases/download/<ver>/prometheus-<ver>.linux-amd64.tar.gz` | `prometheus` |
| `grafana` | `grafana.com/api/grafana/versions/stable` | `dl.grafana.com/oss/release/grafana-<ver>.linux-amd64.tar.gz` | `grafana` |

> quickstack 用**纯 Rust** 的 flate2+tar 从 gzip tarball 里抽出二进制，无需系统 `tar`。
> prometheus/grafana 的官方二进制都是**单文件**，与两个业务组件一样装入
> `<root>/components/<name>/<ver>/bin/<name>`。

## 拓扑 DSL

见 [`deploy/topology.example.toml`](../deploy/topology.example.toml)。关键点：
- `nodes[].roles` 决定该节点渲染哪些角色。
- QuickRelay 用单配置文件；QuickMeet 用配置**目录**（其加载器读 `default.toml`+`local.json`）。
- `port_overrides` 允许同一主机上多个实例用不同端口（例如双实例集群）。

## 健康检查闭环

`deploy` 在启动每个 unit 后轮询：
- QuickRelay → `GET /readyz`（REST bind，进程内探针）
- QuickMeet → `GET /healthz`（HTTP 网关，`signaling_port + 2`）
- Prometheus → `GET /-/healthy`（web 端点）
- Grafana → `GET /api/health`（HTTP API）

全绿（200）才算该角色健康；30s 超时记为未健康但部署继续（日志提示）。

## 幂等状态机

所有已部署记录落在 `~/.quickstack/cluster/<name>/state.json`。
重复执行 `deploy` 只做差量补齐（不重建已有单元），`destroy` 精确移除。

## 可观测栈（Prometheus + Grafana）

`prometheus` / `grafana` 是可观测角色，**均可选**：不写进 `roles` 就只部署数据面。

- **Prometheus**：生成单文件 `prometheus.yml`，自动把每个 quickrelay 节点的
  `[metrics] bind` 作为抓取目标（也可用 `quickrelay_targets` 显式覆盖）。
  健康探针 `/-/healthy`；TSDB 落在 `storage_path`（默认
  `/var/lib/quickstack/prometheus`，在 systemd `ReadWritePaths` 内）。
- **Grafana**：生成 `defaults.ini` + `provisioning/`（datasource + dashboard 供给器），
  并把随包内嵌的 `quickrelay-dashboard.json`（15 面板）落到
  `dashboards/`。健康探针 `/api/health`。
  > Grafana 的 **web 静态资源（`public/`）不在 quickstack 内**——需由官方
  > tarball 的 `grafana` 二进制提供，或 `component install grafana` 时用
  > `--file` 指向完整 tarball 解压后的目录。quickstack 只负责配置/供给/仪表盘。
- **单例约束**：每个可观测角色至多出现在一个节点上（其配置是主机级单文件）。
  Prometheus 与 Grafana 可分置不同节点。

组件安装示例（Step 2a）：
```
quickstack component install prometheus v2.55.1
quickstack component install grafana    v11.3.0
```
