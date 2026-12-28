# vpn-radar 测速副本说明

2026-12-28 Cynthia 要求：把订阅台复制一份新的，在副本上增加测速功能，
筛选去除不能用的节点。原版不动。

## 隔离关系

- 本目录 `~/workspace/vpn-radar-speedtest-copy/` 是原版
  `BEIMUX/vpn-radar` 在提交 `907bf73`（2026-12-28 15:51 上线版）时的
  完整 tracked 文件副本（63 个文件，不含 `.git`、运行数据、缓存）。
- 原版仓库、Cloudflare Worker `vpn-radar-password-console`、固定订阅
  `https://beimux.github.io/vpn-radar/sub.txt`、5 条自添来源、标记与设置：
  全部只读，未做任何写操作。测速功能只存在于本副本，不加回原版。
- 筛选只影响副本生成的测速订阅里的节点，绝不删除任何来源条目
  （自添来源永不自动删除的规则不变）。
- 不加地区筛选，不剔除中国大陆节点。

## 测速方法

- 真代理端到端测试，不是端口连通：每个节点按其协议完整载入 mihomo
  内核（固定版本 v1.19.36，官方 release，下载后校验 SHA-256
  `05b3d60c…ffcf`），通过内核 delay 接口真正转发一次 HTTPS 请求
  （`https://www.gstatic.com/generate_204`）。
- 只有真正转发成功且延迟 ≤ 阈值的节点保留，按延迟从快到慢排序；
  节点名加 `⚡123ms · ` 前缀（保留原名，重复测速不叠加）。
- 失败或超阈值重试一次取最好成绩，避免偶发抖动误杀。
- 失败分类：超时 / 连接失败 / 域名解析失败 / TLS 失败 / 转发失败 /
  太慢；内核不支持的协议或被内核拒绝的配置单独计数、标注“未测，
  不等于不能用”，本轮不放入筛选订阅，报告里列明数量。
- 空结果保护：测不出可用节点时不发布空订阅，保留上次成功结果并报错。
- 报告（JSON + 手机可打开的 HTML）只含节点名称、协议、延迟，
  不含节点 URI、服务器地址或密码。
- 局限：测试机器（Actions 境外运行器）转发成功不保证成都本地、
  Shadowrocket 里也能连通；节点数和保留数都不等于成都可用率，
  最终以真机实测为准。

## 参数（订阅台可改）

副本 `config.json` 的 `speedtest` 段，订阅台「管理」区有对应输入框，
保存后下一轮生效；Worker 保存时会校验范围：

| 参数 | 默认 | 范围 | 说明 |
|---|---|---|---|
| `max_latency_ms` | 3000 | 100–30000 | 延迟阈值，沿用 12-24 真测的 3000ms |
| `concurrency` | 32 | 1–128 | 并发；525 节点最坏约 3 分钟 |
| `timeout_ms` | 5000 | 500–30000 | 单次超时 > 阈值，才能区分太慢/不通 |
| `retries` | 1 | 0–3 | 失败重试次数 |
| `enabled` | true | — | 总开关 |
| `test_url` | generate_204 | http(s) | 转发测试地址 |

订阅台新增「测速」分区：最近测速时间、真正转发测试数、保留/剔除数、
延迟中位数、阈值。数据读 `./data/speedtest.json`
（本地生成到 `site/data/speedtest.json`；部署后 Worker 已把
`speedtest.json` 加入 data 白名单代理，和 latest/history 同路）。

## ⚠️ 不要在 Dash 本地跑测速

2026-12-28 实测教训：本地逐个连接节点 IP 会每个节点弹一张
Share info 审批卡，堆积 20+ 张，没法逐个点。本地直连还被透明代理
拦截（连 DIRECT 都失败），只能经出口代理链式连接，延迟还多一跳。

**测速一律放 GitHub Actions 远程运行器整批跑**（像 12-24 那样），
本地只写代码、跑离线单元测试。

本地命令仅供在可直连的机器上参考：

```bash
python3 speedtest.py --input https://beimux.github.io/vpn-radar/sub.txt --also-site-data
# 输出：output/sub-speedtest.txt、output/speedtest-report.json/.html
#       site/sub-speedtest.txt、site/data/speedtest.json
```

## 远程方案（等 Cynthia 确认后执行，本轮未推送、未触发）

副本已备好 `.github/workflows/speedtest.yml`：

- 只手动触发（workflow_dispatch），可填阈值/并发/超时，留空用
  `config.json`；默认只读抓取原版固定订阅测速。
- 安全护栏：`if: github.repository != 'BEIMUX/vpn-radar'`，
  绝不在原版仓库运行。
- 流程：离线测试 → 下载 mihomo（脚本内校验 SHA-256）→ 整批真测速
  → 结果上传 artifact（筛选订阅 + JSON/HTML 报告，保留 14 天）。
- 可选勾选 `commit_results`：把 `site/sub-speedtest.txt` 与
  `site/data/speedtest.json` 提交回副本仓库（为将来 Pages 发布准备）。
  第一次建议不勾，先看 artifact 结果再决定。

仓库形态二选一（推荐 A）：

- **A. 新建独立仓库**（如 `BEIMUX/vpn-radar-speedtest`）：与原版彻底
  隔离，将来可独立开 Pages 得到独立订阅链接
  `https://beimux.github.io/vpn-radar-speedtest/sub-speedtest.txt`，
  再配独立 Worker + D1 做独立订阅台。原版零风险。
- B. 原版仓库加分支：workflow 文件在分支上也能手动触发，但
  Actions、Pages、变量都和原版同仓，隔离性差，且有误改原版的风险。
  不推荐。

## 部署步骤与审批合并清单（将来执行时集中点完）

原则：能合并的都合并，一次 snapshot 推送全部文件、一次脚本完成
Cloudflare 建库/部署，审批卡集中在一小段时间点完，不分散逐个弹。
预计审批卡（实际张数以连接器为准，执行前会先用 preapprove 尽量
预合并；下面是目标上限）：

| # | 审批卡 | 一次完成的操作 |
|---|---|---|
| 1 | GitHub 建新仓库 + 推送 | 新建 `vpn-radar-speedtest` 仓库，一次 snapshot 把副本全部文件推上去（含 workflow、脚本、界面）。若连接器把建仓与推送拆开，最多 2 张，紧挨着点。 |
| 2 | 触发 Actions 测速 | workflow_dispatch 触发 `speedtest.yml` 一次，整批测完，结果 artifact 拿回。 |
| 3 | Cloudflare 一次 execute | 一个脚本内完成：建独立 D1、部署独立 Worker（新名字，不碰原版 Worker）、写入初始设置。 |
| 4 | GitHub 仓库设置一次脚本 | 启用 Pages、设置 `RADAR_CONTROL_URL` 变量指向新 Worker、把 `check.yml` 里的仓库护栏从 `BEIMUX/vpn-radar` 改为新仓库名（一次推送完成）。 |

合计目标 **4 张卡（最多 5 张）**，集中点完；测速本身在 Actions 里
整批跑，不再逐节点弹卡。部署前还会先把第 1 步的全部文件清单和
第 3/4 步脚本内容给 Cynthia 看一眼再执行。

部署顺序建议：先只做 1+2（建仓推送 + 跑一轮测速看 artifact），
确认筛选效果后，再做 3+4（独立订阅台 + 独立订阅链接）。
每一步都等 Cynthia 点头，不自动连环执行。

## 当前状态（2026-12-28 16:10 暂停时）

- 副本复制完成，基线测试全过：Python 106 项、password-console
  security 16 项、site/manage 浏览器测试（手机宽度）均通过。
- 测速代码、订阅台测速区、参数保存、Actions workflow 已写好，
  新增 11 项测速单元测试。
- 本地冒烟：前 60 个节点经出口代理链式测了 58 个（2 个 UDP 未测），
  19 个真正转发成功保留——这 19 个是真成功；失败的 41 个里混有
  审批拦截/出口代理因素，不能算作节点真失败。数据在
  `output/smoke-60-2026-12-28/`，仅作方法验证，不是正式结果。
- 全量 525 个本地测速已叫停，未产生正式结果；等远程方案确认后
  在 Actions 上整批跑。
- 原版未触碰：本地快照 63 个文件哈希与复制前一致，git 干净；
  未对 GitHub/Cloudflare 做任何写操作，未部署、未发布链接。


## 混合云测速（2026-12-28 Cynthia 批准试一轮）

- 第一阶段：副本 GitHub Actions 境外运行器 mihomo 真转发测活/延迟。
- 第二阶段：境外通过者经 Globalping 中国境内探针做 TCP 入口连通/延迟
  测试（只发送 host:port，不发送凭据），取交集，按国内延迟排序保留
  约 100 个；交集前 30 个做小流量下载测速（境外口径，仅记录）。
- UDP 节点（hysteria2/tuic）国内探针无法验证，单独出
  `sub-udp-unverified.txt` 并标注，不进主筛选订阅。
- Globalping 未认证额度 250 次/小时，脚本上限默认 200 次，遇 429
  停止后续国内测试并如实报告已测部分，不绕限流。
- 局限：国内探针只测 TCP 入口，测不了完整代理握手；不保证成都
  Shadowrocket 可用率，以真机实测为准。
- 副本仓库名定为 `vpn-radar-speed`；副本内原版 check.yml 定时触发
  已禁用，只手动触发 speedtest.yml。
