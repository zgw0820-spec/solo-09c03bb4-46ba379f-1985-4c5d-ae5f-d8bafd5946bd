# 内网域名后缀改写 · RFC 1035/1995/5936 DNS 回放与区传送演练台

换后缀演练时，让线上快照随 **RFC 1995 IXFR** 增删记录并供从节点对账。先用运维录下的 TCP DNS 流做离线回放：校验报文合法性、预览整标签忽略大小写的后缀改写，再以单 SOA 基线 / AXFR / 多帧 IXFR 上线；上线后用本地 UDP DNS、5353/tcp 区传送与网页试查验证应答。

## 一键启动

```bash
docker compose up --build
```

- 网页与 API：<http://localhost:8080>
- 本地 UDP DNS：`127.0.0.1:5353/udp`（常规试查）
- 本地 TCP DNS：`127.0.0.1:5353/tcp`（AXFR / IXFR 区传送，供从节点对账）

```bash
dig @127.0.0.1 -p 5353 www.new.example.net A
dig @127.0.0.1 -p 5353 AXFR new.example.net +tcp
dig @127.0.0.1 -p 5353 IXFR new.example.net +tcp   # 配合客户端 SOA 序号
```

不使用 Docker 时（零第三方依赖，Node ≥ 20）：

```bash
node src/server/main.js
HTTP_PORT=8080 DNS_PORT=5353 npm start
npm test
node tools/export-samples.mjs   # 重新生成 samples/*.replay
```

## 回放流格式

连续存放的帧：

```
[2 字节大端长度 N][N 字节 DNS 报文][2 字节长度][报文]...
```

记录仅允许 IN 类（CLASS=1）的 A、AAAA、CNAME、SRV、TXT、**SOA**；问题节 QTYPE 另允许 **IXFR(251) 与 AXFR(252)**（这两个元类型不能作为记录 TYPE 出现）。解析器对以下情况逐条报告 **包号、包内偏移、原因**，且绝不因坏包卡死：

| 错误码 | 触发条件 |
| --- | --- |
| `stream-truncated` / `truncated` | 帧长度超出流剩余字节 / 报文头不足 12 字节 / 标签或字段被截断 |
| `count-mismatch` | 头部 QD/AN/NS/AR 计数与实际内容不符 |
| `class-other` / `type-other` | 非 IN 类、非允许类型（含把 IXFR/AXFR 当作记录） |
| `label-reserved` | 标签长度字节高两位非 00（保留位）或标签 > 63 字节 |
| `pointer-oob` / `pointer-forward` / `pointer-loop` | 0xC0 指针越界、指向更晚偏移、成环 |
| `name-too-long` | 域名展开线长 > 255 字节 |
| `rdlength-mismatch` | RDLENGTH 与 A/AAAA、CNAME/SRV 目标名、TXT 字符段或 **SOA（MNAME/RNAME+20 字节字段）** 不符 |

所有递归均有硬上限（指针链 ≤128 跳、CNAME 链 ≤32 跳、域名 ≤255 字节）。

## SOA、AXFR 与 IXFR

- **SOA（TYPE=6）**：MNAME 与 RNAME 都是域名对象，改后缀时与属主名一起按整标签改写；解析校验 RDATA 恰好为两个域名加 20 字节序号/计时字段。
- **单 SOA 基线 / AXFR**：流的第一条 ANSWER 记录必须是区顶点 SOA。AXFR 按 RFC 5936 以内容相同的 SOA 首尾闭合，收尾 SOA 与起始 SOA 不一致即报 `ixfr-structure`。
- **多帧 IXFR（RFC 1995）**：跨帧拼接所有 ANSWER 记录，含一或多段 `起始 SOA → 删项 → 下一 SOA → 增项`（末段增项可延伸到应答末尾）。首段起始 SOA 必须接续当前线上序号，每段结束 SOA 的序号按 **RFC 1982** 严格递增。改后缀后，序列中首尾 SOA 的属主同为目标区顶点。

### 合入规则（全部全有或全无）

- 删除按 **名称 + 类型 + RDATA** 匹配，**忽略 TTL 与大小写**；删除区内不存在的项报 `zone-delete-missing`。
- 新增/删除的名称必须在区内，区外名报 `zone-out-of-zone`。
- 同名同型同 RDATA 的重复新增报 `zone-duplicate-record`（TTL 不同仍算重项）。
- CNAME 与其他类型不能共存于同一属主，冲突报 `zone-cname-conflict`。
- 序号失配 `ixfr-serial-mismatch`、序号未递增 `ixfr-serial-not-incremented`、段结构损坏 `ixfr-structure`。
- 帧数、段数、区内记录数与总字节均有硬上限，超限报 `zone-limit-exceeded`。
- 任一错误都带 **包号、偏移、原因**；服务保持存活，线上快照完全不变。

### 合入后的试查语义

- 被整条删除的名称：UDP 与网页试查对任意类型回 **NXDOMAIN（RCODE=3）**。
- 名称仍在但查询的是其他类型：**NOERROR 空应答（ANCOUNT=0）**。
- UDP 上的 IXFR/AXFR 元查询回 **NOTIMP（RCODE=4）**；区传送只走 TCP。

## 5353/tcp 与网页区传送

TCP 服务与网页 `GET /api/zone/transfer` 使用同一套规划逻辑：

| 请求 | 响应 |
| --- | --- |
| AXFR | RFC 5936 全量帧，SOA 开头、数据记录、相同 SOA 收尾 |
| IXFR 且客户端 SOA 序号 == 当前序号 | 单消息单 SOA 的无变更应答 |
| IXFR 且序号命中留存历史版本 | RFC 1995 增量帧（起始 SOA、删项、结束 SOA、增项） |
| IXFR 但序号未命中留存历史 | 自动转为完整 AXFR（响应头标注 fallback） |
| 无已发布区 / 非传送类型 / 畸形包 | REFUSED(5) / NOTIMP(4) / FORMERR(1) |

- 每个 DNS 消息使用**独立的 0xC0 压缩表**（逐帧压缩，不跨帧引用），严格解析器可逐帧独立解码。
- 帧按保守字节上限切分，逐帧惰性生成，内存不随区大小或并发下载数增长；版本切换不中断在途下载（旧快照版本号与 sha256 固定）。
- 历史快照默认留存 8 个版本，供 IXFR 增量对账。

## 上线与改写规则

- 源/目标后缀按**整标签、忽略大小写**匹配；改写 QNAME、记录名、CNAME/SRV 目标名，以及 SOA 的 MNAME/RNAME，前缀标签保留原大小写。
- 任一改写后域名单对象线长 > 255 字节，或单包编码后 > 65535 字节 → **拒绝上线**，旧快照继续服务。
- 上线是原子替换：UDP DNS、TCP 区传送、网页试查立即按新快照应答；在途下载继续持有旧快照。

## 样本

页面内置 21 个样本：

- 5 个合法：基础全类型、大小写混写、单 SOA 基线、多帧 AXFR、跨帧多段 IXFR；
- 9 个 wire 级畸形（截断、计数失配、类/类型非法、标签保留位/超长、指针越界/前跳/成环、线长超限、RDLENGTH 不符、SOA RDATA 截断）；
- 7 个区语义级畸形（`kind=bad-zone`，wire 合法但合入必拒）：序号失配、删不存在项、区外名、序号未递增、重项、CNAME 冲突、AXFR 首尾 SOA 不一致。

语义级样本需先上线 `legal-soa-baseline` 再演练；`samples/` 目录已导出全部 `.replay` 与 `manifest.json`。

## 主要接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/samples` | 样本清单 |
| GET | `/api/samples/:id/download` | 下载样本流 |
| POST | `/api/upload` | 上传回放流（原始二进制，`x-filename` 可选） |
| POST | `/api/analyze` | 解析 + 改写预览 + 区传送语义校验（`{sampleId\|uploadId, source, target}`） |
| POST | `/api/publish` | 校验并原子上线（基线 / AXFR / IXFR 自动识别） |
| POST | `/api/query` | 网页试查（`{name, type}`，支持 SOA） |
| GET | `/api/zone/transfer?type=AXFR\|IXFR&name=区顶点[&serial=N]` | 网页区传送（TCP 同款规划，TCP 长度前缀成帧） |
| GET | `/api/stream/download[?version=N]` | 流式下载改写包流 |
| GET | `/api/dns/status` | UDP/TCP DNS 计数与最近查询 |
| GET | `/api/state` | 快照版本、内存、下载计数、TCP 状态 |
| GET | `/api/events` | SSE 实时状态 |

## 目录

```
src/dns/wire.js       严格域名解码器与类型常量（SOA/IXFR/AXFR）
src/dns/parser.js     回放流逐帧解析、SOA RDATA 与错误定位
src/dns/encoder.js    确定性 0xC0 压缩编码器（含 SOA）
src/dns/policy.js     后缀匹配、名称改写（含 SOA MNAME/RNAME）、上限校验
src/dns/serial.js     RFC 1982 32 位序列号算术
src/dns/zone.js       区数据模型、基线建区、RFC 1995 IXFR 合入引擎
src/dns/transfer.js   AXFR/IXFR 规划、逐帧独立压缩分帧、TCP 成帧
src/dns/pipeline.js   解析 → 改写 → 编码 → 模式识别（全有或全无）
src/dns/snapshot.js   不可变快照（legacy 包流 / 区两种模型）与 CNAME 解析
src/dns/sampleWriter.js / samples.js   内置样本生成
src/server/dnsServer.js    UDP DNS（试查，IXFR/AXFR 回 NOTIMP）
src/server/tcpServer.js    TCP DNS（AXFR/IXFR 区传送对账）
src/server/resolver.js     试查应答构造
src/server/httpServer.js   HTTP/SSE、网页区传送、流式下载
public/*              演练台页面（含区传送卡片）
test/*.test.js        npm test（node --test）
```
