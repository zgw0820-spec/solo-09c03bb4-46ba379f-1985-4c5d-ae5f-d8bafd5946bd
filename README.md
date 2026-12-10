# 内网域名后缀改写 · RFC 1035 TCP DNS 回放演练台

上线换后缀前，用运维录下来的 TCP DNS 流做离线回放演练：先校验报文合法性，再预览按整标签忽略大小写的后缀改写，最后上线并用本地 UDP DNS / 网页试查验证应答。

## 一键启动

```bash
docker compose up --build
```

- 网页与 API：<http://localhost:8080>
- 本地 UDP DNS：`127.0.0.1:5353`（容器内监听 5353/udp）

```bash
dig @127.0.0.1 -p 5353 www.new.example.net A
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

仅允许 IN 类（QCLASS/CLASS = 1）与 A、AAAA、CNAME、SRV、TXT 类型。解析器对以下情况逐条报告 **包号、包内偏移、原因**，且绝不因坏包卡死：

| 错误码 | 触发条件 |
| --- | --- |
| `stream-truncated` / `truncated` | 帧长度超出流剩余字节 / 报文头不足 12 字节 / 标签或字段被截断 |
| `count-mismatch` | 头部 QD/AN/NS/AR 计数与实际内容不符（少记录或多出字节） |
| `class-other` / `type-other` | 非 IN 类、非允许类型 |
| `label-reserved` | 标签长度字节高两位非 00（保留位）或标签 > 63 字节 |
| `pointer-oob` / `pointer-forward` / `pointer-loop` | 0xC0 指针越界、指向更晚偏移、成环 |
| `name-too-long` | 域名展开线长 > 255 字节 |
| `rdlength-mismatch` | RDLENGTH 与 A/AAAA 长度、CNAME/SRV 目标名、TXT 字符段不符 |

所有递归均有硬上限（指针链 ≤128 跳、CNAME 链 ≤32 跳、域名 ≤255 字节），畸形输入只会产生错误条目。解析失败时活跃快照保持不变。

## 上线与改写规则

- 源/目标后缀按**整标签、忽略大小写**匹配；仅改写 QNAME、记录名、CNAME 目标名、SRV 目标名，前缀标签保留原大小写。
- 任一改写后域名单对象线长 > 255 字节，或单包编码后 > 65535 字节 → **拒绝上线**，旧快照继续服务。
- 上线是原子替换：本地 UDP DNS、网页试查立即按新快照应答；在途下载继续持有旧快照（版本号与 sha256 固定）。

## 试查与下载

- 网页试查与本地 UDP DNS 共用同一解析器：按改写应答构造 DNS 报文（保留查询 ID、QR/AA/RD 位），在同快照内追随 CNAME 链，未命中回 NXDOMAIN（RCODE=3）。
- `GET /api/stream/download` 流式输出带 0xC0 压缩的改写包流，头部携带 `x-snapshot-version`、`x-snapshot-sha256`、`x-stream-bytes`、`x-frame-count`；同一快照重复下载字节一致，可 `?version=N` 固定历史版本。
- 输出逐帧生成，内存不随包数或下载次数增长；页面“连下两次校验一致”在浏览器内计算 SHA-256 比对。

## 样本

页面内置 10 个样本（2 合法 + 8 畸形），均可单独下载（`GET /api/samples/:id/download`）；`samples/` 目录已导出全部 `.replay` 文件及 `manifest.json`。畸形样本覆盖截断、计数失配、类/类型非法、标签保留位/超长、指针越界/前跳/成环、线长超限、RDLENGTH 不符。

## 主要接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/samples` | 样本清单 |
| GET | `/api/samples/:id/download` | 下载样本流 |
| POST | `/api/upload` | 上传回放流（请求体为原始二进制，`x-filename` 可选） |
| POST | `/api/analyze` | 解析 + 改写预览（`{sampleId|uploadId, source, target}`） |
| POST | `/api/publish` | 校验并原子上线 |
| POST | `/api/query` | 网页试查（`{name, type}`） |
| GET | `/api/stream/download` | 流式下载改写包 |
| GET | `/api/dns/status` | UDP DNS 计数与最近查询 |
| GET | `/api/state` | 快照版本、内存、下载计数 |
| GET | `/api/events` | SSE 实时状态 |

## 目录

```
src/dns/wire.js       严格域名解码器（指针/标签/线长校验）
src/dns/parser.js     回放流逐帧解析与错误定位
src/dns/encoder.js    确定性 0xC0 压缩编码器
src/dns/policy.js     后缀匹配与四类名称改写、上限校验
src/dns/pipeline.js   解析 → 改写 → 编码 → 上线（全有或全无）
src/dns/snapshot.js   不可变快照与 CNAME 链解析
src/dns/sampleWriter.js / samples.js   内置样本生成
src/server/*           HTTP/SSE、UDP DNS、流式下载
public/*               演练台页面
test/*.test.js         npm test（node --test，42 项）
```
