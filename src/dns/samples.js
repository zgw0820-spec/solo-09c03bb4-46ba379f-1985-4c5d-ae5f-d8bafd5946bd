import { SampleWriter } from './sampleWriter.js';

export const SAMPLES = [
  {
    id: 'legal-basic',
    title: '合法样本：A/AAAA/CNAME/SRV/TXT 全类型 + 压缩指针',
    kind: 'legal',
    description: '三个合法包：站点 A/AAAA 与 CNAME 压缩；SRV 与 TXT；带压缩指针的应答。改后缀时应同步改写问题名、记录名与 CNAME/SRV 目标名。',
    build: () => SampleWriter.legalBasic()
  },
  {
    id: 'legal-case',
    title: '合法样本：大小写混写的后缀',
    kind: 'legal',
    description: 'QNAME 与记录名使用不同大小写书写源后缀（例如 CORP.Example.COM / corp.example.com），验证按整标签、忽略大小写匹配。',
    build: () => SampleWriter.legalCaseMix()
  },
  {
    id: 'legal-soa-baseline',
    title: '合法样本：单 SOA 区基线',
    kind: 'legal',
    description: '一条区顶点 SOA（MNAME/RNAME 随后缀改写）加 www/api/txt 记录；可作为 IXFR 合入前的线上基线，序号 2024010101。',
    build: () => SampleWriter.legalSoaBaseline()
  },
  {
    id: 'legal-axfr',
    title: '合法样本：多帧 AXFR（SOA 首尾闭合）',
    kind: 'legal',
    description: '三个帧承载完整区：首帧起始 SOA，中间帧数据记录，末帧以内容相同的 SOA 收尾（RFC 5936）。',
    build: () => SampleWriter.legalAxfrFrames()
  },
  {
    id: 'legal-ixfr',
    title: '合法样本：跨帧多段 IXFR 增量',
    kind: 'legal',
    description: 'ANSWER 跨三帧拼接，含两段“起始 SOA/删项/下一 SOA/增项”；首段接续基线序号 2024010101 并按 RFC 1982 递增；删除项 TTL 与大小写不同仍须匹配。',
    build: () => SampleWriter.legalIxfrFrames()
  },
  {
    id: 'bad-truncated',
    title: '畸形样本：报文被截断',
    kind: 'bad',
    description: '帧长度声明 40 字节，但流内只剩 20 字节；同时包含一个头部长度不足的包。',
    build: () => SampleWriter.badTruncated()
  },
  {
    id: 'bad-count',
    title: '畸形样本：节数失配',
    kind: 'bad',
    description: 'ANCOUNT=2 但只包含 1 条记录，且末尾多出 6 个字节。',
    build: () => SampleWriter.badCount()
  },
  {
    id: 'bad-class-type',
    title: '畸形样本：非 IN 类与非允许类型',
    kind: 'bad',
    description: '第一个包 QCLASS=CH；第二个包包含 MX 记录。两类错误分别报出包号、偏移与原因。',
    build: () => SampleWriter.badClassType()
  },
  {
    id: 'bad-label',
    title: '畸形样本：标签保留位/超长标签',
    kind: 'bad',
    description: '标签长度字节为 0x40（保留位 01）以及实际 70 字节标签。',
    build: () => SampleWriter.badLabel()
  },
  {
    id: 'bad-pointer-oob',
    title: '畸形样本：指针越界与前跳',
    kind: 'bad',
    description: '一个包指针指向报文之外（> 长度），另一个包指针指向更晚的偏移（前跳）。',
    build: () => SampleWriter.badPointerOob()
  },
  {
    id: 'bad-pointer-loop',
    title: '畸形样本：指针成环',
    kind: 'bad',
    description: '两个指针相互指向，形成 1↔2 环。解析器必须在有限步内报错而不是卡死。',
    build: () => SampleWriter.badPointerLoop()
  },
  {
    id: 'bad-name-long',
    title: '畸形样本：域名线长超 255 字节',
    kind: 'bad',
    description: '由 5 个 63 字节标签加尾缀组成，展开线长 320 字节。',
    build: () => SampleWriter.badNameLong()
  },
  {
    id: 'bad-rdlength',
    title: '畸形样本：RDLENGTH 与记录不符',
    kind: 'bad',
    description: 'A 记录 RDLENGTH=3；CNAME 的 RDLENGTH 比目标名多 2；TXT 字符段超出 RDLENGTH。',
    build: () => SampleWriter.badRdlength()
  },
  {
    id: 'bad-soa-rdlength',
    title: '畸形样本：SOA RDATA 被截断',
    kind: 'bad',
    description: 'SOA 的 MNAME/RNAME 之后五字段只剩 16 字节（应为 20），解析器报 rdlength-mismatch 与包内偏移。',
    build: () => SampleWriter.badSoaRdlength()
  },
  {
    id: 'bad-ixfr-serial-mismatch',
    title: '畸形样本：IXFR 序号失配',
    kind: 'bad-zone',
    description: '段起始 SOA 序号 1999010101 与线上基线序号 2024010101 不一致（先上线 legal-soa-baseline 再演练本样本）。',
    build: () => SampleWriter.badIxfrSerialMismatch()
  },
  {
    id: 'bad-ixfr-delete-missing',
    title: '畸形样本：删除区内不存在的记录',
    kind: 'bad-zone',
    description: 'IXFR 试图删除 ghost.corp.example.com 的 A 记录，但基线中没有该名称；报包号、偏移与 zone-delete-missing。',
    build: () => SampleWriter.badIxfrDeleteMissing()
  },
  {
    id: 'bad-ixfr-out-of-zone',
    title: '畸形样本：新增区外名',
    kind: 'bad-zone',
    description: '增项 www.other.example.org 不属于区 corp.example.com，报 zone-out-of-zone。',
    build: () => SampleWriter.badIxfrOutOfZone()
  },
  {
    id: 'bad-ixfr-serial-not-incremented',
    title: '畸形样本：SOA 序号未按 RFC 1982 递增',
    kind: 'bad-zone',
    description: '段结束 SOA 与起始 SOA 同序号 2024010101，报 ixfr-serial-not-incremented。',
    build: () => SampleWriter.badIxfrSerialNotIncremented()
  },
  {
    id: 'bad-ixfr-duplicate',
    title: '畸形样本：重项新增',
    kind: 'bad-zone',
    description: '增项与基线中 www 的 A 记录同名同型同 RDATA（TTL 不同仍视为重复），报 zone-duplicate-record。',
    build: () => SampleWriter.badIxfrDuplicate()
  },
  {
    id: 'bad-ixfr-cname-conflict',
    title: '畸形样本：CNAME 冲突',
    kind: 'bad-zone',
    description: 'www 已存在 A 记录，IXFR 又在同名属主添加 CNAME，报 zone-cname-conflict。',
    build: () => SampleWriter.badIxfrCnameConflict()
  },
  {
    id: 'bad-axfr-soa-mismatch',
    title: '畸形样本：AXFR 首尾 SOA 不一致',
    kind: 'bad-zone',
    description: 'AXFR 收尾 SOA 序号与起始 SOA 不同，违反 RFC 5936，报 ixfr-structure。',
    build: () => SampleWriter.badAxfrSoaMismatch()
  }
];

export function getSample(id) {
  const s = SAMPLES.find((x) => x.id === id);
  if (!s) return null;
  return s;
}
