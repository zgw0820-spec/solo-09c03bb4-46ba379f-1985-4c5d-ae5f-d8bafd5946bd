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
  }
];

export function getSample(id) {
  const s = SAMPLES.find((x) => x.id === id);
  if (!s) return null;
  return s;
}
