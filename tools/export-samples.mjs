// Writes every built-in sample stream to samples/ for offline use, plus a
// manifest describing what each one exercises.
import { mkdir, writeFile } from 'node:fs/promises';
import { SAMPLES } from '../src/dns/samples.js';
import { parseReplayStream } from '../src/dns/parser.js';

const dir = new URL('../samples/', import.meta.url);
await mkdir(dir, { recursive: true });
const manifest = [];
for (const s of SAMPLES) {
  const buf = s.build();
  const name = `${s.id}.replay`;
  await writeFile(new URL(name, dir), buf);
  const parsed = parseReplayStream(buf);
  manifest.push({
    id: s.id,
    file: name,
    kind: s.kind,
    bytes: buf.length,
    packets: parsed.packets.length,
    errors: parsed.errors.map((e) => ({ packetIndex: e.packetIndex, offset: e.offset, code: e.code, reason: e.reason }))
  });
  console.log(`${name.padEnd(26)} ${String(buf.length).padStart(5)} B  packets=${parsed.packets.length} errors=${parsed.errors.length}`);
}
await writeFile(new URL('manifest.json', dir), JSON.stringify(manifest, null, 2) + '\n');
console.log('manifest.json written');
