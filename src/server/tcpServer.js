import net from 'node:net';
import { parsePacket } from '../dns/parser.js';
import { encodePacket } from '../dns/encoder.js';
import { nameText, TYPE_NAMES, CLASS_IN, DnsParseError } from '../dns/wire.js';
import { generateTransfer, parseTcpStream, frameTcpMessage } from '../dns/transfer.js';

const IDLE_TIMEOUT_MS = 30_000;
const MAX_MESSAGES_PER_CONNECTION = 64;
const MAX_TCP_CONNECTIONS = 256;
const MAX_TCP_MESSAGE_BYTES = 65_535;

// RFC 1035 RCODEs
const RCODE_REFUSED = 5;
const RCODE_NOTIMP = 4;
const RCODE_FORMERR = 1;

// TCP DNS endpoint on the same port number as UDP: serves authoritative
// AXFR/IXFR for secondary reconciliation. Each response message is an
// independent DNS packet (per-message 0xC0 compression table).
export class TcpDnsServer {
  constructor({ store, host = '0.0.0.0', port = 5353, logger = console }) {
    this.store = store;
    this.host = host;
    this.port = port;
    this.logger = logger;
    this.server = null;
    this.connections = new Set();
    this.counters = {
      connections: 0,
      closed: 0,
      queries: 0,
      axfr: 0,
      ixfr: 0,
      refused: 0,
      malformed: 0,
      errors: 0,
      framesSent: 0
    };
    this.recent = [];
    this.lastError = null;
  }

  async start() {
    if (this.server) return this.address();
    this.server = net.createServer((socket) => this.onConnection(socket));
    this.server.maxConnections = MAX_TCP_CONNECTIONS;
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.port, this.host, () => {
        this.server.off('error', reject);
        resolve();
      });
    });
    return this.address();
  }

  address() {
    if (!this.server) return null;
    try {
      return this.server.address();
    } catch {
      return null;
    }
  }

  async stop() {
    if (!this.server) return;
    const s = this.server;
    this.server = null;
    for (const socket of this.connections) {
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
    }
    this.connections.clear();
    await new Promise((resolve) => {
      try {
        s.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  onConnection(socket) {
    if (this.connections.size >= MAX_TCP_CONNECTIONS) {
      socket.destroy();
      return;
    }
    this.connections.add(socket);
    this.counters.connections += 1;
    socket.setTimeout(IDLE_TIMEOUT_MS);
    let pending = Buffer.alloc(0);
    let messagesOnConnection = 0;

    const cleanup = () => {
      this.connections.delete(socket);
      this.counters.closed += 1;
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
    };

    socket.on('timeout', cleanup);
    socket.on('error', (err) => {
      this.lastError = err.message;
      cleanup();
    });
    socket.on('close', () => this.connections.delete(socket));

    socket.on('data', (chunk) => {
      if (pending.length + chunk.length > MAX_TCP_MESSAGE_BYTES * 2) {
        this.counters.malformed += 1;
        cleanup();
        return;
      }
      pending = pending.length === 0 ? chunk : Buffer.concat([pending, chunk]);
      const { messages, consumed } = parseTcpStream(pending);
      if (consumed > 0) pending = pending.subarray(consumed);
      for (const msg of messages) {
        messagesOnConnection += 1;
        if (messagesOnConnection > MAX_MESSAGES_PER_CONNECTION) {
          cleanup();
          return;
        }
        this.handleMessage(msg, socket);
      }
    });
  }

  handleMessage(msg, socket) {
    this.counters.queries += 1;
    let packet;
    try {
      packet = parsePacket(msg, 0, 0);
    } catch (err) {
      if (err instanceof DnsParseError) {
        this.counters.malformed += 1;
        this.record({ outcome: 'formerr', reason: err.code });
        this.send(socket, errorResponse(msg, RCODE_FORMERR));
        return;
      }
      throw err;
    }
    if (packet.questions.length !== 1) {
      this.counters.malformed += 1;
      this.send(socket, errorResponse(msg, RCODE_FORMERR, packet));
      return;
    }
    const q = packet.questions[0];
    if (q.class !== CLASS_IN || (q.type !== 251 && q.type !== 252)) {
      this.counters.refused += 1;
      this.record({ qname: nameText(q.name), qtype: TYPE_NAMES[q.type] || `TYPE${q.type}`, outcome: 'refused' });
      this.send(socket, errorResponse(msg, RCODE_NOTIMP, packet));
      return;
    }

    // IXFR clients place their current SOA in the authority section.
    let clientSerial = null;
    if (q.type === 251) {
      const clientSoa = [...packet.authority, ...packet.additional].find((r) => r.type === 6);
      if (clientSoa) clientSerial = clientSoa.rdata.serial >>> 0;
    }

    const history = this.store.registry.history;
    const transfer = generateTransfer({
      history,
      question: { name: q.name, type: q.type, class: q.class },
      id: packet.id,
      clientSerial
    });
    if (!transfer) {
      this.counters.refused += 1;
      this.record({ qname: nameText(q.name), qtype: q.type === 251 ? 'IXFR' : 'AXFR', outcome: 'refused-no-zone' });
      this.send(socket, errorResponse(msg, RCODE_REFUSED, packet));
      return;
    }

    if (q.type === 251) this.counters.ixfr += 1;
    else this.counters.axfr += 1;
    for (const frame of transfer.frames) {
      this.counters.framesSent += 1;
      this.send(socket, frameTcpMessage(frame));
    }
    this.record({
      qname: nameText(q.name),
      qtype: q.type === 251 ? 'IXFR' : 'AXFR',
      outcome: transfer.kind,
      frames: transfer.frames.length,
      serial: transfer.serial
    });
  }

  send(socket, buffer) {
    try {
      if (socket.writable) socket.write(buffer);
    } catch (err) {
      this.counters.errors += 1;
      this.lastError = err.message;
    }
  }

  record(entry) {
    this.recent.unshift({ at: new Date().toISOString(), ...entry });
    if (this.recent.length > 200) this.recent.length = 200;
  }

  status() {
    return {
      listening: !!this.server,
      address: this.address(),
      connections: this.connections.size,
      counters: { ...this.counters },
      lastError: this.lastError,
      recent: this.recent.slice(0, 50)
    };
  }
}

function errorResponse(rawQuery, rcode, parsed = null) {
  let id = 0;
  let flags = 0;
  let question = null;
  if (parsed) {
    id = parsed.id;
    flags = parsed.flags;
    question = parsed.questions[0] ? { name: parsed.questions[0].name, type: parsed.questions[0].type, class: parsed.questions[0].class } : null;
  } else if (rawQuery.length >= 12) {
    id = (rawQuery[0] << 8) | rawQuery[1];
    flags = (rawQuery[2] << 8) | rawQuery[3];
  }
  const responseFlags = (0x8000 | (flags & 0x7900) | (flags & 0x0100) | rcode) >>> 0;
  return frameTcpMessage(
    encodePacket({
      id,
      flags: responseFlags,
      counts: { qd: question ? 1 : 0, an: 0, ns: 0, ar: 0 },
      questions: question ? [question] : [],
      answers: [],
      authority: [],
      additional: []
    })
  );
}
