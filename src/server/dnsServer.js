import { createSocket } from 'node:dgram';
import { parsePacket } from '../dns/parser.js';
import { encodePacket } from '../dns/encoder.js';
import { nameText, CLASS_IN } from '../dns/wire.js';
import { DnsParseError } from '../dns/wire.js';
import { answerQuery } from './resolver.js';

// Local UDP DNS endpoint. It answers from the active rewritten snapshot only.
export class UdpDnsServer {
  constructor({ store, host = '0.0.0.0', port = 5353, logger = console }) {
    this.store = store;
    this.host = host;
    this.port = port;
    this.logger = logger;
    this.socket = null;
    this.counters = {
      queries: 0,
      answered: 0,
      nxdomain: 0,
      errors: 0,
      drops: 0,
      sent: 0,
      sendErrors: 0
    };
    this.recent = [];
    this.lastError = null;
  }

  async start() {
    if (this.socket) return this.address();
    this.socket = createSocket('udp4');
    this.socket.on('error', (err) => {
      this.lastError = err.message;
      this.logger.error?.('dns socket error', err.message);
    });
    this.socket.on('message', (msg, rinfo) => this.onMessage(msg, rinfo));
    await new Promise((resolve, reject) => {
      const onError = (err) => {
        this.socket.off('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        this.socket.off('error', onError);
        resolve();
      };
      this.socket.once('error', onError);
      this.socket.once('listening', onListening);
      this.socket.bind(this.port, this.host);
    });
    return this.address();
  }

  address() {
    if (!this.socket) return null;
    try {
      return this.socket.address();
    } catch {
      return null;
    }
  }

  async stop() {
    if (!this.socket) return;
    const s = this.socket;
    this.socket = null;
    await new Promise((resolve) => {
      try {
        s.close(() => resolve());
      } catch {
        resolve();
      }
    });
  }

  onMessage(msg, rinfo) {
    this.counters.queries += 1;
    let response;
    try {
      response = answerQuery(this.store.active(), msg);
    } catch (err) {
      this.counters.errors += 1;
      this.lastError = err.message;
      this.logger.error?.('dns query failure', err.stack || err.message);
      return;
    }
    if (response === null || response === undefined) {
      // Malformed query: never crash, never reply with garbage. Drop it.
      this.counters.drops += 1;
      this.record({ remote: rinfo.address, outcome: 'dropped-malformed' });
      return;
    }
    this.counters.answered += 1;
    if (response.rcode === 3) this.counters.nxdomain += 1;
    this.socket.send(response.buffer, rinfo.port, rinfo.address, (err) => {
      if (err) {
        this.counters.sendErrors += 1;
        this.lastError = err.message;
      } else {
        this.counters.sent += 1;
      }
    });
    this.record({
      remote: `${rinfo.address}:${rinfo.port}`,
      name: response.qnameText,
      type: response.qtypeName,
      rcode: response.rcode,
      rcodeText: response.rcode === 0 ? 'NOERROR' : response.rcode === 3 ? 'NXDOMAIN' : `RCODE${response.rcode}`,
      chain: response.chain.map((c) => ({ from: c.ownerText, to: c.targetText })),
      answers: response.answers.map((a) => ({ type: a.typeName, name: a.nameText, value: a.value })),
      version: response.version,
      tookMs: response.tookMs
    });
  }

  record(entry) {
    this.recent.unshift({ at: new Date().toISOString(), ...entry });
    if (this.recent.length > 200) this.recent.length = 200;
  }

  status() {
    return {
      listening: !!this.socket,
      address: this.address(),
      counters: { ...this.counters },
      lastError: this.lastError,
      recent: this.recent.slice(0, 50)
    };
  }
}

export function decodeQuerySafe(msg) {
  try {
    const packet = parsePacket(msg, 0, 0);
    if (packet.questions.length !== 1) return null;
    return packet;
  } catch (err) {
    if (err instanceof DnsParseError) return null;
    throw err;
  }
}

export { nameText, CLASS_IN, encodePacket };
