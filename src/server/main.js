import { AppServer } from './httpServer.js';

const server = new AppServer();
const info = await server.start();
console.log(`演练台 HTTP 监听 ${info.address}:${info.port}`);
const dns = server.dnsServer.address();
if (dns) console.log(`本地 UDP DNS 监听 ${dns.address}:${dns.port}`);

let stopping = false;
async function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  console.log(`收到 ${signal}，正在停止…`);
  const timer = setTimeout(() => process.exit(1), 5000);
  timer.unref();
  try {
    await server.stop();
  } catch (err) {
    console.error('停止时出错', err);
  }
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
