// ITN SecureGate OS — Real ClamAV (clamd + c-icap + squidclamav) File Scanning Engine
// Connects directly to clamd Unix socket (/run/clamav/clamd.ctl) or TCP 127.0.0.1:3310
// using native zPING and zINSTREAM protocol. Never claims Antivirus is operational unless live clamd responds.

import fs from 'node:fs';
import net from 'node:net';
import type { SecureGateState } from '../engine/types.ts';

export interface ClamavHealthStatus {
  operational: boolean;
  socketPath: string;
  daemonVersion: string | null;
  icapConfigured: boolean;
  checkedAt: string;
  detail: string;
}

export interface ClamavScanResult {
  executed: boolean;
  clean: boolean;
  signature: string | null;
  bytesScanned: number;
  detail: string;
}

const DEFAULT_CLAMD_SOCK = process.env.SECUREGATE_CLAMD_SOCKET || '/run/clamav/clamd.ctl';

function connectToClamd(): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const tcpHost = process.env.SECUREGATE_CLAMD_HOST;
    const tcpPort = Number(process.env.SECUREGATE_CLAMD_PORT || 3310);

    const sock = tcpHost
      ? net.createConnection({ host: tcpHost, port: tcpPort })
      : net.createConnection({ path: DEFAULT_CLAMD_SOCK });

    const timer = setTimeout(() => {
      sock.destroy(new Error('clamd connection timed out'));
    }, 3000);

    sock.once('connect', () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function sendClamdCommand(command: string): Promise<string> {
  return new Promise(async (resolve, reject) => {
    let sock: net.Socket;
    try {
      sock = await connectToClamd();
    } catch (err) {
      reject(err);
      return;
    }

    const chunks: Buffer[] = [];
    sock.setTimeout(5000);
    sock.on('data', (d) => chunks.push(d));
    sock.on('timeout', () => {
      sock.destroy(new Error('clamd command timeout'));
    });
    sock.on('error', reject);
    sock.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8').replace(/\0+$/, '').trim());
    });
    sock.write(`${command}\0`);
  });
}

export async function checkClamavDaemonHealth(): Promise<ClamavHealthStatus> {
  const checkedAt = new Date().toISOString();
  const cicapConfExists = fs.existsSync('/etc/c-icap/c-icap.conf') && fs.existsSync('/etc/squidclamav.conf');

  try {
    const pong = await sendClamdCommand('zPING');
    if (pong !== 'PONG') {
      return {
        operational: false,
        socketPath: DEFAULT_CLAMD_SOCK,
        daemonVersion: null,
        icapConfigured: cicapConfExists,
        checkedAt,
        detail: `clamd responded unexpectedly to zPING: "${pong}"`,
      };
    }
    let version: string | null = null;
    try {
      version = await sendClamdCommand('zVERSION');
    } catch {
      version = null;
    }
    return {
      operational: true,
      socketPath: DEFAULT_CLAMD_SOCK,
      daemonVersion: version,
      icapConfigured: cicapConfExists,
      checkedAt,
      detail: `Live clamd daemon responded PONG (${version || 'version confirmed'}).`,
    };
  } catch (err) {
    return {
      operational: false,
      socketPath: DEFAULT_CLAMD_SOCK,
      daemonVersion: null,
      icapConfigured: cicapConfExists,
      checkedAt,
      detail: err instanceof Error ? `clamd unreachable (${err.message})` : 'clamd daemon unreachable',
    };
  }
}

export async function scanBufferWithClamd(buffer: Buffer): Promise<ClamavScanResult> {
  let sock: net.Socket;
  try {
    sock = await connectToClamd();
  } catch (err) {
    return {
      executed: false,
      clean: false,
      signature: null,
      bytesScanned: 0,
      detail: `Real AV scan skipped: clamd unavailable (${err instanceof Error ? err.message : 'socket error'}).`,
    };
  }

  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    sock.setTimeout(15000);
    sock.on('data', (d) => chunks.push(d));
    sock.on('timeout', () => {
      sock.destroy();
      resolve({
        executed: false,
        clean: false,
        signature: null,
        bytesScanned: buffer.byteLength,
        detail: 'clamd INSTREAM scan timed out.',
      });
    });
    sock.on('error', (err) => {
      resolve({
        executed: false,
        clean: false,
        signature: null,
        bytesScanned: buffer.byteLength,
        detail: `clamd INSTREAM error: ${err.message}`,
      });
    });
    sock.on('end', () => {
      const resp = Buffer.concat(chunks).toString('utf8').replace(/\0+$/, '').trim();
      if (resp.endsWith('OK')) {
        resolve({
          executed: true,
          clean: true,
          signature: null,
          bytesScanned: buffer.byteLength,
          detail: `clamd INSTREAM verified clean (${buffer.byteLength} bytes).`,
        });
      } else if (resp.includes('FOUND')) {
        const match = resp.match(/stream:\s*(.+)\s+FOUND/);
        resolve({
          executed: true,
          clean: false,
          signature: match ? match[1] : resp,
          bytesScanned: buffer.byteLength,
          detail: `clamd INSTREAM detected malware: ${resp}`,
        });
      } else {
        resolve({
          executed: false,
          clean: false,
          signature: null,
          bytesScanned: buffer.byteLength,
          detail: `Unexpected clamd response: ${resp}`,
        });
      }
    });

    sock.write('zINSTREAM\0');
    const CHUNK_SIZE = 8192;
    for (let offset = 0; offset < buffer.byteLength; offset += CHUNK_SIZE) {
      const slice = buffer.subarray(offset, offset + CHUNK_SIZE);
      const lenHdr = Buffer.alloc(4);
      lenHdr.writeUInt32BE(slice.byteLength, 0);
      sock.write(lenHdr);
      sock.write(slice);
    }
    const zeroHdr = Buffer.alloc(4);
    zeroHdr.writeUInt32BE(0, 0);
    sock.write(zeroHdr);
  });
}

export function usesUbuntuVirusScanModule(): boolean {
  return (
    !fs.existsSync('/usr/lib/x86_64-linux-gnu/c_icap/squidclamav.so') &&
    fs.existsSync('/usr/lib/x86_64-linux-gnu/c_icap/virus_scan.so')
  );
}

export function compileCicapConfig(state: SecureGateState): string {
  const icapServiceLine = usesUbuntuVirusScanModule()
    ? 'Service antivirus virus_scan.so'
    : 'Service squidclamav squidclamav.so';
  return [
    `# ITN SecureGate OS — c-icap Server Configuration (${state.appliance.hostname})`,
    '# Target: /etc/c-icap/c-icap.conf',
    'PidFile /var/run/c-icap/c-icap.pid',
    'CommandsSocket /var/run/c-icap/c-icap.ctl',
    'Timeout 300',
    'MaxKeepAliveRequests 100',
    'KeepAliveTimeout 600',
    'StartServers 3',
    'MaxServers 10',
    'MinSpareThreads 10',
    'MaxSpareThreads 20',
    'ThreadsPerChild 10',
    'Port 1344',
    'ServerAdmin secops@intertechneeds.local',
    `ServerName ${state.appliance.hostname}`,
    'TmpDir /var/tmp',
    `MaxMemObject ${Math.max(131072, state.antivirus.maxScanSizeMb * 1024 * 64)}`,
    'DebugLevel 1',
    'ModulesDir /usr/lib/x86_64-linux-gnu/c_icap',
    'ServicesDir /usr/lib/x86_64-linux-gnu/c_icap',
    icapServiceLine,
  ].join('\n');
}

export function compileSquidClamavConfig(state: SecureGateState): string {
  const av = state.antivirus;
  return [
    `# ITN SecureGate OS — SquidClamav ICAP Integration (${state.appliance.hostname})`,
    '# Target: /etc/squidclamav.conf',
    `maxsize ${av.maxScanSizeMb * 1024 * 1024}`,
    'redirect http://127.0.0.1:4444/blocked-malware',
    'clamd_local /run/clamav/clamd.ctl',
    'timeout 2',
    'logredir 1',
    'dnslookup 0',
    'safebrowsing 0',
    'ban_image /usr/share/squidclamav/blocked.html',
    `# HTTP_DOWNLOAD_SCAN=${av.scanHttpDownloads ? '1' : '0'}`,
  ].join('\n');
}
