import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { bytesToHex } from '@noble/hashes/utils.js';
import { isRecord, MICRO } from '@dbarabashh/bursar-intent';

export {
  isRecord,
  MICRO,
  parseDecimalAmount,
  parseUint,
  sha256Hex,
  stablecoinUnitsToMicroUsd,
} from '@dbarabashh/bursar-intent';

// Browsers send http://localhost:<port> to ::1 or 127.0.0.1, whichever answers.
// Listening on one family leaves the same port on the other free for any local
// process to bind and receive the approval / registration pages under the
// origin WebAuthn trusts. Hold the twin loopback address too.
const LOOPBACK_TWIN: Record<string, string> = {
  '127.0.0.1': '::1',
  '::1': '127.0.0.1',
};

export function holdLoopbackTwin(
  server: Server,
  listener: RequestListener,
): Promise<void> {
  const addr = server.address() as AddressInfo;
  const twinHost = LOOPBACK_TWIN[addr.address];
  if (twinHost === undefined) return Promise.resolve();
  const twin = createServer(listener);
  return new Promise((resolve, reject) => {
    twin.once('error', (e: NodeJS.ErrnoException) => {
      if (e.code === 'EADDRNOTAVAIL' || e.code === 'EAFNOSUPPORT')
        return resolve();
      server.close();
      reject(
        new Error(
          `cannot hold ${twinHost} port ${addr.port} (${e.code ?? e.message}); another process may be intercepting http://localhost:${addr.port}`,
        ),
      );
    });
    twin.listen(addr.port, twinHost, () => {
      server.once('close', () => twin.close());
      resolve();
    });
  });
}

export function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalizeForJson(value));
}

function normalizeForJson(value: unknown): unknown {
  if (typeof value === 'bigint') return value.toString();
  if (value instanceof Uint8Array) return `0x${bytesToHex(value)}`;
  if (Array.isArray(value)) return value.map(normalizeForJson);
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value).sort()) {
      const v = value[k];
      if (v !== undefined) out[k] = normalizeForJson(v);
    }
    return out;
  }
  return value;
}

export function parseUsd(value: unknown, path: string): bigint {
  if (
    typeof value === 'number' &&
    !(
      Number.isFinite(value) &&
      value >= 0 &&
      value <= Number.MAX_SAFE_INTEGER / 1e6
    )
  ) {
    throw new Error(`${path}: number out of range, quote it as a string`);
  }
  const text = typeof value === 'number' ? String(value) : value;
  if (typeof text !== 'string' || !/^\d+(\.\d{1,6})?$/.test(text)) {
    throw new Error(
      `${path}: expected a non-negative USD amount with at most 6 decimals`,
    );
  }
  const [whole = '0', frac = ''] = text.split('.');
  return BigInt(whole) * MICRO + BigInt(frac.padEnd(6, '0'));
}

export function formatUsd(micro: bigint): string {
  const neg = micro < 0n;
  const abs = neg ? -micro : micro;
  const whole = abs / MICRO;
  let frac = (abs % MICRO).toString().padStart(6, '0').replace(/0+$/, '');
  if (frac.length < 2) frac = frac.padEnd(2, '0');
  return `${neg ? '-' : ''}${whole}.${frac}`;
}
