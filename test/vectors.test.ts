import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import {
  assertSigningPlan,
  checkSigningPlan,
  IntentError,
  normalizeAddress,
  parseIntent,
  PROTOCOLS,
  REASON_CODES,
  type IntentRequest,
  type ParseOptions,
  type Protocol,
  type ReasonCode,
  type ResourceDescriptor,
  type SigningIntent,
  type SigningOptions,
  type SigningPayload,
} from '@dbarabashh/bursar-intent';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  AdapterError,
  parsePayment,
  REASONS,
  type AdapterContext,
} from '../src/protocols/common.ts';

type StablecoinOpt = { chain: string; asset: string; decimals: number };

type VectorOptions = {
  nowSec?: number;
  nonce?: string;
  resource?: ResourceDescriptor;
  resourceHash?: string;
  stablecoins?: StablecoinOpt[];
  evm?: { allowedSelectors?: string[]; maxNetworkFeeWei?: string };
  tempo?: { allowClientPaidFees?: boolean; gasLimit?: string };
};

type ParseVector = {
  id: string;
  description: string;
  protocol: string;
  input: {
    request: { protocol: string; payload: unknown };
    options?: VectorOptions;
  };
  expected:
    | { ok: true; intent: Record<string, unknown> }
    | { ok: false; code: ReasonCode };
};

type SigningVector = {
  id: string;
  description: string;
  protocol: string;
  input: {
    intent: {
      chain: string;
      asset: string;
      recipient: string;
      amount: string;
      decimals: number;
      memo?: string;
      fee?: { asset: string; amount: string; decimals: number };
    };
    payload: Record<string, unknown>;
    options?: { nowSec?: number };
  };
  expected: { ok: true } | { ok: false; code: ReasonCode };
};

type Vector = ParseVector | SigningVector;

const req = createRequire(import.meta.url);
const VECTORS_DIR = join(
  dirname(req.resolve('@dbarabashh/bursar-vectors/package.json')),
  'vectors',
);
const VECTOR_FILES = readdirSync(VECTORS_DIR)
  .filter((f) => f.endsWith('.json'))
  .sort();

// Codes tested directly against parseIntent() because bursar's AdapterContext
// always supplies a protocol from PROTOCOLS, a clock and an x402 nonce.
const LIBRARY_ONLY_CODES: ReadonlySet<ReasonCode> = new Set([
  'UNSUPPORTED_PROTOCOL',
  'CLOCK_REQUIRED',
  'NONCE_REQUIRED',
]);

function isParseVector(v: Vector): v is ParseVector {
  return 'request' in v.input;
}

function decodeHex(s: string): Uint8Array {
  assert.ok(s.startsWith('0x'), `expected 0x-prefixed hex, got ${s}`);
  return hexToBytes(s.slice(2));
}

function encodeValue(v: unknown): unknown {
  if (typeof v === 'bigint') return v.toString();
  if (v instanceof Uint8Array) return `0x${bytesToHex(v)}`;
  if (Array.isArray(v)) return v.map(encodeValue);
  if (v !== null && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) {
      if (val !== undefined) out[k] = encodeValue(val);
    }
    return out;
  }
  return v;
}

function makeStablecoinLookup(
  list: StablecoinOpt[] | undefined,
): (chain: string, asset: string) => number | undefined {
  if (list === undefined || list.length === 0) return () => undefined;
  const map = new Map<string, number>();
  for (const s of list) {
    map.set(`${s.chain}|${normalizeAddress(s.asset)}`, s.decimals);
  }
  return (chain, asset) => map.get(`${chain}|${normalizeAddress(asset)}`);
}

function buildParseOptions(o: VectorOptions | undefined): ParseOptions {
  if (o === undefined) return {};
  const opts: ParseOptions = {};
  if (o.nowSec !== undefined) opts.nowSec = o.nowSec;
  if (o.nonce !== undefined) opts.nonce = decodeHex(o.nonce);
  if (o.resource !== undefined) opts.resource = o.resource;
  if (o.resourceHash !== undefined) opts.resourceHash = o.resourceHash;
  if (o.stablecoins !== undefined) {
    const decimalsFor = makeStablecoinLookup(o.stablecoins);
    opts.stablecoinDecimals = decimalsFor;
    opts.isRouteAllowed = (c, a) => decimalsFor(c, a) !== undefined;
  }
  if (o.evm !== undefined) {
    const evm: NonNullable<ParseOptions['evm']> = {};
    if (o.evm.allowedSelectors !== undefined)
      evm.allowedSelectors = o.evm.allowedSelectors;
    if (o.evm.maxNetworkFeeWei !== undefined)
      evm.maxNetworkFeeWei = BigInt(o.evm.maxNetworkFeeWei);
    opts.evm = evm;
  }
  if (o.tempo !== undefined) {
    opts.tempo = {
      allowClientPaidFees: o.tempo.allowClientPaidFees ?? false,
      gasLimit:
        o.tempo.gasLimit !== undefined ? BigInt(o.tempo.gasLimit) : 300_000n,
    };
  }
  return opts;
}

function buildAdapterContext(o: VectorOptions | undefined): AdapterContext {
  const decimalsFor = makeStablecoinLookup(o?.stablecoins);
  const nonceBytes =
    o?.nonce !== undefined ? decodeHex(o.nonce) : new Uint8Array(32);
  return {
    agentId: 'vector-agent',
    idempotencyKey: 'vector-key',
    resourceHash: o?.resourceHash ?? null,
    resource: o?.resource ?? null,
    now: (o?.nowSec ?? 0) * 1000,
    random: (n) => (nonceBytes.length === n ? nonceBytes : new Uint8Array(n)),
    decimalsFor,
    isRouteAllowed: (c, a) => decimalsFor(c, a) !== undefined,
    evm: {
      allowedSelectors: o?.evm?.allowedSelectors ?? [
        '0xa9059cbb',
        '0xe3ee160e',
      ],
      simulateBeforeSign: false,
      maxNetworkFeeWei:
        o?.evm?.maxNetworkFeeWei !== undefined
          ? BigInt(o.evm.maxNetworkFeeWei)
          : 10n ** 15n,
    },
    tempo: {
      allowClientPaidFees: o?.tempo?.allowClientPaidFees ?? false,
      maxFeeUsd: 10_000n,
      gasLimit:
        o?.tempo?.gasLimit !== undefined ? BigInt(o.tempo.gasLimit) : 300_000n,
    },
  };
}

function decodeSigningIntent(
  raw: SigningVector['input']['intent'],
): SigningIntent {
  const intent: SigningIntent = {
    chain: raw.chain,
    asset: raw.asset,
    recipient: raw.recipient,
    amount: BigInt(raw.amount),
    decimals: raw.decimals,
  };
  if (raw.memo !== undefined) intent.memo = decodeHex(raw.memo);
  if (raw.fee !== undefined) {
    intent.fee = {
      asset: raw.fee.asset,
      amount: BigInt(raw.fee.amount),
      decimals: raw.fee.decimals,
    };
  }
  return intent;
}

function decodeSigningPayload(raw: Record<string, unknown>): SigningPayload {
  switch (raw['kind']) {
    case 'x402-evm': {
      const domain = raw['domain'] as Record<string, unknown>;
      const message = raw['message'] as Record<string, unknown>;
      return {
        ...raw,
        domain: { ...domain, chainId: BigInt(domain['chainId'] as string) },
        message: {
          ...message,
          value: BigInt(message['value'] as string),
          validAfter: BigInt(message['validAfter'] as string),
          validBefore: BigInt(message['validBefore'] as string),
        },
      } as unknown as SigningPayload;
    }
    case 'evm-tx': {
      const tx = raw['tx'] as Record<string, unknown>;
      return {
        kind: 'evm-tx',
        tx: {
          ...tx,
          chainId: BigInt(tx['chainId'] as string),
          value: BigInt(tx['value'] as string),
          nonce: BigInt(tx['nonce'] as string),
          gasLimit: BigInt(tx['gasLimit'] as string),
          maxFeePerGas: BigInt(tx['maxFeePerGas'] as string),
          maxPriorityFeePerGas: BigInt(tx['maxPriorityFeePerGas'] as string),
        },
      } as unknown as SigningPayload;
    }
    case 'mpp-tempo': {
      const fee = raw['fee'] as Record<string, unknown> | null;
      return {
        ...raw,
        chainId: BigInt(raw['chainId'] as string),
        amount: BigInt(raw['amount'] as string),
        memo: decodeHex(raw['memo'] as string),
        fee:
          fee === null
            ? null
            : {
                ...fee,
                gasLimit: BigInt(fee['gasLimit'] as string),
                maxFeePerGas:
                  fee['maxFeePerGas'] === null
                    ? null
                    : BigInt(fee['maxFeePerGas'] as string),
                maxPriorityFeePerGas: BigInt(
                  fee['maxPriorityFeePerGas'] as string,
                ),
              },
      } as unknown as SigningPayload;
    }
    case 'solana-tx':
      return {
        ...raw,
        transaction: decodeHex(raw['transaction'] as string),
      } as unknown as SigningPayload;
    default:
      return raw as unknown as SigningPayload;
  }
}

describe('@dbarabashh/bursar-vectors conformance', () => {
  it('maps every ReasonCode from @dbarabashh/bursar-intent in REASONS', () => {
    for (const code of REASON_CODES) {
      assert.equal(
        typeof REASONS[code],
        'string',
        `missing mapping for ${code}`,
      );
      assert.ok(REASONS[code].length > 0, `empty mapping for ${code}`);
    }
  });

  for (const file of VECTOR_FILES) {
    const resolved = req.resolve(`@dbarabashh/bursar-vectors/vectors/${file}`);
    const vectors = JSON.parse(readFileSync(resolved, 'utf8')) as Vector[];

    describe(file, () => {
      it(`passes all ${vectors.length} vectors`, () => {
        for (const v of vectors) {
          if (isParseVector(v)) {
            const request = v.input.request as IntentRequest;
            const opts = buildParseOptions(v.input.options);
            const result = parseIntent(request, opts);

            if (v.expected.ok) {
              assert.equal(result.ok, true, `${v.id}: ${v.description}`);
              assert.deepEqual(
                encodeValue(result.intent),
                v.expected.intent,
                `${v.id}: canonical intent mismatch`,
              );
            } else {
              assert.equal(result.ok, false, `${v.id}: ${v.description}`);
              assert.equal(
                result.code,
                v.expected.code,
                `${v.id}: ${v.description}`,
              );
            }

            const protocol = v.input.request.protocol;
            const runThroughBursar =
              PROTOCOLS.includes(protocol as Protocol) &&
              (v.expected.ok || !LIBRARY_ONLY_CODES.has(v.expected.code));
            if (runThroughBursar) {
              const ctx = buildAdapterContext(v.input.options);
              if (v.expected.ok) {
                const got = parsePayment(
                  protocol as Protocol,
                  v.input.request.payload,
                  ctx,
                );
                const want = v.expected.intent;
                assert.equal(got.protocol, want['protocol'], v.id);
                assert.equal(got.chain, want['chain'], v.id);
                assert.equal(got.asset, want['asset'], v.id);
                assert.equal(got.recipient, want['recipient'], v.id);
                assert.equal(got.amount.toString(), want['amount'], v.id);
                assert.equal(got.decimals, want['decimals'], v.id);
                assert.equal(got.resourceHash, want['resourceHash'], v.id);
                assert.equal(got.resourceUrl, want['resourceUrl'], v.id);
                assert.deepEqual(encodeValue(got.memo), want['memo'], v.id);
                assert.deepEqual(encodeValue(got.fee), want['fee'], v.id);
                assert.deepEqual(encodeValue(got.raw), want['plan'], v.id);
              } else {
                const expectedCode = v.expected.code;
                assert.throws(
                  () =>
                    parsePayment(
                      protocol as Protocol,
                      v.input.request.payload,
                      ctx,
                    ),
                  (e: unknown) => {
                    assert.ok(
                      e instanceof AdapterError,
                      `${v.id}: expected AdapterError`,
                    );
                    assert.equal(
                      e.reason,
                      REASONS[expectedCode],
                      `${v.id}: mapped reason mismatch`,
                    );
                    return true;
                  },
                );
              }
            }
          } else {
            const intent = decodeSigningIntent(v.input.intent);
            const payload = decodeSigningPayload(v.input.payload);
            const opts: SigningOptions = {};
            if (v.input.options?.nowSec !== undefined)
              opts.nowSec = v.input.options.nowSec;

            const result = checkSigningPlan(intent, payload, opts);
            if (v.expected.ok) {
              assert.equal(result.ok, true, `${v.id}: ${v.description}`);
              assert.doesNotThrow(
                () => assertSigningPlan(intent, payload, opts),
                `${v.id}: assertSigningPlan should pass`,
              );
            } else {
              assert.equal(result.ok, false, `${v.id}: ${v.description}`);
              assert.equal(
                result.code,
                v.expected.code,
                `${v.id}: ${v.description}`,
              );
              const expectedCode = v.expected.code;
              assert.throws(
                () => assertSigningPlan(intent, payload, opts),
                (e: unknown) => {
                  assert.ok(
                    e instanceof IntentError,
                    `${v.id}: expected IntentError`,
                  );
                  assert.equal(e.code, expectedCode, v.id);
                  return true;
                },
              );
            }
          }
        }
      });
    });
  }
});
