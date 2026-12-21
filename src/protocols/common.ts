import {
  parseIntent,
  type ParseOptions,
  type Protocol,
  type ReasonCode,
  type ResourceDescriptor,
} from '@dbarabashh/bursar-intent';
import type { Policy } from '../config.ts';
import { toPaymentIntent, type PaymentIntent } from '../intent.ts';

export class AdapterError extends Error {
  override name = 'AdapterError';
  readonly reason: string;
  constructor(reason: string, detail?: string) {
    super(detail === undefined ? reason : `${reason}: ${detail}`);
    this.reason = reason;
  }
}

export async function rpcCall(
  url: string,
  method: string,
  params: unknown[],
): Promise<unknown> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(5000),
  });
  return res.json();
}

export type AdapterContext = {
  agentId: string;
  idempotencyKey: string;
  resourceHash: string | null;
  resource: ResourceDescriptor | null;
  now: number;
  random: (n: number) => Uint8Array;
  decimalsFor: (chain: string, asset: string) => number | undefined;
  isRouteAllowed: (chain: string, asset: string) => boolean;
  evm: Policy['evm'];
  tempo: Policy['tempo'];
};

export const REASONS: Record<ReasonCode, string> = {
  INVALID_PAYLOAD: 'payload_invalid',
  UNSUPPORTED_PROTOCOL: 'payload_invalid',
  CLOCK_REQUIRED: 'payload_invalid',
  NONCE_REQUIRED: 'payload_invalid',
  UNSUPPORTED_X402_VERSION: 'x402_version_not_supported',
  UNSUPPORTED_SCHEME: 'scheme_not_supported',
  UNSUPPORTED_NETWORK: 'network_not_supported',
  UNSUPPORTED_X402_SPLITS: 'x402_splits_not_supported',
  NO_SUPPORTED_REQUIREMENT: 'no_supported_requirement',
  DISPLAY_AMOUNT_MISMATCH: 'display_amount_mismatch',
  RESOURCE_HASH_MISMATCH: 'resource_hash_mismatch',
  RESOURCE_REQUIRED: 'resource_required',
  INVALID_CALLDATA: 'calldata_invalid',
  UNSAFE_SELECTOR: 'selector_not_allowed',
  NETWORK_FEE_TOO_HIGH: 'network_fee_too_high',
  UNSUPPORTED_MPP_METHOD: 'mpp_method_not_supported',
  UNSUPPORTED_MPP_INTENT: 'mpp_intent_not_supported',
  UNSUPPORTED_MPP_SPLITS: 'mpp_splits_not_supported',
  UNSUPPORTED_MPP_MODE: 'mpp_mode_not_supported',
  CHALLENGE_EXPIRED: 'mpp_challenge_expired',
  CLIENT_FEES_NOT_ALLOWED: 'mpp_client_fees_not_allowed',
  FEE_PRICE_UNAVAILABLE: 'fee_price_unavailable',
  FEE_NOT_PRICED: 'fee_price_unavailable',
  UNSUPPORTED_UNIT: 'unit_not_supported',
  UNSAFE_CASHU_LOCK: 'cashu_lock_not_supported',
  CASHU_DELIVERY_REQUIRED: 'cashu_delivery_required',
  SIGNING_PLAN_MISMATCH: 'signer_error',
  AUTHORIZATION_EXPIRED: 'signer_error',
  UNSAFE_SOLANA_INSTRUCTION: 'signer_error',
};

function parseOptions(protocol: Protocol, ctx: AdapterContext): ParseOptions {
  const opts: ParseOptions = {
    nowSec: Math.floor(ctx.now / 1000),
    resource: ctx.resource,
    resourceHash: ctx.resourceHash,
    stablecoinDecimals: ctx.decimalsFor,
    isRouteAllowed: ctx.isRouteAllowed,
    evm: {
      allowedSelectors: ctx.evm.allowedSelectors,
      maxNetworkFeeWei: ctx.evm.maxNetworkFeeWei,
    },
    tempo: {
      allowClientPaidFees: ctx.tempo.allowClientPaidFees,
      gasLimit: ctx.tempo.gasLimit,
    },
  };
  if (protocol === 'x402') opts.nonce = ctx.random(32);
  return opts;
}

export function parsePayment(
  protocol: Protocol,
  payload: unknown,
  ctx: AdapterContext,
): PaymentIntent {
  const r = parseIntent({ protocol, payload }, parseOptions(protocol, ctx));
  if (!r.ok) throw new AdapterError(REASONS[r.code], r.detail);
  return toPaymentIntent(r.intent, ctx.agentId, ctx.idempotencyKey);
}
