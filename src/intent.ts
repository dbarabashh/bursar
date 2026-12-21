import { bytesToHex } from '@noble/hashes/utils.js';
import type {
  CanonicalIntent,
  NetworkFee,
  Protocol,
} from '@dbarabashh/bursar-intent';

export {
  computeResourceHash,
  EMPTY_BODY_SHA256,
  PROTOCOLS,
} from '@dbarabashh/bursar-intent';
export type {
  CashuPlan,
  EvmTxPlan,
  MppTempoPlan,
  NetworkFee,
  Protocol,
  ResourceDescriptor,
  SignPlan,
  TempoFeePlan,
  X402EvmPlan,
  X402SvmPlan,
} from '@dbarabashh/bursar-intent';

export type PaymentIntent = {
  protocol: Protocol;
  chain: string;
  asset: string;
  recipient: string;
  amount: bigint;
  decimals: number;
  resourceHash?: string;
  resourceUrl?: string;
  memo?: Uint8Array;
  fee?: NetworkFee;
  idempotencyKey: string;
  agentId: string;
  raw: unknown;
};

export function toPaymentIntent(
  c: CanonicalIntent,
  agentId: string,
  idempotencyKey: string,
): PaymentIntent {
  const intent: PaymentIntent = {
    protocol: c.protocol,
    chain: c.chain,
    asset: c.asset,
    recipient: c.recipient,
    amount: c.amount,
    decimals: c.decimals,
    idempotencyKey,
    agentId,
    raw: c.plan,
  };
  if (c.memo !== undefined) intent.memo = c.memo;
  if (c.resourceHash !== undefined) intent.resourceHash = c.resourceHash;
  if (c.resourceUrl !== undefined) intent.resourceUrl = c.resourceUrl;
  if (c.fee !== undefined) intent.fee = c.fee;
  return intent;
}

export function intentSummary(intent: PaymentIntent): Record<string, unknown> {
  const out: Record<string, unknown> = {
    protocol: intent.protocol,
    chain: intent.chain,
    asset: intent.asset,
    recipient: intent.recipient,
    amount: intent.amount.toString(),
    decimals: intent.decimals,
    idempotencyKey: intent.idempotencyKey,
    agentId: intent.agentId,
  };
  if (intent.resourceHash !== undefined)
    out['resourceHash'] = intent.resourceHash;
  if (intent.memo !== undefined) out['memo'] = `0x${bytesToHex(intent.memo)}`;
  if (intent.fee !== undefined)
    out['fee'] = {
      asset: intent.fee.asset,
      amount: intent.fee.amount.toString(),
      decimals: intent.fee.decimals,
    };
  return out;
}
