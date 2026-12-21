import type { PaymentIntent, X402EvmPlan, X402SvmPlan } from '../intent.ts';
import { parsePayment, rpcCall, type AdapterContext } from './common.ts';

export { canonicalChain } from '@dbarabashh/bursar-intent';

export function parseX402(
  payload: unknown,
  ctx: AdapterContext,
): PaymentIntent {
  return parsePayment('x402', payload, ctx);
}

export type X402Signed =
  | {
      kind: 'eip3009';
      signature: string;
      authorization: Record<string, string>;
    }
  | { kind: 'svm'; signature: string; transaction: string };

export function x402Response(
  plan: X402EvmPlan | X402SvmPlan,
  signed: X402Signed,
): Record<string, unknown> {
  const inner =
    signed.kind === 'eip3009'
      ? { signature: signed.signature, authorization: signed.authorization }
      : { transaction: signed.transaction };
  const payment =
    plan.x402Version === 1
      ? {
          x402Version: 1,
          scheme: 'exact',
          network: plan.network,
          payload: inner,
        }
      : {
          x402Version: 2,
          resource: plan.resource,
          accepted: plan.accepted,
          payload: inner,
        };
  const value = Buffer.from(JSON.stringify(payment), 'utf8').toString('base64');
  const out: Record<string, unknown> = {
    signature: signed.signature,
    header: {
      name: plan.x402Version === 1 ? 'X-PAYMENT' : 'PAYMENT-SIGNATURE',
      value,
    },
    payment,
  };
  if (signed.kind === 'svm') out['signedTx'] = signed.transaction;
  return out;
}

export async function fetchSolanaBlockhash(
  rpcUrl: string,
): Promise<string | null> {
  try {
    const json = (await rpcCall(rpcUrl, 'getLatestBlockhash', [
      { commitment: 'confirmed' },
    ])) as { result?: { value?: { blockhash?: string } } };
    return json.result?.value?.blockhash ?? null;
  } catch {
    return null;
  }
}
