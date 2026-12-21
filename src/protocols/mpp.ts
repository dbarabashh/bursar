import { microUsd, priceTempoFee } from '@dbarabashh/bursar-intent';
import type { MppTempoPlan, PaymentIntent } from '../intent.ts';
import { parsePayment, REASONS, type AdapterContext } from './common.ts';

export {
  ATTODOLLARS_PER_TOKEN_UNIT,
  encodeTransferWithMemo,
  parseChallengeHeaders,
  TEMPO_DEFAULT_CHAIN_ID,
  tempoMaxFeeUnits,
  TIP20_DECIMALS,
  TRANSFER_WITH_MEMO_SELECTOR,
  type MppChallenge,
} from '@dbarabashh/bursar-intent';

export function parseMpp(payload: unknown, ctx: AdapterContext): PaymentIntent {
  return parsePayment('mpp', payload, ctx);
}

export function applyTempoGasPrice(
  intent: PaymentIntent,
  gasPrice: bigint,
  maxFeeUsd: bigint,
): string | null {
  const plan = intent.raw as MppTempoPlan;
  if (plan.kind !== 'mpp-tempo' || plan.fee === null) return null;
  const priced = priceTempoFee(plan.fee, gasPrice, microUsd(maxFeeUsd));
  if (!priced.ok) return REASONS[priced.code];
  plan.fee = priced.fee;
  intent.fee = priced.networkFee;
  return null;
}
