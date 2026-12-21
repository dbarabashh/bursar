import type { PaymentIntent } from '../intent.ts';
import { parsePayment, type AdapterContext } from './common.ts';

export type { CashuDelivery, CashuPlan } from '@dbarabashh/bursar-intent';

export function parseCashu(
  payload: unknown,
  ctx: AdapterContext,
): PaymentIntent {
  return parsePayment('cashu', payload, ctx);
}
