import type { EvmTxPlan, PaymentIntent } from '../intent.ts';
import { parsePayment, rpcCall, type AdapterContext } from './common.ts';

export {
  decodeTransferCall,
  SELECTORS,
  type DecodedTransfer,
} from '@dbarabashh/bursar-intent';

export function parseEvm(payload: unknown, ctx: AdapterContext): PaymentIntent {
  return parsePayment('evm', payload, ctx);
}

export async function fetchGasPrice(rpcUrl: string): Promise<bigint | null> {
  try {
    const json = (await rpcCall(rpcUrl, 'eth_gasPrice', [])) as {
      result?: unknown;
    };
    return typeof json.result === 'string' &&
      /^0x[0-9a-fA-F]{1,64}$/.test(json.result)
      ? BigInt(json.result)
      : null;
  } catch {
    return null;
  }
}

export async function simulateEvmCall(
  rpcUrl: string,
  from: string,
  tx: EvmTxPlan['tx'],
): Promise<string | null> {
  const call = {
    from,
    to: tx.to,
    data: tx.data,
    value: `0x${tx.value.toString(16)}`,
    gas: `0x${tx.gasLimit.toString(16)}`,
  };
  try {
    const json = (await rpcCall(rpcUrl, 'eth_call', [call, 'latest'])) as {
      result?: string;
      error?: { message?: string };
    };
    if (json.error) return json.error.message ?? 'reverted';
    if (
      tx.data !== '0x' &&
      json.result !== undefined &&
      /^0x0*$/.test(json.result) &&
      json.result !== '0x'
    )
      return 'call returned false';
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}
