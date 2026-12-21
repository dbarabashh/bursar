import type {
  EvmTxPlan,
  MppTempoPlan,
  PaymentIntent,
  SignPlan,
  X402EvmPlan,
  X402SvmPlan,
} from '../intent.ts';
import {
  assertSigningPlan,
  IntentError,
  type SigningPayload,
} from '@dbarabashh/bursar-intent';
import {
  evmAddress,
  signEvmTransaction,
  signTransferAuthorization,
} from './evm.ts';
import { loadKeys, type KeySource } from './keystore.ts';
import {
  buildX402SvmTransaction,
  signSvmTransaction,
  solanaAddress,
  x402SvmTokenAccounts,
} from './solana.ts';
import { signTempoTransaction } from './tempo.ts';

export type { KeySource } from './keystore.ts';

export type SignOutput =
  | {
      kind: 'eip3009';
      signature: string;
      authorization: Record<string, string>;
    }
  | { kind: 'svm'; signature: string; transaction: string }
  | { kind: 'evm-tx'; signedTx: string; hash: string };

export type Signer = {
  sign(intent: PaymentIntent): SignOutput;
  addresses(): { evm: string | null; solana: string | null };
  close(): void;
};

export class SignerError extends Error {
  override name = 'SignerError';
}

function guard(intent: PaymentIntent, payload: SigningPayload): void {
  try {
    assertSigningPlan(intent, payload);
  } catch (e) {
    if (e instanceof IntentError) throw new SignerError(e.detail ?? e.code);
    throw e;
  }
}

export function openSigner(source: KeySource): Signer {
  const keys = loadKeys(source);
  let closed = false;
  const evmAddr = keys.evm === null ? null : evmAddress(keys.evm);
  const solAddr = keys.solana === null ? null : solanaAddress(keys.solana);

  function need(k: Uint8Array | null, name: string): Uint8Array {
    if (closed) throw new SignerError('signer is closed');
    if (k === null) throw new SignerError(`no ${name} key loaded`);
    return k;
  }

  function signX402Evm(intent: PaymentIntent, p: X402EvmPlan): SignOutput {
    guard(intent, p);
    return {
      kind: 'eip3009',
      ...signTransferAuthorization(need(keys.evm, 'evm'), p, evmAddr as string),
    };
  }

  function signSvm(intent: PaymentIntent, p: X402SvmPlan): SignOutput {
    const key = need(keys.solana, 'solana');
    const owner = solAddr as string;
    const transaction = buildX402SvmTransaction(owner, p);
    guard(intent, {
      kind: 'solana-tx',
      transaction,
      owner,
      feePayer: p.feePayer,
      destinationOwner: p.payTo,
      ...x402SvmTokenAccounts(owner, p),
    });
    return { kind: 'svm', ...signSvmTransaction(key, transaction) };
  }

  function signTx(intent: PaymentIntent, p: EvmTxPlan): SignOutput {
    guard(intent, p);
    return { kind: 'evm-tx', ...signEvmTransaction(need(keys.evm, 'evm'), p) };
  }

  function signMpp(intent: PaymentIntent, p: MppTempoPlan): SignOutput {
    guard(intent, p);
    return signTempoTransaction(need(keys.evm, 'evm'), p);
  }

  return {
    sign(intent) {
      const p = intent.raw as SignPlan | null;
      switch (p?.kind) {
        case 'x402-evm':
          return signX402Evm(intent, p);
        case 'x402-svm':
          return signSvm(intent, p);
        case 'evm-tx':
          return signTx(intent, p);
        case 'mpp-tempo':
          return signMpp(intent, p);
        default:
          throw new SignerError('unsupported sign plan');
      }
    },
    addresses() {
      return { evm: evmAddr, solana: solAddr };
    },
    close() {
      if (closed) return;
      closed = true;
      keys.evm?.fill(0);
      keys.solana?.fill(0);
    },
  };
}
