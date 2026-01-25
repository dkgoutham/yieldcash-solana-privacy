import { Keypair, PublicKey } from "@solana/web3.js";
import { PrivacyCash } from "privacycash";
import { Denomination } from "./index";

export interface PrivacyCashServiceConfig {
  rpcUrl: string;
  owner: Keypair;
  enableDebug?: boolean;
}

export interface PrivateBalance {
  lamports: number;
  utxos?: unknown[];
}

export interface WithdrawResult {
  tx: string;
  recipient: string;
  amount_in_lamports: number;
  fee_in_lamports: number;
  isPartial: boolean;
}

export class PrivacyCashService {
  private readonly sdk: PrivacyCash;
  readonly publicKey: PublicKey;

  constructor(config: PrivacyCashServiceConfig) {
    this.publicKey = config.owner.publicKey;
    this.sdk = new PrivacyCash({
      RPC_url: config.rpcUrl,
      owner: config.owner,
      enableDebug: config.enableDebug ?? false,
    });
  }

  async deposit(lamports: Denomination): Promise<{ tx: string }> {
    const result = await this.sdk.deposit({ lamports });
    return { tx: result.tx };
  }

  async withdraw(lamports: Denomination, recipientAddress?: string): Promise<WithdrawResult> {
    return this.sdk.withdraw({ lamports, recipientAddress });
  }

  async getBalance(abortSignal?: AbortSignal): Promise<PrivateBalance> {
    const result = await this.sdk.getPrivateBalance(abortSignal);
    if (typeof result === 'object' && result !== null) {
      return result as PrivateBalance;
    }
    return { lamports: typeof result === 'number' ? result : 0 };
  }

  async getBalanceLamports(abortSignal?: AbortSignal): Promise<number> {
    const balance = await this.getBalance(abortSignal);
    return balance.lamports ?? 0;
  }

  clearCache() {
    return this.sdk.clearCache();
  }

  static isMainnetOnly(): boolean {
    return true;
  }
}
