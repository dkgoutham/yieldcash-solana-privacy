import { Keypair, PublicKey } from "@solana/web3.js";
import { PrivacyCash } from "privacycash";
import { Denomination } from "./index";

export interface PrivacyCashServiceConfig {
  rpcUrl: string;
  owner: Keypair;
  enableDebug?: boolean;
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

  async deposit(lamports: Denomination) {
    const result = await this.sdk.deposit({ lamports });
    return { tx: result.tx };
  }

  async withdraw(lamports: Denomination, recipientAddress?: string) {
    return this.sdk.withdraw({ lamports, recipientAddress });
  }

  async getBalance(abortSignal?: AbortSignal) {
    return this.sdk.getPrivateBalance(abortSignal);
  }

  clearCache() {
    return this.sdk.clearCache();
  }
}
