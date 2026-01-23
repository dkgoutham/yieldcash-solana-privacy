import { PublicKey, Connection } from "@solana/web3.js";
import { Program, AnchorProvider } from "@coral-xyz/anchor";

export const PROGRAM_ID = new PublicKey(
  "G37Zq96aAZXoQeSJHCTe5etMJdxBgnm9Jjcipnxiqrko"
);

export const VALID_DENOMINATIONS = {
  SOL_0_1: 100_000_000,
  SOL_0_5: 500_000_000,
  SOL_1: 1_000_000_000,
  SOL_5: 5_000_000_000,
} as const;

export type ValidDenomination =
  (typeof VALID_DENOMINATIONS)[keyof typeof VALID_DENOMINATIONS];

export function isValidDenomination(amount: number): boolean {
  return Object.values(VALID_DENOMINATIONS).includes(amount as ValidDenomination);
}

export interface YieldCashConfig {
  connection: Connection;
  programId?: PublicKey;
}

export class YieldCashClient {
  readonly connection: Connection;
  readonly programId: PublicKey;

  constructor(config: YieldCashConfig) {
    this.connection = config.connection;
    this.programId = config.programId ?? PROGRAM_ID;
  }
}
