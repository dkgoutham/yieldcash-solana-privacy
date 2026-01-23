import { PublicKey, Connection } from "@solana/web3.js";

export const PROGRAM_ID = new PublicKey("G37Zq96aAZXoQeSJHCTe5etMJdxBgnm9Jjcipnxiqrko");

export const DENOMINATIONS = [100_000_000, 500_000_000, 1_000_000_000, 5_000_000_000] as const;
export type Denomination = (typeof DENOMINATIONS)[number];

export function isValidDenomination(amount: number): amount is Denomination {
  return (DENOMINATIONS as readonly number[]).includes(amount);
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

export * from "./privacy-cash-service";
export * from "./encryption-key";
