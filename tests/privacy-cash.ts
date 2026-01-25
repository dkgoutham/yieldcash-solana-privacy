import { expect } from "chai";
import { Keypair } from "@solana/web3.js";
import {
  DENOMINATIONS,
  isValidDenomination,
  deriveEncryptionKeySync,
  encryptionKeyToHex,
  hexToEncryptionKey,
} from "../client/src";

describe("Denomination", () => {
  it("accepts all valid denominations", () => {
    for (const d of DENOMINATIONS) {
      expect(isValidDenomination(d)).to.be.true;
    }
  });

  it("rejects arbitrary values", () => {
    expect(isValidDenomination(0)).to.be.false;
    expect(isValidDenomination(1)).to.be.false;
    expect(isValidDenomination(99_999_999)).to.be.false;
    expect(isValidDenomination(100_000_001)).to.be.false;
    expect(isValidDenomination(-100_000_000)).to.be.false;
  });
});

describe("Encryption Key", () => {
  it("derives deterministic 32-byte key from keypair", () => {
    const keypair = Keypair.generate();
    const key1 = deriveEncryptionKeySync(keypair);
    const key2 = deriveEncryptionKeySync(keypair);

    expect(key1).to.have.length(32);
    expect(encryptionKeyToHex(key1)).to.equal(encryptionKeyToHex(key2));
  });

  it("derives different keys for different keypairs", () => {
    const key1 = deriveEncryptionKeySync(Keypair.generate());
    const key2 = deriveEncryptionKeySync(Keypair.generate());

    expect(encryptionKeyToHex(key1)).to.not.equal(encryptionKeyToHex(key2));
  });

  it("round-trips through hex encoding", () => {
    const key = deriveEncryptionKeySync(Keypair.generate());
    const hex = encryptionKeyToHex(key);
    const recovered = hexToEncryptionKey(hex);

    expect(hex).to.have.length(64);
    expect(encryptionKeyToHex(recovered)).to.equal(hex);
  });
});
