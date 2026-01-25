import { Keypair, PublicKey } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha2.js";
import nacl from "tweetnacl";

const MESSAGE_PREFIX = "YieldCash Encryption Key Derivation v1";

export type SignMessageFn = (message: Uint8Array) => Promise<Uint8Array>;

export async function deriveEncryptionKey(
  publicKey: PublicKey,
  signMessage: SignMessageFn
): Promise<Uint8Array> {
  const message = new TextEncoder().encode(`${MESSAGE_PREFIX}:${publicKey.toBase58()}`);
  return sha256(await signMessage(message));
}

export function deriveEncryptionKeySync(keypair: Keypair): Uint8Array {
  const message = new TextEncoder().encode(`${MESSAGE_PREFIX}:${keypair.publicKey.toBase58()}`);
  return sha256(nacl.sign.detached(message, keypair.secretKey));
}

export const encryptionKeyToHex = (key: Uint8Array): string =>
  Buffer.from(key).toString("hex");

export const hexToEncryptionKey = (hex: string): Uint8Array =>
  new Uint8Array(Buffer.from(hex, "hex"));
