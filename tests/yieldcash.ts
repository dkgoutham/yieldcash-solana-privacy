import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { expect } from "chai";

describe("yieldcash", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);

  it("placeholder test", async () => {
    expect(true).to.be.true;
  });
});
