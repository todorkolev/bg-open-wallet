import { createHash, randomBytes } from "node:crypto";

export interface ReceiptEntropy {
  opaque(bytes: number): string;
}

const systemEntropy: ReceiptEntropy = Object.freeze({
  opaque(bytes: number): string {
    return randomBytes(bytes).toString("base64url");
  },
});

export interface OpaqueReceipt {
  readonly receipt: string;
  readonly state: string;
}

interface ReceiptState extends OpaqueReceipt {
  readonly controllerDigest: string;
  used: boolean;
}

function controllerDigest(controller: string): string {
  return createHash("sha256").update(`controller\0${controller}`).digest("hex");
}

export class OpaqueReceiptStore {
  readonly #receipts = new Map<string, ReceiptState>();
  readonly #entropy: ReceiptEntropy;

  constructor(entropy: ReceiptEntropy = systemEntropy) {
    this.#entropy = entropy;
  }

  issue(controller: string, state: string): OpaqueReceipt {
    if (!/^[a-z][a-z0-9-]{2,63}$/.test(controller) || !/^[A-Za-z][A-Za-z_]{1,63}$/.test(state)) {
      throw new Error("RECEIPT_INPUT_REJECTED");
    }
    const receipt = `r_${this.#entropy.opaque(16)}`;
    if (this.#receipts.has(receipt)) throw new Error("ENTROPY_COLLISION_REJECTED");
    this.#receipts.set(receipt, { controllerDigest: controllerDigest(controller), receipt, state, used: false });
    return Object.freeze({ receipt, state });
  }

  consume(controller: string, receipt: string): OpaqueReceipt {
    const value = this.#receipts.get(receipt);
    if (value === undefined || value.controllerDigest !== controllerDigest(controller)) {
      throw new Error("RECEIPT_SCOPE_REJECTED");
    }
    if (value.used) throw new Error("RECEIPT_REPLAY_REJECTED");
    value.used = true;
    return Object.freeze({ receipt: value.receipt, state: value.state });
  }

  snapshot(): readonly Readonly<{ controllerDigest: string; receipt: string; state: string; used: boolean }>[] {
    return Object.freeze([...this.#receipts.values()].map((value) => Object.freeze({ ...value })));
  }
}
