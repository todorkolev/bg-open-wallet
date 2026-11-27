import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, lstatSync, readFileSync, readdirSync, unlinkSync, writeFileSync, linkSync } from "node:fs";
import { isAbsolute, join } from "node:path";

export interface PortalRequest {
  readonly requestId: string;
  readonly useCaseId: string;
  readonly expiresAt: number;
}

export interface PortalRequestStore {
  create(reference: string, request: PortalRequest): void;
  get(reference: string): PortalRequest | undefined;
  delete(reference: string): void;
  purgeExpired(now: number): void;
}

function absent(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === "ENOENT";
}

/** Run-scoped, disposable BFF correlation. Verification state, JWE and results never enter these files. */
export class FilePortalRequests implements PortalRequestStore {
  #directory: string;

  constructor(root: string, runId: string) {
    if (!isAbsolute(root) || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(runId)) throw new Error("PORTAL_STORE_CONFIGURATION_REJECTED");
    this.#directory = join(root, runId);
    mkdirSync(this.#directory, { mode: 0o700, recursive: true });
    const info = lstatSync(this.#directory);
    if (!info.isDirectory() || (info.mode & 0o077) !== 0 || info.uid !== process.getuid?.()) {
      throw new Error("PORTAL_STORE_CONFIGURATION_REJECTED");
    }
  }

  #path(reference: string): string {
    return join(this.#directory, createHash("sha256").update(reference).digest("hex"));
  }

  create(reference: string, request: PortalRequest): void {
    const temporary = join(this.#directory, `.${randomBytes(24).toString("hex")}`);
    writeFileSync(temporary, JSON.stringify(request), { mode: 0o600, flag: "wx" });
    try { linkSync(temporary, this.#path(reference)); } finally { this.#remove(temporary); }
  }

  get(reference: string): PortalRequest | undefined {
    return this.#read(this.#path(reference));
  }

  delete(reference: string): void { this.#remove(this.#path(reference)); }

  purgeExpired(now: number): void {
    for (const name of readdirSync(this.#directory)) {
      const path = join(this.#directory, name);
      if (/^[a-f0-9]{64}$/.test(name)) {
        const entry = this.#read(path);
        if (entry && entry.expiresAt <= now) this.#remove(path);
      } else if (/^\.[a-f0-9]{48}$/.test(name)) {
        try { if (lstatSync(path).mtimeMs + 300_000 <= now) this.#remove(path); } catch (error) { if (!absent(error)) throw error; }
      }
    }
  }

  #read(path: string): PortalRequest | undefined {
    try {
      const value = JSON.parse(readFileSync(path, "utf8"));
      if (typeof value.requestId !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(value.requestId) ||
          typeof value.useCaseId !== "string" || !Number.isSafeInteger(value.expiresAt)) throw new Error("PORTAL_STORE_INVALID");
      return value;
    } catch (error) {
      if (!absent(error)) throw error;
    }
  }

  #remove(path: string): void {
    try { unlinkSync(path); } catch (error) { if (!absent(error)) throw error; }
  }
}
