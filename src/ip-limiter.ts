import { DurableObject } from "cloudflare:workers";
import { burstHit, type BurstState } from "./lib.ts";

export const MAX_HITS = 20;     // /api/ requests per visitor ...
export const WINDOW_MS = 10_000; // ... in this window
export const BLOCK_MS = 10_000;  // then blocked this long

/** One object per visitor. Counts live in memory only: nothing is written to storage. */
export class IpLimiter extends DurableObject {
  private state: BurstState = { hits: [], blockedUntil: 0 };

  hit(): { ok: boolean; retryAfter: number } {
    return burstHit(this.state, Date.now(), MAX_HITS, WINDOW_MS, BLOCK_MS);
  }
}
