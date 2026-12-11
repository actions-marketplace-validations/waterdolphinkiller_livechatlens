import type { CommitmentFlag, PromiseLock, PromiseLockChain } from "../types.js";
import { sha256Hex } from "../hash.js";

/**
 * A2 — Promise Lock.
 * Every commitment gets an individual SHA-256 lock plus a hash chain
 * (chain_n = SHA-256(chain_{n-1} + ":" + lock_n)), so deleting, reordering or
 * editing any single promise later breaks every following link.
 *
 * `firstSeenAt` lets a live UI pin the moment a promise was FIRST observed
 * (keyed by `${turnId}:${category}`), instead of the time of the latest re-scan.
 */

export const PROMISE_LOCK_GENESIS = "livechatlens-promise-lock-v1";

export function promiseLockKey(c: CommitmentFlag): string {
  return `${c.turnId}:${c.category}`;
}

export function buildPromiseLockChain(
  commitments: CommitmentFlag[],
  firstSeenAt: Record<string, number> = {}
): PromiseLockChain {
  const ordered = commitments
    .map((c) => ({ c, lockedAt: firstSeenAt[promiseLockKey(c)] ?? c.observedAt }))
    .sort((a, b) => a.lockedAt - b.lockedAt || a.c.turnId.localeCompare(b.c.turnId));

  const locks: PromiseLock[] = [];
  let prev = sha256Hex(PROMISE_LOCK_GENESIS);
  let seq = 1;
  for (const entry of ordered) {
    const c = entry.c;
    const canonical = JSON.stringify({
      category: c.category,
      qualifier: c.qualifier,
      turnId: c.turnId,
      observedAt: c.observedAt,
      lockedAt: entry.lockedAt,
      speakerStateAtTurn: c.speakerStateAtTurn,
      excerptRedacted: c.excerptRedacted,
    });
    const lockSha256 = sha256Hex(canonical);
    const chainSha256 = sha256Hex(`${prev}:${lockSha256}`);
    locks.push({
      seq: seq++,
      commitmentId: c.id,
      turnId: c.turnId,
      category: c.category,
      qualifier: c.qualifier,
      lockedAt: entry.lockedAt,
      excerptRedacted: c.excerptRedacted,
      lockSha256,
      chainSha256,
    });
    prev = chainSha256;
  }

  return { locks, headSha256: prev };
}

export interface PromiseLockVerification {
  intact: boolean;
  brokenAtSeq: number;
}

/** Re-computes a chain and reports the first broken link (or -1 if intact). */
export function verifyPromiseLockChain(chain: PromiseLockChain): PromiseLockVerification {
  let prev = sha256Hex(PROMISE_LOCK_GENESIS);
  for (const lock of chain.locks) {
    const expected = sha256Hex(`${prev}:${lock.lockSha256}`);
    if (expected !== lock.chainSha256) {
      return { intact: false, brokenAtSeq: lock.seq };
    }
    prev = expected;
  }
  if (prev !== chain.headSha256) {
    return { intact: false, brokenAtSeq: chain.locks.length };
  }
  return { intact: true, brokenAtSeq: -1 };
}
