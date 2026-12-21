import { nowIso, sha256Hex } from "./util";

export type ActorType = "admin" | "subscriber" | "system";

export interface AuditEvent {
  actorType: ActorType;
  actorId: string;
  action: string;
  entity: string;
  entityId?: string | null;
  detail?: Record<string, unknown> | null;
}

export const GENESIS = "0".repeat(64);

export async function entryHash(prev: string, e: { ts: string; actor_type: string; actor_id: string; action: string; entity: string; entity_id: string | null; detail_json: string | null }) {
  return sha256Hex([prev, e.ts, e.actor_type, e.actor_id, e.action, e.entity, e.entity_id ?? "", e.detail_json ?? ""].join("\u001f"));
}

/**
 * Appends one event to the hash chain. prev_hash is UNIQUE, so if another request extended
 * the chain first the insert fails and we retry from the new head.
 */
export async function audit(db: D1Database, ev: AuditEvent): Promise<void> {
  for (let attempt = 0; attempt < 5; attempt++) {
    const head = await db.prepare("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").first<{ hash: string }>();
    const prev = head?.hash ?? GENESIS;
    const row = {
      ts: nowIso(),
      actor_type: ev.actorType,
      actor_id: ev.actorId,
      action: ev.action,
      entity: ev.entity,
      entity_id: ev.entityId ?? null,
      detail_json: ev.detail ? JSON.stringify(ev.detail) : null,
    };
    const hash = await entryHash(prev, row);
    try {
      await db
        .prepare(
          "INSERT INTO audit_log (ts, actor_type, actor_id, action, entity, entity_id, detail_json, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?)",
        )
        .bind(row.ts, row.actor_type, row.actor_id, row.action, row.entity, row.entity_id, row.detail_json, prev, hash)
        .run();
      return;
    } catch (e) {
      if (!String(e).includes("UNIQUE")) throw e;
    }
  }
  throw new Error("Could not append to the audit log.");
}

/** Recomputes the chain over the given rows (which must start at the genesis or follow a verified row). */
export async function verifyChain(
  rows: { prev_hash: string; hash: string; ts: string; actor_type: string; actor_id: string; action: string; entity: string; entity_id: string | null; detail_json: string | null }[],
  startPrev = GENESIS,
): Promise<boolean> {
  let prev = startPrev;
  for (const r of rows) {
    if (r.prev_hash !== prev) return false;
    if ((await entryHash(prev, r)) !== r.hash) return false;
    prev = r.hash;
  }
  return true;
}
