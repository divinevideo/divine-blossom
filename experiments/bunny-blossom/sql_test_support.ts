import type { DatabaseSync } from "node:sqlite";
import type { SqlExecutor } from "./adapters.ts";

// Serialize writers sharing one in-memory SQLite connection. Exercise the
// same commit and rollback paths used by the deployed libSQL client.
export function sqliteExecutor(db: DatabaseSync): SqlExecutor {
  let queue = Promise.resolve();
  const execute: SqlExecutor["execute"] = ({ sql, args }) =>
    Promise.resolve({ rows: db.prepare(sql).all(...args) as Record<string, unknown>[] });
  return {
    execute,
    async transaction() {
      const previous = queue;
      const { promise, resolve } = Promise.withResolvers<void>();
      queue = promise;
      await previous;
      try {
        db.exec("BEGIN IMMEDIATE");
      } catch (err) {
        resolve();
        throw err;
      }
      return {
        execute,
        commit: () => Promise.resolve(db.exec("COMMIT")),
        rollback: () => Promise.resolve(db.exec("ROLLBACK")),
        close: resolve,
      };
    },
  };
}
