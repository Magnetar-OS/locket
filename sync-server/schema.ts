// Only for `pnpm generate`, which writes the migration from the same options
// the Worker runs with. It connects to nothing.
import { DatabaseSync } from "node:sqlite";
import { buildAuth } from "./src/auth.ts";

export const auth = buildAuth({
  database: new DatabaseSync(":memory:"),
  baseURL: "http://localhost",
  secret: "only-for-generating-the-schema-of-the-database",
});
