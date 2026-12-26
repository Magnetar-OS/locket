// The Worker on its own, for the Rust client's tests: prints its address, and
// stops when its input closes. A line `approve CODE` is a person approving
// that code on the page.
import { createInterface } from "node:readline";
import { decide, signUp, start } from "./server.ts";

const server = await start();
const { cookie } = await signUp(server.url, "person@example.com");
console.log(server.url);
for await (const line of createInterface({ input: process.stdin })) {
  const [decision, code] = line.split(" ");
  if (code && (decision === "approve" || decision === "deny")) {
    console.log(await decide(server.url, cookie, code, decision));
  }
}
server.stop();
process.exit(0);
