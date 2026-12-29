import { getClientCookie } from "./src/lib/cookie.client";

// Set up fake browser cookies
Object.defineProperty(globalThis, "document", {
  configurable: true,
  value: {
    cookie:
      "token=abc=123==; username=john; session=xyz789; encoded=a=b=c=d",
  },
});

// Test definitions
const tests = [
  {
    name: "Normal cookie value",
    key: "username",
    expected: "john",
  },
  {
    name: "Cookie containing one equals sign",
    key: "token",
    expected: "abc=123==",
  },
  {
    name: "Session cookie",
    key: "session",
    expected: "xyz789",
  },
  {
    name: "Cookie containing multiple equals signs",
    key: "encoded",
    expected: "a=b=c=d",
  },
  {
    name: "Missing cookie",
    key: "missing",
    expected: undefined,
  },
];

let passed = 0;
let failed = 0;

console.log("\n================================");
console.log("       COOKIE FIX TESTS");
console.log("================================\n");

for (const test of tests) {
  const actual = getClientCookie(test.key);
  const success = actual === test.expected;

  if (success) {
    passed++;

    console.log(`PASS: ${test.name}`);
    console.log(`      Expected: ${String(test.expected)}`);
    console.log(`      Received: ${String(actual)}`);
  } else {
    failed++;

    console.log(`FAIL: ${test.name}`);
    console.log(`      Expected: ${String(test.expected)}`);
    console.log(`      Received: ${String(actual)}`);
  }

  console.log("");
}

console.log("================================");
console.log("           RESULTS");
console.log("================================");
console.log(`Total tests: ${tests.length}`);
console.log(`Passed:      ${passed}`);
console.log(`Failed:      ${failed}`);
console.log("================================\n");

if (failed > 0) {
  console.error("COOKIE TESTS FAILED!");
  process.exitCode = 1;
} else {
  console.log("ALL COOKIE TESTS PASSED!");
}
