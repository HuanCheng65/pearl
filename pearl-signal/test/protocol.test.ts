import assert from "node:assert/strict";
import test from "node:test";

import { parseClientMessage } from "../src/protocol.ts";

const hostId = `pearl1${"a".repeat(52)}`;

test("parses and trims a hello message", () => {
  const result = parseClientMessage(
    JSON.stringify({
      type: "hello",
      node_id: hostId,
      role: "host",
      token: "secret",
      display_name: "  HarborLight  ",
    }),
  );
  assert.equal(result.ok, true);
  if (result.ok) {
    assert.equal(result.value.type, "hello");
    assert.equal(result.value.display_name, "HarborLight");
  }
});

test("rejects a malformed node identifier", () => {
  const result = parseClientMessage(
    JSON.stringify({ type: "hello", node_id: "pearl1short", role: "guest", display_name: "Mira" }),
  );
  assert.deepEqual(result, {
    ok: false,
    code: "bad_node_id",
    message: "node_id must encode an Ed25519 public key",
  });
});

test("parses an endpoint profile", () => {
  const result = parseClientMessage(
    JSON.stringify({
      type: "endpoint",
      candidates: [
        { kind: "lan", addr: "192.168.1.4:41641" },
        { kind: "ip6", addr: "[2408:8207::4]:41641" },
      ],
      nat: { class: "eim", ip6: true, udp_blocked: false },
    }),
  );
  assert.equal(result.ok, true);
});

test("rejects an invalid candidate port", () => {
  const result = parseClientMessage(
    JSON.stringify({
      type: "endpoint",
      candidates: [{ kind: "stun", addr: "203.0.113.8:70000" }],
      nat: { class: "edm", ip6: false, udp_blocked: false },
    }),
  );
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, "bad_candidate");
  }
});

test("requires numeric candidate addresses", () => {
  const result = parseClientMessage(
    JSON.stringify({
      type: "endpoint",
      candidates: [{ kind: "stun", addr: "stun.example.com:3478" }],
      nat: { class: "eim", ip6: false, udp_blocked: false },
    }),
  );
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, "bad_candidate");
  }
});

test("requires a forwarding node for a via path", () => {
  const result = parseClientMessage(
    JSON.stringify({ type: "path_report", peer: hostId, best: "via", rtt_ms: 12 }),
  );
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, "bad_via");
  }
});

test("parses an unavailable path report", () => {
  const result = parseClientMessage(
    JSON.stringify({ type: "path_report", peer: hostId, best: null, detail: "probe timeout" }),
  );
  assert.equal(result.ok, true);
});

test("rejects unknown message types", () => {
  const result = parseClientMessage(JSON.stringify({ type: "teleport" }));
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.code, "unknown_type");
  }
});
