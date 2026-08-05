import assert from "node:assert/strict";

const baseUrl = process.env.PEARL_SIGNAL_URL ?? "http://127.0.0.1:8787";
const hostId = `pearl1${"a".repeat(52)}`;
const guestId = `pearl1${"b".repeat(52)}`;

class SignalClient {
  #messages = [];
  #waiters = [];

  constructor(url) {
    this.socket = new WebSocket(url);
    this.socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      const waiterIndex = this.#waiters.findIndex((waiter) => waiter.type === message.type);
      if (waiterIndex >= 0) {
        const [waiter] = this.#waiters.splice(waiterIndex, 1);
        clearTimeout(waiter.timer);
        waiter.resolve(message);
      } else {
        this.#messages.push(message);
      }
    });
  }

  async opened() {
    if (this.socket.readyState === WebSocket.OPEN) {
      return;
    }
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("WebSocket open timed out")), 5_000);
      this.socket.addEventListener(
        "open",
        () => {
          clearTimeout(timer);
          resolve();
        },
        { once: true },
      );
      this.socket.addEventListener("error", reject, { once: true });
    });
  }

  send(message) {
    this.socket.send(JSON.stringify(message));
  }

  next(type) {
    const messageIndex = this.#messages.findIndex((message) => message.type === type);
    if (messageIndex >= 0) {
      return Promise.resolve(this.#messages.splice(messageIndex, 1)[0]);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const waiterIndex = this.#waiters.findIndex((waiter) => waiter.timer === timer);
        if (waiterIndex >= 0) {
          this.#waiters.splice(waiterIndex, 1);
        }
        reject(new Error(`Timed out waiting for ${type}`));
      }, 5_000);
      this.#waiters.push({ type, resolve, timer });
    });
  }

  close() {
    this.socket.close(1000, "smoke complete");
  }
}

const health = await fetch(`${baseUrl}/health`).then((response) => response.json());
assert.equal(health.status, "ok");

const roomResponse = await fetch(`${baseUrl}/rooms`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ node_id: hostId }),
});
assert.equal(roomResponse.status, 201);
const room = await roomResponse.json();
assert.match(room.code, /^\d{6}$/);
assert.equal(typeof room.host_token, "string");

const webSocketUrl = `${baseUrl.replace(/^http/, "ws")}/rooms/${room.code}/ws`;
const host = new SignalClient(webSocketUrl);
await host.opened();
host.send({
  type: "hello",
  node_id: hostId,
  role: "host",
  token: room.host_token,
  display_name: "HarborLight",
});
const hostWelcome = await host.next("welcome");
assert.equal(hostWelcome.room, room.code);
assert.deepEqual(hostWelcome.peers, []);

const hostEndpoint = {
  type: "endpoint",
  candidates: [{ kind: "stun", addr: "203.0.113.8:52801" }],
  nat: { class: "eim", ip6: false, udp_blocked: false },
};
host.send(hostEndpoint);

const guest = new SignalClient(webSocketUrl);
await guest.opened();
guest.send({
  type: "hello",
  node_id: guestId,
  role: "guest",
  display_name: "CopperVale",
});
const guestWelcome = await guest.next("welcome");
assert.equal(guestWelcome.peers.length, 1);
assert.equal(guestWelcome.peers[0].node_id, hostId);
await host.next("peer_joined");

guest.send({
  type: "endpoint",
  candidates: [{ kind: "lan", addr: "192.168.1.9:41641" }],
  nat: { class: "edm", ip6: false, udp_blocked: false },
});
await host.next("endpoint_update");
const [hostPunch, guestPunch] = await Promise.all([host.next("punch_go"), guest.next("punch_go")]);
assert.equal(hostPunch.session, guestPunch.session);
assert.equal(hostPunch.peer, guestId);
assert.equal(guestPunch.peer, hostId);
assert.ok(hostPunch.start_at >= Date.now() - 1_000);

guest.send({ type: "forward_capable", capable: false });
const forwardUpdate = await host.next("forward_capable");
assert.equal(forwardUpdate.node_id, guestId);
assert.equal(forwardUpdate.capable, false);
guest.send({
  type: "path_report",
  peer: hostId,
  best: "punched",
  rtt_ms: 18,
  detail: "smoke path",
});
const pathReport = await host.next("path_report");
assert.equal(pathReport.node_id, guestId);
assert.equal(pathReport.peer, hostId);
assert.equal(pathReport.best, "punched");

// A guest whose network dropped comes back on a new socket while the room is
// still holding the old one. Refusing it leaves the player watching
// "interrupted" for as long as the ghost lasts, so the newest session wins and
// the old one is told why.
const rejoined = new SignalClient(webSocketUrl);
await rejoined.opened();
rejoined.send({
  type: "hello",
  node_id: guestId,
  role: "guest",
  display_name: "CopperVale",
});
const rejoinWelcome = await rejoined.next("welcome");
assert.equal(rejoinWelcome.peers.length, 1);
assert.equal(rejoinWelcome.peers[0].node_id, hostId);
const replaced = await guest.next("error");
assert.equal(replaced.code, "session_replaced");

host.close();
guest.close();
rejoined.close();
console.log(`Pearl signal smoke passed for room ${room.code}`);
