import {
  MAX_ROOM_MEMBERS,
  type Endpoint,
  type HelloMessage,
  type PathReportMessage,
  type Role,
  isNodeId,
  isRoomCode,
  parseClientMessage,
} from "./protocol";

const ROOM_STORAGE_KEY = "room";
const EMPTY_ROOM_TTL_MS = 10 * 60 * 1000;
const HOST_RECONNECT_GRACE_MS = 60 * 1000;
const HELLO_BACKOFF_THRESHOLD = 5;

interface RateLimiterBinding {
  limit(input: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  ROOMS: DurableObjectNamespace;
  ROOM_RATE_LIMITER?: RateLimiterBinding;
  /// Injected at deploy time rather than written down here, so the version
  /// lives in exactly one place in the repository. A service answering with
  /// "dev" is a development instance, which is worth being able to tell.
  PEARL_VERSION?: string;
}

interface CreateRoomRequest {
  node_id: string;
}

interface RoomMetadata {
  code: string;
  hostNodeId: string;
  hostTokenHash: string;
  createdAt: number;
  phase: "active";
  emptySince?: number;
  hostDisconnectedAt?: number;
  failedAuthAttempts: number;
  backoffUntil?: number;
}

interface SocketAttachment {
  authenticated: boolean;
  connectedAt: number;
  ended?: boolean;
  nodeId?: string;
  role?: Role;
  displayName?: string;
  endpoint?: Endpoint;
  forwardCapable?: boolean;
  punchSessionId?: string;
}

interface CompactEndpoint {
  c: Array<[Endpoint["candidates"][number]["kind"], string]>;
  // The fourth slot is absent in attachments stored before the measurement
  // existed, which reads back as "not measured".
  n: [Endpoint["nat"]["class"], 0 | 1, 0 | 1] | [Endpoint["nat"]["class"], 0 | 1, 0 | 1, 0 | 1];
}

interface StoredSocketAttachment {
  v: 1;
  a: 0 | 1;
  c: number;
  x?: 1;
  n?: string;
  r?: Role;
  d?: string;
  e?: CompactEndpoint;
  f?: 1;
  s?: string;
}

interface PeerSnapshot {
  node_id: string;
  role: Role;
  display_name: string;
  endpoint?: Endpoint;
  forward_capable: boolean;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return json({
        status: "ok",
        service: "pearl-signal",
        version: env.PEARL_VERSION ?? "dev",
      });
    }

    if (request.method === "POST" && url.pathname === "/rooms") {
      if (!(await consumeRateLimit(request, env, "create"))) {
        return json({ error: "rate_limited" }, 429);
      }
      return createRoom(request, env);
    }

    const roomMatch = /^\/rooms\/(\d{6})\/ws$/.exec(url.pathname);
    if (request.method === "GET" && roomMatch) {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return json({ error: "upgrade_required" }, 426);
      }
      if (!(await consumeRateLimit(request, env, "join"))) {
        return json({ error: "rate_limited" }, 429);
      }

      const code = roomMatch[1];
      const room = env.ROOMS.get(env.ROOMS.idFromName(code));
      return room.fetch(new Request("https://room.internal/ws", request));
    }

    return json({ error: "not_found" }, 404);
  },
} satisfies ExportedHandler<Env>;

async function createRoom(request: Request, env: Env): Promise<Response> {
  let body: CreateRoomRequest;
  try {
    body = (await request.json()) as CreateRoomRequest;
  } catch {
    return json({ error: "bad_json" }, 400);
  }
  if (!isNodeId(body?.node_id)) {
    return json({ error: "bad_node_id" }, 400);
  }

  for (let attempt = 0; attempt < 12; attempt += 1) {
    const code = randomRoomCode();
    const hostToken = randomHex(32);
    const room = env.ROOMS.get(env.ROOMS.idFromName(code));
    const response = await room.fetch(
      new Request("https://room.internal/internal/create", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code, node_id: body.node_id, host_token: hostToken }),
      }),
    );

    if (response.status === 201) {
      return json({ code, host_token: hostToken }, 201);
    }
    if (response.status !== 409) {
      return json({ error: "room_create_failed" }, 503);
    }
  }
  return json({ error: "room_code_exhausted" }, 503);
}

async function consumeRateLimit(request: Request, env: Env, scope: string): Promise<boolean> {
  if (!env.ROOM_RATE_LIMITER) {
    return true;
  }
  const clientIp = request.headers.get("CF-Connecting-IP") ?? "local-development";
  const result = await env.ROOM_RATE_LIMITER.limit({ key: `${scope}:${clientIp}` });
  return result.success;
}

export class Room implements DurableObject {
  private metadata: RoomMetadata | null | undefined;

  constructor(
    private readonly state: DurableObjectState,
    private readonly env: Env,
  ) {}

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/internal/create") {
      return this.create(request);
    }
    if (request.method === "GET" && url.pathname === "/ws") {
      return this.upgrade(request);
    }
    return json({ error: "not_found" }, 404);
  }

  async webSocketMessage(webSocket: WebSocket, payload: string | ArrayBuffer): Promise<void> {
    if (typeof payload !== "string") {
      this.sendError(webSocket, "binary_unsupported", "binary signaling messages are unsupported");
      return;
    }

    const parsed = parseClientMessage(payload);
    if (!parsed.ok) {
      this.sendError(webSocket, parsed.code, parsed.message);
      return;
    }

    const attachment = this.attachment(webSocket);
    if (!attachment.authenticated) {
      if (parsed.value.type !== "hello") {
        this.failSocket(webSocket, "hello_required", "hello must be the first message", 4401);
        return;
      }
      await this.authenticate(webSocket, parsed.value);
      return;
    }

    switch (parsed.value.type) {
      case "hello":
        this.sendError(webSocket, "already_authenticated", "hello has already completed");
        break;
      case "endpoint":
        await this.updateEndpoint(webSocket, parsed.value);
        break;
      case "path_report":
        this.recordPathReport(webSocket, parsed.value);
        break;
      case "forward_capable":
        attachment.forwardCapable = parsed.value.capable;
        this.saveAttachment(webSocket, attachment);
        this.broadcast(
          {
            type: "forward_capable",
            node_id: attachment.nodeId,
            capable: parsed.value.capable,
          },
          webSocket,
        );
        break;
      case "pair_request":
        this.pairMembers(webSocket, parsed.value.peer);
        break;
      case "ping":
        this.send(webSocket, { type: "pong", ts: Date.now() });
        break;
    }
  }

  /**
   * Starts a hole punch between two members that the host/guest pairing would
   * never have brought together.
   *
   * The service still decides nothing about paths: it only tells two members
   * that already share a room where to aim, exactly as it does for the host and
   * a guest. Both must have published an endpoint, or there is nothing to send.
   */
  private pairMembers(webSocket: WebSocket, peerId: string): void {
    const asking = this.attachment(webSocket);
    if (!asking.nodeId || !asking.endpoint) {
      this.sendError(webSocket, "no_endpoint", "publish an endpoint before asking to be paired");
      return;
    }
    if (peerId === asking.nodeId) {
      this.sendError(webSocket, "bad_node_id", "a member cannot be paired with itself");
      return;
    }
    const peer = this.socketFor(peerId);
    if (!peer) {
      this.sendError(webSocket, "peer_unavailable", "that member is not in this room");
      return;
    }
    const peerAttachment = this.attachment(peer);
    if (!peerAttachment.endpoint) {
      this.sendError(webSocket, "no_endpoint", "that member has not published an endpoint");
      return;
    }

    const session = `s-${randomHex(8)}`;
    const startAt = Date.now() + 500;
    this.send(webSocket, {
      type: "punch_go",
      session,
      peer: peerId,
      peer_endpoint: peerAttachment.endpoint,
      start_at: startAt,
    });
    this.send(peer, {
      type: "punch_go",
      session,
      peer: asking.nodeId,
      peer_endpoint: asking.endpoint,
      start_at: startAt,
    });
  }

  private socketFor(nodeId: string): WebSocket | undefined {
    return this.authenticatedSockets().find(
      (socket) => this.attachment(socket).nodeId === nodeId,
    );
  }

  async webSocketClose(
    webSocket: WebSocket,
    _code: number,
    _reason: string,
    _wasClean: boolean,
  ): Promise<void> {
    await this.handleSocketEnd(webSocket);
  }

  async webSocketError(webSocket: WebSocket, _error: unknown): Promise<void> {
    await this.handleSocketEnd(webSocket);
  }

  async alarm(): Promise<void> {
    const metadata = await this.getMetadata();
    if (!metadata) {
      return;
    }

    const now = Date.now();
    if (
      metadata.hostDisconnectedAt !== undefined &&
      now >= metadata.hostDisconnectedAt + HOST_RECONNECT_GRACE_MS
    ) {
      await this.closeRoom("host_timeout", "host did not reconnect within 60 seconds");
      return;
    }

    if (
      this.authenticatedSockets().length === 0 &&
      metadata.emptySince !== undefined &&
      now >= metadata.emptySince + EMPTY_ROOM_TTL_MS
    ) {
      await this.closeRoom("room_expired", "empty room expired");
      return;
    }

    await this.scheduleAlarm();
  }

  private async create(request: Request): Promise<Response> {
    if (await this.getMetadata()) {
      return json({ error: "room_exists" }, 409);
    }

    let body: { code?: string; node_id?: string; host_token?: string };
    try {
      body = (await request.json()) as typeof body;
    } catch {
      return json({ error: "bad_json" }, 400);
    }
    if (
      typeof body.code !== "string" ||
      !isRoomCode(body.code) ||
      !isNodeId(body.node_id) ||
      typeof body.host_token !== "string" ||
      body.host_token.length < 32
    ) {
      return json({ error: "bad_create_request" }, 400);
    }

    const now = Date.now();
    this.metadata = {
      code: body.code,
      hostNodeId: body.node_id,
      hostTokenHash: await sha256(body.host_token),
      createdAt: now,
      phase: "active",
      emptySince: now,
      failedAuthAttempts: 0,
    };
    await this.storeMetadata();
    await this.scheduleAlarm();
    return json({ created: true }, 201);
  }

  private async upgrade(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return json({ error: "upgrade_required" }, 426);
    }
    if (!(await this.getMetadata())) {
      return json({ error: "bad_code" }, 404);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.state.acceptWebSocket(server);
    this.saveAttachment(server, {
      authenticated: false,
      connectedAt: Date.now(),
      forwardCapable: false,
    });
    return new Response(null, { status: 101, webSocket: client });
  }

  private async authenticate(webSocket: WebSocket, hello: HelloMessage): Promise<void> {
    const metadata = await this.getMetadata();
    if (!metadata) {
      this.failSocket(webSocket, "bad_code", "room does not exist", 4404);
      return;
    }

    const now = Date.now();
    if (metadata.backoffUntil !== undefined && now < metadata.backoffUntil) {
      this.failSocket(
        webSocket,
        "rate_limited",
        `room authentication is paused for ${Math.ceil((metadata.backoffUntil - now) / 1000)} seconds`,
        4429,
      );
      return;
    }

    if (hello.role === "host") {
      const tokenHash = hello.token ? await sha256(hello.token) : "";
      if (hello.node_id !== metadata.hostNodeId || tokenHash !== metadata.hostTokenHash) {
        await this.recordAuthFailure();
        this.failSocket(webSocket, "bad_token", "host credentials are invalid", 4403);
        return;
      }
    } else {
      if (hello.node_id === metadata.hostNodeId) {
        this.failSocket(webSocket, "bad_role", "host node must use the host role", 4403);
        return;
      }
      if (!this.findHost()) {
        this.failSocket(webSocket, "host_unavailable", "host is reconnecting", 4409);
        return;
      }
    }

    const authenticated = this.authenticatedSockets();
    if (hello.role === "guest" && authenticated.length >= MAX_ROOM_MEMBERS) {
      this.failSocket(webSocket, "room_full", "room has reached its member limit", 4409);
      return;
    }

    // The newest session for a node wins, whichever role it holds.
    //
    // A socket only ends when this side is told, and a member whose network
    // dropped out from under it never gets to say so: the room goes on holding
    // a socket nothing is reading. The member is meanwhile redialling, and
    // refusing it because of its own ghost is a livelock — the ghost is what
    // the reconnect would have replaced. It cost a player half an hour of
    // "interrupted" over a room that was sitting there empty of everything but
    // them. Displacing a member is no new power: the room code is what admits
    // anyone at all, and whoever holds it could already have taken the seat by
    // arriving first. What decides who plays is the room password, over a
    // connection this service never sees.
    const duplicate = authenticated.find(
      (socket) => socket !== webSocket && this.attachment(socket).nodeId === hello.node_id,
    );
    if (duplicate) {
      this.sendError(duplicate, "session_replaced", `${hello.role} reconnected from another session`);
      duplicate.close(4001, "session replaced");
      await this.handleSocketEnd(duplicate);
    }

    const attachment: SocketAttachment = {
      authenticated: true,
      connectedAt: now,
      nodeId: hello.node_id,
      role: hello.role,
      displayName: hello.display_name,
      forwardCapable: false,
    };
    this.saveAttachment(webSocket, attachment);

    if (hello.role === "host") {
      metadata.failedAuthAttempts = 0;
      metadata.backoffUntil = undefined;
    }
    metadata.emptySince = undefined;
    if (hello.role === "host") {
      metadata.hostDisconnectedAt = undefined;
    }
    await this.storeMetadata();

    const peers = this.authenticatedSockets()
      .filter((socket) => socket !== webSocket)
      .map((socket) => this.peerSnapshot(socket));
    this.send(webSocket, {
      type: "welcome",
      room: metadata.code,
      self: hello.node_id,
      peers,
    });
    this.broadcast(
      { type: "peer_joined", peer: this.peerSnapshot(webSocket) },
      webSocket,
    );
    await this.scheduleAlarm();
  }

  private async updateEndpoint(webSocket: WebSocket, endpoint: Endpoint): Promise<void> {
    const attachment = this.attachment(webSocket);
    attachment.endpoint = {
      candidates: endpoint.candidates,
      nat: endpoint.nat,
    };
    if (attachment.role === "guest") {
      attachment.punchSessionId = undefined;
    }
    this.saveAttachment(webSocket, attachment);

    this.broadcast(
      {
        type: "endpoint_update",
        node_id: attachment.nodeId,
        endpoint: attachment.endpoint,
      },
      webSocket,
    );

    if (attachment.role === "host") {
      for (const guest of this.guestSockets()) {
        const guestAttachment = this.attachment(guest);
        guestAttachment.punchSessionId = undefined;
        this.saveAttachment(guest, guestAttachment);
      }
    }
    this.startPunchSessions();
  }

  private startPunchSessions(): void {
    const host = this.findHost();
    if (!host) {
      return;
    }
    const hostAttachment = this.attachment(host);
    if (!hostAttachment.endpoint || !hostAttachment.nodeId) {
      return;
    }

    for (const guest of this.guestSockets()) {
      const guestAttachment = this.attachment(guest);
      if (!guestAttachment.endpoint || !guestAttachment.nodeId || guestAttachment.punchSessionId) {
        continue;
      }

      const session = `s-${randomHex(8)}`;
      const startAt = Date.now() + 500;
      guestAttachment.punchSessionId = session;
      this.saveAttachment(guest, guestAttachment);

      this.send(guest, {
        type: "punch_go",
        session,
        peer: hostAttachment.nodeId,
        peer_endpoint: hostAttachment.endpoint,
        start_at: startAt,
      });
      this.send(host, {
        type: "punch_go",
        session,
        peer: guestAttachment.nodeId,
        peer_endpoint: guestAttachment.endpoint,
        start_at: startAt,
      });
    }
  }

  private recordPathReport(webSocket: WebSocket, report: PathReportMessage): void {
    const attachment = this.attachment(webSocket);
    this.broadcast(
      {
        type: "path_report",
        node_id: attachment.nodeId,
        peer: report.peer,
        best: report.best,
        via: report.via,
        rtt_ms: report.rtt_ms,
        detail: report.detail,
      },
      webSocket,
    );
  }

  private async handleSocketEnd(webSocket: WebSocket): Promise<void> {
    const ended = this.attachment(webSocket);
    if (ended.ended) {
      return;
    }
    ended.ended = true;
    try {
      this.saveAttachment(webSocket, ended);
    } catch {}

    const metadata = await this.getMetadata();
    if (!metadata) {
      return;
    }
    if (!ended.authenticated || !ended.nodeId) {
      return;
    }

    this.broadcast({ type: "peer_left", node_id: ended.nodeId }, webSocket);
    const remaining = this.authenticatedSockets().filter((socket) => socket !== webSocket);
    if (ended.role === "host" && !remaining.some((socket) => this.attachment(socket).role === "host")) {
      metadata.hostDisconnectedAt = Date.now();
    }
    if (remaining.length === 0) {
      metadata.emptySince ??= Date.now();
    }
    await this.storeMetadata();
    await this.scheduleAlarm();
  }

  private async recordAuthFailure(): Promise<void> {
    const metadata = await this.getMetadata();
    if (!metadata) {
      return;
    }
    metadata.failedAuthAttempts += 1;
    if (metadata.failedAuthAttempts >= HELLO_BACKOFF_THRESHOLD) {
      const exponent = metadata.failedAuthAttempts - HELLO_BACKOFF_THRESHOLD;
      const delaySeconds = Math.min(60, 2 ** exponent);
      metadata.backoffUntil = Date.now() + delaySeconds * 1000;
    }
    await this.storeMetadata();
  }

  private async scheduleAlarm(): Promise<void> {
    const metadata = await this.getMetadata();
    if (!metadata) {
      return;
    }

    const sockets = this.authenticatedSockets();
    if (sockets.length === 0) {
      metadata.emptySince ??= Date.now();
    } else {
      metadata.emptySince = undefined;
    }
    await this.storeMetadata();

    const deadlines: number[] = [];
    if (metadata.emptySince !== undefined) {
      deadlines.push(metadata.emptySince + EMPTY_ROOM_TTL_MS);
    }
    if (metadata.hostDisconnectedAt !== undefined) {
      deadlines.push(metadata.hostDisconnectedAt + HOST_RECONNECT_GRACE_MS);
    }
    if (deadlines.length > 0) {
      await this.state.storage.setAlarm(Math.min(...deadlines));
    } else {
      await this.state.storage.deleteAlarm();
    }
  }

  private async closeRoom(code: string, message: string): Promise<void> {
    for (const socket of this.state.getWebSockets()) {
      this.sendError(socket, code, message);
      socket.close(4000, code);
    }
    await this.state.storage.deleteAll();
    this.metadata = null;
  }

  private authenticatedSockets(): WebSocket[] {
    return this.state
      .getWebSockets()
      .filter((socket) => this.attachment(socket).authenticated && socket.readyState === 1);
  }

  private guestSockets(): WebSocket[] {
    return this.authenticatedSockets().filter((socket) => this.attachment(socket).role === "guest");
  }

  private findHost(): WebSocket | undefined {
    return this.authenticatedSockets().find((socket) => this.attachment(socket).role === "host");
  }

  private peerSnapshot(webSocket: WebSocket): PeerSnapshot {
    const attachment = this.attachment(webSocket);
    const peer: PeerSnapshot = {
      node_id: attachment.nodeId ?? "",
      role: attachment.role ?? "guest",
      display_name: attachment.displayName ?? "",
      forward_capable: attachment.forwardCapable ?? false,
    };
    if (attachment.endpoint) {
      peer.endpoint = attachment.endpoint;
    }
    return peer;
  }

  private attachment(webSocket: WebSocket): SocketAttachment {
    const stored = webSocket.deserializeAttachment() as
      | StoredSocketAttachment
      | SocketAttachment
      | null;
    if (!stored) {
      return { authenticated: false, connectedAt: Date.now() };
    }
    if ("authenticated" in stored) {
      return stored;
    }
    return decodeAttachment(stored);
  }

  private saveAttachment(webSocket: WebSocket, attachment: SocketAttachment): void {
    webSocket.serializeAttachment(encodeAttachment(attachment));
  }

  private broadcast(message: unknown, excluded?: WebSocket): void {
    for (const socket of this.authenticatedSockets()) {
      if (socket !== excluded) {
        this.send(socket, message);
      }
    }
  }

  private send(webSocket: WebSocket, message: unknown): void {
    try {
      webSocket.send(JSON.stringify(message));
    } catch {
      webSocket.close(1011, "send failed");
    }
  }

  private sendError(webSocket: WebSocket, code: string, message: string): void {
    this.send(webSocket, { type: "error", code, msg: message });
  }

  private failSocket(webSocket: WebSocket, code: string, message: string, closeCode: number): void {
    this.sendError(webSocket, code, message);
    webSocket.close(closeCode, code);
  }

  private async getMetadata(): Promise<RoomMetadata | null> {
    if (this.metadata !== undefined) {
      return this.metadata;
    }
    this.metadata = (await this.state.storage.get<RoomMetadata>(ROOM_STORAGE_KEY)) ?? null;
    return this.metadata;
  }

  private async storeMetadata(): Promise<void> {
    if (this.metadata) {
      await this.state.storage.put(ROOM_STORAGE_KEY, this.metadata);
    }
  }
}

function encodeAttachment(attachment: SocketAttachment): StoredSocketAttachment {
  const stored: StoredSocketAttachment = {
    v: 1,
    a: attachment.authenticated ? 1 : 0,
    c: attachment.connectedAt,
  };
  if (attachment.ended) stored.x = 1;
  if (attachment.nodeId) stored.n = attachment.nodeId;
  if (attachment.role) stored.r = attachment.role;
  if (attachment.displayName) stored.d = attachment.displayName;
  if (attachment.endpoint) {
    stored.e = {
      c: attachment.endpoint.candidates.map((candidate) => [candidate.kind, candidate.addr]),
      n: [
        attachment.endpoint.nat.class,
        attachment.endpoint.nat.ip6 ? 1 : 0,
        attachment.endpoint.nat.udp_blocked ? 1 : 0,
        attachment.endpoint.nat.ip_stable ? 1 : 0,
      ],
    };
  }
  if (attachment.forwardCapable) stored.f = 1;
  if (attachment.punchSessionId) stored.s = attachment.punchSessionId;
  return stored;
}

function decodeAttachment(stored: StoredSocketAttachment): SocketAttachment {
  const attachment: SocketAttachment = {
    authenticated: stored.a === 1,
    connectedAt: stored.c,
    ended: stored.x === 1,
    nodeId: stored.n,
    role: stored.r,
    displayName: stored.d,
    forwardCapable: stored.f === 1,
    punchSessionId: stored.s,
  };
  if (stored.e) {
    attachment.endpoint = {
      candidates: stored.e.c.map(([kind, addr]) => ({ kind, addr })),
      nat: {
        class: stored.e.n[0],
        ip6: stored.e.n[1] === 1,
        udp_blocked: stored.e.n[2] === 1,
        ip_stable: stored.e.n[3] !== 0,
      },
    };
  }
  return attachment;
}

function randomRoomCode(): string {
  const value = new Uint32Array(1);
  const uniformLimit = 4_294_000_000;
  do {
    crypto.getRandomValues(value);
  } while (value[0] >= uniformLimit);
  return String(value[0] % 1_000_000).padStart(6, "0");
}

function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function json(body: unknown, status = 200): Response {
  return Response.json(body, {
    status,
    headers: { "cache-control": "no-store" },
  });
}
