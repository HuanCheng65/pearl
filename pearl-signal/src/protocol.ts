export const MAX_ROOM_MEMBERS = 8;
export const MAX_MESSAGE_BYTES = 32 * 1024;

const NODE_ID_PATTERN = /^pearl1[a-z2-7]{52}$/;
const IPV4_ADDRESS_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/;
const IPV6_ADDRESS_PATTERN = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/;

export type Role = "host" | "guest";
export type CandidateKind = "lan" | "ip6" | "stun" | "mapped";
/// Kept beside the type so adding one to either is a single edit; a kind the
/// service rejects is a candidate the peer never hears about.
const CANDIDATE_KINDS: readonly CandidateKind[] = ["lan", "ip6", "stun", "mapped"];

function isCandidateKind(value: unknown): value is CandidateKind {
  return CANDIDATE_KINDS.includes(value as CandidateKind);
}
export type NatClass = "eim" | "edm" | "none" | "unknown";
export type PathKind = "ip6" | "ip4" | "mapped" | "punched" | "via";
const PATH_KINDS: readonly PathKind[] = ["ip6", "ip4", "mapped", "punched", "via"];

function isPathKind(value: unknown): value is PathKind {
  return PATH_KINDS.includes(value as PathKind);
}

export interface Candidate {
  kind: CandidateKind;
  addr: string;
}

export interface Endpoint {
  candidates: Candidate[];
  nat: {
    class: NatClass;
    ip6: boolean;
    udp_blocked: boolean;
    /// Whether every destination sees that machine at the same public address.
    /// A carrier NAT that picks one per destination leaves nothing for a peer
    /// to aim at, so the other side skips IPv4 punching entirely.
    ip_stable: boolean;
  };
}

export interface HelloMessage {
  type: "hello";
  node_id: string;
  role: Role;
  token?: string;
  display_name: string;
}

export interface EndpointMessage extends Endpoint {
  type: "endpoint";
}

export interface PathReportMessage {
  type: "path_report";
  peer: string;
  best: PathKind | null;
  via?: string;
  rtt_ms?: number;
  detail?: string;
}

export interface ForwardCapableMessage {
  type: "forward_capable";
  capable: boolean;
}

export interface PingMessage {
  type: "ping";
}

/**
 * Asks the service to start a hole punch with another member of the room.
 *
 * The service pairs the host with every guest by itself; this is for the pairs
 * it would never think of. A guest that cannot reach the host needs a
 * connection to a guest that can, so that the second one can carry its packets.
 */
export interface PairRequestMessage {
  type: "pair_request";
  peer: string;
}

export type ClientMessage =
  | HelloMessage
  | EndpointMessage
  | PathReportMessage
  | ForwardCapableMessage
  | PairRequestMessage
  | PingMessage;

export type ParseResult =
  | { ok: true; value: ClientMessage }
  | { ok: false; code: string; message: string };

export function isNodeId(value: unknown): value is string {
  return typeof value === "string" && NODE_ID_PATTERN.test(value);
}

export function isRoomCode(value: string): boolean {
  return /^\d{6}$/.test(value);
}

export function parseClientMessage(raw: string): ParseResult {
  if (new TextEncoder().encode(raw).byteLength > MAX_MESSAGE_BYTES) {
    return invalid("message_too_large", "message exceeds 32 KiB");
  }

  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return invalid("bad_json", "message must be valid JSON");
  }
  if (!isRecord(value) || typeof value.type !== "string") {
    return invalid("bad_message", "message must contain a type");
  }

  switch (value.type) {
    case "hello":
      return parseHello(value);
    case "endpoint":
      return parseEndpoint(value);
    case "path_report":
      return parsePathReport(value);
    case "forward_capable":
      return typeof value.capable === "boolean"
        ? { ok: true, value: { type: "forward_capable", capable: value.capable } }
        : invalid("bad_message", "capable must be a boolean");
    case "pair_request":
      return isNodeId(value.peer)
        ? { ok: true, value: { type: "pair_request", peer: value.peer } }
        : invalid("bad_node_id", "peer must be a node ID");
    case "ping":
      return { ok: true, value: { type: "ping" } };
    default:
      return invalid("unknown_type", "message type is unsupported");
  }
}

function parseHello(value: Record<string, unknown>): ParseResult {
  if (!isNodeId(value.node_id)) {
    return invalid("bad_node_id", "node_id must encode an Ed25519 public key");
  }
  if (value.role !== "host" && value.role !== "guest") {
    return invalid("bad_role", "role must be host or guest");
  }
  if (typeof value.display_name !== "string") {
    return invalid("bad_display_name", "display_name must be a string");
  }
  const displayName = value.display_name.trim();
  if (displayName.length < 1 || displayName.length > 48) {
    return invalid("bad_display_name", "display_name must contain 1 to 48 characters");
  }
  if (value.token !== undefined && typeof value.token !== "string") {
    return invalid("bad_token", "token must be a string");
  }

  return {
    ok: true,
    value: {
      type: "hello",
      node_id: value.node_id,
      role: value.role,
      token: value.token,
      display_name: displayName,
    },
  };
}

function parseEndpoint(value: Record<string, unknown>): ParseResult {
  if (!Array.isArray(value.candidates) || value.candidates.length > 16) {
    return invalid("bad_candidates", "candidates must contain at most 16 addresses");
  }

  const candidates: Candidate[] = [];
  for (const candidate of value.candidates) {
    if (!isRecord(candidate)) {
      return invalid("bad_candidate", "candidate must be an object");
    }
    if (!isCandidateKind(candidate.kind)) {
      return invalid("bad_candidate", "candidate kind is unsupported");
    }
    if (typeof candidate.addr !== "string" || !isSocketAddress(candidate.addr)) {
      return invalid("bad_candidate", "candidate addr must use IP:port form");
    }
    candidates.push({ kind: candidate.kind, addr: candidate.addr });
  }

  if (!isRecord(value.nat)) {
    return invalid("bad_nat", "nat profile must be an object");
  }
  const natClass = value.nat.class;
  if (natClass !== "eim" && natClass !== "edm" && natClass !== "none" && natClass !== "unknown") {
    return invalid("bad_nat", "nat class is unsupported");
  }
  if (typeof value.nat.ip6 !== "boolean" || typeof value.nat.udp_blocked !== "boolean") {
    return invalid("bad_nat", "nat flags must be booleans");
  }
  // Absent from clients built before the measurement existed. Missing means
  // "not measured", and treating that as unstable would send working pairs
  // through a carrier for nothing.
  const ipStable = value.nat.ip_stable ?? true;
  if (typeof ipStable !== "boolean") {
    return invalid("bad_nat", "nat flags must be booleans");
  }

  return {
    ok: true,
    value: {
      type: "endpoint",
      candidates,
      nat: {
        class: natClass,
        ip6: value.nat.ip6,
        udp_blocked: value.nat.udp_blocked,
        ip_stable: ipStable,
      },
    },
  };
}

function parsePathReport(value: Record<string, unknown>): ParseResult {
  if (!isNodeId(value.peer)) {
    return invalid("bad_peer", "peer must encode an Ed25519 public key");
  }
  const best = value.best;
  if (best !== null && !isPathKind(best)) {
    return invalid("bad_path", "best path is unsupported");
  }
  if (best === "via" && !isNodeId(value.via)) {
    return invalid("bad_via", "via path requires a forwarding NodeID");
  }
  if (best !== "via" && value.via !== undefined) {
    return invalid("bad_via", "via is reserved for forwarding paths");
  }
  if (
    value.rtt_ms !== undefined &&
    (typeof value.rtt_ms !== "number" ||
      !Number.isInteger(value.rtt_ms) ||
      value.rtt_ms < 0 ||
      value.rtt_ms > 600_000)
  ) {
    return invalid("bad_rtt", "rtt_ms must be an integer from 0 to 600000");
  }
  if (value.detail !== undefined && (typeof value.detail !== "string" || value.detail.length > 256)) {
    return invalid("bad_detail", "detail must contain at most 256 characters");
  }

  return {
    ok: true,
    value: {
      type: "path_report",
      peer: value.peer,
      best,
      via: value.via as string | undefined,
      rtt_ms: value.rtt_ms as number | undefined,
      detail: value.detail as string | undefined,
    },
  };
}

function isSocketAddress(value: string): boolean {
  const ipv4 = IPV4_ADDRESS_PATTERN.exec(value);
  if (ipv4) {
    const octets = ipv4.slice(1, 5).map(Number);
    return octets.every((octet) => octet >= 0 && octet <= 255) && isPort(ipv4[5]);
  }

  const ipv6 = IPV6_ADDRESS_PATTERN.exec(value);
  if (ipv6 && isPort(ipv6[2])) {
    try {
      const parsed = new URL(`http://${value}`);
      return parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]");
    } catch {
      return false;
    }
  }

  return false;
}

function isPort(value: string): boolean {
  const port = Number(value);
  return Number.isInteger(port) && port >= 1 && port <= 65_535;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalid(code: string, message: string): ParseResult {
  return { ok: false, code, message };
}
