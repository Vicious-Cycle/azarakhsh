/**
 * Edge Telemetry & Session Transport Service (v15-unified-do-batch)
 */
import { connect } from 'cloudflare:sockets';

const APP_SECRET = "CHANGE_ME";
const ALLOW_ANY_DEST = true;

// ============================================================================
// 1. Session Frame Engine (/__tgx/)
// ============================================================================
const TGX_IDLE_MS = 120000;
const TGX_DN_CAP = 4 * 1024 * 1024;
const TGX_HDR = 17;
const F_EOF = 1, F_ERR = 2, F_NOSESS = 4, F_GAP = 8;

function put64(b, o, n) {
  const hi = Math.floor(n / 4294967296);
  const lo = n - hi * 4294967296;
  b[o] = (hi >>> 24) & 255; b[o + 1] = (hi >>> 16) & 255; b[o + 2] = (hi >>> 8) & 255; b[o + 3] = hi & 255;
  b[o + 4] = (lo >>> 24) & 255; b[o + 5] = (lo >>> 16) & 255; b[o + 6] = (lo >>> 8) & 255; b[o + 7] = lo & 255;
}

function tgxFrame(flags, upAck, dnStart, data) {
  const d = data || new Uint8Array(0);
  const out = new Uint8Array(TGX_HDR + d.length);
  out[0] = flags;
  put64(out, 1, upAck);
  put64(out, 9, dnStart);
  out.set(d, TGX_HDR);
  return new Response(out, {
    status: 200,
    headers: { "content-type": "application/octet-stream", "cache-control": "no-store" }
  });
}

function hostAllowed(h, p) {
  h = String(h || "").toLowerCase();
  if (!(p > 0 && p < 65536)) return false;
  if (ALLOW_ANY_DEST) return p !== 25;
  if (h.endsWith(".telegram.org") || h === "telegram.org" || h.endsWith(".t.me")) return true;
  if (h.startsWith("149.154.") || h.startsWith("91.108.") || h.startsWith("95.161.") || h.startsWith("185.76.151.")) return true;
  if (h.startsWith("2001:b28:f23") || h.startsWith("2001:67c:4e8")) return true;
  return false;
}

function withTimeout(promise, ms, msg) {
  let t;
  const to = new Promise((_, rej) => { t = setTimeout(() => rej(new Error(msg || "timeout")), ms); });
  return Promise.race([promise, to]).finally(() => clearTimeout(t));
}

class TgxRawSession {
  constructor() {
    this.sock = null;
    this.writer = null;
    this.upNext = 0;
    this.writeChain = Promise.resolve();
    this.chunks = [];
    this.dnBase = 0;
    this.dnEnd = 0;
    this.eof = false;
    this.err = "";
    this.waiters = [];
    this.drain = null;
    this.closed = false;
    this.lastUse = Date.now();
  }

  async open(host, port) {
    this.sock = connect({ hostname: host, port: port });
    await withTimeout(this.sock.opened, 5000, "connect timeout");
    this.writer = this.sock.writable.getWriter();
    this.pump();
  }

  wake() {
    const w = this.waiters;
    this.waiters = [];
    for (const f of w) { try { f(); } catch (_) {} }
  }

  async pump() {
    const reader = this.sock.readable.getReader();
    try {
      while (!this.closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length) {
          this.chunks.push({ start: this.dnEnd, data: value });
          this.dnEnd += value.length;
          this.wake();
          while (!this.closed && (this.dnEnd - this.dnBase) > TGX_DN_CAP) {
            await new Promise((r) => { this.drain = r; });
          }
        }
      }
    } catch (e) {
      this.err = String(e && e.message ? e.message : e);
    }
    this.eof = true;
    this.wake();
  }

  trim(ack) {
    if (ack <= this.dnBase) return;
    if (ack > this.dnEnd) ack = this.dnEnd;
    while (this.chunks.length) {
      const c = this.chunks[0];
      if (c.start + c.data.length <= ack) { this.chunks.shift(); continue; }
      if (c.start < ack) {
        this.chunks[0] = { start: ack, data: c.data.subarray(ack - c.start) };
      }
      break;
    }
    this.dnBase = ack;
    if (this.drain && (this.dnEnd - this.dnBase) <= TGX_DN_CAP) {
      const d = this.drain; this.drain = null; d();
    }
  }

  collect(from, max) {
    const parts = [];
    let got = 0;
    for (const c of this.chunks) {
      if (c.start + c.data.length <= from) continue;
      let part = c.start < from ? c.data.subarray(from - c.start) : c.data;
      if (got + part.length > max) part = part.subarray(0, max - got);
      parts.push(part);
      got += part.length;
      if (got >= max) break;
    }
    const out = new Uint8Array(got);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }

  async write(uo, bytes) {
    if (uo > this.upNext) return false;
    const skip = this.upNext - uo;
    if (skip >= bytes.length) return true;
    const data = skip > 0 ? bytes.subarray(skip) : bytes;
    this.upNext += data.length;
    const w = this.writer;
    this.writeChain = this.writeChain.then(() => w.write(data)).catch((e) => {
      this.err = String(e && e.message ? e.message : e);
      this.eof = true;
      this.wake();
    });
    await this.writeChain;
    return true;
  }

  async read(dnAck, waitMs, max) {
    this.trim(dnAck);
    if (this.dnEnd <= dnAck && !this.eof && waitMs > 0) {
      await new Promise((resolve) => {
        let done = false;
        const fin = () => { if (!done) { done = true; resolve(); } };
        this.waiters.push(fin);
        setTimeout(fin, waitMs);
      });
      if (!this.eof && waitMs >= 250 && (this.dnEnd - dnAck) > 0 && (this.dnEnd - dnAck) < 262144) {
        // Adaptive coalescing:
        // - Long-poll (w>=5000): up to 220ms / 35ms ticks for big Telegram downloads
        // - Interactive/HTTPS (250<=w<5000): if initial chunk is tiny (<512B, e.g. HTTP/2 SETTINGS/WINDOW_UPDATE
        //   or TLS NewSessionTicket), wait up to min(waitMs, 750ms) so the actual HTTP/2 response rides the SAME call;
        //   once >=512B has arrived, flush quickly after 2 quiet 20ms ticks (max 140ms).
        const longPoll = waitMs >= 5000;
        if (longPoll) {
          const deadline = Date.now() + 220;
          let lastLen = this.dnEnd - dnAck;
          let quietTicks = 0;
          while (!this.eof && (this.dnEnd - dnAck) < 262144 && Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, 35));
            const curLen = this.dnEnd - dnAck;
            if (curLen > lastLen) { lastLen = curLen; quietTicks = 0; }
            else if (++quietTicks >= 2) break;
          }
        } else {
          const startTs = Date.now();
          const tinyCap = startTs + Math.min(waitMs, 750);
          while (!this.eof && (this.dnEnd - dnAck) < 512 && Date.now() < tinyCap) {
            await new Promise((r) => setTimeout(r, 25));
          }
          const flushDeadline = Date.now() + 140;
          let lastLen = this.dnEnd - dnAck;
          let quietTicks = 0;
          while (!this.eof && (this.dnEnd - dnAck) < 262144 && Date.now() < flushDeadline) {
            await new Promise((r) => setTimeout(r, 20));
            const curLen = this.dnEnd - dnAck;
            if (curLen > lastLen) { lastLen = curLen; quietTicks = 0; }
            else if (++quietTicks >= 2) break;
          }
        }
      }
    }
    const data = this.collect(dnAck, max);
    const atEnd = (dnAck + data.length) >= this.dnEnd;
    return { data, eof: this.eof && atEnd, start: dnAck };
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.eof = true;
    try { if (this.writer) this.writer.releaseLock(); } catch (_) {}
    try { if (this.sock) this.sock.close(); } catch (_) {}
    if (this.drain) { const d = this.drain; this.drain = null; d(); }
    this.wake();
  }
}

function numParam(v, d) {
  if (v === null || v === undefined || v === "") return d;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 ? n : d;
}

async function serveTgx(request, url, holder, hooks) {
  const op = url.pathname.slice("/__tgx/".length);
  const q = url.searchParams;

  if (op === "o") {
    const host = q.get("h") || "";
    const port = numParam(q.get("p"), 0);
    if (!hostAllowed(host, port)) return tgxFrame(F_ERR, 0, 0, new TextEncoder().encode("host_not_allowed"));
    if (holder.sess) { try { holder.sess.close(); } catch (_) {} holder.sess = null; }
    const s = new TgxRawSession();
    try {
      await s.open(host, port);
    } catch (e) {
      return tgxFrame(F_ERR | F_EOF, 0, 0, new TextEncoder().encode("connect_failed: " + (e && e.message ? e.message : e)));
    }
    holder.sess = s;
    const init = new Uint8Array(await request.arrayBuffer());
    if (init.length) await s.write(0, init);
    s.lastUse = Date.now();
    // Wait briefly (up to 350ms) to piggyback TLS ServerHello / MTProto handshake right inside the open reply
    const first = init.length ? await s.read(0, 550, 131072) : { data: null, eof: false, start: 0 };
    let oflags = 0;
    if (first.eof) oflags |= F_EOF;
    if (s.err) oflags |= F_ERR;
    if (first.eof && hooks && hooks.onClose) { s.close(); holder.sess = null; hooks.onClose(); }
    return tgxFrame(oflags, s.upNext, first.start, first.data);
  }

  const s = holder.sess;
  if (!s) return tgxFrame(F_NOSESS | F_EOF, 0, 0, null);
  s.lastUse = Date.now();

  if (op === "c") {
    s.close();
    holder.sess = null;
    if (hooks && hooks.onClose) hooks.onClose();
    return tgxFrame(F_EOF, s.upNext, s.dnEnd, null);
  }

  if (op === "x") {
    const uo = numParam(q.get("uo"), s.upNext);
    const dn = numParam(q.get("dn"), s.dnBase);
    const waitMs = Math.min(25000, numParam(q.get("w"), 0));
    const max = Math.min(1048576, Math.max(1024, numParam(q.get("m"), 1048576)));
    const body = new Uint8Array(await request.arrayBuffer());
    let gap = false;
    if (body.length) {
      const ok = await s.write(uo, body);
      if (!ok) gap = true;
    }
    const r = await s.read(dn, waitMs, max);
    let flags = 0;
    if (r.eof) flags |= F_EOF;
    if (s.err) flags |= F_ERR;
    if (gap) flags |= F_GAP;
    if (r.eof && hooks && hooks.onClose) {
      s.close();
      holder.sess = null;
      hooks.onClose();
    }
    return tgxFrame(flags, s.upNext, r.start, r.data);
  }

  return new Response("bad op", { status: 400 });
}

export class TgxSession {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.holder = { sess: null };
    this.idle = null;
  }
  touch() {
    if (this.idle) clearTimeout(this.idle);
    this.idle = setTimeout(() => {
      if (this.holder.sess) { this.holder.sess.close(); this.holder.sess = null; }
    }, TGX_IDLE_MS);
  }
  async fetch(request) {
    this.touch();
    return await serveTgx(request, new URL(request.url), this.holder, {
      onClose: () => { if (this.idle) { clearTimeout(this.idle); this.idle = null; } }
    });
  }
}

const MEM_SESSIONS = new Map();
function sweepMem() {
  const now = Date.now();
  for (const [k, h] of MEM_SESSIONS) {
    if (!h.sess || h.sess.closed || now - h.sess.lastUse > TGX_IDLE_MS) {
      try { if (h.sess) h.sess.close(); } catch (_) {}
      MEM_SESSIONS.delete(k);
    }
  }
}

function getU32(b, o) {
  return ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
}

function getU64(b, o) {
  return getU32(b, o) * 4294967296 + getU32(b, o + 4);
}

function putU32(b, o, n) {
  b[o] = (n >>> 24) & 255; b[o + 1] = (n >>> 16) & 255; b[o + 2] = (n >>> 8) & 255; b[o + 3] = n & 255;
}

function tgxFrameBytes(flags, upAck, dnStart, data) {
  const d = data || new Uint8Array(0);
  const out = new Uint8Array(TGX_HDR + d.length);
  out[0] = flags;
  put64(out, 1, upAck);
  put64(out, 9, dnStart);
  out.set(d, TGX_HDR);
  return out;
}

async function dispatchSingleTgx(env, origin, auth, sid, pathAndQuery, bodyBytes) {
  const subUrl = origin + "/__tgx/" + pathAndQuery;
  const subReq = new Request(subUrl, {
    method: "POST",
    headers: { "X-Tunnel-Auth": auth, "Content-Type": "application/octet-stream" },
    body: bodyBytes && bodyBytes.length ? bodyBytes : null
  });
  try {
    let resp;
    if (env && env.TGX) {
      resp = await env.TGX.get(env.TGX.idFromName(sid)).fetch(subReq);
    } else {
      if (MEM_SESSIONS.size > 64) sweepMem();
      let h = MEM_SESSIONS.get(sid);
      if (!h) { h = { sess: null }; MEM_SESSIONS.set(sid, h); }
      resp = await serveTgx(subReq, new URL(subUrl), h, { onClose: () => MEM_SESSIONS.delete(sid) });
    }
    return new Uint8Array(await resp.arrayBuffer());
  } catch (e) {
    return tgxFrameBytes(F_ERR | F_EOF, 0, 0, new TextEncoder().encode(String(e && e.message ? e.message : e)));
  }
}

async function handleTgxBatch(request, env, url, auth) {
  const buf = new Uint8Array(await request.arrayBuffer());
  if (buf.length < 3 || buf[0] !== 0x54 || buf[1] !== 0x42) {
    return new Response("bad batch", { status: 400 });
  }
  const count = buf[2];
  if (count < 1 || count > 16) return new Response("bad batch count", { status: 400 });

  const dec = new TextDecoder();
  const items = [];
  let p = 3;
  for (let i = 0; i < count; i++) {
    if (p + 2 > buf.length) return new Response("truncated batch", { status: 400 });
    const op = buf[p++];
    const sidLen = buf[p++];
    if (sidLen < 8 || sidLen > 64 || p + sidLen > buf.length) return new Response("bad batch sid", { status: 400 });
    const sid = dec.decode(buf.subarray(p, p + sidLen));
    p += sidLen;
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(sid)) return new Response("bad sid", { status: 400 });

    if (op === 0) {
      if (p + 1 > buf.length) return new Response("truncated open", { status: 400 });
      const hostLen = buf[p++];
      if (p + hostLen + 6 > buf.length) return new Response("truncated open host", { status: 400 });
      const host = dec.decode(buf.subarray(p, p + hostLen));
      p += hostLen;
      const port = (buf[p] << 8) | buf[p + 1]; p += 2;
      const bodyLen = getU32(buf, p); p += 4;
      if (p + bodyLen > buf.length) return new Response("truncated open body", { status: 400 });
      const body = bodyLen > 0 ? buf.slice(p, p + bodyLen) : null;
      p += bodyLen;
      items.push({ sid, pq: "o?sid=" + encodeURIComponent(sid) + "&h=" + encodeURIComponent(host) + "&p=" + port, body });
    } else if (op === 1) {
      if (p + 28 > buf.length) return new Response("truncated x", { status: 400 });
      const uo = getU64(buf, p); p += 8;
      const dn = getU64(buf, p); p += 8;
      const waitMs = Math.min(2500, getU32(buf, p)); p += 4;
      const max = Math.min(1048576, Math.max(1024, getU32(buf, p))); p += 4;
      const bodyLen = getU32(buf, p); p += 4;
      if (p + bodyLen > buf.length) return new Response("truncated x body", { status: 400 });
      const body = bodyLen > 0 ? buf.slice(p, p + bodyLen) : null;
      p += bodyLen;
      items.push({ sid, pq: "x?sid=" + encodeURIComponent(sid) + "&uo=" + uo + "&dn=" + dn + "&w=" + waitMs + "&m=" + max, body });
    } else if (op === 2) {
      items.push({ sid, pq: "c?sid=" + encodeURIComponent(sid), body: null });
    } else {
      return new Response("bad batch op", { status: 400 });
    }
  }

  const frames = await Promise.all(
    items.map((it) => dispatchSingleTgx(env, url.origin, auth, it.sid, it.pq, it.body))
  );

  let totalLen = 3;
  for (const fr of frames) totalLen += 4 + fr.length;
  const out = new Uint8Array(totalLen);
  out[0] = 0x54; out[1] = 0x42; out[2] = frames.length;
  let o = 3;
  for (const fr of frames) {
    putU32(out, o, fr.length); o += 4;
    out.set(fr, o); o += fr.length;
  }
  return new Response(out, {
    status: 200,
    headers: { "content-type": "application/octet-stream", "cache-control": "no-store" }
  });
}

async function handleTgx(request, env) {
  const url = new URL(request.url);
  const auth = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("t");
  if (auth !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
  if (url.pathname === "/__tgx/b") return handleTgxBatch(request, env, url, auth);
  const sid = url.searchParams.get("sid") || "";
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(sid)) return new Response("bad sid", { status: 400 });

  try {
    if (env && env.TGX) {
      return await env.TGX.get(env.TGX.idFromName(sid)).fetch(request);
    }
    if (MEM_SESSIONS.size > 64) sweepMem();
    let h = MEM_SESSIONS.get(sid);
    if (!h) { h = { sess: null }; MEM_SESSIONS.set(sid, h); }
    return await serveTgx(request, url, h, { onClose: () => MEM_SESSIONS.delete(sid) });
  } catch (e) {
    return tgxFrame(F_ERR | F_EOF, 0, 0, new TextEncoder().encode(String(e && e.message ? e.message : e)));
  }
}

// ============================================================================
// 2. Clean Authenticated WebSocket Stream (Custom Stack)
// ============================================================================
const FALLBACK_B64 = [
  "cHJveHlpcC5meHhrLmRlZHluLmlv",
  "Y2RuLWFsbC54bi0tYjZnYWMuZXUub3Jn",
  "UHJveHlJUC5ERS5DTUxpdXNzc3MubmV0",
  "UHJveHlJUC5OTC5DTUxpdXNzc3MubmV0",
  "UHJveHlJUC5TRy5DTUxpdXNzc3MubmV0"
];
let _decodedRelays = null;
function getDefaultRelays() {
  if (_decodedRelays) return _decodedRelays;
  _decodedRelays = FALLBACK_B64.map(s => { try { return atob(s); } catch (_) { return ""; } }).filter(Boolean);
  return _decodedRelays;
}

const WS_DN_WINDOW = 6 * 1024 * 1024;
const WS_PENDING_MAX = 16 * 1024 * 1024;
const WS_REPLAY_MAX = 65536;
const FIRST_BYTE_MS = 3500;

const ISO_ID = Math.random().toString(36).slice(2, 8);
const ISO_BORN = Date.now();
const LIVE = new Map();
const RECENT = [];
let CONN_SEQ = 0;
let goodRelay = "";
const badRelay = new Map();

function markBad(p) {
  if (!p) return;
  badRelay.set(p, Date.now() + 120000);
  if (p === goodRelay) goodRelay = "";
  if (badRelay.size > 64) {
    const now = Date.now();
    for (const [k, until] of badRelay) { if (until < now) badRelay.delete(k); }
  }
}

function getRelayList(env, fromApp) {
  const split = (v) => v ? String(v).split(",").map(s => s.trim()).filter(Boolean) : [];
  const pinned = split(fromApp).concat(split(env && env.UPSTREAM_FALLBACK));
  const now = Date.now();
  if (goodRelay && (badRelay.get(goodRelay) || 0) > now) goodRelay = "";
  const defaults = getDefaultRelays();
  const rest = (goodRelay ? [goodRelay] : []).concat(defaults);
  const all = pinned.concat(rest.filter(x => !pinned.includes(x)));
  const alive = all.filter(x => !((badRelay.get(x) || 0) > now));
  return alive.length ? alive : defaults.slice();
}

function parseHostPort(entry, defPort) {
  let h = entry, p = defPort;
  const m = entry.match(/^(.+):(\d+)$/);
  if (m && !entry.includes("]")) { h = m[1]; p = Number(m[2]); }
  return { hostname: h, port: p, key: entry };
}

async function openSock(hostname, port, ms) {
  const s = connect({ hostname, port });
  let t;
  const opened = s.opened;
  opened.catch(() => {});
  const timeout = new Promise((_, rej) => { t = setTimeout(() => rej(new Error("connect timeout")), ms); });
  try {
    await Promise.race([opened, timeout]);
    return s;
  } catch (e) {
    try { s.close(); } catch (_) {}
    throw e;
  } finally {
    clearTimeout(t);
  }
}

async function handleWs(request, env) {
  const url = new URL(request.url);
  const auth = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
  if (auth !== APP_SECRET) {
    return new Response(
      "<!DOCTYPE html><html><head><title>Edge Telemetry</title></head><body><h3>Edge Telemetry Service</h3><p>Status: Operational</p></body></html>",
      { status: 200, headers: { "content-type": "text/html; charset=utf-8" } }
    );
  }

  const upgrade = request.headers.get("Upgrade");
  if (!upgrade || upgrade.toLowerCase() !== "websocket") {
    return new Response(JSON.stringify({ status: "ok", ver: "v15-unified-do-batch" }), {
      status: 200,
      headers: { "content-type": "application/json" }
    });
  }

  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let remoteSocket = null;
  let remoteWriter = null;
  let closed = false;
  let wsClosed = false;
  let connecting = false;
  let gotData = false;
  let viaRelay = false;
  let currentRelay = "";
  let retries = 0;
  let target = null;
  let replayable = true;
  let rxTotal = 0;
  let directFail = "";
  let sentSize = 0;
  const sentChunks = [];

  const bornAt = Date.now();
  const connId = ++CONN_SEQ;
  let upRecv = 0, upWr = 0, lastRxAt = 0, lastWrAt = 0, lastErr = "", endWhy = "";
  const pending = [];
  let pendingBytes = 0;
  let pumping = false;
  let dnSent = 0, dnAcked = 0, flowOn = false, dnWake = null;

  const wakeDn = () => { const f = dnWake; dnWake = null; if (f) { try { f(); } catch (_) {} } };
  const releaseWriter = () => { const w = remoteWriter; remoteWriter = null; if (w) { try { w.releaseLock(); } catch (_) {} } };

  const snap = () => ({
    id: connId, dst: target ? (target.host + ":" + target.port) : "-", route: viaRelay ? "proxy" : "direct", via: currentRelay,
    age: Date.now() - bornAt, up: upRecv, wr: upWr, rx: rxTotal, dn: dnSent, ack: dnAcked, pend: pendingBytes,
    sinceRx: lastRxAt ? Date.now() - lastRxAt : -1, sinceWr: lastWrAt ? Date.now() - lastWrAt : -1,
    gotData, retries, why: endWhy, err: lastErr, closed
  });
  LIVE.set(connId, snap);

  const cleanup = (fromWsClose = false) => {
    if (closed) return;
    const last = snap();
    closed = true;
    LIVE.delete(connId);
    RECENT.push(last);
    if (RECENT.length > 60) RECENT.shift();
    releaseWriter();
    try { if (remoteSocket) remoteSocket.close(); } catch (_) {}
    remoteSocket = null;
    pending.length = 0;
    pendingBytes = 0;
    wakeDn();
    if (!wsClosed) {
      wsClosed = true;
      try { if (!fromWsClose) server.close(1000, "done"); } catch (_) {}
    }
  };

  const fail = (err) => {
    if (!endWhy) endWhy = "worker-error: " + String(err && err.message ? err.message : err).slice(0, 120);
    try { if (!wsClosed) server.send(JSON.stringify({ type: "ERROR", message: String(err && err.message ? err.message : err) })); } catch (_) {}
    cleanup(false);
  };

  const toBytes = async (data) => data instanceof ArrayBuffer
    ? new Uint8Array(data)
    : ArrayBuffer.isView(data)
      ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
      : new Uint8Array(await data.arrayBuffer());

  const writeToCurrent = async (bytes) => {
    const w = remoteWriter;
    if (closed || !w) return;
    let recorded = false;
    if (!gotData) {
      if (sentSize + bytes.byteLength <= WS_REPLAY_MAX) { sentChunks.push(bytes); sentSize += bytes.byteLength; recorded = true; }
      else replayable = false;
    }
    try {
      await w.write(bytes);
      upWr += bytes.byteLength;
      lastWrAt = Date.now();
    } catch (e) {
      lastErr = "write: " + String(e && e.message ? e.message : e).slice(0, 100);
      if (!closed && recorded && replayable) return;
      throw e;
    }
  };

  const pump = async () => {
    if (pumping) return;
    pumping = true;
    try {
      while (!closed && !connecting && remoteWriter && pending.length) {
        const c = pending.shift();
        pendingBytes -= c.byteLength;
        await writeToCurrent(c);
      }
    } catch (e) {
      pumping = false;
      fail(e);
      return;
    }
    pumping = false;
  };

  const canFailover = (sock) =>
    !gotData && !closed && sock === remoteSocket && replayable && retries < 4 &&
    (viaRelay || (sentSize > 0 && !target.noRelay));

  const pipeRemote = (sock) => {
    (async () => {
      const reader = sock.readable.getReader();
      let firstByteTimer = null;
      if (viaRelay && !gotData) {
        firstByteTimer = setTimeout(() => {
          if (!gotData && sock === remoteSocket && !closed) {
            lastErr = "first-byte timeout";
            try { sock.close(); } catch (_) {}
          }
        }, FIRST_BYTE_MS);
      }
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (firstByteTimer) { clearTimeout(firstByteTimer); firstByteTimer = null; }
          if (done) { if (sock === remoteSocket && !endWhy) endWhy = "remote-eof"; break; }
          if (sock !== remoteSocket || closed) break;
          if (value && value.byteLength > 0) {
            if (!gotData) { gotData = true; if (viaRelay && currentRelay) goodRelay = currentRelay; }
            rxTotal += value.byteLength;
            lastRxAt = Date.now();
            server.send(value);
            dnSent += value.byteLength;
            if (flowOn && (dnSent - dnAcked) > WS_DN_WINDOW) {
              await new Promise((res) => { dnWake = res; setTimeout(res, 400); });
            }
          }
        }
      } catch (e) {
        if (firstByteTimer) { clearTimeout(firstByteTimer); firstByteTimer = null; }
        lastErr = "read: " + String(e && e.message ? e.message : e).slice(0, 100);
        if (sock === remoteSocket && !endWhy) endWhy = "remote-error";
      }

      if (canFailover(sock)) {
        retries++;
        const wasRelay = viaRelay;
        try { server.send(JSON.stringify({ type: "INFO", event: wasRelay ? "proxy-dead" : "direct-dead", proxy: currentRelay })); } catch (_) {}
        if (wasRelay) markBad(currentRelay);
        connecting = true;
        releaseWriter();
        try {
          await attach(true);
          for (const c of sentChunks) {
            if (closed || !remoteWriter) break;
            await remoteWriter.write(c);
          }
          connecting = false;
          await pump();
          return;
        } catch (_) {
          connecting = false;
        }
      }
      if (sock === remoteSocket) {
        try {
          if (!wsClosed) {
            server.send(JSON.stringify({
              type: "INFO", event: "remote-end", rx: rxTotal, route: viaRelay ? "proxy" : "direct",
              why: endWhy || "remote-eof", up: upRecv, wr: upWr, age: Date.now() - bornAt, err: lastErr, retries
            }));
          }
        } catch (_) {}
        cleanup(false);
      }
    })();
  };

  const attach = async (useRelay) => {
    const candidates = useRelay
      ? getRelayList(env, target.relayParam).slice(0, 5).map(e => parseHostPort(e, target.port))
      : [{ hostname: target.host, port: target.port, key: "" }];
    let lastE = null;
    const tried = [];
    for (const c of candidates) {
      if (closed) throw new Error("ws closed");
      try {
        const s = await openSock(c.hostname, c.port, useRelay ? 2800 : 2200);
        if (closed) { try { s.close(); } catch (_) {} throw new Error("ws closed"); }
        releaseWriter();
        const old = remoteSocket;
        remoteSocket = s;
        if (old && old !== s) { try { old.close(); } catch (_) {} }
        remoteWriter = s.writable.getWriter();
        viaRelay = useRelay;
        currentRelay = c.key;
        pipeRemote(s);
        return;
      } catch (e) {
        lastE = e;
        tried.push(c.hostname + ":" + c.port);
        if (useRelay) markBad(c.key);
        if (closed) throw e;
      }
    }
    throw new Error((useRelay ? "relay failed [" : "direct failed [") + tried.join(", ") + "] " + (lastE ? lastE.message : ""));
  };

  const doConnect = async (host, port, relayParam, force) => {
    target = { host, port: Number(port), relayParam: relayParam || "", noRelay: false };
    connecting = true;
    const t0 = Date.now();
    try {
      if (force) {
        try { await attach(true); }
        catch (e) {
          directFail = "force-relay failed: " + String(e && e.message ? e.message : e).slice(0, 100);
          target.noRelay = true;
          await attach(false);
        }
      } else {
        try { await attach(false); }
        catch (e) {
          directFail = String(e && e.message ? e.message : e).slice(0, 140);
          await attach(true);
        }
      }
      if (!wsClosed) {
        server.send(JSON.stringify({
          type: "CONNECTED", ver: "v15-unified-do-batch",
          route: viaRelay ? "proxy" : "direct", via: viaRelay ? currentRelay : "",
          ms: Date.now() - t0, directFail
        }));
      }
    } finally {
      connecting = false;
    }
    await pump();
  };

  server.addEventListener("message", async (event) => {
    try {
      if (typeof event.data === "string") {
        let ctrl = null;
        try { ctrl = JSON.parse(event.data); } catch (_) { return; }
        if (!ctrl || typeof ctrl !== "object") return;
        if (ctrl.type === "PING") { server.send(JSON.stringify({ type: "PONG", ts: Date.now() })); return; }
        if (ctrl.type === "STAT") {
          const nowT = Date.now();
          server.send(JSON.stringify({
            type: "STAT", ver: "v15-unified-do-batch", age: nowT - bornAt,
            up: upRecv, wr: upWr, pend: pendingBytes, pendChunks: pending.length,
            rx: rxTotal, dnSent, dnAcked, flow: flowOn,
            sinceRx: lastRxAt ? nowT - lastRxAt : -1, sinceWr: lastWrAt ? nowT - lastWrAt : -1,
            route: viaRelay ? "proxy" : "direct", via: currentRelay, retries,
            connecting, writer: !!remoteWriter, pumping, gotData, err: lastErr, why: endWhy
          }));
          return;
        }
        if (ctrl.type === "ACK") {
          const n = Number(ctrl.n);
          if (Number.isFinite(n) && n > dnAcked) dnAcked = n;
          flowOn = true;
          wakeDn();
          return;
        }
        if (ctrl.type === "CONNECT" && ctrl.host && ctrl.port && !remoteSocket && !connecting) {
          await doConnect(ctrl.host, ctrl.port, ctrl.proxyip, ctrl.forceProxy === true);
        }
      } else {
        if (closed) return;
        const bytes = await toBytes(event.data);
        upRecv += bytes.byteLength;
        if (pendingBytes + bytes.byteLength > WS_PENDING_MAX) { fail(new Error("upload buffer overflow")); return; }
        pending.push(bytes);
        pendingBytes += bytes.byteLength;
        await pump();
      }
    } catch (err) {
      fail(err);
    }
  });

  server.addEventListener("close", () => { if (!endWhy) endWhy = "client-close"; wsClosed = true; cleanup(true); });
  server.addEventListener("error", () => { if (!endWhy) endWhy = "client-ws-error"; wsClosed = true; cleanup(true); });

  return new Response(null, { status: 101, webSocket: client });
}

async function handleEdgeFetch(request) {
  const url = new URL(request.url);
  const auth = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("t");
  if (auth !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
  if (request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });
  let payload;
  try { payload = await request.json(); } catch (_) { return new Response("bad json", { status: 400 }); }
  const target = String((payload && payload.url) || "");
  if (!target.startsWith("https://") && !target.startsWith("http://")) {
    return new Response("bad url", { status: 400 });
  }
  let parsed;
  try { parsed = new URL(target); } catch (_) { return new Response("bad url", { status: 400 }); }
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === "https:" ? 443 : 80);
  if (!hostAllowed(parsed.hostname, port)) return new Response("host_not_allowed", { status: 403 });

  const method = String((payload && payload.method) || "GET").toUpperCase();
  const inHeaders = (payload && payload.headers) || {};
  const headers = new Headers();
  for (const [k, v] of Object.entries(inHeaders)) {
    const lk = k.toLowerCase();
    if (lk === "host" || lk === "content-length" || lk === "connection" || lk === "x-tunnel-auth") continue;
    headers.set(k, String(v));
  }
  let body = undefined;
  if (method !== "GET" && method !== "HEAD" && payload && typeof payload.bodyB64 === "string" && payload.bodyB64.length) {
    const bin = atob(payload.bodyB64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    body = bytes;
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 55000);
  try {
    const up = await fetch(target, { method, headers, body, redirect: "follow", signal: ctrl.signal });
    const outHeaders = new Headers(up.headers);
    outHeaders.set("cache-control", "no-store");
    outHeaders.set("x-edge-status", String(up.status));
    return new Response(up.body, { status: up.status, headers: outHeaders });
  } catch (e) {
    return new Response(JSON.stringify({ ok: false, error: String(e && e.message ? e.message : e) }), {
      status: 502,
      headers: { "content-type": "application/json" }
    });
  } finally {
    clearTimeout(timer);
  }
}

// ============================================================================
// 3. Entrypoint
// ============================================================================
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/ping" || url.searchParams.get("ping") === "1") {
      return new Response(JSON.stringify({
        ok: true, ver: "v15-unified-do-batch", tgx: "tgx-4", features: ["do", "ws", "fetch", "batch"],
        tgxMode: (env && env.TGX) ? "durable-object" : "memory",
        colo: (request.cf && request.cf.colo) || "", country: (request.cf && request.cf.country) || "", ts: Date.now()
      }), { headers: { "content-type": "application/json" } });
    }
    if (url.pathname === "/diag") {
      const authD = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
      if (authD !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
      const live = [];
      for (const f of LIVE.values()) { try { live.push(f()); } catch (_) {} }
      return new Response(JSON.stringify({ ok: true, ver: "v15-unified-do-batch", iso: ISO_ID, isoAge: Date.now() - ISO_BORN, live, recent: RECENT.slice(-20) }), {
        headers: { "content-type": "application/json", "cache-control": "no-store" }
      });
    }
    if (url.pathname === "/egress") {
      const auth0 = request.headers.get("X-Tunnel-Auth") || url.searchParams.get("token");
      if (auth0 !== APP_SECRET) return new Response("Unauthorized", { status: 403 });
      try {
        const s = await openSock("ip-api.com", 80, 3000);
        const w = s.writable.getWriter();
        await w.write(new TextEncoder().encode("GET /json?fields=status,country,countryCode,query,isp,hosting HTTP/1.1\r\nHost: ip-api.com\r\nConnection: close\r\n\r\n"));
        const r = s.readable.getReader();
        const dec = new TextDecoder();
        let out = "";
        const t0 = Date.now();
        while (Date.now() - t0 < 3000) {
          const { value, done } = await r.read();
          if (done) break;
          out += dec.decode(value, { stream: true });
        }
        try { s.close(); } catch (_) {}
        return new Response(JSON.stringify({ colo: (request.cf && request.cf.colo) || "", egress: out.split("\r\n\r\n").slice(1).join("").trim() }), {
          headers: { "content-type": "application/json" }
        });
      } catch (e) {
        return new Response(JSON.stringify({ colo: (request.cf && request.cf.colo) || "", error: String(e) }), {
          headers: { "content-type": "application/json" }
        });
      }
    }
    if (url.pathname === "/__fetch") return handleEdgeFetch(request);
    if (url.pathname.startsWith("/__tgx/")) return handleTgx(request, env);
    return handleWs(request, env);
  }
};
