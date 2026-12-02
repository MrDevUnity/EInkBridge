// ------------------------------------------------------------------
// pair.js: links the computer page (index.html) and the phone page
// (bridge.html) using a short pairing code.
//
// Messages travel through public MQTT relay servers over secure
// WebSockets. Two relays are used AT THE SAME TIME, so if one is down
// the other still carries the message (duplicates are dropped).
//
// Everything is end-to-end encrypted (AES-256-GCM) with a key made from
// the pairing code, so the relays only ever see random-looking bytes.
// The relay "topic" is a hash of the code, not the code itself.
//
// If you change RELAYS, also update connect-src in the
// Content-Security-Policy of index.html and bridge.html.
// ------------------------------------------------------------------
(function () {
'use strict';

const RELAYS = [
  'wss://broker.emqx.io:8084/mqtt',
  'wss://broker.hivemq.com:8884/mqtt',
];
const ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // 32 symbols, no 0/O/1/I
const CHECK_EVERY_MS = 15000;   // ping each relay this often
const ANSWER_WITHIN_MS = 5000;  // ...and reconnect if it doesn't answer in time
const RETRY_MS = 3000;

const enc = new TextEncoder(), dec = new TextDecoder();
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---------- small helpers ----------
function toHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}
function fromHex(hex) {
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

// ---------- pairing codes ----------
function newCode() {
  return Array.from(crypto.getRandomValues(new Uint8Array(8)), b => ALPHABET[b & 31]).join('');
}
// Accepts "k7q2-xm9p", "K7Q2XM9P", … Returns "K7Q2XM9P", or null if invalid.
function normalizeCode(text) {
  const s = String(text || '').toUpperCase().replace(/[^0-9A-Z]/g, '');
  return s.length === 8 && [...s].every(c => ALPHABET.includes(c)) ? s : null;
}
function formatCode(code) { return code.slice(0, 4) + '-' + code.slice(4); }

// ---------- minimal MQTT 3.1.1 client (QoS 0 only) ----------
const PINGREQ = new Uint8Array([0xc0, 0x00]);

function mqttString(s) {
  const b = enc.encode(s);
  return concat([b.length >> 8, b.length & 255], b);
}
function mqttPacket(type, body) {
  const len = [];
  let n = body.length;
  do { let b = n % 128; n = Math.floor(n / 128); if (n > 0) b |= 128; len.push(b); } while (n > 0);
  return concat([type], len, body);
}

class Relay {
  constructor(url, topic, onPayload, onChange) {
    Object.assign(this, { url, topic, onPayload, onChange });
    this.ws = null; this.ready = false; this.closed = false;
    this.buf = new Uint8Array(0); this.lastRx = 0;
    this.connect();
  }

  connect() {
    if (this.closed || this.ws) return;
    let ws;
    try { ws = new WebSocket(this.url, 'mqtt'); } catch (e) { this.retry(); return; }
    ws.binaryType = 'arraybuffer';
    this.ws = ws;
    this.buf = new Uint8Array(0);
    ws.onopen = () => {
      const clientId = 'eink-' + toHex(crypto.getRandomValues(new Uint8Array(6)));
      // CONNECT: protocol "MQTT" level 4, clean session, keep-alive 60 s
      ws.send(mqttPacket(0x10, concat(mqttString('MQTT'), [4, 0x02, 0, 60], mqttString(clientId))));
    };
    ws.onmessage = e => {
      this.lastRx = Date.now();
      this.buf = concat(this.buf, new Uint8Array(e.data));
      this.parse();
    };
    ws.onclose = () => { this.drop(); this.retry(); };
    ws.onerror = () => {}; // onclose follows
  }

  retry() {
    if (this.closed || this.retrying) return;
    this.retrying = true;
    setTimeout(() => { this.retrying = false; this.connect(); }, RETRY_MS);
  }

  // Forget the current socket (dead or closed) without waiting for the browser.
  drop() {
    const ws = this.ws;
    this.ws = null;
    clearInterval(this.pinger);
    if (ws) {
      ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
      try { ws.close(); } catch (e) {}
    }
    this.setReady(false);
  }

  // Ping the relay; if it doesn't answer quickly, reconnect.
  // Phones freeze pages in the background, leaving sockets that look open but are dead.
  check() {
    const ws = this.ws;
    if (!ws || ws.readyState !== 1) return;
    const sent = Date.now();
    try { ws.send(PINGREQ); } catch (e) {}
    setTimeout(() => {
      if (this.ws === ws && this.lastRx < sent) { this.drop(); this.connect(); }
    }, ANSWER_WITHIN_MS);
  }

  parse() {
    while (this.buf.length >= 2) {
      let len = 0, mult = 1, i = 1, b;
      do {
        if (i >= this.buf.length) return;           // length not complete yet
        b = this.buf[i++];
        len += (b & 127) * mult; mult *= 128;
      } while (b & 128);
      if (this.buf.length < i + len) return;        // body not complete yet
      const type = this.buf[0], body = this.buf.slice(i, i + len);
      this.buf = this.buf.slice(i + len);
      this.handle(type, body);
    }
  }

  handle(type, body) {
    const kind = type >> 4;
    if (kind === 2) {                                // CONNACK
      if (body[1] !== 0) { this.drop(); this.retry(); return; }
      // SUBSCRIBE (packet id 1) to our topic at QoS 0
      this.ws.send(mqttPacket(0x82, concat([0, 1], mqttString(this.topic), [0])));
      clearInterval(this.pinger);
      this.pinger = setInterval(() => this.check(), CHECK_EVERY_MS);
    } else if (kind === 9) {                         // SUBACK
      this.setReady(true);
    } else if (kind === 3) {                         // PUBLISH
      const topicLen = (body[0] << 8) | body[1];
      let off = 2 + topicLen;
      if ((type >> 1) & 3) off += 2;                 // packet id (only if QoS > 0)
      this.onPayload(body.slice(off));
    }
  }

  setReady(ready) {
    if (this.ready === ready) return;
    this.ready = ready;
    this.onChange();
  }

  publish(payload) {
    if (!this.ready) return false;
    try { this.ws.send(mqttPacket(0x30, concat(mqttString(this.topic), payload))); return true; }
    catch (e) { return false; }
  }

  close() { this.closed = true; this.drop(); }
}

// ---------- encrypted link over all relays ----------
async function deriveKey(code) {
  const base = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode('eink-bridge-v1'), iterations: 100000, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function topicFor(code) {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode('eink-bridge-topic:' + code)));
  return 'einkbridge/v1/' + toHex(h.subarray(0, 12));
}

// role: 'pc' or 'phone'. Messages sent by our own role are ignored.
// handlers.onMessage(msg)          a message from the other side
// handlers.onRelays(up, total)     how many relays are connected right now
async function open(code, role, handlers) {
  if (!window.isSecureContext || !crypto.subtle)
    throw new Error('This page must be opened over https:// (or http://localhost).');
  const key = await deriveKey(code);
  const topic = await topicFor(code);
  const seen = new Set();
  let relays = [];

  async function onPayload(payload) {
    if (payload.length < 13) return;
    let msg;
    try {
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: payload.subarray(0, 12) }, key, payload.subarray(12));
      msg = JSON.parse(dec.decode(plain));
    } catch (e) { return; }                          // not for us / wrong code
    if (!msg || msg.from === role || seen.has(msg.mid)) return;
    seen.add(msg.mid);
    if (seen.size > 1000) seen.delete(seen.values().next().value);
    handlers.onMessage && handlers.onMessage(msg);
  }

  const onChange = () => handlers.onRelays && handlers.onRelays(relays.filter(r => r.ready).length, relays.length);
  relays = RELAYS.map(url => new Relay(url, topic, onPayload, onChange));

  // When a frozen page wakes up (phone unlocked, tab shown), check the relays at once.
  const onVisible = () => { if (document.visibilityState === 'visible') relays.forEach(r => r.check()); };
  document.addEventListener('visibilitychange', onVisible);

  return {
    code,
    // Returns how many relays accepted the message (0 = nobody is connected right now).
    async send(msg) {
      const full = Object.assign({}, msg, { from: role, mid: toHex(crypto.getRandomValues(new Uint8Array(8))) });
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(full))));
      const payload = concat(iv, ct);
      return relays.filter(r => r.publish(payload)).length;
    },
    relaysUp: () => relays.filter(r => r.ready).length,
    close() {
      document.removeEventListener('visibilitychange', onVisible);
      relays.forEach(r => r.close());
    },
  };
}

// ---------- running a list of Bluetooth steps ----------
// ops: [{ w: "hex bytes" } | { sleep: ms }, …]
async function runOps(ops, write, onProgress) {
  for (let i = 0; i < ops.length; i++) {
    const op = ops[i];
    if (op.w) await write(fromHex(op.w));
    else if (op.sleep) await sleep(op.sleep);
    if (onProgress) onProgress(i + 1, ops.length);
  }
}

window.EinkPair = { RELAYS, newCode, normalizeCode, formatCode, open, runOps, toHex, fromHex };
})();
