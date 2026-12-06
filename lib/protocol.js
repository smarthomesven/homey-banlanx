/**
 * SP LED BanlanX frame protocol — build & parse (cloud + BLE share this format).
 *
 * Reverse engineered from the BanlanX Android app v3.3.5 (com.spled.scenex,
 * Flutter / Dart AOT snapshot of libapp.so) and **verified against real frames
 * intercepted from the app talking to app.ledhue.com**.
 *
 * == Frame structure (v2, "SPTECH" — SP5xxE family incl. SP528E) ==
 *
 *   53 50 54 45 43 48 00 | cmd | key | len:4 (big-endian) | payload...
 *   "S" "P" "T" "E" "C" "H" \0
 *
 * == Frame structure (v1, legacy — older models) ==
 *
 *   53 <cmd> <key> 01 00 <len:1> <payload...>
 *
 * == The `key` byte and payload obfuscation (verified from captures) ==
 *
 * The app picks a random byte K (1..255, K != model) for every frame and:
 *
 *   key byte  = K ^ (model & 0xFF)     // model: device catalog number,
 *   payload[i] = param[i] ^ K           // e.g. SP528E = 116 = 0x74
 *
 * The device recovers K = keyByte ^ (model & 0xFF) and XOR-decodes the
 * payload. A key byte of 0x00 means "payload is in the clear" (that is how
 * the device answers - captured status responses have key 0x00 and a
 * readable payload). Equivalently, on the wire:
 *
 *   payload[i] ^ keyByte = param[i] ^ (model & 0xFF)
 *
 * Verified against four intercepted power frames from an SP528E (model 116):
 *   off: 53 50 54 45 43 48 00 50 a3 00 00 00 01 d7  (payload^key = 0x74 ^ 0)
 *   on : 53 50 54 45 43 48 00 50 1a 00 00 00 01 6f  (payload^key = 0x74 ^ 1)
 *
 * == The cloud stringValue encoding ==
 *
 * `POST /user/device/post/raw` takes `stringValue` = base64 of the frame —
 * but with a **custom, scrambled 64-character alphabet** found in the app's
 * crypto library (class MKb region, Dart pool entry pp+0x66a8):
 *
 *   0dY8ubicPgrReph1ENo9jvCn67y2tFQ5HWJIwOVZzDfkT3K4GSsABlqUXaMLxm+/
 *
 * Sending standard base64 makes the cloud relay deliver garbage to the
 * device, which silently drops it. The same alphabet decodes the status
 * frame returned in the response `payload` of a state query.
 *
 * == Device status response (reply to cmd 0x02 state query) ==
 *
 * The cloud relay answers a query SYNCHRONOUSLY: the HTTP response's
 * `payload` is a custom-base64 frame: `SPTECH\0` + 0x02 + 0x00 (clear) +
 * len:4BE + status block. The status block is `[0x01]` followed by TLV
 * records `[tag:1][len:2 BE][value]`:
 *
 *   tag 0x01 — system info; value = 00 26 "V3.0.17 " + hw params
 *   tag 0x03 — device status struct (mode/effect/brightness/... - partly
 *              provisionally mapped, raw bytes always exposed)
 *   tag 0x04 — 7 zero bytes
 *   tag 0x06 — network: 00 02 <len> <SSID> <len> <IP> 01 <len> <module id>
 *   tag 0x07 — 1 byte
 *   tag 0x0a — version params: 01 00 26 "V3.0.17 " 04 02 03 03 00 3c 07 80 ...
 */

'use strict';

/** ASCII "SPTECH\0" — the v2 magic bytes. */
const MAGIC_V2 = [0x53, 0x50, 0x54, 0x45, 0x43, 0x48, 0x00];

/** Default device model catalog number (SP528E). */
const DEFAULT_MODEL = 116;

/**
 * The app's custom base64 alphabet (Dart pool pp+0x66a8). Position i in this
 * string encodes the 6-bit value i.
 */
const CB64_ALPHABET =
  '0dY8ubicPgrReph1ENo9jvCn67y2tFQ5HWJIwOVZzDfkT3K4GSsABlqUXaMLxm+/';

/** Reverse lookup table: character -> 6-bit value. */
const CB64_REVERSE = (() => {
  const map = {};
  for (let i = 0; i < CB64_ALPHABET.length; i++) map[CB64_ALPHABET[i]] = i;
  return map;
})();

/**
 * Encode bytes with the app's custom base64 alphabet.
 * @param {Uint8Array|Buffer|number[]} bytes
 * @returns {string}
 */
function cb64Encode(bytes) {
  const b = Array.from(bytes, (x) => x & 0xff);
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const b0 = b[i];
    const b1 = i + 1 < b.length ? b[i + 1] : 0;
    const b2 = i + 2 < b.length ? b[i + 2] : 0;
    const n = (b0 << 16) | (b1 << 8) | b2;
    out += CB64_ALPHABET[(n >>> 18) & 0x3f];
    out += CB64_ALPHABET[(n >>> 12) & 0x3f];
    out += i + 1 < b.length ? CB64_ALPHABET[(n >>> 6) & 0x3f] : '=';
    out += i + 2 < b.length ? CB64_ALPHABET[n & 0x3f] : '=';
  }
  return out;
}

/**
 * Decode a custom-base64 string back into bytes.
 * @param {string} s
 * @returns {Uint8Array}
 */
function cb64Decode(s) {
  const clean = String(s).replace(/=+$/, '');
  const groups = [];
  for (const c of clean) {
    const v = CB64_REVERSE[c];
    if (v === undefined) throw new TypeError(`Invalid BanlanX base64 character: ${JSON.stringify(c)}`);
    groups.push(v);
  }
  const out = [];
  const full = Math.floor(groups.length / 4) * 4;
  for (let i = 0; i < full; i += 4) {
    const n =
      (groups[i] << 18) | (groups[i + 1] << 12) | (groups[i + 2] << 6) | groups[i + 3];
    out.push((n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  }
  const rem = groups.length - full;
  if (rem === 2) {
    const n = (groups[full] << 18) | (groups[full + 1] << 12);
    out.push((n >>> 16) & 0xff);
  } else if (rem === 3) {
    const n = (groups[full] << 18) | (groups[full + 1] << 12) | (groups[full + 2] << 6);
    out.push((n >>> 16) & 0xff, (n >>> 8) & 0xff);
  } else if (rem === 1) {
    throw new TypeError('Invalid BanlanX base64 length');
  }
  return Uint8Array.from(out);
}

/** Well-known command opcodes (shared by both protocol versions). */
const COMMANDS = {
  STATE_QUERY: 0x02, // [] (no payload over the cloud)
  POWER: 0x50, // [0x00|0x01]
  BRIGHTNESS: 0x51, // [which(0x00 color|0x01 white), level]
  STATIC_COLOR: 0x52, // [R, G, B, level]
  MODE_EFFECT: 0x53, // [mode, effect]
  SPEED: 0x54, // [speed 1-255]
  EFFECT_LENGTH: 0x55, // [pixels 1-255]
  DIRECTION: 0x56, // [0x00|0x01]
  DYNAMIC_COLOR: 0x57, // [R, G, B]
  EFFECT_LOOP: 0x58, // [0x00|0x01]
  AUDIO_INPUT: 0x59, // [input]
  SENSITIVITY: 0x5a, // [gain 1-255]
  PLAY_PAUSE: 0x5d, // [0x00|0x01]
  CCT_DYNAMIC: 0x60, // [cold, warm]
  CCT_STATIC: 0x61, // [cold, warm]
  LIGHT_TYPE: 0x6a, // [0x01, lightType]
  CHIP_ORDER: 0x6b, // [order]
  ONOFF_EFFECT: 0x08, // [0x01, effect, speed, pixelsHi, pixelsLo]
  COEXISTENCE: 0x0a, // [0x00|0x01]
  ON_POWER: 0x0b, // [0x00 off | 0x01 on | 0x02 last state]
};

/** Light modes used with MODE_EFFECT (0x53) command. */
const MODES = {
  STATIC_COLOR: 0x01,
  STATIC_WHITE: 0x02,
  DYNAMIC_COLOR: 0x03,
  DYNAMIC_WHITE: 0x04,
  SOUND_COLOR: 0x05,
  SOUND_WHITE: 0x06,
  CUSTOM_COLOR: 0x07,
};

/** Protocol version constants. */
const PROTO_V1 = 1; // legacy 6-byte header "53 cmd key 01 00 len"
const PROTO_V2 = 2; // "SPTECH\0" 13-byte header

/**
 * Pick a random obfuscation key like the app does: 1..255, never equal to the
 * model byte (so the on-wire key byte never becomes 0x00).
 */
function randomKey(model = DEFAULT_MODEL) {
  const m = (model || 0) & 0xff;
  let k = 0;
  while (k === 0 || k === m) k = 1 + Math.floor(Math.random() * 255);
  return k;
}

/**
 * Build a protocol frame.
 *
 * @param {number} cmd       command opcode (see COMMANDS)
 * @param {number[]|Uint8Array} payload  plain parameter bytes
 * @param {object} [opts]
 * @param {number} [opts.version=2]  1 = legacy header, 2 = "SPTECH" header
 * @param {number} [opts.key]       obfuscation key K (default: random).
 *                                  Pass 0 to send an unobfuscated frame.
 * @param {number} [opts.model=116] device catalog number (SP528E = 116).
 *                                  Used to mask the on-wire key byte.
 * @returns {number[]}
 */
function buildFrame(cmd, payload = [], opts = {}) {
  const version = opts.version === 1 ? 1 : 2;
  const model = (opts.model == null ? DEFAULT_MODEL : opts.model) & 0xff;
  const params = Array.from(payload, (b) => b & 0xff);
  const key =
    typeof opts.key === 'number' && isFinite(opts.key)
      ? opts.key & 0xff
      : randomKey(model);

  // key byte on the wire = K ^ model (0 when unobfuscated)
  const keyByte = key === 0 ? 0x00 : (key ^ model) & 0xff;
  const wire = key === 0 ? params : params.map((b) => (b ^ key) & 0xff);

  if (version === 1) {
    if (params.length > 255) throw new RangeError('payload too long (max 255) for protocol v1');
    return [0x53, cmd & 0xff, keyByte, 0x01, 0x00, wire.length, ...wire];
  }
  const len = wire.length;
  return [
    ...MAGIC_V2,
    cmd & 0xff,
    keyByte,
    (len >>> 24) & 0xff,
    (len >>> 16) & 0xff,
    (len >>> 8) & 0xff,
    len & 0xff,
    ...wire,
  ];
}

/**
 * Detect the protocol version of a frame.
 * @returns {number} 0 = unknown, 1 = legacy, 2 = "SPTECH"
 */
function frameVersion(bytes) {
  const d = Array.from(bytes, (b) => b & 0xff);
  if (d.length >= 13 && d[0] === 0x53 && d[1] === 0x50 && d[2] === 0x54 &&
      d[3] === 0x45 && d[4] === 0x43 && d[5] === 0x48 && d[6] === 0x00) {
    return 2;
  }
  if (d.length >= 6 && d[0] === 0x53 && d[3] === 0x01 && d[4] === 0x00) {
    return 1;
  }
  return 0;
}

/**
 * Split a received frame into its parts and deobfuscate the payload.
 *
 * Returns { version, cmd, keyByte, key, length, payload (raw), params
 * (deobfuscated with the given model) } or null for unknown frames.
 *
 * @param {Uint8Array|Buffer|number[]} bytes  the frame
 * @param {object} [opts]
 * @param {number} [opts.model=116] device catalog number for deobfuscation
 */
function parseFrame(bytes, opts = {}) {
  const model = (opts.model == null ? DEFAULT_MODEL : opts.model) & 0xff;
  const d = Array.from(bytes, (b) => b & 0xff);
  const v = frameVersion(d);
  if (v === 2) {
    const length = ((d[9] << 24) | (d[10] << 16) | (d[11] << 8) | d[12]) >>> 0;
    const keyByte = d[8];
    const payload = d.slice(13, 13 + length);
    const key = keyByte === 0 ? 0 : (keyByte ^ model) & 0xff;
    return {
      version: 2,
      cmd: d[7],
      keyByte,
      key,
      length,
      payload,
      params: key === 0 ? payload : payload.map((b) => (b ^ key) & 0xff),
    };
  }
  if (v === 1) {
    const length = d[5];
    const keyByte = d[2];
    const payload = d.slice(6, 6 + length);
    const key = keyByte === 0 ? 0 : (keyByte ^ model) & 0xff;
    return {
      version: 1,
      cmd: d[1],
      keyByte,
      key,
      length,
      payload,
      params: key === 0 ? payload : payload.map((b) => (b ^ key) & 0xff),
    };
  }
  return null;
}

// ------------------------------------------------------------------
// Frame builders for common controls.
// All of them accept an optional last argument:
//   { version: 1|2, model: <catalog number>, key: <int> }
// `model` matters: the obfuscation key byte is K ^ (model & 0xFF).
// ------------------------------------------------------------------

function fopts(opts) {
  return opts && typeof opts === 'object' ? opts : {};
}

const frames = {
  power: (on, opts) => buildFrame(0x50, [on ? 1 : 0], fopts(opts)),
  brightness: (level, which = 0x00, opts) => {
    const o = typeof which === 'object' ? which : opts;
    const w = typeof which === 'object' ? 0x00 : which;
    return buildFrame(0x51, [w, clamp(level)], fopts(o));
  },
  staticColor: (r, g, b, level = 255, opts) => {
    const o = typeof level === 'object' ? level : opts;
    const l = typeof level === 'object' ? 255 : level;
    return buildFrame(0x52, [r & 0xff, g & 0xff, b & 0xff, clamp(l)], fopts(o));
  },
  dynamicColor: (r, g, b, opts) =>
    buildFrame(0x57, [r & 0xff, g & 0xff, b & 0xff], fopts(opts)),
  modeEffect: (mode, effect, opts) =>
    buildFrame(0x53, [mode & 0xff, effect & 0xff], fopts(opts)),
  speed: (speed, opts) => buildFrame(0x54, [clamp(speed, 1)], fopts(opts)),
  effectLength: (pixels, opts) => buildFrame(0x55, [clamp(pixels, 1)], fopts(opts)),
  direction: (reversed, opts) => buildFrame(0x56, [reversed ? 1 : 0], fopts(opts)),
  loop: (enabled, opts) => buildFrame(0x58, [enabled ? 1 : 0], fopts(opts)),
  playPause: (playing, opts) => buildFrame(0x5d, [playing ? 1 : 0], fopts(opts)),
  sensitivity: (gain, opts) => buildFrame(0x5a, [clamp(gain, 1)], fopts(opts)),
  cctStatic: (cold, warm, opts) => buildFrame(0x61, [cold & 0xff, warm & 0xff], fopts(opts)),
  cctDynamic: (cold, warm, opts) => buildFrame(0x60, [cold & 0xff, warm & 0xff], fopts(opts)),
  stateQuery: (opts) => buildFrame(0x02, [], fopts(opts)),
  onPower: (mode, opts) => buildFrame(0x0b, [mode & 0xff], fopts(opts)),
};

function clamp(v, min = 0, max = 255) {
  return Math.max(min, Math.min(max, Math.round(v)));
}

// ------------------------------------------------------------------
// Status response parsing (cmd 0x02 reply — device -> app)
// ------------------------------------------------------------------

const MODE_NAMES = {
  1: 'Static Color',
  2: 'Static White',
  3: 'Dynamic Color',
  4: 'Dynamic White',
  5: 'Sound Color',
  6: 'Sound White',
  7: 'Custom',
};

/**
 * Parse the status block of a cmd-0x02 response frame.
 * Layout (verified against a captured SP528E response):
 *   [0x01] then TLV records [tag:1][len:2 BE][value].
 *
 * Recognised tags: 0x01 system/firmware, 0x03 device status,
 * 0x04 (zeros), 0x06 network, 0x07, 0x0a version params.
 *
 * @param {Uint8Array|number[]} bytes  the status payload (frame payload)
 * @returns {object} parsed status; unknown fields are exposed as raw hex
 */
function parseStatusBlock(bytes) {
  const d = Array.from(bytes, (b) => b & 0xff);
  const out = {
    blocks: [],
    firmware: undefined,
    wifiSsid: undefined,
    wifiIp: undefined,
    moduleId: undefined,
    statusRaw: undefined,
    status: undefined,
  };
  if (d.length < 4) return out;

  // leading 0x01 envelope byte (skip if present), then TLVs
  let i = d[0] === 0x01 ? 1 : 0;
  while (i + 3 <= d.length) {
    const tag = d[i];
    const len = (d[i + 1] << 8) | d[i + 2];
    if (i + 3 + len > d.length) break; // malformed — stop, keep what we have
    const value = d.slice(i + 3, i + 3 + len);
    out.blocks.push({ tag, length: len, value });
    if (tag === 0x01 || tag === 0x0a) {
      // firmware string sits at value[2..10] ("V3.0.17 ")
      const fw = ascii(value.slice(2, 10)).trim();
      if (/^V\d/.test(fw) && !out.firmware) out.firmware = fw;
    }
    if (tag === 0x03) {
      out.statusRaw = value;
      out.status = mapStatusFields(value);
    }
    if (tag === 0x06) {
      try {
        // value = 00 | 02 | <len> <SSID> | <len> <IP> | 01 | <len> <moduleId>
        const ssidLen = value[2];
        out.wifiSsid = ascii(value.slice(3, 3 + ssidLen));
        let p = 3 + ssidLen;
        const ipLen = value[p];
        out.wifiIp = ascii(value.slice(p + 1, p + 1 + ipLen));
        p = p + 1 + ipLen;
        // optional module id (01 | len | hex string)
        if (value[p] === 0x01 && value[p + 1] === value.length - p - 2) {
          out.moduleId = ascii(value.slice(p + 2));
        }
      } catch (e) {
        /* keep whatever was parsed */
      }
    }
    i += 3 + len;
  }
  return out;
}

function ascii(bytes) {
  return Array.from(bytes, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ' '))
    .join('');
}

/**
 * Map the tag-0x03 status struct to readable fields.
 *
 * Verified layout (SP528E, fw V3.0.17 — cross-checked between a mode-3
 * "Dynamic Color" capture and three mode-1 "Static Color" captures taken
 * right after the app set solid red / green / blue):
 *
 *   offset 6   mode (1 = Static Color, 3 = Dynamic Color, ...)
 *   offset 7   effect number
 *   offset 8   power (0/1)
 *   offset 9   color level 0-255 — the same `level` byte cmd 0x52 carries
 *              (0x99 = 153 observed while the dim slider sat at 60%;
 *              0xff in the dynamic-mode capture)
 *   offset 10  0xff in every capture — meaning unknown (white channel?)
 *   offset 11  R  (Static Color mode)
 *   offset 12  G  (Static Color mode)
 *   offset 13  B  (Static Color mode) / effect speed (Dynamic Color mode)
 *   offset 16  effect length (pixels)
 *   offset 17  brightness, 0-100 percent
 *
 * NOTE: bytes 11-13 are the RGB while in mode 1, but byte 13 is the effect
 * speed in dynamic modes. Unknown/unverified fields stay in `raw`.
 */
function mapStatusFields(v) {
  const s = {
    raw: v.map((b) => b.toString(16).padStart(2, '0')).join(''),
    power: v.length > 8 ? v[8] > 0 : undefined,
    mode: v.length > 6 ? v[6] : undefined,
    effect: v.length > 7 ? v[7] : undefined,
    brightness: v.length > 17 ? v[17] : undefined,
    effectLength: v.length > 16 ? v[16] : undefined,
  };
  if (v.length > 9) s.colorLevel = v[9];
  if (s.mode === MODES.STATIC_COLOR) {
    // current RGB of the static color (verified: ff0000 / 00ff00 / 0000ff
    // after the app set solid red / green / blue)
    if (v.length > 13) s.rgb = [v[11], v[12], v[13]];
  } else if (s.mode >= MODES.DYNAMIC_COLOR && v.length > 13) {
    // byte 13 = effect speed in dynamic modes (0x19 = 25 in the mode-3
    // capture); in static modes the same byte is the blue channel
    s.speed = v[13];
  }
  if (s.mode !== undefined) s.modeName = MODE_NAMES[s.mode] || `Unknown (${s.mode})`;
  return s;
}

/**
 * Convenience: parse a complete status-response frame (custom-base64 encoded
 * string as returned by the cloud, or raw frame bytes) into a status object.
 *
 * @param {string|Uint8Array|number[]} input
 * @param {object} [opts] { model }
 */
function parseStateFrame(input, opts = {}) {
  let bytes;
  if (typeof input === 'string') {
    bytes = cb64Decode(input);
  } else {
    bytes = Uint8Array.from(input);
  }
  const parsed = parseFrame(bytes, opts);
  if (!parsed || parsed.cmd !== 0x02) return null;
  return parseStatusBlock(parsed.payload);
}

module.exports = {
  CB64_ALPHABET,
  MAGIC_V2,
  DEFAULT_MODEL,
  PROTO_V1,
  PROTO_V2,
  COMMANDS,
  MODES,
  MODE_NAMES,
  cb64Encode,
  cb64Decode,
  randomKey,
  buildFrame,
  frameVersion,
  parseFrame,
  parseStatusBlock,
  mapStatusFields,
  parseStateFrame,
  frames,
  clamp,
};
