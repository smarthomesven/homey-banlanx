/**
 * banlanx-cloud — Unofficial BanlanX (app.ledhue.com) cloud API client
 * for SPxxxE LED strip controllers (e.g. SP528E, SP540E family).
 *
 * Reverse engineered from the Android app "BanlanX" (com.spled.scenex) v3.3.5.
 * Uses the cloud (HTTPS) protocol — no BLE/LAN required.
 *
 * Uses Axios for HTTP requests.
 */

'use strict';

const axios = require('axios');
const crypto = require('crypto');
const protocol = require('./protocol');

const OPEN_API_BASE = 'https://app.ledhue.com/spiot';
const USER_API_BASE = 'https://app.ledhue.com/spiot/banlanx';

// App credentials extracted from the Android app (module config class):
const APP_NAME = 'banlanx';
const ACCESS_KEY = 'P7dUMgfgA01hdCjn';
const HMAC_SECRET = 'BcJotb2hByfq1HLvMRFiiRc9VCHiOefx';

// Known API error codes
const ERROR_CODES = {
  0: 'Success',
  10002: 'Password is wrong',
  10003: 'User does not exist',
  10004: 'Invalid authentication',
  10005: 'User token has expired',
  10013: 'Invalid parameter / user does not exist',
  20000: 'Server exception',
};

class BanlanXError extends Error {
  constructor(message, code, response) {
    super(message);
    this.name = 'BanlanXError';
    this.code = code;
    this.response = response;
  }
}

/**
 * Hash the account password exactly the way the Android app does before it
 * is sent to `/auth/sign-in` (also used by sign-up / modify-password).
 *
 * Algorithm (reverse engineered from the Dart AOT snapshot of the app,
 * function at 0xbad0dc in libapp.so):
 *   1. s = "@" + password + "@" + "BanlanX"   (string concatAll)
 *   2. b = utf8.encode(s)                       (Dart utf8 encoder)
 *   3. d = MD5(b)                              (standard MD5, verified
 *                                               IVs 0x67452301/0xefcdab89/
 *                                               0x98badcfe/0x10325476 and
 *                                               the standard T-table)
 *   4. x = d.map(byte => byte ^ 0x35)          (XOR each digest byte with 0x35)
 *   5. result = lowercaseHex(x)                 ("0123456789abcdef")
 *
 * @param {string} password plain account password
 * @returns {string} 32 lowercase hex characters sent as the `password` field
 */
function banlanxPasswordHash(password) {
  const digest = crypto
    .createHash('md5')
    .update(Buffer.from(`@${password}@BanlanX`, 'utf8'))
    .digest();
  let out = '';
  for (const b of digest) {
    out += (b ^ 0x35).toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * All API responses share the envelope { code, desc, payload } — the actual
 * data lives under `payload` (verified live: the sign-in response returns
 * { code: 0, desc: 'Success', payload: { user, tokens } }).
 * This helper returns the payload if present, else the response itself.
 */
function envelopePayload(data) {
  if (data && typeof data === 'object' && data.payload !== undefined) {
    return data.payload;
  }
  return data;
}

/** Compute the "SP-Open" request signature for a timestamp (unix seconds). */
function spOpenSignature(timestamp) {
  const message = `ledhue|${APP_NAME}|${ACCESS_KEY}|${timestamp}`;
  return crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(message, 'utf8')
    .digest('base64');
}

/**
 * Low-level HTTP JSON POST using Axios.
 */
async function postJSON(url, body, headers, timeoutMs = 15000) {
  const response = await axios.post(url, body === undefined ? {} : body, {
    headers: {
      'content-type': 'application/json; charset=utf-8',
      accept: 'application/json',
      ...headers,
    },
    timeout: timeoutMs,
    validateStatus: () => true,
    responseType: 'text',
  });
  const text = response.data;
  let json = null;
  try {
    json = text.length ? JSON.parse(text) : null;
  } catch (e) {
    json = null;
  }
  return { status: response.status, body: json, text };
}

/**
 * BanlanX cloud client.
 *
 * Handles login, token refresh and device control through the raw command
 * relay endpoint (`POST /user/device/post/raw`).
 */
// (protocol helpers wired in below via `protocol`)
class BanlanXClient {
  /**
   * @param {object} [options]
   * @param {string} [options.openApiBase]   Override open API base URL
   * @param {string} [options.userApiBase]   Override user API base URL
   * @param {number} [options.timeout]       HTTP timeout in ms (default 15000)
   * @param {number} [options.frameVersion]  Frame protocol version:
   *                                          2 = "SPTECH" frames (newer models,
   *                                          e.g. SP5xxE family incl. SP528E)
   *                                          — default;
   *                                          1 = legacy `53 cmd key 01 00 len`
   *                                          frames (older models, e.g. SP611E/
   *                                          SP630E family).
   */
  constructor(options = {}) {
    this.openApiBase = options.openApiBase || OPEN_API_BASE;
    this.userApiBase = options.userApiBase || USER_API_BASE;
    this.timeout = options.timeout || 15000;
    /** Frame protocol version used by the convenience helpers (see protocol.js). */
    this.frameVersion = options.frameVersion === 1 ? 1 : 2;
    /** @type {{token:string, refreshToken:string, expiresIn:number}|null} */
    this.tokens = null;
    /** @type {object|null} server "user" object from the last sign-in */
    this.user = null;
    /** @type {function|null} called after login/refresh: ({token, refreshToken, expiresIn}) => {} */
    this.onTokensUpdated = null;
    /** deviceCode -> catalog model number (filled by getDeviceList). */
    this._deviceModels = new Map();
    /** deviceCode -> last known color dim level 0-255 (see _currentColorLevel). */
    this._dimLevels = new Map();
  }

  /**
   * Resolve the catalog model number of a device (needed for the frame
   * obfuscation). Models are cached from getDeviceList(); an explicit
   * `model` option always wins.
   */
  _modelFor(deviceCode, opts) {
    if (opts && typeof opts === 'object' && typeof opts.model === 'number') {
      return opts.model;
    }
    const key = String(deviceCode || '').toLowerCase();
    const m = this._deviceModels.get(key);
    if (m === undefined) {
      throw new BanlanXError(
        `Unknown model for device ${deviceCode} — call getDeviceList() first ` +
          'or pass { model: <number> } (e.g. 116 for the SP528E)',
        -1,
        null
      );
    }
    return m;
  }

  get isLoggedIn() {
    return !!this.tokens && !!this.tokens.token;
  }

  /** Build the "SP-Open" headers (timestamp + access key + HMAC signature). */
  _openHeaders() {
    const ts = Math.floor(Date.now() / 1000);
    return {
      'S-Timestamp': String(ts),
      'S-AccessKey': ACCESS_KEY,
      Authorization: `SP-Open ${spOpenSignature(ts)}`,
    };
  }

  /** Build auth headers for user endpoints (Bearer + SP-Open signature). */
  _authHeaders() {
    const h = this._openHeaders();
    if (this.tokens && this.tokens.token) {
      h.Authorization = `Bearer ${this.tokens.token}`;
    }
    return h;
  }

  /** POST to the open API (SP-Open signature auth). */
  async _openPost(path, body) {
    const res = await postJSON(this.openApiBase + path, body, this._openHeaders(), this.timeout);
    if (res.status < 200 || res.status >= 300 || res.body === null) {
      throw new BanlanXError(`HTTP ${res.status} on ${path}`, res.status, res);
    }
    return res.body;
  }

  /** POST to the user API (Bearer auth + SP-Open signature headers). */
  async _userPost(path, body, retry = true) {
    const res = await postJSON(this.userApiBase + path, body, this._authHeaders(), this.timeout);
    if (res.status < 200 || res.status >= 300 || res.body === null) {
      throw new BanlanXError(`HTTP ${res.status} on ${path}`, res.status, res);
    }
    const data = res.body;
    if (typeof data.code === 'number' && data.code !== 0) {
      // 10005 = token expired -> try a refresh once, then retry
      if (data.code === 10005 && retry) {
        if (this.tokens && this.tokens.refreshToken) {
          await this.refreshToken();
          return this._userPost(path, body, false);
        }
      }
      throw new BanlanXError(
        `${data.desc || 'API error'} (code ${data.code})`,
        data.code,
        data
      );
    }
    return data;
  }

  /**
   * Sign in to the BanlanX account.
   * @param {string} account  e-mail address of the BanlanX account
   * @param {string} password account password
   * @returns {Promise<{user: object, tokens: {token: string, refreshToken: string, expiresIn: number}}>}
   */
  async login(account, password) {
    // The server expects the app's salted+MD5+xor form of the password —
    // see banlanxPasswordHash(). Sending the raw password yields
    // `10002 Password is wrong`.
    const res = await this._openPost('/auth/sign-in', {
      account,
      password: banlanxPasswordHash(password),
    });
    if (typeof res.code === 'number' && res.code !== 0) {
      throw new BanlanXError(res.desc || 'Sign-in failed', res.code, res);
    }
    // Envelope: { code: 0, desc: 'Success', payload: { user, tokens } }
    const payload = envelopePayload(res) || {};
    this.tokens = payload.tokens || res.tokens || null;
    this.user = payload.user || res.user || null;
    if (!this.tokens || !this.tokens.token) {
      // Unexpected response shape: surface it so it can be reported/adapted.
      throw new BanlanXError(
        'Sign-in succeeded but no tokens were returned',
        -1,
        res
      );
    }
    if (typeof this.onTokensUpdated === 'function') {
      try {
        this.onTokensUpdated(this.tokens);
      } catch (e) {
        /* listener error ignored */
      }
    }
    return { user: this.user, tokens: this.tokens };
  }

  /** Restore a previously obtained token pair without signing in again. */
  setTokens(tokens) {
    this.tokens = tokens;
  }

  /** Refresh the access token using the refresh token. */
  async refreshToken() {
    if (!this.tokens || !this.tokens.refreshToken) {
      throw new BanlanXError('No refresh token available', -1, null);
    }
    const res = await this._openPost('/auth/refresh-token', {
      refreshToken: this.tokens.refreshToken,
    });
    if (typeof res.code === 'number' && res.code !== 0) {
      throw new BanlanXError(res.desc || 'Token refresh failed', res.code, res);
    }
    // Envelope: { code, desc, payload: { tokens: {...} } } (payload may also
    // directly be the tokens object depending on endpoint).
    const t = envelopePayload(res) || {};
    const tok = t.tokens || (t.token ? t : null);
    if (tok && tok.token) {
      this.tokens = {
        token: tok.token,
        refreshToken: tok.refreshToken || this.tokens.refreshToken,
        expiresIn: tok.expiresIn,
      };
      if (typeof this.onTokensUpdated === 'function') {
        try {
          this.onTokensUpdated(this.tokens);
        } catch (e) {
          /* listener error ignored */
        }
      }
    }
    return this.tokens;
  }

  /**
   * Query device info from the cloud.
   * NOTE: the server requires a non-empty `deviceCode` parameter.
   *
   * Response fields (from the app's parser): device_udid, device_name,
   * mac_address, model, category, group_uuid, is_deleted, created_date,
   * latest_connected_time, extras, ...
   *
   * @param {string} deviceCode device identifier (device_udid of a bound device)
   */
  async getDeviceInfo(deviceCode) {
    if (!deviceCode) throw new BanlanXError('deviceCode is required', -1, null);
    return envelopePayload(await this._userPost('/user/device/info', { deviceCode }));
  }

  /**
   * Get the account's device list — including the `deviceCode` of every
   * controller bound to the account.
   *
   * This is the app's "resources sync" (`POST /user/resources`): the client
   * uploads its local device/group snapshot under `local` and the server
   * responds (in the envelope `payload`) with the merged, account-wide list:
   *
   *   {
   *     devices: [ { deviceCode, mac, name, model, addedMode, state,
   *                 extras, on, sorted }, ... ],
   *     groups:  [ { groupCode, name, model, sorted, ... }, ... ],
   *     btMesh: { ... },
   *     local: { ... }
   *   }
   *
   * With an empty `local` snapshot the server simply returns the account's
   * current list (that is exactly what a fresh phone install does after
   * signing in).
   *
   * @param {object} [options]
   * @param {Array}  [options.devices]  local device entries to merge/upload
   *                                    (default: none)
   * @param {Array}  [options.groups]  local group entries to merge/upload
   *                                    (default: none)
   * @returns {Promise<{devices: Array<object>, groups: Array<object>, raw: object}>}
   */
  async getDeviceList(options = {}) {
    const body = {
      local: {
        devices: Array.isArray(options.devices) ? options.devices : [],
        groups: Array.isArray(options.groups) ? options.groups : [],
      },
    };
    const res = await this._userPost('/user/resources', body);
    const payload = envelopePayload(res) || {};
    let devices = payload.devices;
    if (devices && !Array.isArray(devices) && typeof devices === 'object') {
      // tolerate a map keyed by deviceCode
      devices = Object.values(devices);
    }
    let groups = payload.groups;
    if (groups && !Array.isArray(groups) && typeof groups === 'object') {
      groups = Object.values(groups);
    }
    devices = devices || [];
    // cache deviceCode -> model (needed to build obfuscated frames)
    for (const d of devices) {
      if (d && d.deviceCode && typeof d.model === 'number') {
        this._deviceModels.set(String(d.deviceCode).toLowerCase(), d.model);
      }
    }
    return {
      devices,
      groups: groups || [],
      raw: res,
    };
  }

  /** Alias for getDeviceList(). */
  listDevices(options) {
    return this.getDeviceList(options);
  }

  /**
   * Fetch the account's device list (`getDeviceList`) and return the raw
   * device entries. Each entry contains `deviceCode` (the identifier needed
   * for all control calls), plus `mac`, `name`, `model`, `state`, etc.
   *
   * @returns {Promise<Array<object>>}
   */
  async getDevices() {
    return (await this.getDeviceList()).devices;
  }

  /**
   * Send raw protocol frame(s) to a device through the BanlanX cloud relay.
   *
   * IMPORTANT (verified against intercepted app traffic): the official app
   * sends exactly ONE frame per relay message. When several frames are packed
   * into a single `stringValue` the device silently drops everything after the
   * first frame — which is why `setSolidColor` failed before this behaviour
   * was fixed. Each frame therefore goes out as its own message by default;
   * pass `{ concat: true }` to force everything into one message instead.
   *
   * @param {string} deviceCode
   * @param {Uint8Array|Buffer|number[]|Array<Uint8Array|Buffer|number[]>} frames
   * @param {object} [opts] { concat: true } — send all frames in one message
   */
  async sendFrames(deviceCode, frames, opts) {
    const isFrame = (f) => Array.isArray(f) || Buffer.isBuffer(f) || f instanceof Uint8Array;
    const list =
      Array.isArray(frames) && frames.length > 0 && isFrame(frames[0])
        ? frames
        : [frames];
    if (opts && opts.concat) {
      return this._postRaw(deviceCode, list);
    }
    let last = null;
    for (const f of list) {
      last = await this._postRaw(deviceCode, [f]);
    }
    return last;
  }

  /** POST one or more frames (concatenated into one stringValue) to the relay. */
  async _postRaw(deviceCode, frames) {
    const flat = [];
    for (const f of frames) {
      for (const b of f) flat.push(b & 0xff);
    }
    // IMPORTANT: the cloud relay expects the app's CUSTOM base64 alphabet
    // (see protocol.js cb64Encode) and the deviceCode in the same UPPER-case
    // hex form the app sends
    const stringValue = protocol.cb64Encode(flat);
    return this._userPost('/user/device/post/raw', {
      deviceCode: String(deviceCode).toUpperCase(),
      stringValue,
      mapValue: null,
    });
  }

  /**
   * Send a single frame (alias for sendFrames with one frame).
   * @param {string} deviceCode
   * @param {Uint8Array|Buffer|number[]} frame
   */
  async sendFrame(deviceCode, frame) {
    return this.sendFrames(deviceCode, frame);
  }

  /** Build frame options (protocol version + device model) for helpers. */
  _fopts(deviceCode, overrides) {
    const o = Object.assign({}, overrides || {});
    if (o.model === undefined) {
      o.model = this._modelFor(deviceCode, o);
    }
    o.version = o.version || this.frameVersion;
    return o;
  }

  // ------------------------------------------------------------------
  // Convenience control helpers (BanlanX SPI frame protocol).
  // All of them accept an optional last argument with frame options, most
  // importantly `{ version: 1 }` to fall back to the legacy frame format
  // for older models. Default is protocol v2 ("SPTECH" frames — SP5xxE
  // family such as the SP528E). See lib/protocol.js.
  // ------------------------------------------------------------------

  /** Power on/off. */
  async setPower(deviceCode, on, opts) {
    return this.sendFrame(deviceCode, protocol.frames.power(on, this._fopts(deviceCode, opts)));
  }

  /**
   * Set brightness/dim level (0-255).
   * `which`: 0x00 = color channels, 0x01 = white channels (RGBW/CCT strips).
   */
  async setBrightness(deviceCode, level, which = 0x00, opts) {
    let w = which;
    let o = opts;
    if (typeof which === 'object' && which !== null) {
      o = which;
      w = 0x00;
    }
    const res = await this.sendFrame(
      deviceCode,
      protocol.frames.brightness(level, w, this._fopts(deviceCode, o))
    );
    // remember the color dim level so setSolidColor() can reuse it
    if (w === 0x00) {
      this._dimLevels.set(String(deviceCode).toLowerCase(), protocol.clamp(level));
    }
    return res;
  }

  /**
   * Set a solid RGB color.
   *
   * Sends EXACTLY what the official app sends when you pick a color on the
   * color wheel (verified against three intercepted app frames — solid red,
   * green and blue, SP528E / fw V3.0.17): a single cmd-0x52 frame
   * `52 <R> <G> <B> <level>` in its own relay message, where `level` is the
   * color brightness on the 0-255 scale. The app always sends its current dim
   * level (0x99 = 153 at a 60% dim). Never pack this frame together with
   * others — the device drops everything after the first frame of a message
   * (that is why color commands failed in earlier versions of this library).
   *
   * @param {string} deviceCode
   * @param {number} r 0-255
   * @param {number} g 0-255
   * @param {number} b 0-255
   * @param {number} [brightness] optional 0-255 level sent with the color.
   *   Default: keep the device's current dim level (read via getState(),
   *   falling back to 255 = 100% if the state cannot be read).
   * @param {object} [opts] { switchMode: false } skips the preceding
   *   "static color mode" frame; plus the usual { version, model, ... }.
   */
  async setSolidColor(deviceCode, r, g, b, brightness, opts) {
    const o = this._fopts(deviceCode, typeof brightness === 'object' ? brightness : opts);
    // resolve the level byte (color brightness, 0-255)
    const level =
      typeof brightness === 'number'
        ? protocol.clamp(brightness)
        : await this._currentColorLevel(deviceCode, o);

    // Make sure the device is in static-color mode first — the same frame the
    // app uses when selecting "Static Color". Sent as its OWN message; skip
    // with { switchMode: false } (e.g. when you know it is already in mode 1).
    if (o.switchMode !== false) {
      await this.sendFrame(
        deviceCode,
        protocol.frames.modeEffect(protocol.MODES.STATIC_COLOR, 1, o)
      );
    }
    // the color frame — always on its own, like the app
    return this.sendFrame(deviceCode, protocol.frames.staticColor(r, g, b, level, o));
  }

  /**
   * Last-known color dim level (0-255) per device, so a color change does not
   * reset the dimmer. Cached from setBrightness()/getState(); when unknown,
   * the live state is read once (brightness percent -> 0-255 level).
   */
  async _currentColorLevel(deviceCode, opts) {
    const key = String(deviceCode).toLowerCase();
    const cached = this._dimLevels.get(key);
    if (cached !== undefined) return cached;
    try {
      const state = await this.getState(deviceCode, opts);
      const pct = state && state.status && state.status.brightness;
      if (typeof pct === 'number' && pct >= 0 && pct <= 100) {
        const level = Math.round((pct * 255) / 100);
        this._dimLevels.set(key, level);
        return level;
      }
    } catch (e) {
      /* device offline / not responding — fall back to full brightness */
    }
    return 255;
  }

  /**
   * Set a dynamic effect (1-146 on the SP528E / SP630E "SPI" family).
   * Effect names: see lib/effects.js (SPI_DYNAMIC_COLOR_EFFECTS).
   *
   * @param {string} deviceCode
   * @param {number} effectNumber 1-146 (see effects.js for the list)
   * @param {object} [opts] { speed: 1-255, length: 1-255, direction: bool,
   *                          loop: bool, version: 1|2 }
   */
  async setEffect(deviceCode, effectNumber, opts = {}) {
    const o = this._fopts(deviceCode, opts);
    const frames = [
      // 0x53 <mode> <effect>: dynamic color mode (3), effect number
      protocol.frames.modeEffect(protocol.MODES.DYNAMIC_COLOR, effectNumber, o),
    ];
    if (typeof opts.speed === 'number') {
      frames.push(protocol.frames.speed(opts.speed, o));
    }
    if (typeof opts.length === 'number') {
      frames.push(protocol.frames.effectLength(opts.length, o));
    }
    if (typeof opts.direction === 'boolean') {
      frames.push(protocol.frames.direction(opts.direction, o));
    }
    if (typeof opts.loop === 'boolean') {
      frames.push(protocol.frames.loop(opts.loop, o));
    }
    return this.sendFrames(deviceCode, frames);
  }

  /** Set effect speed (1-255, smaller = faster on most firmware). */
  async setSpeed(deviceCode, speed, opts) {
    return this.sendFrame(deviceCode, protocol.frames.speed(speed, this._fopts(deviceCode, opts)));
  }

  /** Set effect pixel length (1-255). */
  async setEffectLength(deviceCode, length, opts) {
    return this.sendFrame(deviceCode, protocol.frames.effectLength(length, this._fopts(deviceCode, opts)));
  }

  /** Reverse effect direction. */
  async setDirection(deviceCode, reversed, opts) {
    return this.sendFrame(deviceCode, protocol.frames.direction(reversed, this._fopts(deviceCode, opts)));
  }

  /** Play/pause the current effect. */
  async setEffectPlaying(deviceCode, playing, opts) {
    return this.sendFrame(deviceCode, protocol.frames.playPause(playing, this._fopts(deviceCode, opts)));
  }

  /** Loop effect list on/off. */
  async setEffectLoop(deviceCode, loop, opts) {
    return this.sendFrame(deviceCode, protocol.frames.loop(loop, this._fopts(deviceCode, opts)));
  }

  /** Set white/CCT channels: cold 0-255, warm 0-255 (static mode). */
  async setCct(deviceCode, cold, warm, opts) {
    return this.sendFrame(deviceCode, protocol.frames.cctStatic(cold, warm, this._fopts(deviceCode, opts)));
  }

  /**
   * Send a state query frame (cmd 0x02). The device's answer comes back
   * synchronously in the HTTP response — see getState().
   */
  async queryState(deviceCode, opts) {
    return this.sendFrame(deviceCode, protocol.frames.stateQuery(this._fopts(deviceCode, opts)));
  }

  /**
   * Read the full state of a device (verified against a live SP528E):
   * sends the state query frame and parses the status frame that the cloud
   * relay returns in the response `payload`.
   *
   * @param {string} deviceCode
   * @param {object} [opts] { model: <number>, raw: bool }
   * @returns {Promise<object|null>} parsed status
   *   { firmware, wifiSsid, wifiIp, moduleId, status: { power, mode,
   *     modeName, effect, speed, brightness, ... }, blocks, raw }
   */
  async getState(deviceCode, opts) {
    const o = Object.assign({}, opts || {});
    const model = this._modelFor(deviceCode, o);
    const res = await this.queryState(deviceCode, o);
    const payload = envelopePayload(res);
    if (!payload || typeof payload !== 'string') {
      // no answer (device offline / relay returned success without data)
      return null;
    }
    const parsed = protocol.parseStateFrame(payload, { model });
    // cache the dim level (brightness percent -> 0-255) for setSolidColor()
    if (parsed && parsed.status && typeof parsed.status.brightness === 'number') {
      this._dimLevels.set(
        String(deviceCode).toLowerCase(),
        Math.min(255, Math.round((parsed.status.brightness * 255) / 100))
      );
    }
    return parsed;
  }

  /**
   * Sync the device clock (cloud relays a time frame to the device).
   * Optional helper; the app does this after connecting.
   */
  async timeSync(deviceCode) {
    const now = new Date();
    return this._userPost('/user/device/time-sync', {
      deviceCode,
      year: now.getFullYear(),
      month: now.getMonth() + 1,
      day: now.getDate(),
      weekday: now.getDay(),
    });
  }
}

module.exports = {
  BanlanXClient,
  BanlanXError,
  spOpenSignature,
  banlanxPasswordHash,
  ERROR_CODES,
  OPEN_API_BASE,
  USER_API_BASE,
  ACCESS_KEY,
  HMAC_SECRET,
  APP_NAME,
  protocol,
};
