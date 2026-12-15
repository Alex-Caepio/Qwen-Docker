/**
 * Minimal dependency-free RFB 3.8 (VNC) client for HTML5 Canvas over WebSocket.
 * Supports Raw (0), CopyRect (1), Zlib (6), DesktopSize (-223), ExtendedDesktopSize (-308),
 * pointer/keyboard input, clipboard CutText, and stream pause/resume.
 */

const SPECIAL_KEYSYMS = Object.freeze({
  Backspace: 0xff08,
  Tab: 0xff09,
  Enter: 0xff0d,
  Pause: 0xff13,
  ScrollLock: 0xff14,
  Escape: 0xff1b,
  Delete: 0xffff,
  Home: 0xff50,
  ArrowLeft: 0xff51,
  ArrowUp: 0xff52,
  ArrowRight: 0xff53,
  ArrowDown: 0xff54,
  PageUp: 0xff55,
  PageDown: 0xff56,
  End: 0xff57,
  PrintScreen: 0xff61,
  Insert: 0xff63,
  ContextMenu: 0xff67,
  NumLock: 0xff7f,
  F1: 0xffbe,
  F2: 0xffbf,
  F3: 0xffc0,
  F4: 0xffc1,
  F5: 0xffc2,
  F6: 0xffc3,
  F7: 0xffc4,
  F8: 0xffc5,
  F9: 0xffc6,
  F10: 0xffc7,
  F11: 0xffc8,
  F12: 0xffc9,
  CapsLock: 0xffe5,
});

const MODIFIER_KEYSYMS = Object.freeze({
  Shift: [0xffe1, 0xffe2],
  Control: [0xffe3, 0xffe4],
  Meta: [0xffeb, 0xffec],
  Alt: [0xffe9, 0xffea],
  AltGraph: [0xfe03, 0xfe03],
});

/**
 * Map a DOM KeyboardEvent to an X11 keysym, handling Latin-1, Cyrillic/Unicode,
 * and Ctrl+Key fallback when OS input layout is non-Latin (e.g. Russian).
 */
export function domEventToKeysym(ev) {
  if (!ev || typeof ev.key !== "string" || !ev.key) return 0;
  if (ev.key === "Dead" || ev.key === "Process" || ev.key === "Unidentified") return 0;

  if (Object.prototype.hasOwnProperty.call(SPECIAL_KEYSYMS, ev.key)) {
    return SPECIAL_KEYSYMS[ev.key];
  }
  if (Object.prototype.hasOwnProperty.call(MODIFIER_KEYSYMS, ev.key)) {
    const pair = MODIFIER_KEYSYMS[ev.key];
    return ev.location === 2 ? pair[1] : pair[0];
  }

  // Fallback for shortcuts like Ctrl+C / Ctrl+V / Ctrl+A when Russian/Cyrillic layout is active
  if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && typeof ev.code === "string") {
    const match = /^Key([A-Z])$/.exec(ev.code);
    if (match) {
      const ch = ev.shiftKey ? match[1] : match[1].toLowerCase();
      return ch.codePointAt(0);
    }
  }

  const chars = Array.from(ev.key);
  if (chars.length === 1) {
    const cp = chars[0].codePointAt(0);
    if (cp >= 0x20 && cp <= 0x7e) return cp;
    if (cp >= 0xa0 && cp <= 0xff) return cp;
    if (cp >= 0x0100) return 0x01000000 | cp;
  }
  return 0;
}

/**
 * Return true iff every code point fits within ISO-8859-1 (Latin-1) for RFB ClientCutText.
 * @param {string} text
 * @returns {boolean}
 */
export function isPureLatin1(text) {
  if (typeof text !== "string") return false;
  for (const ch of text) {
    if (ch.codePointAt(0) > 0xff) return false;
  }
  return true;
}

class AsyncByteQueue {
  constructor() {
    this._chunks = [];
    this._total = 0;
    this._waiter = null;
    this._closedErr = null;
  }

  push(chunk) {
    if (this._closedErr || !chunk || chunk.byteLength === 0) return;
    this._chunks.push(chunk);
    this._total += chunk.byteLength;
    this._maybeResolve();
  }

  fail(err) {
    if (this._closedErr) return;
    this._closedErr = err || new Error("Stream closed");
    if (this._waiter) {
      const w = this._waiter;
      this._waiter = null;
      w.reject(this._closedErr);
    }
  }

  _take(n) {
    const out = new Uint8Array(n);
    let offset = 0;
    while (offset < n) {
      const head = this._chunks[0];
      const need = n - offset;
      if (head.byteLength <= need) {
        out.set(head, offset);
        offset += head.byteLength;
        this._chunks.shift();
      } else {
        out.set(head.subarray(0, need), offset);
        this._chunks[0] = head.subarray(need);
        offset += need;
      }
    }
    this._total -= n;
    return out;
  }

  _maybeResolve() {
    if (this._waiter && this._total >= this._waiter.need) {
      const w = this._waiter;
      this._waiter = null;
      w.resolve(this._take(w.need));
    }
  }

  readExact(n) {
    if (n === 0) return Promise.resolve(new Uint8Array(0));
    if (this._total >= n) {
      return Promise.resolve(this._take(n));
    }
    if (this._closedErr) {
      return Promise.reject(this._closedErr);
    }
    return new Promise((resolve, reject) => {
      this._waiter = { need: n, resolve, reject };
    });
  }

  async readU8() {
    const b = await this.readExact(1);
    return b[0];
  }

  async readU16() {
    const b = await this.readExact(2);
    return (b[0] << 8) | b[1];
  }

  async readU32() {
    const b = await this.readExact(4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, false);
  }

  async readI32() {
    const b = await this.readExact(4);
    return new DataView(b.buffer, b.byteOffset, 4).getInt32(0, false);
  }
}

class PersistentZlibDecoder {
  constructor() {
    this._ds = new DecompressionStream("deflate");
    this._writer = this._ds.writable.getWriter();
    this._reader = this._ds.readable.getReader();
    this._out = new AsyncByteQueue();
    this._closing = false;
    this._pump();
  }

  async _pump() {
    try {
      while (!this._closing) {
        const { value, done } = await this._reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          this._out.push(value);
        }
      }
      if (!this._closing) {
        this._out.fail(new Error("Zlib stream ended unexpectedly"));
      }
    } catch (err) {
      if (!this._closing) {
        this._out.fail(err);
      }
    }
  }

  async decompress(compressedChunk, expectedRawBytes) {
    if (this._closing) throw new Error("Zlib decoder closed");
    const writePromise = this._writer.write(compressedChunk).catch((err) => {
      if (!this._closing) throw err;
    });
    const out = await this._out.readExact(expectedRawBytes);
    await writePromise;
    return out;
  }

  close() {
    if (this._closing) return;
    this._closing = true;
    this._out.fail(new Error("VNC disconnected"));
    // RFB uses Z_SYNC_FLUSH without Z_FINISH; writer.close() throws Z_BUF_ERROR in Node/Chrome.
    try {
      this._writer.abort().catch(() => {});
    } catch {
      // Ignore sync abort errors during teardown
    }
    try {
      this._reader.cancel().catch(() => {});
    } catch {
      // Ignore sync cancel errors during teardown
    }
  }
}

/**
 * Lightweight RFB 3.8 WebSocket client rendering directly to a 2D HTML5 Canvas.
 */
export class VncClient {
  constructor(canvas, options = {}) {
    this.canvas = canvas;
    this.ctx = canvas ? canvas.getContext("2d") : null;
    this.options = options;
    this.readOnly = Boolean(options.readOnly);

    this._ws = null;
    this._queue = null;
    this._zlib = null;
    this._paused = false;
    this._ready = false;
    this._state = "disconnected";
    this._generation = 0;

    this._width = 0;
    this._height = 0;
    this._pixelFormat = {
      bpp: 32,
      depth: 24,
      bigEndian: 0,
      trueColor: 1,
      redMax: 255,
      greenMax: 255,
      blueMax: 255,
      redShift: 0,
      greenShift: 8,
      blueShift: 16,
    };
    this._pressedKeysyms = new Set();
    this._latinDecoder = new TextDecoder("latin1");
    this._utf8Decoder = new TextDecoder("utf-8", { fatal: false });
  }

  get state() {
    return this._state;
  }

  get width() {
    return this._width;
  }

  get height() {
    return this._height;
  }

  _setState(nextState, detail = "") {
    this._state = nextState;
    if (typeof this.options.onStateChange === "function") {
      try {
        this.options.onStateChange(nextState, detail);
      } catch {
        // Ignore UI listener errors
      }
    }
  }

  _emitError(err) {
    const message = err instanceof Error ? err.message : String(err || "VNC error");
    this._setState("error", message);
    if (typeof this.options.onError === "function") {
      try {
        this.options.onError(message);
      } catch {
        // Ignore UI listener errors
      }
    }
  }

  setReadOnly(flag) {
    const next = Boolean(flag);
    if (next && !this.readOnly) {
      this.releaseAllKeys();
    }
    this.readOnly = next;
  }

  setPaused(paused) {
    const next = Boolean(paused);
    if (next === this._paused) return;
    this._paused = next;
    if (!next && this._ready) {
      this._sendFramebufferUpdateRequest(false);
    }
  }

  connect(wsUrl) {
    this.disconnect();
    if (!wsUrl || typeof globalThis.WebSocket !== "function") {
      this._emitError("WebSocket недоступен");
      return;
    }

    const gen = ++this._generation;
    const queue = new AsyncByteQueue();
    this._queue = queue;
    this._ready = false;
    this._paused = false;
    this._pressedKeysyms.clear();
    this._setState("connecting");

    const ws = new globalThis.WebSocket(wsUrl);
    ws.binaryType = "arraybuffer";
    this._ws = ws;

    ws.onopen = () => {
      if (this._generation !== gen) return;
      this._setState("handshaking");
      this._runSession(gen, ws, queue).catch((err) => {
        if (this._generation !== gen) return;
        this._emitError(err);
        this.disconnect();
      });
    };

    ws.onmessage = (ev) => {
      if (this._generation !== gen) return;
      if (ev.data instanceof ArrayBuffer) {
        queue.push(new Uint8Array(ev.data));
      } else if (ArrayBuffer.isView(ev.data)) {
        queue.push(new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength));
      } else if (ev.data && typeof ev.data.arrayBuffer === "function") {
        ev.data
          .arrayBuffer()
          .then((buf) => {
            if (this._generation === gen) queue.push(new Uint8Array(buf));
          })
          .catch(() => {});
      }
    };

    ws.onerror = () => {
      if (this._generation !== gen) return;
      queue.fail(new Error("Ошибка WebSocket-соединения с браузером"));
    };

    ws.onclose = (ev) => {
      if (this._generation !== gen) return;
      queue.fail(new Error(ev?.reason || "Соединение с браузером закрыто"));
      this._cleanupResources();
      if (this._state !== "error") {
        this._setState("disconnected", ev?.reason || "");
      }
    };
  }

  disconnect() {
    this._generation += 1;
    this.releaseAllKeys();
    const ws = this._ws;
    const queue = this._queue;
    this._cleanupResources();
    if (queue) {
      queue.fail(new Error("Disconnected"));
    }
    if (ws) {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        if (ws.readyState === 0 || ws.readyState === 1) {
          ws.close(1000, "Client disconnect");
        }
      } catch {
        // Ignore close errors
      }
    }
    if (this._state !== "disconnected") {
      this._setState("disconnected");
    }
  }

  _cleanupResources() {
    this._ready = false;
    this._ws = null;
    this._queue = null;
    if (this._zlib) {
      this._zlib.close();
      this._zlib = null;
    }
  }

  _sendRaw(bytes) {
    if (!this._ws || this._ws.readyState !== 1) return false;
    this._ws.send(bytes);
    return true;
  }

  async _runSession(gen, ws, q) {
    // 1) ProtocolVersion handshake (12 bytes: "RFB 003.008\n")
    const versionBytes = await q.readExact(12);
    if (this._generation !== gen) return;
    const verStr = this._latinDecoder.decode(versionBytes);
    if (!verStr.startsWith("RFB ")) {
      throw new Error(`Некорректный заголовок RFB: ${verStr.trim()}`);
    }
    const major = Number.parseInt(verStr.slice(4, 7), 10);
    const minor = Number.parseInt(verStr.slice(8, 11), 10);
    const use33 = major === 3 && minor < 7;
    const clientVer = use33 ? "RFB 003.003\n" : major === 3 && minor === 7 ? "RFB 003.007\n" : "RFB 003.008\n";
    this._sendRaw(new TextEncoder().encode(clientVer));

    // 2) Security negotiation
    if (use33) {
      const secType = await q.readU32();
      if (secType === 0) {
        const reasonLen = await q.readU32();
        const reasonBytes = await q.readExact(reasonLen);
        throw new Error(this._utf8Decoder.decode(reasonBytes) || "VNC auth rejected");
      }
      if (secType !== 1) {
        throw new Error(`Неподдерживаемый тип авторизации RFB 3.3: ${secType}`);
      }
    } else {
      const numTypes = await q.readU8();
      if (numTypes === 0) {
        const reasonLen = await q.readU32();
        const reasonBytes = await q.readExact(reasonLen);
        throw new Error(this._utf8Decoder.decode(reasonBytes) || "VNC handshake failed");
      }
      const types = await q.readExact(numTypes);
      if (!types.includes(1)) {
        throw new Error("Сервер VNC требует неподдерживаемый тип авторизации");
      }
      this._sendRaw(new Uint8Array([1])); // None auth over local root-only UDS

      if (minor >= 8) {
        const secResult = await q.readU32();
        if (secResult !== 0) {
          let detail = "VNC SecurityResult failed";
          try {
            const reasonLen = await q.readU32();
            const reasonBytes = await q.readExact(reasonLen);
            detail = this._utf8Decoder.decode(reasonBytes) || detail;
          } catch {
            // Optional reason string
          }
          throw new Error(detail);
        }
      }
    }

    // 3) ClientInit (shared = 1) & ServerInit
    this._sendRaw(new Uint8Array([1]));
    const width = await q.readU16();
    const height = await q.readU16();
    const pfBytes = await q.readExact(16);
    const nameLen = await q.readU32();
    const nameBytes = await q.readExact(nameLen);
    if (this._generation !== gen) return;

    const pfView = new DataView(pfBytes.buffer, pfBytes.byteOffset, 16);
    this._pixelFormat = {
      bpp: pfBytes[0],
      depth: pfBytes[1],
      bigEndian: pfBytes[2],
      trueColor: pfBytes[3],
      redMax: pfView.getUint16(4, false),
      greenMax: pfView.getUint16(6, false),
      blueMax: pfView.getUint16(8, false),
      redShift: pfBytes[10],
      greenShift: pfBytes[11],
      blueShift: pfBytes[12],
    };

    const desktopName = this._utf8Decoder.decode(nameBytes);
    this._applyResize(width, height, desktopName);

    // 4) Configure deterministic 32-bpp RGBX little-endian + Encodings + initial full update
    this._sendSetPixelFormatRgbx();
    this._sendSetEncodings();

    this._ready = true;
    this._setState("connected", desktopName);
    this._sendFramebufferUpdateRequest(false);

    // 5) Server-to-client message pump
    while (this._generation === gen && this._ws === ws) {
      const msgType = await q.readU8();
      if (this._generation !== gen) return;

      if (msgType === 0) {
        await q.readU8(); // padding
        const numRects = await q.readU16();
        for (let i = 0; i < numRects; i++) {
          const rx = await q.readU16();
          const ry = await q.readU16();
          const rw = await q.readU16();
          const rh = await q.readU16();
          const encoding = await q.readI32();
          await this._handleRectangle(q, rx, ry, rw, rh, encoding);
        }
        if (this._generation === gen && this._ready && !this._paused) {
          this._sendFramebufferUpdateRequest(true);
        }
      } else if (msgType === 1) {
        // SetColourMapEntries (unused in TrueColor, skip cleanly)
        await q.readU8();
        await q.readU16();
        const numColors = await q.readU16();
        await q.readExact(numColors * 6);
      } else if (msgType === 2) {
        if (typeof this.options.onBell === "function") {
          this.options.onBell();
        }
      } else if (msgType === 3) {
        await q.readExact(3);
        const len = await q.readU32();
        const textBytes = await q.readExact(len);
        if (typeof this.options.onClipboard === "function") {
          this.options.onClipboard(this._latinDecoder.decode(textBytes));
        }
      } else {
        throw new Error(`Неизвестный тип сообщения RFB: ${msgType}`);
      }
    }
  }

  _applyResize(width, height, desktopName = "") {
    if (width <= 0 || height <= 0) return;
    this._width = width;
    this._height = height;
    if (this.canvas) {
      this.canvas.width = width;
      this.canvas.height = height;
    }
    if (typeof this.options.onResize === "function") {
      try {
        this.options.onResize(width, height, desktopName);
      } catch {
        // Ignore listener errors
      }
    }
  }

  _sendSetPixelFormatRgbx() {
    const buf = new Uint8Array(20);
    const dv = new DataView(buf.buffer);
    buf[0] = 0; // SetPixelFormat
    buf[4] = 32; // bits-per-pixel
    buf[5] = 24; // depth
    buf[6] = 0;  // little-endian
    buf[7] = 1;  // true-color
    dv.setUint16(8, 255, false);
    dv.setUint16(10, 255, false);
    dv.setUint16(12, 255, false);
    buf[14] = 0;  // red-shift
    buf[15] = 8;  // green-shift
    buf[16] = 16; // blue-shift
    this._pixelFormat = {
      bpp: 32,
      depth: 24,
      bigEndian: 0,
      trueColor: 1,
      redMax: 255,
      greenMax: 255,
      blueMax: 255,
      redShift: 0,
      greenShift: 8,
      blueShift: 16,
    };
    this._sendRaw(buf);
  }

  _sendSetEncodings() {
    const encodings =
      typeof globalThis.DecompressionStream === "function"
        ? [6, 1, 0, -223, -308] // Zlib, CopyRect, Raw, DesktopSize, ExtendedDesktopSize
        : [1, 0, -223, -308];
    const buf = new Uint8Array(4 + encodings.length * 4);
    const dv = new DataView(buf.buffer);
    buf[0] = 2; // SetEncodings
    dv.setUint16(2, encodings.length, false);
    for (let i = 0; i < encodings.length; i++) {
      dv.setInt32(4 + i * 4, encodings[i], false);
    }
    this._sendRaw(buf);
  }

  _sendFramebufferUpdateRequest(incremental) {
    if (!this._ready || this._width <= 0 || this._height <= 0) return;
    const buf = new Uint8Array(10);
    const dv = new DataView(buf.buffer);
    buf[0] = 3;
    buf[1] = incremental ? 1 : 0;
    dv.setUint16(2, 0, false);
    dv.setUint16(4, 0, false);
    dv.setUint16(6, this._width, false);
    dv.setUint16(8, this._height, false);
    this._sendRaw(buf);
  }

  async _handleRectangle(q, x, y, w, h, encoding) {
    if (encoding === -223) {
      // DesktopSize
      this._applyResize(w, h);
      return;
    }
    if (encoding === -308) {
      // ExtendedDesktopSize
      const numScreens = await q.readU8();
      await q.readExact(3);
      await q.readExact(numScreens * 16);
      this._applyResize(w, h);
      return;
    }

    const bytesPerPixel = Math.max(1, this._pixelFormat.bpp >> 3);
    const rawLen = w * h * bytesPerPixel;

    if (encoding === 0) {
      const raw = await q.readExact(rawLen);
      this._drawRawPixels(x, y, w, h, raw);
      return;
    }

    if (encoding === 1) {
      const srcX = await q.readU16();
      const srcY = await q.readU16();
      if (this.ctx && typeof this.ctx.drawImage === "function" && w > 0 && h > 0) {
        this.ctx.drawImage(this.canvas, srcX, srcY, w, h, x, y, w, h);
      }
      return;
    }

    if (encoding === 6) {
      const compLen = await q.readU32();
      const compBytes = await q.readExact(compLen);
      if (!this._zlib) {
        this._zlib = new PersistentZlibDecoder();
      }
      const raw = await this._zlib.decompress(compBytes, rawLen);
      this._drawRawPixels(x, y, w, h, raw);
      return;
    }

    throw new Error(`Неподдерживаемое кодирование RFB: ${encoding}`);
  }

  _drawRawPixels(x, y, w, h, raw) {
    if (!this.ctx || w <= 0 || h <= 0) return;
    if (x + w > this._width || y + h > this._height) return;

    const img = this.ctx.createImageData(w, h);
    const dst = img.data;
    const pf = this._pixelFormat;
    const count = w * h;

    if (
      pf.bpp === 32 &&
      !pf.bigEndian &&
      pf.redShift === 0 &&
      pf.greenShift === 8 &&
      pf.blueShift === 16
    ) {
      for (let i = 0; i < count * 4; i += 4) {
        dst[i] = raw[i];
        dst[i + 1] = raw[i + 1];
        dst[i + 2] = raw[i + 2];
        dst[i + 3] = 255;
      }
    } else {
      const bytesPerPixel = Math.max(1, pf.bpp >> 3);
      const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      const le = !pf.bigEndian;
      for (let p = 0; p < count; p++) {
        let px = 0;
        if (bytesPerPixel === 4) {
          px = dv.getUint32(p * 4, le);
        } else if (bytesPerPixel === 2) {
          px = dv.getUint16(p * 2, le);
        } else {
          px = raw[p];
        }
        const di = p * 4;
        dst[di] = Math.round((((px >>> pf.redShift) & pf.redMax) * 255) / (pf.redMax || 1));
        dst[di + 1] = Math.round((((px >>> pf.greenShift) & pf.greenMax) * 255) / (pf.greenMax || 1));
        dst[di + 2] = Math.round((((px >>> pf.blueShift) & pf.blueMax) * 255) / (pf.blueMax || 1));
        dst[di + 3] = 255;
      }
    }

    this.ctx.putImageData(img, x, y);
  }

  sendPointerEvent(x, y, buttonMask) {
    if (this.readOnly || !this._ready || this._width <= 0 || this._height <= 0) return;
    const cx = Math.max(0, Math.min(this._width - 1, Math.round(x)));
    const cy = Math.max(0, Math.min(this._height - 1, Math.round(y)));
    const buf = new Uint8Array(6);
    const dv = new DataView(buf.buffer);
    buf[0] = 5;
    buf[1] = buttonMask & 0xff;
    dv.setUint16(2, cx, false);
    dv.setUint16(4, cy, false);
    this._sendRaw(buf);
  }

  sendKeyEvent(keysym, down) {
    if (this.readOnly || !this._ready || !keysym) return;
    if (down) {
      this._pressedKeysyms.add(keysym);
    } else {
      this._pressedKeysyms.delete(keysym);
    }
    const buf = new Uint8Array(8);
    const dv = new DataView(buf.buffer);
    buf[0] = 4;
    buf[1] = down ? 1 : 0;
    dv.setUint32(4, keysym >>> 0, false);
    this._sendRaw(buf);
  }

  releaseAllKeys() {
    if (!this._pressedKeysyms.size) return;
    const held = Array.from(this._pressedKeysyms);
    this._pressedKeysyms.clear();
    if (!this._ready || !this._ws || this._ws.readyState !== 1) return;
    for (const keysym of held) {
      const buf = new Uint8Array(8);
      const dv = new DataView(buf.buffer);
      buf[0] = 4;
      buf[1] = 0;
      dv.setUint32(4, keysym >>> 0, false);
      this._sendRaw(buf);
    }
  }

  sendClientCutText(text) {
    if (this.readOnly || !this._ready || typeof text !== "string") return;
    const bytes = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      bytes[i] = code <= 0xff ? code : 0x3f;
    }
    const buf = new Uint8Array(8 + bytes.length);
    const dv = new DataView(buf.buffer);
    buf[0] = 6;
    dv.setUint32(4, bytes.length, false);
    buf.set(bytes, 8);
    this._sendRaw(buf);
  }

  /**
   * Type arbitrary Unicode text via RFB KeyEvent pairs (using X11 keysyms / 0x01000000|cp)
   * so Cyrillic and non-Latin-1 text pastes reliably across VNC.
   * @param {string} text
   */
  typeUnicodeText(text) {
    if (this.readOnly || !this._ready || typeof text !== "string" || !text) return;
    const chars = Array.from(text);
    for (let i = 0; i < chars.length; i++) {
      const ch = chars[i];
      if (ch === "\r") {
        if (chars[i + 1] === "\n") i += 1;
        this.sendKeyEvent(0xff0d, true);
        this.sendKeyEvent(0xff0d, false);
        continue;
      }
      if (ch === "\n") {
        this.sendKeyEvent(0xff0d, true);
        this.sendKeyEvent(0xff0d, false);
        continue;
      }
      if (ch === "\t") {
        this.sendKeyEvent(0xff09, true);
        this.sendKeyEvent(0xff09, false);
        continue;
      }
      const cp = ch.codePointAt(0);
      let keysym = 0;
      if ((cp >= 0x20 && cp <= 0x7e) || (cp >= 0xa0 && cp <= 0xff)) {
        keysym = cp;
      } else if (cp >= 0x0100) {
        keysym = 0x01000000 | cp;
      }
      if (keysym) {
        this.sendKeyEvent(keysym, true);
        this.sendKeyEvent(keysym, false);
      }
    }
  }
}
