/* Reads QR codes from the camera. Decoding is btc-datagen's WebAssembly build of k_quirc
 * and cUR, the same libraries that SeedSigner's ESP32 firmware uses.
 */
import { ready, qrDecodeGray, UrPsbtDecoder, UR_OK, urStateIsTerminal } from './lib/ssqr.js';

// Only the middle square of the picture is decoded, at up to this many pixels a side. A
// SHRINCS frame has about 93 modules a side and needs at least 3 pixels for each.
const MAX_SIDE = 1080;
// k_quirc often misses a large code at one size and reads the same picture at another, so
// these shares of the full size are tried until one works.
const SCALES = [0.74, 1, 0.56];
const READS_PER_SECOND = 12;

export class Scanner {
  /* onText(text) gets each QR code that is read, and returns true to stop. */
  constructor(video, onText) {
    this.video = video;
    this.onText = onText;
    this.canvas = document.createElement('canvas');
    this.context = this.canvas.getContext('2d', { willReadFrequently: true });
  }

  async start() {
    await ready();
    this.stream = await navigator.mediaDevices.getUserMedia({
      audio: false,
      video: { facingMode: { ideal: 'environment' }, width: { ideal: 1920 }, height: { ideal: 1080 } },
    });
    this.video.srcObject = this.stream;
    await this.video.play();
    this.timer = setInterval(() => this.read(), 1000 / READS_PER_SECOND);
  }

  stop() {
    clearInterval(this.timer);
    if (this.stream) this.stream.getTracks().forEach((track) => track.stop());
    this.video.srcObject = null;
  }

  read() {
    const { videoWidth: width, videoHeight: height } = this.video;
    if (!width) return;
    const square = Math.min(width, height);
    const full = Math.min(square, MAX_SIDE);
    if (this.canvas.width !== full) this.canvas.width = this.canvas.height = full;
    for (const scale of SCALES) {
      const side = Math.round(full * scale);
      this.context.drawImage(this.video, (width - square) / 2, (height - square) / 2, square, square, 0, 0, side, side);
      const texts = this.decode(side);
      for (const text of texts) {
        if (this.onText(text)) {
          this.stop();
          return;
        }
      }
      if (texts.length) return;
    }
  }

  decode(side) {
    const { data } = this.context.getImageData(0, 0, side, side);
    const gray = new Uint8Array(side * side);
    for (let i = 0, p = 0; i < gray.length; i++, p += 4) {
      gray[i] = (data[p] * 77 + data[p + 1] * 150 + data[p + 2] * 29) >> 8;
    }
    return qrDecodeGray(gray, side, side);
  }
}

/* Puts an animated ur:crypto-psbt back together. */
export class PsbtCollector {
  constructor() {
    this.decoder = new UrPsbtDecoder();
  }

  /* Returns the psbt once it is complete, and null until then. */
  add(text) {
    const state = this.decoder.receive(text);
    if (state === UR_OK) return this.decoder.psbt();
    if (urStateIsTerminal(state)) {
      // The frames did not belong together: start again
      this.decoder.free();
      this.decoder = new UrPsbtDecoder();
    }
    return null;
  }

  get progress() {
    return { received: this.decoder.received, expected: this.decoder.expected };
  }
}
