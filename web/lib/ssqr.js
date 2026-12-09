/* Typed wrapper over the WASM module built by tools/wasm/build.sh.
 *
 * Everything that crosses the JS/C boundary is copied out of the heap before it
 * is handed back, and every handle owns an explicit free(). WASM memory can be
 * *reallocated* under you when the heap grows (ALLOW_MEMORY_GROWTH detaches the
 * old ArrayBuffer), so a Uint8Array view into `HEAPU8` that outlives a single
 * call is a use-after-free waiting for a big enough allocation. The one place
 * that deliberately holds a live view is the camera path, and it re-derives it
 * on every frame.
 *
 * An ES module rather than a global, so the parity test in node and the site in
 * the browser load exactly the same file. The site reaches it from the classic
 * app.js with a dynamic import().
 */
import createSSQR from './vendor/ssqr.js';

let modulePromise = null;
let mod = null;

/** Load (once) and return the raw emscripten module. */
export function ready() {
  if (!modulePromise) modulePromise = createSSQR().then((m) => { mod = m; return m; });
  return modulePromise;
}

/** True once ready() has resolved, so callers can branch without awaiting. */
export function isReady() { return mod !== null; }

/* ---------- UR decoder states (mirrors ur_decoder.h) ----------------------- */

/* UR_DECODER_OK is 0. A `if (state)` test therefore reads "not finished" as
 * success and vice versa. Compare against these names, never truthiness. */
export const UR_OK = 0;
export const UR_PROCESSING = 1;
export const UR_NO_RESULT = 2;
export const UR_ERROR_BASE = 16;

export function urStateIsError(state) { return state >= UR_ERROR_BASE; }
export function urStateIsTerminal(state) {
  return state === UR_OK || state === UR_NO_RESULT
    || state === UR_ERROR_BASE + 6;   // INVALID_CHECKSUM
}

/* ---------- helpers ------------------------------------------------------- */

function withCString(str, fn) {
  const ptr = mod.stringToNewUTF8(str);
  try { return fn(ptr); } finally { mod._free(ptr); }
}

function withBytes(bytes, fn) {
  const ptr = mod._malloc(bytes.length);
  try {
    mod.HEAPU8.set(bytes, ptr);
    return fn(ptr, bytes.length);
  } finally { mod._free(ptr); }
}

/* Several byte arrays in one allocation; fn gets one pointer per array. */
function withAllBytes(arrays, fn) {
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const base = mod._malloc(Math.max(total, 1));
  try {
    const ptrs = [];
    let offset = base;
    for (const a of arrays) {
      mod.HEAPU8.set(a, offset);
      ptrs.push(offset);
      offset += a.length;
    }
    return fn(...ptrs);
  } finally { mod._free(base); }
}

/* ---------- UR encoding --------------------------------------------------- */

/* A live ur:crypto-psbt fountain over one PSBT.
 *
 * This is the whole point of the WASM build: the encoder keeps producing
 * distinct parts forever, so the animation never loops the way a pre-generated
 * frame list has to. Parts 1..seqLen are the pure message fragments; everything
 * after is a fresh XOR of a pseudorandom subset, with a sequence number that
 * keeps climbing: exactly what Sparrow puts on screen. */
export class UrPsbtEncoder {
  constructor(psbtBytes, maxFragmentLen, firstSeqNum = 0) {
    this.ptr = withBytes(psbtBytes, (ptr, len) =>
      mod._ssqr_enc_new(ptr, len, maxFragmentLen, firstSeqNum));
    if (!this.ptr) throw new Error('UR encoder could not be created');
    this.seqLen = mod._ssqr_enc_seq_len(this.ptr);
    this.isSinglePart = mod._ssqr_enc_is_single_part(this.ptr) === 1;
    this.seqNum = firstSeqNum;
  }

  /* The next UR part, UPPERCASE.
   *
   * cUR upper-cases inside encode_uri() rather than leaving it to the caller:
   * the same transform Sparrow and SeedSigner apply just before QR encoding, to
   * reach the QR alphanumeric mode. Python's common/ur2 defers it to
   * common/qr.py instead, which is why the parity test compares
   * case-insensitively: same bytewords, different point in the pipeline. UR is
   * case-insensitive on the wire, so nothing downstream cares. */
  next() {
    const ptr = mod._ssqr_enc_next_part(this.ptr);
    if (!ptr) throw new Error('UR encoder returned no part');
    try {
      this.seqNum++;
      return mod.UTF8ToString(ptr);
    } finally { mod._ssqr_free(ptr); }
  }

  free() {
    if (this.ptr) { mod._ssqr_enc_free(this.ptr); this.ptr = 0; }
  }
}

/* ---------- UR decoding --------------------------------------------------- */

export class UrPsbtDecoder {
  constructor() {
    this.ptr = mod._ssqr_dec_new();
    if (!this.ptr) throw new Error('UR decoder could not be created');
  }

  /** Feed one scanned part; returns the decoder state (see UR_* above). */
  receive(part) {
    return withCString(part, (ptr) => mod._ssqr_dec_receive(this.ptr, ptr));
  }

  get state() { return mod._ssqr_dec_state(this.ptr); }
  /** Total pure fragments this message was split into (0 until the first part). */
  get expected() { return mod._ssqr_dec_expected(this.ptr); }
  /** Unique fragments recovered, including ones solved out of mixed frames. */
  get received() { return mod._ssqr_dec_received(this.ptr); }
  /** Every part accepted, mixed ones included. */
  get processed() { return mod._ssqr_dec_processed(this.ptr); }
  /** 0..1, weighted so mixed frames still move the bar. */
  get percent() { return mod._ssqr_dec_percent(this.ptr); }

  /** The reassembled raw PSBT, or null if not finished. */
  psbt() {
    const len = mod._ssqr_dec_psbt(this.ptr);
    if (len < 0) return null;
    const ptr = mod._ssqr_dec_psbt_ptr();
    return mod.HEAPU8.slice(ptr, ptr + len);
  }

  free() {
    if (this.ptr) { mod._ssqr_dec_free(this.ptr); this.ptr = 0; }
  }
}

/* What a UR fountain over this PSBT needs before it starts: how many pure
 * fragments there are, and the largest symbol it will ever show, so the canvas can
 * lock one module scale for the whole animation. The browser's twin of
 * ur_runtime_spec in tools/build_site.py, for a PSBT made in the page (the
 * fresh-key mode); the round-trip test holds the two to the same answer.
 *
 * The ceiling is measured by rasterizing a real part at `ceilingSeq`, and part 1
 * too, because a single-part UR has no fountain header and is the smaller one. */
export function urRuntimeSpec(psbtBytes, maxFragment, minFragment, ceilingSeq) {
  const first = new UrPsbtEncoder(psbtBytes, maxFragment);
  try {
    const head = qrEncode(first.next().toUpperCase());
    const spec = { runtime: true, max_fragment: maxFragment, min_fragment: minFragment,
                   count: 1, modules: head.m, version: head.v };
    if (first.isSinglePart) return spec;
    const far = new UrPsbtEncoder(psbtBytes, maxFragment, ceilingSeq);
    try {
      const tail = qrEncode(far.next().toUpperCase());
      return { ...spec, count: first.seqLen, modules: Math.max(head.m, tail.m),
               version: Math.max(head.v, tail.v) };
    } finally { far.free(); }
  } finally { first.free(); }
}

/* ---------- QR encoding --------------------------------------------------- */

/* Whose mask choice a QR reproduces (SSQR_MASK_* in tools/wasm/ssqr.c). A scanner can
 * read which of the eight masks a QR uses, so a QR drawn with a mask its supposed
 * source would never pick is recognizable:
 *   QR_MASK_ZXING          as Sparrow draws a QR: transaction frames, descriptors.
 *   QR_MASK_PYTHON_QRCODE  as a SeedSigner draws a SeedQR for the user to copy. */
export const QR_MASK_ZXING = 0;
export const QR_MASK_PYTHON_QRCODE = 1;

function packedQr(m) {
  const bitsPtr = mod._ssqr_qr_bits();
  return { m, v: mod._ssqr_qr_version(), mask: mod._ssqr_qr_mask(),
           bits: mod.HEAPU8.slice(bitsPtr, bitsPtr + ((m * m + 7) >> 3)) };
}

/* Rasterize to a bare module matrix: {m, v, mask, bits}, the same shape the Python
 * build ships for the static QRs (packed row-major, 1 = dark, no quiet zone).
 *
 * The caller upper-cases UR/BBQR payloads first, mirroring common/qr.py.
 * Upper-casing here would be wrong for anything case-sensitive. */
export function qrEncode(text, maskStyle = QR_MASK_ZXING) {
  const m = withCString(text, (ptr) => mod._ssqr_qr_encode(ptr, maskStyle));
  if (!m) throw new Error(`QR encode failed for a ${text.length}-character payload`);
  return packedQr(m);
}

/** The same, for raw bytes in byte mode (a CompactSeedQR's entropy). */
export function qrEncodeBytes(bytes, maskStyle = QR_MASK_ZXING) {
  const m = withBytes(bytes, (ptr, len) => mod._ssqr_qr_encode_bytes(ptr, len, maskStyle));
  if (!m) throw new Error(`QR encode failed for ${bytes.length} bytes`);
  return packedQr(m);
}

/* ---------- QR decoding (k_quirc) ----------------------------------------- */

/* Decode QR codes out of a grayscale frame.
 *
 * `gray` must be w*h bytes of luminance. The buffer is copied into k_quirc's
 * own image plane, which it then binarizes in place, so it cannot be a view
 * the caller still needs.
 *
 * Returns the payloads it managed to decode. A frame yielding nothing is the
 * normal case while the camera is still settling, not an error. */
export function qrDecodeGray(gray, w, h, findInverted = false) {
  const bufPtr = mod._ssqr_qrd_begin(w, h);
  if (!bufPtr) return [];
  mod.HEAPU8.set(gray, bufPtr);

  const count = mod._ssqr_qrd_end(findInverted ? 1 : 0);
  const out = [];
  for (let i = 0; i < count; i++) {
    const len = mod._ssqr_qrd_decode(i);
    if (len <= 0) continue;                 // located but unreadable: half a frame
    const ptr = mod._ssqr_qrd_payload();
    out.push(mod.UTF8ToString(ptr, len));
  }
  return out;
}

/* ---------- signature verification (libsecp256k1) ------------------------ */

/* Both return true or false for a signature that parses, and throw when the key
 * or the signature cannot be parsed at all, so the caller can say which. */
const SIG_BAD_PUBKEY = -1;
const SIG_BAD_SIGNATURE = -2;

function sigResult(rc) {
  if (rc === SIG_BAD_PUBKEY) throw new Error('public key does not parse');
  if (rc === SIG_BAD_SIGNATURE) throw new Error('signature is not valid DER');
  return rc === 1;
}

/** ECDSA: `der` is the DER signature WITHOUT its trailing sighash byte. */
export function ecdsaVerify(digest32, pubkey, der) {
  if (digest32.length !== 32) throw new Error('digest must be 32 bytes');
  return sigResult(withAllBytes([digest32, pubkey, der], (m, p, s) =>
    mod._ssqr_ecdsa_verify(m, p, pubkey.length, s, der.length)));
}

/** BIP340 Schnorr: a 64-byte signature against a 32-byte x-only key. */
export function schnorrVerify(digest32, xonly32, sig64) {
  if (digest32.length !== 32 || xonly32.length !== 32 || sig64.length !== 64) {
    throw new Error('Schnorr verify takes a 32-byte digest and key and a 64-byte signature');
  }
  return sigResult(withAllBytes([digest32, xonly32, sig64], (m, p, s) =>
    mod._ssqr_schnorr_verify(m, p, s)));
}
