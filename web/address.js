/* Makes up P2MR addresses: witness version 2 and 32 bytes, in bech32m (BIP 350). */
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32M = 0x2bc830a3;
const P2MR_VERSION = 2;

function polymod(values) {
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    GENERATOR.forEach((g, i) => { if ((top >> i) & 1) checksum ^= g; });
  }
  return checksum;
}

function toFiveBits(bytes) {
  const out = [];
  let buffer = 0;
  let bits = 0;
  for (const byte of bytes) {
    buffer = ((buffer << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((buffer >> bits) & 31);
    }
  }
  if (bits) out.push((buffer << (5 - bits)) & 31);
  return out;
}

/* Random bytes in place of the Merkle root, so no script and no key can spend from it. */
export function randomAddress(network) {
  const prefix = network === 'regtest' ? 'bcrt' : 'tb';
  const data = [P2MR_VERSION, ...toFiveBits(crypto.getRandomValues(new Uint8Array(32)))];
  const letters = Array.from(prefix, (c) => c.charCodeAt(0));
  const expanded = [...letters.map((c) => c >> 5), 0, ...letters.map((c) => c & 31)];
  const checksum = polymod([...expanded, ...data, 0, 0, 0, 0, 0, 0]) ^ BECH32M;
  for (let i = 0; i < 6; i++) data.push((checksum >>> (5 * (5 - i))) & 31);
  return `${prefix}1${data.map((value) => CHARSET[value]).join('')}`;
}
