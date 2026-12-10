/* SHRINCSnet's explorer, which is a mempool.space server. It learns the wallet's
 * addresses and the visitor's IP address.
 */
import { EXPLORER } from './config.js';

const TXID = /^[0-9a-f]{64}$/;
// Address lookups come from a server of their own, which can hang while the rest works
const LOOKUP_TIMEOUT = 8000;
const LOOKUP_PAUSE = 60000;
let lookupsPausedUntil = 0;

async function request(path, { timeout = 40000, ...options } = {}) {
  try {
    const response = await fetch(`${EXPLORER}/api${path}`, {
      ...options, credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(timeout),
    });
    return { ok: response.ok, status: response.status, text: (await response.text()).trim() };
  } catch {
    throw new Error(`${new URL(EXPLORER).host} is not answering.`);
  }
}

async function get(path, options) {
  const { ok, status, text } = await request(path, options);
  if (!ok) throw new Error(`The explorer answered ${status}: ${text.slice(0, 200)}`);
  return text;
}

export const transactionPage = (txid) => `${EXPLORER}/tx/${txid}`;

/* In sat/vB, for the next block */
export const feeRate = async (timeout) => (
  Math.ceil(JSON.parse(await get('/v1/fees/recommended', { timeout })).fastestFee));
export const rawTransaction = (txid) => get(`/tx/${txid}/hex`);
export const isConfirmed = async (txid) => JSON.parse(await get(`/tx/${txid}/status`)).confirmed;

/* Every transaction that pays the address or spends from it: txid => confirmed. Null if the
 * explorer can't say, and then for a minute without asking again.
 */
export async function history(address) {
  if (Date.now() < lookupsPausedUntil) return null;
  try {
    return await lookUp(address);
  } catch (error) {
    console.info(`No address lookups: ${error.message}`);
    lookupsPausedUntil = Date.now() + LOOKUP_PAUSE;
    return null;
  }
}

async function lookUp(address) {
  const found = new Map();
  let after = '';
  for (;;) {
    const answer = await get(`/address/${address}/txs${after}`, { timeout: LOOKUP_TIMEOUT });
    const page = JSON.parse(answer).filter((tx) => !found.has(tx.txid));
    if (!page.length) return found;
    for (const tx of page) {
      if (!TXID.test(tx.txid)) throw new Error('The explorer sent a malformed transaction ID.');
      found.set(tx.txid, tx.status.confirmed);
    }
    after = `?after_txid=${page.at(-1).txid}`;
  }
}

export async function broadcast(hex) {
  const { ok, text } = await request('/tx', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: hex });
  if (!ok || !TXID.test(text)) throw new Error(`The node refused the transaction: ${text.slice(0, 500)}`);
}
