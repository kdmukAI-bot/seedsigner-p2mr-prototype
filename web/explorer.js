/* SHRINCSnet's explorer, which is a mempool.space server. It learns the wallet's
 * addresses and the visitor's IP address.
 */
import { EXPLORER } from './config.js';

const TXID = /^[0-9a-f]{64}$/;

async function request(path, options = {}) {
  try {
    const response = await fetch(`${EXPLORER}/api${path}`, {
      ...options, credentials: 'omit', cache: 'no-store', signal: AbortSignal.timeout(40000),
    });
    return { ok: response.ok, status: response.status, text: (await response.text()).trim() };
  } catch {
    throw new Error(`${new URL(EXPLORER).host} is not answering.`);
  }
}

async function get(path) {
  const { ok, status, text } = await request(path);
  if (!ok) throw new Error(`The explorer answered ${status}: ${text.slice(0, 200)}`);
  return text;
}

export const transactionPage = (txid) => `${EXPLORER}/tx/${txid}`;

/* In sat/vB, for one of the next blocks */
export const feeRate = async () => Math.ceil(JSON.parse(await get('/v1/fees/recommended')).fastestFee);
export const rawTransaction = (txid) => get(`/tx/${txid}/hex`);
export const isConfirmed = async (txid) => JSON.parse(await get(`/tx/${txid}/status`)).confirmed;

/* Every transaction that pays the address or spends from it: txid => confirmed */
export async function history(address) {
  const found = new Map();
  let after = '';
  for (;;) {
    const page = JSON.parse(await get(`/address/${address}/txs${after}`)).filter((tx) => !found.has(tx.txid));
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
