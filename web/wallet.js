/* One watch-only wallet, and the test key behind it if this page made one. The browser
 * remembers both until forget(), and a payment until it's sent.
 */
import { coordinator } from './coordinator.js';
import * as explorer from './explorer.js';

const STORED = 'p2mr-addresses';
const STORED_KEY = 'p2mr-test-key';
const STORED_PAYMENT = 'p2mr-payment';
const STORED_KNOWN = 'p2mr-known';

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));

/* A test key has its words, the digits of its SeedQR, and the wallet that a SeedSigner would
 * export for it.
 */
export async function newKey() {
  const key = await coordinator('new_key');
  localStorage.setItem(STORED_KEY, key.words);
  return key;
}

export async function savedKey() {
  const words = localStorage.getItem(STORED_KEY);
  return words ? coordinator('read_key', { words }) : null;
}

/* A payment that waits for its signature: the psbt, and whatever the page needs to show it */
export function savePayment(psbt, details) {
  localStorage.setItem(STORED_PAYMENT, JSON.stringify({ ...details, psbt: toHex(psbt) }));
}

export function savedPayment() {
  const saved = JSON.parse(localStorage.getItem(STORED_PAYMENT));
  return saved && { ...saved, psbt: fromHex(saved.psbt) };
}

export const forgetPayment = () => localStorage.removeItem(STORED_PAYMENT);

export function forget() {
  forgetPayment();
  sessionStorage.removeItem(STORED_KNOWN);
  localStorage.removeItem(STORED);
  localStorage.removeItem(STORED_KEY);
}

/* The first part of an export: the receive address's Merkle root */
const receiveRoot = (text) => text.split('/')[0];

function checkFeeRate(feeRate) {
  if (!Number.isFinite(feeRate) || feeRate < 0.1 || feeRate > 1000) {    // the coordinator's limits too
    throw new Error('Enter a fee rate from 0.1 to 1000 sat/vB.');
  }
}

export class Wallet {
  /* `text` is what the SeedSigner exports. `key` may be a test key. The wallet keeps it if it
   * is the key behind this wallet, and can then make as many change addresses as it needs.
   */
  static async open(text, key = null) {
    const wallet = new Wallet();
    await wallet.use(text.trim().toUpperCase());
    wallet.key = key && receiveRoot(key.wallet) === receiveRoot(wallet.text) ? key : null;
    wallet.transactions = null;    // txid => raw transaction, once refresh() has run
    // The same, for what this tab got from the faucet or broadcast. The explorer may take a
    // while to list those, or be unable to look up addresses at all.
    wallet.known = new Map(JSON.parse(sessionStorage.getItem(STORED_KNOWN)) ?? []);
    wallet.knownSeen = 0;          // how many of those the last refresh() had
    return wallet;
  }

  static async reopen(key) {
    const text = localStorage.getItem(STORED);
    return text ? Wallet.open(text, key) : null;
  }

  async use(text) {
    // The receive address, then the change addresses
    this.addresses = await coordinator('addresses', { wallet: text });
    this.text = text;
    localStorage.setItem(STORED, text);
  }

  get address() {
    return this.addresses[0];
  }

  /* If not, a new payment could spend the same coins as the last one. */
  get isCurrent() {
    return this.transactions !== null && this.knownSeen === this.known.size;
  }

  ask(action, request = {}) {
    return coordinator(action, { wallet: this.text, ...request });
  }

  /* Change addresses are used in order, and a payment is in the history of each address that it
   * spends from. So the history of each address shows whether there is another one to look up.
   */
  async refresh() {
    const history = new Map();
    const transactions = new Map(this.known);
    const knownSeen = this.known.size;
    const getStatus = () => this.ask('status', { transactions: [...transactions.values()] });
    let isComplete = true;
    let status;
    let checked = 0;
    do {
      const found = await explorer.history(this.addresses[checked++]);
      if (!found) {
        // What the last refresh() found is still worth having
        for (const [txid, hex] of this.transactions ?? []) transactions.set(txid, hex);
        isComplete = false;
      }
      for (const [txid, confirmed] of found ?? []) {
        history.set(txid, confirmed);
        if (!transactions.has(txid)) {
          transactions.set(txid, this.transactions?.get(txid) ?? await explorer.rawTransaction(txid));
        }
      }
      status = await getStatus();
      while (this.key && status.change_used === this.addresses.length - 1) {
        const { wallet } = await coordinator('read_key', {
          words: this.key.words, change_addresses: status.change_used + 3,
        });
        await this.use(wallet);
        status = await getStatus();
      }
    } while (checked <= status.change_used);
    this.transactions = transactions;
    this.knownSeen = knownSeen;
    this.coins = status.coins.length;

    let pending = 0;
    for (const { outpoint, sats } of status.coins) {
      const txid = outpoint.split(':')[0];
      if (!(history.get(txid) ?? await explorer.isConfirmed(txid).catch(() => false))) pending += sats;
    }
    return { sats: status.sats, pending, isComplete, coins: this.coins };
  }

  /* Returns the unsigned psbt's bytes, its fee, and its change: the sats and the number of the
   * change address.
   */
  async create({ address, sats, inputs, feeRate, signature, message }) {
    if (!address) throw new Error("Enter the recipient's address.");
    if (!Number.isSafeInteger(sats) || sats < 330) throw new Error('Enter an amount of at least 330 sats.');
    if (!Number.isSafeInteger(inputs) || inputs < 1) throw new Error('Enter how many coins to spend.');
    checkFeeRate(feeRate);
    const { psbt, fee, change } = await this.ask('create', {
      address, sats, inputs, signature, message, fee_rate: feeRate, transactions: [...this.transactions.values()],
    });
    return { psbt: fromHex(psbt), fee, change };
  }

  /* A psbt that spends every coin into `count` coins of random sizes at the receive address.
   * Returns its bytes and its fee, and no change.
   */
  async split({ count, feeRate, signature }) {
    checkFeeRate(feeRate);
    const { psbt, fee } = await this.ask('split', {
      count, signature, fee_rate: feeRate, transactions: [...this.transactions.values()],
    });
    return { psbt: fromHex(psbt), fee, change: { index: null, sats: 0 } };
  }

  async broadcast({ txid, hex }) {
    await explorer.broadcast(hex);
    this.remember(txid, hex);
  }

  /* Adds a transaction without waiting for the explorer to list it, also after a reload. */
  remember(txid, hex) {
    this.known.set(txid, hex);
    sessionStorage.setItem(STORED_KNOWN, JSON.stringify([...this.known]));
  }

  /* Signs with the test key behind this wallet, through the HashCover secp256k1 leaf: for the
   * page's own transactions, such as a split. A SeedSigner's seed never reaches the page, so
   * only a test key that the page made can sign here.
   */
  async signWithTestKey(psbt) {
    if (!this.key) throw new Error('Only a test key made on this page can sign here.');
    const { psbt: signed } = await this.ask('sign_with_test_key', { unsigned: toHex(psbt), words: this.key.words });
    return fromHex(signed);
  }

  /* Checks the signatures. Returns the transaction's hex, txid, vsize, fee, and signatures. */
  finalize(unsigned, signed) {
    return this.ask('finalize', { unsigned: toHex(unsigned), signed: toHex(signed) });
  }
}
