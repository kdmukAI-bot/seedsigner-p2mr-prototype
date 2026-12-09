/* One watch-only wallet, and the test key behind it if this page made one. The browser
 * remembers both until forget().
 */
import { coordinator } from './coordinator.js';
import * as explorer from './explorer.js';

const STORED = 'p2mr-addresses';
const STORED_KEY = 'p2mr-test-key';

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

export function forget() {
  localStorage.removeItem(STORED);
  localStorage.removeItem(STORED_KEY);
}

const receiveKeys = (text) => text.split('/')[0];

export class Wallet {
  /* `text` is what the SeedSigner exports. `key` may be a test key. The wallet keeps it if it
   * is the key behind this wallet, and can then make as many change addresses as it needs.
   */
  static async open(text, key = null) {
    const wallet = new Wallet();
    await wallet.use(text.trim().toUpperCase());
    wallet.key = key && receiveKeys(key.wallet) === receiveKeys(wallet.text) ? key : null;
    wallet.transactions = null;    // txid => raw transaction, once refresh() has run
    wallet.sent = new Map();       // the same, for what this page has broadcast
    wallet.sentSeen = 0;           // how many of those the last refresh() knew about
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
    return this.transactions !== null && this.sentSeen === this.sent.size;
  }

  ask(action, request = {}) {
    return coordinator(action, { wallet: this.text, ...request });
  }

  /* Change addresses are used in order, and a payment is in the history of each address that it
   * spends from. So the history of each address shows whether there is another one to look up.
   */
  async refresh() {
    const history = new Map();
    // The explorer takes a while to list a new transaction, whose coins are already spent
    const transactions = new Map(this.sent);
    const sentSeen = this.sent.size;
    const getStatus = () => this.ask('status', { transactions: [...transactions.values()] });
    let status;
    let checked = 0;
    do {
      for (const [txid, confirmed] of await explorer.history(this.addresses[checked++])) {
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
    this.sentSeen = sentSeen;
    const pending = status.coins.filter((coin) => !history.get(coin.outpoint.split(':')[0]));
    return { sats: status.sats, pending: pending.reduce((sum, coin) => sum + coin.sats, 0) };
  }

  /* Returns the unsigned psbt's bytes, its fee, and its change: the sats and the number of the
   * change address.
   */
  async create({ address, sats, feeRate, signature }) {
    if (!address) throw new Error("Enter the recipient's address.");
    if (!Number.isSafeInteger(sats) || sats < 330) throw new Error('Enter an amount of at least 330 sats.');
    if (!Number.isInteger(feeRate) || feeRate < 1 || feeRate > 1000) {
      throw new Error('Enter a fee rate from 1 to 1000 sat/vB.');
    }
    const { psbt, fee, change } = await this.ask('create', {
      address, sats, signature, fee_rate: feeRate, transactions: [...this.transactions.values()],
    });
    return { psbt: fromHex(psbt), fee, change };
  }

  async broadcast({ txid, hex }) {
    await explorer.broadcast(hex);
    this.sent.set(txid, hex);
  }

  /* Checks the signatures. Returns the transaction's hex, txid, vsize, fee, and signatures. */
  finalize(unsigned, signed) {
    return this.ask('finalize', { unsigned: toHex(unsigned), signed: toHex(signed) });
  }
}
