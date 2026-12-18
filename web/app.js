import { ready, UrPsbtEncoder, qrEncode } from './lib/ssqr.js';
import { Scanner, PsbtCollector } from './scanner.js';
import { randomAddress } from './address.js';
import { Wallet, newKey, savedKey, savePayment, savedPayment, forgetPayment, forget } from './wallet.js';
import { claim } from './faucet.js';
import * as explorer from './explorer.js';
import { NETWORK, FAUCET } from './config.js';

const $ = (id) => document.getElementById(id);
const show = (id, visible = true) => { $(id).hidden = !visible; };
const sats = (n) => `${n.toLocaleString('en-US')} sats`;
// As the SeedSigner names them (p2mr/wallet.py)
const NAMES = {
  shrincs: 'Waystone SHRINCS',
  shrincs_p521: 'Waystone SHRINCS + P-521',
  shrincs_p521_secp256k1: 'Waystone SHRINCS + P-521 + secp256k1',
  p521: 'Waystone P-521',
  p521_secp256k1: 'Waystone P-521 + secp256k1',
  hashcover_shrincs: 'HashCover SHRINCS',
  hashcover_shrincs_secp256k1: 'HashCover SHRINCS + secp256k1',
  hashcover_secp256k1: 'HashCover secp256k1',
};
// How many coins a split makes
const SPLIT_COINS = 10;
const FRAMES_PER_SECOND = 5;
const QUIET_ZONE = 4;
// Small enough for a few dozen payments from one faucet claim
const RANDOM_SATS = { min: 10_000, max: 50_000 };

let key = null;           // the test key, if this page made one
let wallet = null;
let madeUp = null;        // the last random recipient
let madeUpSats = null;    // and amount
let suggestedRate = null; // the last fee rate from the explorer
let unsigned = null;      // the psbt on display
let payment = null;       // what the page asked for when it was made
let splitting = false;    // whether the form makes a split rather than a payment
let firstCoin = false;    // while a test key's first coin comes in and gets split
let final = null;         // the signed transaction
let animation = null;
let typing = null;        // the timer that waits for a pause in changing the form
let confirmation = null;  // the timer that waits for a block

function showError(error) {
  $('error').textContent = error.message;
  show('error');
}

function fail(error) {
  showError(error);
  $('error').scrollIntoView({ block: 'nearest' });
}

/* Runs an action from a button, which shows `busy` and ignores presses until it's done. */
function onClick(id, busy, action) {
  const button = $(id);
  button.addEventListener('click', async () => {
    const label = button.textContent;
    show('error', false);
    button.disabled = true;
    if (busy) button.textContent = busy;
    try {
      await action();
    } catch (error) {
      fail(error);
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  });
}

/* ---------- Camera ---------- */

/* Opens the camera until onText returns a value, and resolves to it (null if canceled). */
async function scan(title, onText) {
  if (!navigator.mediaDevices) throw new Error('This browser has no camera access here. Open the page with https://');
  $('camera-title').textContent = title;
  $('camera-note').textContent = 'Fill the square with the QR code.';
  show('camera-progress', false);
  const dialog = $('camera');
  dialog.showModal();
  let scanner;
  try {
    return await new Promise((resolve, reject) => {
      $('camera-cancel').onclick = () => resolve(null);
      dialog.oncancel = () => resolve(null);
      scanner = new Scanner(dialog.querySelector('video'), (text) => {
        const result = onText(text);
        if (result) resolve(result);
        return Boolean(result);
      });
      scanner.start().catch((error) => reject(
        error.name === 'NotAllowedError' ? new Error('The browser was not allowed to use the camera.')
          : new Error(`The camera did not start: ${error.message}`)));
    });
  } finally {
    scanner.stop();
    dialog.close();
  }
}

/* ---------- Wallet ---------- */

/* Shows the sections that fit the key and the wallet, either of which may be null. */
async function showWallet(newWallet, newestKey) {
  wallet = newWallet;
  key = newestKey;
  if (key) {
    await ready();
    draw($('key-qr'), key.seed_qr);
    $('words').textContent = key.words;
  }
  $('address').textContent = wallet ? wallet.address : '';
  $('faucet').href = wallet ? `${FAUCET}/?address=${wallet.address}` : FAUCET;
  $('balance').textContent = 'Balance not checked yet';
  $('connect-title').textContent = key ? 'Then export its wallet' : 'Step by step';
  stopSigning();
  show('pending', false);
  show('incomplete', false);
  show('faucet-note', false);
  showCoinButtons();
  show('quick', !wallet && !key);
  show('key', Boolean(key));
  show('connect', !wallet);
  show('make-key', !key);
  show('wallet', Boolean(wallet));
  show('send', Boolean(wallet));
  show('start-over', Boolean(wallet || key));
}

async function loadWallet(text) {
  const opened = await Wallet.open(text, key);
  await showWallet(opened, opened.key);
  await refresh();
}

async function refresh() {
  const status = await wallet.refresh();
  $('balance').textContent = sats(status.sats);
  describeInputs(status.coins);
  showCoinButtons();
  $('pending').textContent = `${sats(status.pending)} of that is waiting for a block.`;
  show('pending', status.pending > 0);
  show('incomplete', !status.isComplete);
  await updateFeeRate();
}

onClick('scan-wallet', null, async () => {
  const exported = await scan('Scan the wallet', (text) => {
    if (text.startsWith('P2MR:')) return text;
    $('camera-note').textContent = 'That QR code is not a P2MR wallet.';
    return null;
  });
  if (exported) await loadWallet(exported);
});
onClick('load-wallet', 'Loading...', () => loadWallet($('wallet-text').value));
onClick('refresh', 'Checking...', refresh);
onClick('claim', 'Asking the faucet...', () => getFirstCoin(async () => {
  await getCoins();
  // A test key's first deposit gets split right away, so that payments can spend several
  // coins. A SeedSigner's wallet keeps its coins as they came: its next transaction is the
  // visitor's choice, and a payment spends at most as many coins as it has.
  if (wallet.key && wallet.coins === 1) await splitHere();
}));
onClick('split', 'Splitting...', () => (wallet.key ? splitHere() : startSplit()));
onClick('cancel-split', null, async () => {
  stopSigning();
  setSplitting(false);
});
onClick('make-key', 'Making a key...', async () => showWallet(null, await newKey()));
onClick('start-over', null, async () => {
  forget();
  clearMessage();
  await showWallet(null, null);
  scrollTo({ top: 0 });
});

async function getCoins() {
  $('pending').textContent = 'Asking the faucet for test coins...';
  show('pending');
  let txid;
  try {
    txid = await claim(wallet.address);
  } catch (error) {
    show('pending', false);
    show('faucet-note');
    // A new wallet's coins aren't known yet, and "Get test coins" waits for them
    await refresh().catch(() => {});
    throw error;
  }
  wallet.remember(txid, await newTransaction(txid));
  await refresh();
}

/* Runs `action`, which gets coins from the faucet and may split them. Until it's done,
 * there's no split to offer.
 */
async function getFirstCoin(action) {
  firstCoin = true;
  try {
    await action();
  } finally {
    firstCoin = false;
    showCoinButtons();
  }
}

/* "Get test coins" is for an empty wallet. The page splits a test key's first coin itself, so
 * its "Split into 10 coins" is there only if that didn't happen. A SeedSigner's wallet can
 * split whatever coins it has. Both wait until the balance is known.
 */
function showCoinButtons() {
  const coins = wallet?.coins;
  show('claim', coins === 0);
  show('split', wallet?.key ? coins === 1 && !firstCoin : coins > 0);
}

/* The faucet's transaction may take a few seconds to reach the explorer. */
async function newTransaction(txid, attempts = 10) {
  try {
    return await explorer.rawTransaction(txid);
  } catch (error) {
    if (attempts === 1) throw error;
    await new Promise((resolve) => setTimeout(resolve, 2000));
    return newTransaction(txid, attempts - 1);
  }
}

/* ---------- Quick start ---------- */

/* Straight to signing: the visitor can load the key and change the payment while the page gets
 * the coins. The button that creates the transaction is needed only if something goes wrong.
 */
onClick('start-quick', 'Making a key...', async () => {
  const made = await newKey();
  await showWallet(await Wallet.open(made.wallet, made), made);
  document.querySelector('input[value=any]').checked = true;
  show('create', false);
  try {
    await getFirstCoin(async () => {
      await getCoins();
      // Not worth stopping for: a payment can still spend the one coin
      await splitHere().catch(showError);
    });
    await showTransaction();
  } catch (error) {
    show('create');
    throw error;
  }
});

/* ---------- Send ---------- */

/* The form makes either a payment or a split, which has no recipient, amount, or message. */
function setSplitting(isSplitting) {
  splitting = isSplitting;
  $('send-title').textContent = splitting ? `Split into ${SPLIT_COINS} coins` : 'Send';
  show('split-fields', splitting);
  for (const id of ['recipient-fields', 'amount-field', 'inputs-field', 'add-message']) show(id, !splitting);
}

/* A test key's wallet splits its coins on this page, without the SeedSigner: the page made the
 * key, so it can sign. It signs with HashCover secp256k1, the smallest signature, and leaves
 * every payment to the SeedSigner.
 */
async function splitHere() {
  stopSigning();
  $('pending').textContent = `Splitting the coins into ${SPLIT_COINS}...`;
  show('pending');
  try {
    await updateFeeRate();
    const { psbt } = await wallet.split({
      count: SPLIT_COINS, feeRate: $('fee-rate').valueAsNumber, signature: 'hashcover_secp256k1',
    });
    await wallet.broadcast(await wallet.finalize(psbt, await wallet.signWithTestKey(psbt)));
  } catch (error) {
    throw new Error(`The page could not split the coins: ${error.message}`);
  } finally {
    await refresh();
  }
}

async function startSplit() {
  stopSigning();
  setSplitting(true);
  await updateFeeRate();
  await showTransaction();
  $('sign').scrollIntoView({ behavior: 'smooth' });
}

/* A payment spends 1 coin by default, the largest, and up to all of them. */
function describeInputs(coins) {
  const field = $('inputs');
  field.max = Math.max(coins, 1);
  if (field.valueAsNumber > coins) field.value = Math.max(coins, 1);
  $('inputs-note').textContent = coins === 1 ? 'This wallet has 1 coin.'
    : `The largest coins first. This wallet has ${coins} coins.`;
}

const recipient = () => $('recipient').value.replace(/\s/g, '');

const describeRecipient = () => show('random-note', recipient() === madeUp);

function newRecipient() {
  madeUp = randomAddress(NETWORK);
  $('recipient').value = madeUp;
  describeRecipient();
}

function newAmount() {
  const { min, max } = RANDOM_SATS;
  madeUpSats = min + Math.floor(Math.random() * (max - min + 1));
  $('sats').value = madeUpSats;
}

/* Fees can change a lot from one block to the next, so each new payment gets the current rate,
 * unless the visitor entered another one. A QR code on display keeps the rate that it has.
 */
async function updateFeeRate() {
  const field = $('fee-rate');
  const mayChange = () => $('sign').hidden && (!field.value || field.valueAsNumber === suggestedRate);
  if (!mayChange()) return;
  let rate;
  try {
    rate = await explorer.feeRate(field.value ? 5000 : undefined);
  } catch (error) {
    if (field.value) return;    // the last one has to do
    throw error;
  }
  if (mayChange()) field.value = suggestedRate = rate;
}

$('new-address').addEventListener('click', () => {
  newRecipient();
  formChanged();
});
$('recipient').addEventListener('input', describeRecipient);

const MAX_MESSAGE_BYTES = 80;    // the coordinator's limit too
/* The characters in the SeedSigner's font */
const SHOWABLE = /^[\x20-\x7e\u00a0-\u017f\u2000-\u2064\u2066-\u206f]*$/;

const readMessage = () => $('message').value.trim();
const byteCount = (text) => new TextEncoder().encode(text).length;

function describeMessage() {
  const message = readMessage();
  let note = 'Anyone can read it in the transaction.';
  if (message) note = `${byteCount(message)} of ${MAX_MESSAGE_BYTES} bytes. Anyone can read it.`;
  if (!SHOWABLE.test(message)) note += ' The SeedSigner shows empty boxes for emoji and some other characters.';
  $('message-note').textContent = note;
}

function clearMessage() {
  $('message').value = '';
  describeMessage();
}

$('message').addEventListener('input', () => {
  if (byteCount(readMessage()) > MAX_MESSAGE_BYTES) {
    // What maxlength does, but for bytes
    const characters = [...readMessage().slice(0, MAX_MESSAGE_BYTES)];
    while (byteCount(characters.join('')) > MAX_MESSAGE_BYTES) characters.pop();
    $('message').value = characters.join('');
  }
  describeMessage();
});

const readForm = () => ({
  kind: splitting ? 'split' : 'payment',
  address: recipient(),
  sats: $('sats').valueAsNumber,
  inputs: $('inputs').valueAsNumber,
  feeRate: $('fee-rate').valueAsNumber,
  signature: document.querySelector('input[name=signature]:checked').value,
  message: readMessage(),
});

/* A QR code on display follows the form, after a pause in typing. An error doesn't scroll the
 * page, since the visitor may not be done.
 */
function formChanged() {
  if ($('sign').hidden) return;
  show('error', false);
  setStale(true);
  clearTimeout(typing);
  const timer = typing = setTimeout(async () => {
    try {
      await showTransaction();
    } catch (error) {
      if (timer !== typing) return;
      showError(error);
      show('create');
    }
  }, 300);
}

$('send').addEventListener('input', formChanged);

onClick('create', 'Creating...', async () => {
  stopSigning();
  await updateFeeRate();
  await showTransaction();
  $('sign').scrollIntoView({ behavior: 'smooth' });
});

/* ---------- Sign ---------- */

/* Makes the psbt for the payment in the form, and shows its QR code. */
async function showTransaction() {
  if (!wallet.isCurrent) await refresh();
  const wanted = readForm();
  const { psbt, fee, change } = splitting ? await wallet.split({ ...wanted, count: SPLIT_COINS })
    : await wallet.create(wanted);
  if (JSON.stringify(readForm()) !== JSON.stringify(wanted)) return showTransaction();
  unsigned = psbt;
  payment = { ...wanted, change };
  await animate(fee);
  setStale(false);
  savePayment(unsigned, { payment, fee, madeUp, madeUpSats, suggestedRate });
  showSigning(true);
}

/* Puts a payment from before the page was reloaded back in the form and on display. */
async function resumePayment(saved) {
  ({ psbt: unsigned, payment, madeUp, madeUpSats, suggestedRate } = saved);
  setSplitting(payment.kind === 'split');
  $('recipient').value = payment.address;
  describeRecipient();
  $('sats').value = payment.sats;
  $('inputs').value = payment.inputs;
  $('fee-rate').value = payment.feeRate;
  document.querySelector(`input[value=${payment.signature}]`).checked = true;
  $('message').value = payment.message;
  $('add-message').open = Boolean(payment.message);
  describeMessage();
  await animate(saved.fee);
  setStale(false);
  savePayment(unsigned, saved);
  showSigning(true);
}

/* With the QR code on display, there is nothing left to create. */
function showSigning(isSigning) {
  show('sign', isSigning);
  show('create', !isSigning);
}

/* While the QR code doesn't match the form, nobody should scan it. */
function setStale(isStale) {
  if (isStale) clearInterval(animation);
  $('qr').classList.toggle('stale', isStale);
  $('scan-signed').disabled = isStale;
}

function stopSigning() {
  clearInterval(animation);
  clearInterval(confirmation);
  clearTimeout(typing);
  typing = null;
  animation = null;
  unsigned = null;
  forgetPayment();
  showSigning(false);
  show('finish', false);
}

/* Draws a QR code with room for `modules`, so that an animation keeps its size. */
function draw(canvas, text, modules = 0) {
  const { m, bits } = qrEncode(text);
  const side = Math.max(m, modules) + 2 * QUIET_ZONE;
  const scale = Math.ceil(900 / side);
  if (canvas.width !== side * scale) canvas.width = canvas.height = side * scale;
  const context = canvas.getContext('2d');
  context.fillStyle = '#fff';
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = '#000';
  const offset = (side - m) >> 1;
  for (let y = 0; y < m; y++) {
    for (let x = 0; x < m; x++) {
      const i = y * m + x;
      if ((bits[i >> 3] >> (7 - (i & 7))) & 1) context.fillRect((x + offset) * scale, (y + offset) * scale, scale, scale);
    }
  }
  return m;
}

async function animate(fee) {
  await ready();
  clearInterval(animation);
  const encoder = new UrPsbtEncoder(unsigned, Number($('density').value));
  let modules = 0;
  const next = () => { modules = Math.max(modules, draw($('qr'), encoder.next(), modules)); };
  next();
  const frames = encoder.isSinglePart ? 'one QR code' : `${encoder.seqLen} QR codes, repeating`;
  if (fee !== undefined) animate.fee = fee;
  $('unsigned-note').textContent = `Fee ${sats(animate.fee)}. ${unsigned.length} bytes in ${frames}.`;
  if (!encoder.isSinglePart) animation = setInterval(next, 1000 / FRAMES_PER_SECOND);
}

$('density').addEventListener('input', () => animate());

onClick('scan-signed', null, async () => {
  await ready();
  const collector = new PsbtCollector();
  const signed = await scan('Scan the signed transaction', (text) => {
    if (!/^ur:crypto-psbt\//i.test(text)) {
      $('camera-note').textContent = 'That QR code is not a signed transaction.';
      return null;
    }
    const psbt = collector.add(text);
    const { received, expected } = collector.progress;
    if (expected) {
      show('camera-progress');
      $('camera-progress').value = received / expected;
      $('camera-note').textContent = `${received} of ${expected} parts. Hold it steady.`;
    }
    return psbt;
  });
  if (!signed) return;

  final = await wallet.finalize(unsigned, signed);
  clearInterval(animation);
  showSigning(false);
  // Until the broadcast, the explorer's page waits for the transaction to appear
  const link = document.createElement('a');
  Object.assign(link, {
    href: explorer.transactionPage(final.txid), textContent: final.txid, target: '_blank', rel: 'noopener noreferrer',
  });
  const rows = {
    ...(splitting ? {
      Coins: `${SPLIT_COINS} at the receive address`,
    } : {
      Recipient: payment.address,
      Amount: sats(payment.sats),
      ...(payment.message && { Message: payment.message }),
      Change: payment.change.sats ? `${sats(payment.change.sats)} to change address #${payment.change.index}` : 'None',
    }),
    Fee: `${sats(final.fee)} (${(final.fee / final.vsize).toFixed(2)} sat/vB)`,
    Size: `${final.vsize.toLocaleString('en-US')} vB`,
    Inputs: final.signatures.length,
    Signature: [...new Set(final.signatures)].map((name) => NAMES[name]).join(' and '),
    Transaction: link,
  };
  $('summary').replaceChildren(...Object.entries(rows).flatMap(([name, value]) => {
    const term = document.createElement('dt');
    const detail = document.createElement('dd');
    term.textContent = name;
    detail.append(value);
    return [term, detail];
  }));
  show('broadcast');
  show('sent', false);
  show('finish');
  $('finish').scrollIntoView({ behavior: 'smooth' });
});

/* ---------- Broadcast ---------- */

onClick('broadcast', 'Sending...', async () => {
  const { txid } = final;
  await wallet.broadcast(final);
  forgetPayment();
  setSplitting(false);
  if (recipient() === madeUp) newRecipient();
  if ($('sats').valueAsNumber === madeUpSats) newAmount();
  if (readMessage() === payment.message) clearMessage();
  show('broadcast', false);
  $('sent').textContent = 'Sent. Blocks come every 2 to 3 minutes, but a busy network can take longer.';
  show('sent');
  await refresh();
  const timer = confirmation = setInterval(async () => {
    try {
      if (!(await explorer.isConfirmed(txid)) || timer !== confirmation) return;
      clearInterval(timer);
      $('sent').textContent = 'Confirmed in a block.';
      await refresh();
    } catch {
      // It asks again next time
    }
  }, 20000);
});

/* ---------- Start ---------- */

newRecipient();
newAmount();
clearMessage();
(async () => {
  let saved;
  let opened;
  try {
    saved = await savedKey();
    opened = await Wallet.reopen(saved);
  } catch (error) {
    // Addresses and wallets change freely between versions of this prototype, so a wallet
    // that an older version saved may not open. The page can't go on without forgetting it.
    show('start-over');
    throw new Error('The wallet that this browser saved can\'t be opened. It may come from an older '
      + `version of this page. "Start over" forgets it. The error: ${error.message}`);
  }
  const waiting = savedPayment();
  await showWallet(opened, opened ? opened.key : saved);
  if (!opened) return;
  if (waiting) await resumePayment(waiting);
  await refresh();
})().catch(fail);
