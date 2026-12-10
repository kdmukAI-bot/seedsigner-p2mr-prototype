/* Asks SHRINCSnet's faucet for test coins, through its public MCP server. The faucet pays each
 * IP address and each wallet address only once in a while.
 */
import { FAUCET_TOOLS } from './config.js';

const SATS = 1_000_000;

/* Returns the txid. */
export async function claim(address) {
  let result;
  try {
    const response = await fetch(FAUCET_TOOLS, {
      method: 'POST', credentials: 'omit', signal: AbortSignal.timeout(60000),
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'faucet_claim', arguments: { address, sats: SATS } },
      }),
    });
    ({ result } = await response.json());
  } catch {
    throw new Error('The faucet is not answering.');
  }
  const text = result?.content?.[0]?.text ?? 'no reason given';
  if (!result || result.isError) throw new Error(`No test coins yet. The faucet says: ${text.replace(/^(error: )?(faucet: )?/i, '')}`);
  return JSON.parse(text).txid;
}
