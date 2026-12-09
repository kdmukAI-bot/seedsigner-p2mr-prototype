/* The test network that this page works with. The policy at the top of index.html has to
 * allow the explorer and the faucet's tool server too.
 */
export const NETWORK = 'signet';
export const EXPLORER = 'https://mempool.shrincsnet.com';
export const FAUCET = 'https://faucet.shrincsnet.com';
// The faucet itself takes no requests from other sites' pages, but this does
export const FAUCET_TOOLS = 'https://mcp.shrincsnet.com/mcp';
