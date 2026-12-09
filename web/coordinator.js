/* Runs the coordinator (coordinator/src/wasm.rs): SHRINCSnet's wallet library as
 * WebAssembly. It has no access to the network or to the page, only to random numbers.
 */
import { NETWORK } from './config.js';

let compiled = null;
let instance = null;

async function load() {
  compiled ??= WebAssembly.compileStreaming(fetch(new URL('./lib/coordinator.wasm', import.meta.url)));
  try {
    const page = {
      random: (pointer, length) => {
        crypto.getRandomValues(new Uint8Array(instance.memory.buffer, pointer, length));
      },
    };
    return (await WebAssembly.instantiate(await compiled, { page })).exports;
  } catch {
    compiled = null;
    throw new Error("The page's wallet code did not load. Reload the page.");
  }
}

export async function coordinator(action, request) {
  instance ??= await load();
  const question = new TextEncoder().encode(JSON.stringify({ action, network: NETWORK, ...request }));
  let answer;
  try {
    const at = instance.allocate(question.length);
    new Uint8Array(instance.memory.buffer, at, question.length).set(question);
    const pointer = instance.call(at, question.length);
    // The memory may have grown, so this needs a new view
    const length = new DataView(instance.memory.buffer).getUint32(pointer, true);
    answer = JSON.parse(new TextDecoder().decode(new Uint8Array(instance.memory.buffer, pointer + 4, length)));
    instance.release(pointer);
  } catch (error) {
    // It crashed, and its memory can't be trusted anymore
    instance = null;
    console.error(error);
    throw new Error("The page's wallet code failed.");
  }
  if (answer.error) throw new Error(answer.error);
  return answer.result;
}
