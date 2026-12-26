import { WasiExitError, createWasiImports } from "./wasi.js";

const EXPECTED_ABI_VERSION = 2;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

interface LearyWasmExports {
  memory: WebAssembly.Memory;
  leary_abi_version(): number;
  leary_alloc(len: number): number;
  leary_dealloc(ptr: number, len: number): void;
  leary_call(ptr: number, len: number): bigint;
}

export class WasmBridge {
  private readonly exports: LearyWasmExports;
  private poisoned = false;

  private constructor(exports: LearyWasmExports) {
    this.exports = exports;
  }

  static async instantiate(source: BufferSource | WebAssembly.Module): Promise<WasmBridge> {
    let memoryRef: WebAssembly.Memory | null = null;
    const imports = createWasiImports(() => {
      if (memoryRef === null) {
        throw new Error("leary.wasm memory accessed before instantiation");
      }
      return memoryRef;
    });

    const instance =
      source instanceof WebAssembly.Module
        ? await WebAssembly.instantiate(source, imports)
        : (await WebAssembly.instantiate(source, imports)).instance;

    const exports = instance.exports as unknown as LearyWasmExports;
    memoryRef = exports.memory;

    const version = exports.leary_abi_version();
    if (version !== EXPECTED_ABI_VERSION) {
      throw new Error(
        `unsupported leary.wasm ABI version ${version} (expected ${EXPECTED_ABI_VERSION})`,
      );
    }

    return new WasmBridge(exports);
  }

  isPoisoned(): boolean {
    return this.poisoned;
  }

  call<T>(command: Record<string, unknown>): T {
    if (this.poisoned) {
      throw new Error("leary.wasm instance is poisoned after trap");
    }
    const input = encoder.encode(JSON.stringify(command));
    let inPtr = 0;
    let outPtr = 0;
    let outLen = 0;
    let inWasm = false;
    try {
      inWasm = true;
      inPtr = this.exports.leary_alloc(input.byteLength) >>> 0;
      inWasm = false;
      if (inPtr === 0) {
        throw new Error(`leary.wasm refused to allocate ${input.byteLength} bytes`);
      }
      new Uint8Array(this.exports.memory.buffer, inPtr, input.byteLength).set(input);
      inWasm = true;
      const packed = this.exports.leary_call(inPtr, input.byteLength);
      inWasm = false;
      outPtr = Number((packed >> 32n) & 0xffff_ffffn);
      outLen = Number(packed & 0xffff_ffffn);
      if (outPtr === 0 || outLen === 0) {
        throw new Error("leary.wasm returned empty response buffer");
      }
      const outBytes = new Uint8Array(this.exports.memory.buffer, outPtr, outLen);
      return JSON.parse(decoder.decode(outBytes)) as T;
    } catch (err) {
      if (inWasm || err instanceof WebAssembly.RuntimeError || err instanceof WasiExitError) {
        this.poisoned = true;
      }
      throw err;
    } finally {
      if (!this.poisoned) {
        try {
          if (inPtr !== 0) {
            this.exports.leary_dealloc(inPtr, input.byteLength);
          }
          if (outPtr !== 0 && outLen !== 0) {
            this.exports.leary_dealloc(outPtr, outLen);
          }
        } catch {
          this.poisoned = true;
        }
      }
    }
  }
}
