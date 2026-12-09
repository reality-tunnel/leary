const ESUCCESS = 0;
const EBADF = 8;
const EFAULT = 21;
const EINVAL = 28;
const ENOSYS = 52;

const CLOCK_REALTIME = 0;
const CLOCK_MONOTONIC = 1;
const MAX_CRYPTO_CHUNK = 65_536;
const MAX_IOVS = 1_024;

export class WasiExitError extends Error {
  readonly code: number;
  constructor(code: number) {
    super(`leary.wasm exited unexpectedly with status ${code}`);
    this.name = "WasiExitError";
    this.code = code;
  }
}

function inBounds(byteLength: number, ptr: number, len: number): boolean {
  return ptr <= byteLength && len <= byteLength - ptr;
}

export function createWasiImports(getMemory: () => WebAssembly.Memory): WebAssembly.Imports {
  const buf = () => getMemory().buffer;

  return {
    wasi_snapshot_preview1: {
      clock_time_get(clockId: number, _precision: bigint, rawOutPtr: number): number {
        const outPtr = rawOutPtr >>> 0;
        const buffer = buf();
        if (!inBounds(buffer.byteLength, outPtr, 8)) {
          return EFAULT;
        }
        let nanos: bigint;
        if (clockId === CLOCK_REALTIME) {
          nanos = BigInt(Date.now()) * 1_000_000n;
        } else if (clockId === CLOCK_MONOTONIC) {
          nanos = BigInt(Math.floor(performance.now() * 1_000_000));
        } else {
          return EINVAL;
        }
        new DataView(buffer).setBigUint64(outPtr, nanos, true);
        return ESUCCESS;
      },

      random_get(rawBufPtr: number, rawBufLen: number): number {
        const bufPtr = rawBufPtr >>> 0;
        const bufLen = rawBufLen >>> 0;
        const buffer = buf();
        if (!inBounds(buffer.byteLength, bufPtr, bufLen)) {
          return EFAULT;
        }
        const mem = new Uint8Array(buffer);
        let offset = 0;
        while (offset < bufLen) {
          const chunk = Math.min(bufLen - offset, MAX_CRYPTO_CHUNK);
          crypto.getRandomValues(mem.subarray(bufPtr + offset, bufPtr + offset + chunk));
          offset += chunk;
        }
        return ESUCCESS;
      },

      environ_sizes_get(rawCountPtr: number, rawSizePtr: number): number {
        const countPtr = rawCountPtr >>> 0;
        const sizePtr = rawSizePtr >>> 0;
        const buffer = buf();
        if (!inBounds(buffer.byteLength, countPtr, 4) || !inBounds(buffer.byteLength, sizePtr, 4)) {
          return EFAULT;
        }
        const v = new DataView(buffer);
        v.setUint32(countPtr, 0, true);
        v.setUint32(sizePtr, 0, true);
        return ESUCCESS;
      },

      environ_get(): number {
        return ESUCCESS;
      },

      fd_write(
        fd: number,
        rawIovsPtr: number,
        rawIovsLen: number,
        rawNwrittenPtr: number,
      ): number {
        if (fd !== 1 && fd !== 2) {
          return EBADF;
        }
        const iovsPtr = rawIovsPtr >>> 0;
        const iovsLen = rawIovsLen >>> 0;
        const nwrittenPtr = rawNwrittenPtr >>> 0;
        if (iovsLen > MAX_IOVS) {
          return EINVAL;
        }
        const buffer = buf();
        if (
          !inBounds(buffer.byteLength, iovsPtr, iovsLen * 8) ||
          !inBounds(buffer.byteLength, nwrittenPtr, 4)
        ) {
          return EFAULT;
        }
        const v = new DataView(buffer);
        let total = 0;
        for (let i = 0; i < iovsLen; i++) {
          const base = v.getUint32(iovsPtr + i * 8, true);
          const len = v.getUint32(iovsPtr + i * 8 + 4, true);
          if (!inBounds(buffer.byteLength, base, len)) {
            return EFAULT;
          }
          total = (total + len) >>> 0;
        }
        v.setUint32(nwrittenPtr, total, true);
        return ESUCCESS;
      },

      fd_read(): number {
        return EBADF;
      },

      fd_close(): number {
        return EBADF;
      },

      fd_fdstat_get(): number {
        return EBADF;
      },

      fd_filestat_get(): number {
        return EBADF;
      },

      fd_prestat_get(): number {
        return EBADF;
      },

      fd_prestat_dir_name(): number {
        return EBADF;
      },

      path_open(): number {
        return ENOSYS;
      },

      poll_oneoff(): number {
        return ENOSYS;
      },

      sched_yield(): number {
        return ESUCCESS;
      },

      proc_exit(code: number): never {
        throw new WasiExitError(code);
      },
    },
  };
}
