const ESUCCESS = 0;
const EBADF = 8;
const EINVAL = 28;
const ENOSYS = 52;

const CLOCK_REALTIME = 0;
const CLOCK_MONOTONIC = 1;
const MAX_CRYPTO_CHUNK = 65_536;

export function createWasiImports(getMemory: () => WebAssembly.Memory): WebAssembly.Imports {
  const view = () => new DataView(getMemory().buffer);
  const bytes = () => new Uint8Array(getMemory().buffer);

  return {
    wasi_snapshot_preview1: {
      clock_time_get(clockId: number, _precision: bigint, outPtr: number): number {
        let nanos: bigint;
        if (clockId === CLOCK_REALTIME) {
          nanos = BigInt(Date.now()) * 1_000_000n;
        } else if (clockId === CLOCK_MONOTONIC) {
          nanos = BigInt(Math.floor(performance.now() * 1_000_000));
        } else {
          return EINVAL;
        }
        view().setBigUint64(outPtr, nanos, true);
        return ESUCCESS;
      },

      random_get(bufPtr: number, bufLen: number): number {
        const mem = bytes();
        let offset = 0;
        while (offset < bufLen) {
          const chunk = Math.min(bufLen - offset, MAX_CRYPTO_CHUNK);
          crypto.getRandomValues(mem.subarray(bufPtr + offset, bufPtr + offset + chunk));
          offset += chunk;
        }
        return ESUCCESS;
      },

      environ_sizes_get(countPtr: number, sizePtr: number): number {
        const v = view();
        v.setUint32(countPtr, 0, true);
        v.setUint32(sizePtr, 0, true);
        return ESUCCESS;
      },

      environ_get(): number {
        return ESUCCESS;
      },

      fd_write(fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number {
        if (fd !== 1 && fd !== 2) {
          return EBADF;
        }
        const v = view();
        let total = 0;
        for (let i = 0; i < iovsLen; i++) {
          total += v.getUint32(iovsPtr + i * 8 + 4, true);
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
        throw new Error(`leary.wasm exited unexpectedly with status ${code}`);
      },
    },
  };
}
