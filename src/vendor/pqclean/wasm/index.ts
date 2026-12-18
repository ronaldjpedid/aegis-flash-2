interface KEMAlgorithm {
  name: string;
  publicKeySize: number;
  privateKeySize: number;
  keySize: number;
  encryptedKeySize: number;
  functions: { keypair: string; enc: string; dec: string };
}

interface SignatureAlgorithm {
  name: string;
  publicKeySize: number;
  privateKeySize: number;
  signatureSize: number;
  functions: { keypair: string; signature: string; verify: string };
}

interface AlgorithmManifest {
  kem: KEMAlgorithm[];
  sign: SignatureAlgorithm[];
}

const algorithmsUrl = new URL(
  "../../../../wasm/gen/algorithms.json",
  import.meta.url,
);
const wasmUrl = new URL("../../../../wasm/gen/aegis-pqc.wasm", import.meta.url);
const sourceAlgorithms = JSON.parse(
  await Deno.readTextFile(algorithmsUrl),
) as AlgorithmManifest;
const kemAlgorithms = sourceAlgorithms.kem.filter((algorithm) =>
  algorithm.name === "ml-kem-1024"
);
const signatureAlgorithms = sourceAlgorithms.sign.filter((algorithm) =>
  algorithm.name === "ml-dsa-44"
);
if (kemAlgorithms.length !== 1 || signatureAlgorithms.length !== 1) {
  throw new Error(
    "PQC WASM manifest is missing the required ML-KEM-1024 or ML-DSA-44 algorithm",
  );
}
const algorithms: AlgorithmManifest = {
  kem: kemAlgorithms,
  sign: signatureAlgorithms,
};
const wasmBinary = await Deno.readFile(wasmUrl);
const wasmBuffer = new ArrayBuffer(wasmBinary.byteLength);
new Uint8Array(wasmBuffer).set(wasmBinary);
const wasmModule = await WebAssembly.compile(wasmBuffer);

// The WASM module exports its own memory — late-bind so the randombytes
// callback uses the correct buffer after instantiation completes.
// deno-lint-ignore prefer-const -- assigned after WebAssembly instantiation
let memory: WebAssembly.Memory;

function checkedRange(ptr: number, size: number): void {
  if (
    !Number.isSafeInteger(ptr) ||
    !Number.isSafeInteger(size) ||
    ptr < 0 ||
    size < 0 ||
    ptr > memory.buffer.byteLength - size
  ) {
    throw new RangeError("Invalid PQC WASM memory range");
  }
}

const instance = await WebAssembly.instantiate(wasmModule, {
  env: {
    aegis_randombytes(ptr: number, nBytes: number) {
      // memory is set immediately after instantiate() returns (see below)
      const mem = new Uint8Array(memory.buffer);
      checkedRange(ptr, nBytes);
      for (let offset = 0; offset < nBytes; offset += 65_536) {
        crypto.getRandomValues(
          mem.subarray(ptr + offset, ptr + Math.min(offset + 65_536, nBytes)),
        );
      }
      return 0;
    },
    emscripten_notify_memory_growth(_memoryIndex: number) {
      // Memory views are recreated from memory.buffer for every operation.
    },
  },
  wasi_snapshot_preview1: {
    proc_exit() {
      throw new Error(`WebAssembly code requested exit through WASI`);
    },
  },
});

// Use the WASM's own exported memory (not an external one)
memory = instance.exports.memory as WebAssembly.Memory;

const mem = (): Uint8Array => new Uint8Array(memory.buffer);
const store = (ptr: number, bytes: Uint8Array): void => {
  checkedRange(ptr, bytes.length);
  mem().set(bytes, ptr);
};
const loadCopy = (ptr: number, size: number): Uint8Array => {
  checkedRange(ptr, size);
  return mem().slice(ptr, ptr + size);
};

// WASM memory allocators
export const malloc = (size: number): number => {
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError("Invalid PQC allocation size");
  }
  const allocationSize = Math.max(size, 1);
  const ptr = (instance.exports.malloc as (n: number) => number)(
    allocationSize,
  );
  if (ptr === 0) throw new Error("PQC WASM allocation failed");
  checkedRange(ptr, allocationSize);
  return ptr;
};
export const free = (ptr: number): void => {
  if (!Number.isSafeInteger(ptr) || ptr <= 0) {
    throw new RangeError("Invalid PQC allocation pointer");
  }
  (instance.exports.free as (p: number) => void)(ptr);
};

// ---- KEM class ----
export class KEM {
  _algorithm: {
    name: string;
    publicKeySize: number;
    privateKeySize: number;
    keySize: number;
    encryptedKeySize: number;
    functions: { keypair: string; enc: string; dec: string };
  };
  publicKeySize: number;
  privateKeySize: number;

  constructor(algoName: string) {
    const algo = algorithms.kem.find((candidate) =>
      candidate.name === algoName
    );
    if (!algo) throw new Error(`KEM algorithm not found: ${algoName}`);
    this._algorithm = algo;
    this.publicKeySize = algo.publicKeySize;
    this.privateKeySize = algo.privateKeySize;
  }

  keypair(): { publicKey: Uint8Array; privateKey: Uint8Array } {
    const keypairFunction = this._algorithm.functions.keypair;
    const publicKeyPtr = malloc(this.publicKeySize);
    const privateKeyPtr = malloc(this.privateKeySize);
    try {
      const rc = (instance.exports[keypairFunction] as CallableFunction)(
        publicKeyPtr,
        privateKeyPtr,
      );
      if (rc !== 0) throw new Error(`KEM keypair() returned ${rc}`);
      return {
        publicKey: loadCopy(publicKeyPtr, this.publicKeySize),
        privateKey: loadCopy(privateKeyPtr, this.privateKeySize),
      };
    } finally {
      new Uint8Array(memory.buffer).fill(
        0,
        privateKeyPtr,
        privateKeyPtr + this.privateKeySize,
      );
      free(publicKeyPtr);
      free(privateKeyPtr);
    }
  }

  encapsulate(
    publicKey: Uint8Array,
  ): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
    if (publicKey.length !== this.publicKeySize) {
      throw new TypeError(`KEM public key must be ${this.publicKeySize} bytes`);
    }
    const encryptedKeySize: number = this._algorithm.encryptedKeySize;
    const keySize: number = this._algorithm.keySize;
    const pkPtr = malloc(this.publicKeySize);
    const ctPtr = malloc(encryptedKeySize);
    const ssPtr = malloc(keySize);
    try {
      store(pkPtr, publicKey);
      const rc = (
        instance.exports[this._algorithm.functions.enc] as CallableFunction
      )(ctPtr, ssPtr, pkPtr);
      if (rc !== 0) throw new Error(`KEM enc() returned ${rc}`);
      return {
        ciphertext: loadCopy(ctPtr, encryptedKeySize),
        sharedSecret: loadCopy(ssPtr, keySize),
      };
    } finally {
      new Uint8Array(memory.buffer).fill(0, ssPtr, ssPtr + keySize);
      free(pkPtr);
      free(ctPtr);
      free(ssPtr);
    }
  }

  decapsulate(
    ciphertext: Uint8Array,
    privateKey: Uint8Array,
  ): { sharedSecret: Uint8Array } {
    if (ciphertext.length !== this._algorithm.encryptedKeySize) {
      throw new TypeError(
        `KEM ciphertext must be ${this._algorithm.encryptedKeySize} bytes`,
      );
    }
    if (privateKey.length !== this.privateKeySize) {
      throw new TypeError(
        `KEM private key must be ${this.privateKeySize} bytes`,
      );
    }
    const encryptedKeySize: number = this._algorithm.encryptedKeySize;
    const keySize: number = this._algorithm.keySize;
    const ctPtr = malloc(encryptedKeySize);
    const skPtr = malloc(this.privateKeySize);
    const ssPtr = malloc(keySize);
    try {
      store(ctPtr, ciphertext);
      store(skPtr, privateKey);
      const rc = (
        instance.exports[this._algorithm.functions.dec] as CallableFunction
      )(ssPtr, ctPtr, skPtr);
      if (rc !== 0) throw new Error(`KEM dec() returned ${rc}`);
      return { sharedSecret: loadCopy(ssPtr, keySize) };
    } finally {
      new Uint8Array(memory.buffer).fill(0, skPtr, skPtr + this.privateKeySize);
      new Uint8Array(memory.buffer).fill(0, ssPtr, ssPtr + keySize);
      free(ctPtr);
      free(skPtr);
      free(ssPtr);
    }
  }
}

// ---- SIG class ----
export class SIG {
  _algorithm: {
    name: string;
    publicKeySize: number;
    privateKeySize: number;
    signatureSize: number;
    functions: { keypair: string; signature: string; verify: string };
  };
  publicKeySize: number;
  privateKeySize: number;
  signatureSize: number;

  constructor(variant: string) {
    const algo = algorithms.sign.find((candidate) =>
      candidate.name === variant
    );
    if (!algo) throw new Error(`SIG algorithm not found: ${variant}`);
    this._algorithm = algo;
    this.publicKeySize = algo.publicKeySize;
    this.privateKeySize = algo.privateKeySize;
    this.signatureSize = algo.signatureSize;
  }

  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    if (secretKey.length !== this.privateKeySize) {
      throw new TypeError(
        `SIG private key must be ${this.privateKeySize} bytes`,
      );
    }
    const fnName = this._algorithm.functions.signature;
    const sigMaxSize = this.signatureSize;
    const sigPtr = malloc(sigMaxSize);
    const sigLenPtr = malloc(4); // size_t (32-bit in WASM)
    const mPtr = malloc(message.length);
    const skPtr = malloc(secretKey.length);
    try {
      store(mPtr, message);
      store(skPtr, secretKey);
      const rc = (instance.exports[fnName] as CallableFunction)(
        sigPtr,
        sigLenPtr,
        mPtr,
        message.length,
        skPtr,
      );
      if (rc !== 0) throw new Error(`SIG sign() returned ${rc}`);
      const actualLen = new DataView(memory.buffer).getUint32(sigLenPtr, true);
      if (actualLen === 0 || actualLen > sigMaxSize) {
        throw new Error("SIG sign() returned an invalid signature length");
      }
      return loadCopy(sigPtr, actualLen);
    } finally {
      new Uint8Array(memory.buffer).fill(0, skPtr, skPtr + secretKey.length);
      new Uint8Array(memory.buffer).fill(0, mPtr, mPtr + message.length);
      free(sigPtr);
      free(sigLenPtr);
      free(mPtr);
      free(skPtr);
    }
  }

  verify(
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): boolean {
    if (publicKey.length !== this.publicKeySize) {
      throw new TypeError(`SIG public key must be ${this.publicKeySize} bytes`);
    }
    if (signature.length === 0 || signature.length > this.signatureSize) {
      throw new TypeError("SIG signature has an invalid length");
    }
    const fnName = this._algorithm.functions.verify;
    const sigPtr = malloc(signature.length);
    const mPtr = malloc(message.length);
    const pkPtr = malloc(publicKey.length);
    try {
      store(sigPtr, signature);
      store(mPtr, message);
      store(pkPtr, publicKey);
      const rc = (instance.exports[fnName] as CallableFunction)(
        sigPtr,
        signature.length,
        mPtr,
        message.length,
        pkPtr,
      );
      return rc === 0;
    } finally {
      free(sigPtr);
      free(mPtr);
      free(pkPtr);
    }
  }

  keypair(): { publicKey: Uint8Array; secretKey: Uint8Array } {
    const fnName = this._algorithm.functions.keypair;
    const pkPtr = malloc(this.publicKeySize);
    const skPtr = malloc(this.privateKeySize);
    try {
      const rc = (instance.exports[fnName] as CallableFunction)(pkPtr, skPtr);
      if (rc !== 0) throw new Error(`SIG keypair() returned ${rc}`);
      return {
        publicKey: loadCopy(pkPtr, this.publicKeySize),
        secretKey: loadCopy(skPtr, this.privateKeySize),
      };
    } finally {
      new Uint8Array(memory.buffer).fill(0, skPtr, skPtr + this.privateKeySize);
      free(pkPtr);
      free(skPtr);
    }
  }
}
