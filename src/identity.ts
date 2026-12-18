import { KEM, SIG } from "./vendor/pqclean/wasm/index.ts";

export const KEM_ALGORITHM = "ml-kem-1024" as const;
export const SIGNATURE_ALGORITHM = "ml-dsa-44" as const;
export const IDENTITY_FORMAT = "aegis-flash-identity" as const;
export const IDENTITY_VERSION = 1 as const;

const encoder = new TextEncoder();
const PUBLIC_FIELDS = [
  "format",
  "version",
  "kemAlgorithm",
  "kemPublicKey",
  "signatureAlgorithm",
  "signingPublicKey",
  "fingerprint",
  "signature",
];

export interface FlashIdentityPublic {
  format: typeof IDENTITY_FORMAT;
  version: typeof IDENTITY_VERSION;
  kemAlgorithm: typeof KEM_ALGORITHM;
  kemPublicKey: string;
  signatureAlgorithm: typeof SIGNATURE_ALGORITHM;
  signingPublicKey: string;
  fingerprint: string;
  signature: string;
}

export interface FlashIdentityMaterial {
  publicIdentity: FlashIdentityPublic;
  kemPrivateKey: Uint8Array;
  signingPrivateKey: Uint8Array;
}

export function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const blockSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += blockSize) {
    const block = bytes.subarray(
      offset,
      Math.min(offset + blockSize, bytes.length),
    );
    binary += String.fromCharCode(...block);
  }
  return btoa(binary);
}

export function decodeBase64(
  value: string,
  label = "base64 value",
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length % 4 !== 0 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value,
    )
  ) {
    throw new TypeError(`${label} is not valid canonical base64`);
  }
  let decoded: string;
  try {
    decoded = atob(value);
  } catch {
    throw new TypeError(`${label} is not valid base64`);
  }
  const bytes = Uint8Array.from(
    decoded,
    (character) => character.charCodeAt(0),
  );
  if (encodeBase64(bytes) !== value) {
    throw new TypeError(`${label} is not canonical base64`);
  }
  return bytes;
}

function canonicalPayload(
  identity: Omit<FlashIdentityPublic, "signature">,
): Uint8Array {
  return encoder.encode(JSON.stringify({
    format: identity.format,
    version: identity.version,
    kemAlgorithm: identity.kemAlgorithm,
    kemPublicKey: identity.kemPublicKey,
    signatureAlgorithm: identity.signatureAlgorithm,
    signingPublicKey: identity.signingPublicKey,
    fingerprint: identity.fingerprint,
  }));
}

async function calculateFingerprint(
  kemPublicKey: Uint8Array,
  signingPublicKey: Uint8Array,
): Promise<string> {
  const domain = encoder.encode("AEGIS-FLASH-PUBLIC-IDENTITY-V1\0");
  const material = new Uint8Array(
    domain.length + kemPublicKey.length + signingPublicKey.length,
  );
  material.set(domain, 0);
  material.set(kemPublicKey, domain.length);
  material.set(signingPublicKey, domain.length + kemPublicKey.length);
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", material),
  );
  material.fill(0);
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}

export async function generateFlashIdentity(): Promise<FlashIdentityMaterial> {
  const kem = new KEM(KEM_ALGORITHM);
  const signing = new SIG(SIGNATURE_ALGORITHM);
  const kemPair = await kem.keypair();
  let signingPair: Awaited<ReturnType<SIG["keypair"]>> | undefined;
  try {
    signingPair = await signing.keypair();
    const kemPublicKey = encodeBase64(kemPair.publicKey);
    const signingPublicKey = encodeBase64(signingPair.publicKey);
    const unsignedIdentity = {
      format: IDENTITY_FORMAT,
      version: IDENTITY_VERSION,
      kemAlgorithm: KEM_ALGORITHM,
      kemPublicKey,
      signatureAlgorithm: SIGNATURE_ALGORITHM,
      signingPublicKey,
      fingerprint: await calculateFingerprint(
        kemPair.publicKey,
        signingPair.publicKey,
      ),
    } as const;
    const signature = await signing.sign(
      canonicalPayload(unsignedIdentity),
      signingPair.secretKey,
    );
    const publicIdentity: FlashIdentityPublic = {
      ...unsignedIdentity,
      signature: encodeBase64(signature),
    };
    signature.fill(0);
    return {
      publicIdentity,
      kemPrivateKey: kemPair.privateKey,
      signingPrivateKey: signingPair.secretKey,
    };
  } catch (error) {
    kemPair.privateKey.fill(0);
    signingPair?.secretKey.fill(0);
    throw error;
  }
}

function asIdentity(value: unknown): FlashIdentityPublic {
  let candidate: unknown = value;
  if (typeof value === "string") {
    try {
      candidate = JSON.parse(value);
    } catch {
      throw new TypeError("Flash identity is not valid JSON");
    }
  }
  if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
    throw new TypeError("Flash identity must be a JSON object");
  }
  const record = candidate as Record<string, unknown>;
  if (
    Object.keys(record).length !== PUBLIC_FIELDS.length ||
    PUBLIC_FIELDS.some((field) => !Object.hasOwn(record, field))
  ) {
    throw new TypeError("Flash identity contains missing or unexpected fields");
  }
  if (
    record.format !== IDENTITY_FORMAT ||
    record.version !== IDENTITY_VERSION ||
    record.kemAlgorithm !== KEM_ALGORITHM ||
    record.signatureAlgorithm !== SIGNATURE_ALGORITHM ||
    typeof record.kemPublicKey !== "string" ||
    typeof record.signingPublicKey !== "string" ||
    typeof record.fingerprint !== "string" ||
    typeof record.signature !== "string"
  ) {
    throw new TypeError("Unsupported or malformed flash identity");
  }
  return record as unknown as FlashIdentityPublic;
}

export async function verifyFlashIdentity(
  value: unknown,
): Promise<FlashIdentityPublic> {
  const identity = asIdentity(value);
  const kemPublicKey = decodeBase64(identity.kemPublicKey, "ML-KEM public key");
  const signingPublicKey = decodeBase64(
    identity.signingPublicKey,
    "ML-DSA public key",
  );
  const signature = decodeBase64(identity.signature, "identity signature");
  const kem = new KEM(KEM_ALGORITHM);
  const signing = new SIG(SIGNATURE_ALGORITHM);
  if (kemPublicKey.length !== kem.publicKeySize) {
    throw new TypeError(`ML-KEM public key must be ${kem.publicKeySize} bytes`);
  }
  if (signingPublicKey.length !== signing.publicKeySize) {
    throw new TypeError(
      `ML-DSA public key must be ${signing.publicKeySize} bytes`,
    );
  }
  if (signature.length === 0 || signature.length > signing.signatureSize) {
    throw new TypeError("Identity signature has an invalid length");
  }
  const actualFingerprint = await calculateFingerprint(
    kemPublicKey,
    signingPublicKey,
  );
  if (
    !/^[a-f0-9]{64}$/.test(identity.fingerprint) ||
    actualFingerprint !== identity.fingerprint
  ) {
    throw new Error(
      "Flash identity fingerprint does not match its public keys",
    );
  }
  const valid = await signing.verify(
    canonicalPayload(identity),
    signature,
    signingPublicKey,
  );
  if (!valid) throw new Error("Flash identity signature is invalid");
  return identity;
}

export async function assertTrustedFlashIdentity(
  value: unknown,
  trustedFingerprint: string,
): Promise<FlashIdentityPublic> {
  if (!/^[a-fA-F0-9]{64}$/.test(trustedFingerprint)) {
    throw new TypeError(
      "A trusted SHA-256 fingerprint is required (64 hex characters)",
    );
  }
  const identity = await verifyFlashIdentity(value);
  if (identity.fingerprint !== trustedFingerprint.toLowerCase()) {
    throw new Error(
      "Flash identity fingerprint does not match the trusted fingerprint",
    );
  }
  return identity;
}

export function privateKeyFromBase64(
  value: string,
  expectedLength: number,
): Uint8Array {
  const key = decodeBase64(value, "private key");
  if (key.length !== expectedLength) {
    key.fill(0);
    throw new TypeError(`Private key must be ${expectedLength} bytes`);
  }
  return key;
}
