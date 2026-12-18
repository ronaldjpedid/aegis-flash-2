/*
 * AEGIS Flash compatibility shim for the pinned pq-code-package native APIs.
 *
 * This intentionally exposes only ML-KEM-1024 and ML-DSA-44 operations used
 * by the TypeScript wrapper. No PQClean code is linked here.
 */
#include <stddef.h>
#include <stdint.h>

#include "mlkem_native.h"
#include "mldsa_native.h"

#if defined(__wasm__)
__attribute__((import_module("env"), import_name("aegis_randombytes")))
#endif
extern int aegis_randombytes(uint8_t *out, size_t outlen);

int randombytes(uint8_t *out, size_t outlen) {
  return aegis_randombytes(out, outlen);
}

int aegis_mlkem1024_keypair(uint8_t *pk, uint8_t *sk) {
  return PQCP_MLKEM_NATIVE_MLKEM1024_keypair(pk, sk);
}

int aegis_mlkem1024_encapsulate(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
  return PQCP_MLKEM_NATIVE_MLKEM1024_enc(ct, ss, pk);
}

int aegis_mlkem1024_decapsulate(uint8_t *ss, const uint8_t *ct,
                                const uint8_t *sk) {
  return PQCP_MLKEM_NATIVE_MLKEM1024_dec(ss, ct, sk);
}

int aegis_mldsa44_keypair(uint8_t *pk, uint8_t *sk) {
  return PQCP_MLDSA_NATIVE_MLDSA44_keypair(pk, sk);
}

int aegis_mldsa44_sign(uint8_t *sig, size_t *siglen, const uint8_t *message,
            size_t message_len, const uint8_t *sk) {
  const int rc = PQCP_MLDSA_NATIVE_MLDSA44_signature(
      sig, message, message_len, NULL, 0, sk);
  if (rc == 0) {
    *siglen = MLDSA44_BYTES;
  }
  return rc;
}

int aegis_mldsa44_verify(const uint8_t *sig, size_t siglen,
             const uint8_t *message, size_t message_len,
             const uint8_t *pk) {
  if (siglen != MLDSA44_BYTES) {
    return MLD_ERR_INVALID_SIGNATURE;
  }
  return PQCP_MLDSA_NATIVE_MLDSA44_verify(sig, message, message_len, NULL, 0,
                                          pk);
}
