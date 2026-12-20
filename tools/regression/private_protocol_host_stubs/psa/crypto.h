#pragma once

#include <stddef.h>
#include <stdint.h>

typedef int32_t psa_status_t;
typedef uint32_t psa_algorithm_t;
typedef uint32_t psa_key_type_t;
typedef uint32_t psa_key_usage_t;
typedef uint32_t mbedtls_svc_key_id_t;
typedef struct { uint32_t unused; } psa_key_attributes_t;
typedef struct { uint32_t unused; } psa_key_derivation_operation_t;

#define PSA_SUCCESS 0
#define PSA_ERROR_CORRUPTION_DETECTED (-151)
#define PSA_ALG_SHA_256 1u
#define PSA_ALG_ECDH 2u
#define PSA_ECC_FAMILY_SECP_R1 3u
#define PSA_KEY_USAGE_DERIVE 1u
#define PSA_KEY_DERIVATION_INPUT_SALT 1u
#define PSA_KEY_DERIVATION_INPUT_SECRET 2u
#define PSA_KEY_DERIVATION_INPUT_INFO 3u
#define PSA_KEY_TYPE_ECC_KEY_PAIR(family) (0x7000u | (family))
#define PSA_ALG_HKDF(hash) (0x10000u | (hash))
#define PSA_KEY_ATTRIBUTES_INIT {0}
#define PSA_KEY_DERIVATION_OPERATION_INIT {0}
#define MBEDTLS_SVC_KEY_ID_INIT 0u

void psa_set_key_type(psa_key_attributes_t *attributes, psa_key_type_t type);
void psa_set_key_bits(psa_key_attributes_t *attributes, size_t bits);
void psa_set_key_algorithm(psa_key_attributes_t *attributes, psa_algorithm_t algorithm);
void psa_set_key_usage_flags(psa_key_attributes_t *attributes, psa_key_usage_t usage);
psa_status_t psa_generate_key(const psa_key_attributes_t *attributes, mbedtls_svc_key_id_t *key);
psa_status_t psa_export_public_key(mbedtls_svc_key_id_t key, uint8_t *output,
                                   size_t output_size, size_t *output_length);
psa_status_t psa_raw_key_agreement(psa_algorithm_t algorithm, mbedtls_svc_key_id_t private_key,
                                   const uint8_t *peer_key, size_t peer_key_length,
                                   uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t psa_destroy_key(mbedtls_svc_key_id_t key);
psa_status_t psa_key_derivation_setup(psa_key_derivation_operation_t *operation, psa_algorithm_t algorithm);
psa_status_t psa_key_derivation_input_bytes(psa_key_derivation_operation_t *operation, uint32_t step,
                                            const uint8_t *data, size_t data_length);
psa_status_t psa_key_derivation_output_bytes(psa_key_derivation_operation_t *operation,
                                             uint8_t *output, size_t output_length);
psa_status_t psa_key_derivation_abort(psa_key_derivation_operation_t *operation);
