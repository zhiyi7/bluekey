#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include "hal/crypto_backend.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/private/bignum.h"
#include "mbedtls/private/ecp.h"

static int ecp_psa_rng(void *context, unsigned char *output, size_t length)
{
    (void)context;
    return psa_generate_random(output, length) == PSA_SUCCESS ? 0 : -1;
}

psa_status_t steadkey_backend_p256_public(const uint8_t *scalar, size_t scalar_length, uint8_t public_key[65])
{
    static mbedtls_ecp_group p256_group;
    static bool p256_group_loaded;
    if (!p256_group_loaded) {
        mbedtls_ecp_group_init(&p256_group);
        if (mbedtls_ecp_group_load(&p256_group, MBEDTLS_ECP_DP_SECP256R1) != 0) {
            mbedtls_ecp_group_free(&p256_group);
            return PSA_ERROR_GENERIC_ERROR;
        }
        p256_group_loaded = true;
    }
    mbedtls_mpi d;
    mbedtls_ecp_point q;
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&q);
    int rc = mbedtls_mpi_read_binary(&d, scalar, scalar_length);
    if (!rc) rc = mbedtls_ecp_check_privkey(&p256_group, &d);
    if (!rc) rc = mbedtls_ecp_mul(&p256_group, &q, &d, &p256_group.G, ecp_psa_rng, NULL);
    size_t length = 0;
    if (!rc) {
        rc = mbedtls_ecp_point_write_binary(&p256_group, &q, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                            &length, public_key, 65);
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    if (rc || length != 65) {
        mbedtls_platform_zeroize(public_key, 65);
        return PSA_ERROR_GENERIC_ERROR;
    }
    return PSA_SUCCESS;
}
