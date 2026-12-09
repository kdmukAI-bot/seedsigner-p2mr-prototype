/*
 * mbedTLS for the desktop builds: P-521 with the elliptic-curve settings ESP-IDF ships by
 * default (fast NIST reduction on, fixed-point tables off), plus what the firmware's
 * hashlib extension needs (PBKDF2, HMAC, and RIPEMD-160), for the MicroPython build.
 */
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP521R1_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECP_FIXED_POINT_OPTIM 0
#define MBEDTLS_MD_C
#define MBEDTLS_PKCS5_C
#define MBEDTLS_RIPEMD160_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA512_C
