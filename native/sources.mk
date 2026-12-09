# The signer's sources, relative to native/
P2MR_SRCS := shrincs_stateless.c p521_schnorr.c \
	slh_dsa/slh_dsa.c slh_dsa/slh_sha2.c slh_dsa/sha2_256.c slh_dsa/sha2_512.c

# The parts of mbedTLS that the desktop builds compile. On the ESP32, ESP-IDF supplies it.
MBEDTLS_SRCS := bignum.c bignum_core.c constant_time.c ecp.c ecp_curves.c md.c pkcs5.c \
	platform_util.c ripemd160.c sha256.c sha512.c
