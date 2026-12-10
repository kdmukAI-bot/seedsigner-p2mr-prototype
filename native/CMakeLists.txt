# ESP-IDF component: the plain-C signer. As with the builder's esp-hashlib-ext, the
# MicroPython binding (mpy/modp2mr_signer.c) is compiled in the usermod and links this
# library, so that mbedTLS's headers stay out of MicroPython's QSTR scan.
#
# The firmware has to set CONFIG_MBEDTLS_ECP_DP_SECP521R1_ENABLED=y.
idf_component_register(
    SRCS
        "shrincs_stateless.c"
        "p521_schnorr.c"
        "slh_dsa/slh_dsa.c"
        "slh_dsa/slh_sha2.c"
        "slh_dsa/sha2_256.c"
        "slh_dsa/sha2_512.c"
        "esp32/esp_rng.c"
        "esp32/sha256_hardware.c"
    INCLUDE_DIRS
        "."
    REQUIRES
        mbedtls
    PRIV_REQUIRES
        esp_hw_support
    LDFRAGMENTS
        "esp32/linker.lf"
)
# One SHRINCS signature takes over a million hashes: optimize for speed, whatever the rest
# of the firmware does, and hash on the chip's SHA unit
target_compile_options(${COMPONENT_LIB} PRIVATE -O3)
target_compile_definitions(${COMPONENT_LIB} PRIVATE P2MR_HARDWARE_SHA256=1)
