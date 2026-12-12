# ESP-IDF component: the plain-C signer. As with the builder's esp-hashlib-ext, the
# MicroPython binding (mpy/modp2mr_signer.c) is compiled in the usermod and links this
# library, so that mbedTLS's headers stay out of MicroPython's QSTR scan.
#
# The firmware has to set CONFIG_MBEDTLS_ECP_DP_SECP521R1_ENABLED=y.
idf_component_register(
    SRCS
        "shrincs_stateless.c"
        "p521_schnorr.c"
        "p521_field.c"
        "slh_dsa/slh_dsa.c"
        "slh_dsa/slh_sha2.c"
        "slh_dsa/sha2_256.c"
        "slh_dsa/sha2_512.c"
        "esp32/esp_rng.c"
        "esp32/sha256_hardware.c"
        "esp32/sha256_pie.c"
        "esp32/sha256_pie.S"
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
# P2MR_CORES: 2 (the default) shares SHRINCS signing and key generation with core 0, which
# hashes in the PIE, and runs P-521's side jobs there; 1 keeps all of it on the caller's
# core and the SHA unit, and leaves core 0 to the display. scripts/build_firmware.sh
# writes p2mr_cores.cmake from its own P2MR_CORES.
include(${CMAKE_CURRENT_LIST_DIR}/p2mr_cores.cmake OPTIONAL)
if(NOT DEFINED P2MR_CORES)
    set(P2MR_CORES 2)
endif()
if(P2MR_CORES EQUAL 2)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE P2MR_DUAL_CORE=1 P2MR_PIE=1)
elseif(NOT P2MR_CORES EQUAL 1)
    message(FATAL_ERROR "P2MR_CORES is ${P2MR_CORES}; it must be 1 or 2")
endif()
# p521_field.c replaces three of mbedTLS's big-number functions for calls from other files
set(P2MR_WRAPS mbedtls_mpi_gcd_modinv_odd mbedtls_mpi_mul_mpi mbedtls_mpi_safe_cond_assign)
# Its checks and cycle counts on the board (p521_field_diag.inc, printed when the first
# public key is computed), off by default; P2MR_P521_PROF needs the extra wraps:
# target_compile_definitions(${COMPONENT_LIB} PRIVATE P2MR_P521_DIAG=1 P2MR_P521_PROF=1)
# list(APPEND P2MR_WRAPS mbedtls_mpi_add_mpi mbedtls_mpi_sub_mpi mbedtls_mpi_sub_abs
#      mbedtls_mpi_cmp_mpi mbedtls_mpi_cmp_int mbedtls_mpi_copy mbedtls_mpi_lset
#      mbedtls_mpi_shift_l mbedtls_mpi_mul_int mbedtls_mpi_free mbedtls_mpi_init)
foreach(wrap ${P2MR_WRAPS})
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=${wrap}")
endforeach()
# The second core's hashing in plain C and around the PIE, with the bit-manipulation
# extension, which the ESP32-P4's cores have but ESP-IDF's -march leaves out: rotations
# and byte swaps in one instruction. slhdsa-c's compression runs in 2,650 cycles instead
# of 4,150.
set_source_files_properties(slh_dsa/sha2_256.c esp32/sha256_pie.c PROPERTIES COMPILE_OPTIONS
    "-march=rv32imafc_zicsr_zifencei_zba_zbb_zbs_xesploop_xespv")
