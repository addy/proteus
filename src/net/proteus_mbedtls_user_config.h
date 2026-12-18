#pragma once

/* Proteus Mbed TLS 3.6 configuration overrides for Cosmopolitan APE builds. */

/* Use our own POSIX socket BIO callbacks (no OS-macro assumptions in net_sockets.c). */
#undef MBEDTLS_NET_C

/* Use Cosmopolitan's portable getrandom() via mbedtls_hardware_poll(). */
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT

/* DTLS timing & TLS server code are unused (Proteus only acts as a TLS client). */
#undef MBEDTLS_TIMING_C
#undef MBEDTLS_SSL_SRV_C
#undef MBEDTLS_SSL_DTLS_ANTI_REPLAY
#undef MBEDTLS_SSL_DTLS_HELLO_VERIFY
#undef MBEDTLS_SSL_DTLS_CLIENT_PORT_REUSE
#undef MBEDTLS_SSL_PROTO_DTLS
#undef MBEDTLS_SELF_TEST
