#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GG_Explorer GG_Explorer;

typedef void (*GG_Explorer_TxFn)(void* ctx, const uint8_t* data, size_t len);
typedef void (*GG_Explorer_LogFn)(void* ctx, const char* kind, const char* message);
typedef void (*GG_Explorer_IncomingFn)(void* ctx, uint8_t method, const char* path,
                                       const uint8_t* payload, size_t payload_len);

GG_Explorer* gg_explorer_create(size_t max_packet_size,
                                GG_Explorer_TxFn tx_fn,
                                GG_Explorer_LogFn log_fn,
                                GG_Explorer_IncomingFn incoming_fn,
                                void* ctx);

void gg_explorer_set_custom_psk(GG_Explorer* ex,
                                const char* identity,
                                const uint8_t* key,
                                size_t key_len);

int gg_explorer_start(GG_Explorer* ex);
int gg_explorer_rx(GG_Explorer* ex, const uint8_t* data, size_t len);

/* Returns 1 if DTLS session is established, 0 otherwise. */
int gg_explorer_is_connected(GG_Explorer* ex);

/*
 * Blocking CoAP request (method: 1=GET, 2=POST, 3=PUT, 4=DELETE).
 * Returns 0 on CoAP response received (check *out_code), negative on timeout/error.
 */
int gg_explorer_request(GG_Explorer* ex,
                        uint8_t method,
                        const char* path,
                        const uint8_t* payload,
                        size_t payload_len,
                        uint32_t timeout_ms,
                        uint8_t* out_code,
                        uint8_t* out_buf,
                        size_t out_buf_cap,
                        size_t* out_len);

/* Cleanly trigger a handoff (refuse TLS identity briefly so band resets link for Google Health). */
void gg_explorer_handoff(GG_Explorer* ex);
void gg_explorer_destroy(GG_Explorer* ex);

#ifdef __cplusplus
}
#endif
