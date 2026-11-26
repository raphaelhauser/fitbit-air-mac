#include "gg_explorer.h"
#include "xp/coap/gg_coap.h"
#include "xp/common/gg_buffer.h"
#include "xp/common/gg_logging.h"
#include "xp/common/gg_memory.h"
#include "xp/common/gg_threads.h"
#include "xp/gattlink/gg_gattlink_generic_client.h"
#include "xp/loop/gg_loop.h"
#include "xp/module/gg_module.h"
#include "xp/stack_builder/gg_stack_builder.h"
#include "xp/tls/gg_tls.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void GG_Explorer_Semaphore_DestroyStorage(GG_Semaphore* semaphore);
void GG_Semaphore_Destroy(GG_Semaphore* semaphore) {
    if (!semaphore) return;
    GG_Explorer_Semaphore_DestroyStorage(semaphore);
    GG_FreeMemory(semaphore);
}

static const uint8_t BOOTSTRAP_KEY[16] = {
    0x81, 0x06, 0x54, 0xe3, 0x36, 0xad, 0xca, 0xb0,
    0xa0, 0x3c, 0x60, 0xf7, 0x4a, 0xa0, 0xb6, 0xfb
};

struct GG_Explorer {
    GG_IMPLEMENTS(GG_DataSink);
    GG_IMPLEMENTS(GG_TlsKeyResolver);
    GG_IMPLEMENTS(GG_EventListener);
    GG_IMPLEMENTS(GG_CoapResponseListener);
    GG_IMPLEMENTS(GG_CoapRequestHandler);

    GG_Loop* loop;
    GG_Stack* stack;
    GG_CoapEndpoint* endpoint;
    GG_StackElementPortInfo bottom;
    GG_StackElementPortInfo top;

    pthread_t thread;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool loop_ready;
    bool destroyed;

    size_t max_packet_size;
    GG_Explorer_TxFn tx_fn;
    GG_Explorer_LogFn log_fn;
    GG_Explorer_IncomingFn incoming_fn;
    void* ctx;

    atomic_bool connected;
    atomic_bool gatt_open;
    atomic_bool handoff_mode;
    atomic_bool muted;

    char custom_id[128];
    uint8_t custom_key[64];
    size_t custom_key_len;

    /* Pending synchronous request state (protected by mu) */
    bool req_active;
    bool req_done;
    int req_status;
    uint8_t req_code;
    uint8_t* req_out_buf;
    size_t req_out_cap;
    size_t req_out_len;
    GG_CoapRequestHandle req_handle;
};

static pthread_once_t g_mod_once = PTHREAD_ONCE_INIT;
static GG_Result g_mod_res = GG_FAILURE;

static void init_gg_module(void) {
    g_mod_res = GG_Module_Initialize();
    GG_LogManager_Configure("plist:.level=WARNING");
}

static void emit_log(GG_Explorer* ex, const char* kind, const char* msg) {
    if (ex->log_fn) ex->log_fn(ex->ctx, kind, msg);
}

static void clear_stack(GG_Explorer* ex) {
    if (ex->endpoint) {
        GG_CoapEndpoint_SetDefaultRequestHandler(ex->endpoint, NULL);
        GG_DataSource_SetDataSink(ex->top.source, NULL);
        GG_CoapEndpoint_Destroy(ex->endpoint);
        ex->endpoint = NULL;
    }
    if (ex->stack) {
        GG_Stack_Destroy(ex->stack);
        ex->stack = NULL;
    }
    atomic_store(&ex->connected, false);
    atomic_store(&ex->gatt_open, false);
}

/* --- GG_DataSink (outbound Gattlink -> BLE TX) --- */
static GG_Result on_tx_data(GG_DataSink* _self, GG_Buffer* buffer, const GG_BufferMetadata* meta) {
    GG_Explorer* ex = GG_SELF(GG_Explorer, GG_DataSink);
    (void)meta;
    size_t sz = GG_Buffer_GetDataSize(buffer);
    if (sz > ex->max_packet_size) return GG_ERROR_OUT_OF_RANGE;
    if (!atomic_load(&ex->muted) && ex->tx_fn) {
        ex->tx_fn(ex->ctx, GG_Buffer_GetData(buffer), sz);
    }
    return GG_SUCCESS;
}

static GG_Result on_tx_listener(GG_DataSink* _self, GG_DataSinkListener* listener) {
    (void)_self; (void)listener;
    return GG_SUCCESS;
}

GG_IMPLEMENT_INTERFACE(GG_Explorer, GG_DataSink) {
    .PutData = on_tx_data,
    .SetListener = on_tx_listener
};

/* --- GG_TlsKeyResolver --- */
static GG_Result on_resolve_key(GG_TlsKeyResolver* _self,
                                const uint8_t* id, size_t id_size,
                                uint8_t* key, size_t* key_size) {
    GG_Explorer* ex = GG_SELF(GG_Explorer, GG_TlsKeyResolver);
    char id_buf[160];
    size_t copy = id_size < sizeof(id_buf) - 1 ? id_size : sizeof(id_buf) - 1;
    memcpy(id_buf, id, copy);
    id_buf[copy] = '\0';

    char msg[220];
    snprintf(msg, sizeof(msg), "PSK identity requested by band: '%s' (%zu bytes)", id_buf, id_size);
    emit_log(ex, "tls_psk", msg);

    if (atomic_load(&ex->handoff_mode)) {
        emit_log(ex, "tls_psk", "Handoff mode active -> refusing PSK identity");
        return GG_ERROR_NO_SUCH_ITEM;
    }

    if (ex->custom_key_len > 0 && strlen(ex->custom_id) == id_size &&
        memcmp(id, ex->custom_id, id_size) == 0) {
        if (*key_size < ex->custom_key_len) return GG_ERROR_NOT_ENOUGH_SPACE;
        memcpy(key, ex->custom_key, ex->custom_key_len);
        *key_size = ex->custom_key_len;
        emit_log(ex, "tls_psk", "Matched custom PSK");
        return GG_SUCCESS;
    }

    if (id_size == 9 && memcmp(id, "BOOTSTRAP", 9) == 0) {
        if (*key_size < sizeof(BOOTSTRAP_KEY)) return GG_ERROR_NOT_ENOUGH_SPACE;
        memcpy(key, BOOTSTRAP_KEY, sizeof(BOOTSTRAP_KEY));
        *key_size = sizeof(BOOTSTRAP_KEY);
        emit_log(ex, "tls_psk", "Matched BOOTSTRAP PSK");
        return GG_SUCCESS;
    }

    emit_log(ex, "tls_psk", "No matching PSK key available");
    return GG_ERROR_NO_SUCH_ITEM;
}

GG_IMPLEMENT_INTERFACE(GG_Explorer, GG_TlsKeyResolver) {
    .ResolveKey = on_resolve_key
};

/* --- GG_EventListener --- */
static void on_stack_event(GG_EventListener* _self, const GG_Event* event) {
    GG_Explorer* ex = GG_SELF(GG_Explorer, GG_EventListener);
    if (event->type != GG_EVENT_TYPE_STACK_EVENT_FORWARD) return;
    const GG_Event* fwd = ((const GG_StackForwardEvent*)event)->forwarded;
    if (fwd->type == GG_EVENT_TYPE_GATTLINK_SESSION_READY) {
        atomic_store(&ex->gatt_open, true);
        emit_log(ex, "gattlink", "Session READY");
    } else if (fwd->type == GG_EVENT_TYPE_GATTLINK_SESSION_RESET) {
        if (atomic_load(&ex->handoff_mode) && atomic_load(&ex->gatt_open)) {
            atomic_store(&ex->muted, true);
        }
        atomic_store(&ex->gatt_open, false);
        emit_log(ex, "gattlink", "Session RESET");
    } else if (fwd->type == GG_EVENT_TYPE_TLS_STATE_CHANGE) {
        GG_DtlsProtocolStatus st;
        GG_DtlsProtocol_GetStatus((GG_DtlsProtocol*)fwd->source, &st);
        char msg[128];
        snprintf(msg, sizeof(msg), "state=%d last_error=%d", (int)st.state, (int)st.last_error);
        emit_log(ex, "dtls", msg);
        bool is_sess = (st.state == GG_TLS_STATE_SESSION);
        atomic_store(&ex->connected, is_sess);
    }
}

GG_IMPLEMENT_INTERFACE(GG_Explorer, GG_EventListener) {
    .OnEvent = on_stack_event
};

/* --- GG_CoapRequestHandler (incoming requests FROM band) --- */
static GG_CoapRequestHandlerResult on_incoming_coap(GG_CoapRequestHandler* _self,
                                                    GG_CoapEndpoint* endpoint,
                                                    const GG_CoapMessage* request,
                                                    GG_CoapResponder* responder,
                                                    const GG_BufferMetadata* meta,
                                                    GG_CoapMessage** response) {
    GG_Explorer* ex = GG_SELF(GG_Explorer, GG_CoapRequestHandler);
    (void)endpoint; (void)responder; (void)meta; (void)response;

    uint8_t code = GG_CoapMessage_GetCode(request);
    char path[256] = {0};
    size_t pos = 0;
    GG_CoapMessageOptionIterator it;
    GG_CoapMessage_InitOptionIterator(request, GG_COAP_MESSAGE_OPTION_URI_PATH, &it);
    while (it.option.number == GG_COAP_MESSAGE_OPTION_URI_PATH) {
        if (pos + 1 < sizeof(path)) path[pos++] = '/';
        size_t slen = it.option.value.string.length;
        if (pos + slen >= sizeof(path)) slen = sizeof(path) - 1 - pos;
        memcpy(path + pos, it.option.value.string.chars, slen);
        pos += slen;
        path[pos] = '\0';
        GG_CoapMessage_StepOptionIterator(request, &it);
    }
    if (pos == 0) strcpy(path, "/");

    const uint8_t* payload = GG_CoapMessage_GetPayload(request);
    size_t plen = GG_CoapMessage_GetPayloadSize(request);

    if (ex->incoming_fn) {
        ex->incoming_fn(ex->ctx, code, path, payload, plen);
    }
    /* Read-only safe response: 4.04 Not Found (never acks/wipes sync state). */
    return GG_COAP_MESSAGE_CODE_NOT_FOUND;
}

GG_IMPLEMENT_INTERFACE(GG_Explorer, GG_CoapRequestHandler) {
    .OnRequest = on_incoming_coap
};

/* --- GG_CoapResponseListener (responses to OUR outbound CoAP requests) --- */
static void on_coap_ack(GG_CoapResponseListener* _self) { (void)_self; }

static void on_coap_error(GG_CoapResponseListener* _self, GG_Result err, const char* msg) {
    GG_Explorer* ex = GG_SELF(GG_Explorer, GG_CoapResponseListener);
    (void)msg;
    pthread_mutex_lock(&ex->mu);
    if (ex->req_active) {
        ex->req_status = (err == GG_ERROR_TIMEOUT) ? -2 : -3;
        ex->req_done = true;
        ex->req_active = false;
        pthread_cond_broadcast(&ex->cv);
    }
    pthread_mutex_unlock(&ex->mu);
}

static void on_coap_response(GG_CoapResponseListener* _self, GG_CoapMessage* resp) {
    GG_Explorer* ex = GG_SELF(GG_Explorer, GG_CoapResponseListener);
    uint8_t code = GG_CoapMessage_GetCode(resp);
    const uint8_t* payload = GG_CoapMessage_GetPayload(resp);
    size_t plen = GG_CoapMessage_GetPayloadSize(resp);

    pthread_mutex_lock(&ex->mu);
    if (ex->req_active) {
        ex->req_code = code;
        size_t copy = plen < ex->req_out_cap ? plen : ex->req_out_cap;
        if (copy > 0 && ex->req_out_buf && payload) {
            memcpy(ex->req_out_buf, payload, copy);
        }
        ex->req_out_len = plen;
        ex->req_status = 0;
        ex->req_done = true;
        ex->req_active = false;
        pthread_cond_broadcast(&ex->cv);
    }
    pthread_mutex_unlock(&ex->mu);
}

GG_IMPLEMENT_INTERFACE(GG_Explorer, GG_CoapResponseListener) {
    .OnAck = on_coap_ack,
    .OnError = on_coap_error,
    .OnResponse = on_coap_response
};

static GG_Result build_stack_on_loop(GG_Explorer* ex) {
    clear_stack(ex);
    const uint16_t ciphers[] = {
        GG_TLS_PSK_WITH_AES_128_CCM,
        GG_TLS_PSK_WITH_AES_128_GCM_SHA256,
        GG_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256
    };
    GG_TlsServerOptions tls = {
        .base = { .cipher_suites = ciphers, .cipher_suites_count = 3 },
        .key_resolver = GG_CAST(ex, GG_TlsKeyResolver)
    };
    GG_StackElementGattlinkParameters gatt = {
        .buffer_size = 8192,
        .initial_max_fragment_size = (uint16_t)ex->max_packet_size
    };
    GG_StackElementDatagramSocketParameters sock = {0};
    GG_StackBuilderParameters params[] = {
        { GG_STACK_ELEMENT_TYPE_GATTLINK, &gatt },
        { GG_STACK_ELEMENT_TYPE_DTLS_SERVER, &tls },
        { GG_STACK_ELEMENT_TYPE_DATAGRAM_SOCKET, &sock }
    };
    GG_Result r = GG_StackBuilder_BuildStack("DSNG", params, 3, GG_STACK_ROLE_HUB,
        NULL, ex->loop, NULL, GG_CAST(ex, GG_DataSink), &ex->stack);
    if (GG_FAILED(r)) return r;
    r = GG_Stack_GetPortById(ex->stack, GG_STACK_ELEMENT_ID_BOTTOM, GG_STACK_PORT_ID_BOTTOM, &ex->bottom);
    if (GG_FAILED(r)) return r;
    r = GG_Stack_GetPortById(ex->stack, GG_STACK_ELEMENT_ID_TOP, GG_STACK_PORT_ID_TOP, &ex->top);
    if (GG_FAILED(r)) return r;
    GG_EventEmitter_SetListener(GG_Stack_AsEventEmitter(ex->stack), GG_CAST(ex, GG_EventListener));
    r = GG_CoapEndpoint_Create(GG_Loop_GetTimerScheduler(ex->loop), ex->top.sink, ex->top.source, &ex->endpoint);
    if (GG_FAILED(r)) return r;
    GG_CoapEndpoint_SetDefaultRequestHandler(ex->endpoint, GG_CAST(ex, GG_CoapRequestHandler));
    return GG_Stack_Start(ex->stack);
}

static void* loop_thread_fn(void* arg) {
    GG_Explorer* ex = (GG_Explorer*)arg;
    GG_Loop_BindToCurrentThread(ex->loop);
    pthread_mutex_lock(&ex->mu);
    ex->loop_ready = true;
    pthread_cond_broadcast(&ex->cv);
    pthread_mutex_unlock(&ex->mu);

    GG_Loop_Run(ex->loop);
    clear_stack(ex);
    GG_Loop_Destroy(ex->loop);
    ex->loop = NULL;
    return NULL;
}

GG_Explorer* gg_explorer_create(size_t max_packet_size,
                                GG_Explorer_TxFn tx_fn,
                                GG_Explorer_LogFn log_fn,
                                GG_Explorer_IncomingFn incoming_fn,
                                void* ctx) {
    if (max_packet_size < 20 || max_packet_size > 65535) return NULL;
    pthread_once(&g_mod_once, init_gg_module);
    if (GG_FAILED(g_mod_res)) return NULL;

    GG_Explorer* ex = (GG_Explorer*)calloc(1, sizeof(*ex));
    if (!ex) return NULL;
    ex->max_packet_size = max_packet_size;
    ex->tx_fn = tx_fn;
    ex->log_fn = log_fn;
    ex->incoming_fn = incoming_fn;
    ex->ctx = ctx;

    atomic_init(&ex->connected, false);
    atomic_init(&ex->gatt_open, false);
    atomic_init(&ex->handoff_mode, false);
    atomic_init(&ex->muted, false);

    GG_SET_INTERFACE(ex, GG_Explorer, GG_DataSink);
    GG_SET_INTERFACE(ex, GG_Explorer, GG_TlsKeyResolver);
    GG_SET_INTERFACE(ex, GG_Explorer, GG_EventListener);
    GG_SET_INTERFACE(ex, GG_Explorer, GG_CoapResponseListener);
    GG_SET_INTERFACE(ex, GG_Explorer, GG_CoapRequestHandler);

    if (GG_FAILED(GG_Loop_Create(&ex->loop))) { free(ex); return NULL; }
    pthread_mutex_init(&ex->mu, NULL);
    pthread_cond_init(&ex->cv, NULL);
    if (pthread_create(&ex->thread, NULL, loop_thread_fn, ex) != 0) {
        GG_Loop_Destroy(ex->loop);
        pthread_cond_destroy(&ex->cv);
        pthread_mutex_destroy(&ex->mu);
        free(ex);
        return NULL;
    }
    pthread_mutex_lock(&ex->mu);
    while (!ex->loop_ready) pthread_cond_wait(&ex->cv, &ex->mu);
    pthread_mutex_unlock(&ex->mu);
    return ex;
}

void gg_explorer_set_custom_psk(GG_Explorer* ex, const char* identity,
                                const uint8_t* key, size_t key_len) {
    if (!ex || !identity || !key || key_len > sizeof(ex->custom_key)) return;
    strncpy(ex->custom_id, identity, sizeof(ex->custom_id) - 1);
    ex->custom_id[sizeof(ex->custom_id) - 1] = '\0';
    memcpy(ex->custom_key, key, key_len);
    ex->custom_key_len = key_len;
}

static int start_sync_cb(void* arg) {
    GG_Explorer* ex = (GG_Explorer*)arg;
    return (int)build_stack_on_loop(ex);
}

int gg_explorer_start(GG_Explorer* ex) {
    if (!ex || !ex->loop) return -1;
    int res = -1;
    if (GG_FAILED(GG_Loop_InvokeSync(ex->loop, start_sync_cb, ex, &res))) return -1;
    return res;
}

typedef struct {
    GG_Explorer* ex;
    GG_DynamicBuffer* buf;
} RxTask;

static void rx_async_cb(void* arg) {
    RxTask* t = (RxTask*)arg;
    if (t->ex->stack && t->ex->bottom.sink) {
        GG_DataSink_PutData(t->ex->bottom.sink, GG_DynamicBuffer_AsBuffer(t->buf), NULL);
    }
    GG_DynamicBuffer_Release(t->buf);
    free(t);
}

int gg_explorer_rx(GG_Explorer* ex, const uint8_t* data, size_t len) {
    if (!ex || !ex->loop || !data || len == 0) return -1;
    GG_DynamicBuffer* buf = NULL;
    if (GG_FAILED(GG_DynamicBuffer_Create(len, &buf))) return -1;
    GG_DynamicBuffer_SetData(buf, data, len);
    RxTask* t = (RxTask*)malloc(sizeof(*t));
    if (!t) { GG_DynamicBuffer_Release(buf); return -1; }
    t->ex = ex;
    t->buf = buf;
    if (GG_FAILED(GG_Loop_InvokeAsync(ex->loop, rx_async_cb, t))) {
        GG_DynamicBuffer_Release(buf);
        free(t);
        return -1;
    }
    return 0;
}

int gg_explorer_is_connected(GG_Explorer* ex) {
    return (ex && atomic_load(&ex->connected)) ? 1 : 0;
}

typedef struct {
    GG_Explorer* ex;
    uint8_t method;
    const char* path;
    const uint8_t* payload;
    size_t payload_len;
    uint32_t timeout_ms;
} SendReqArg;

static int send_req_sync_cb(void* arg) {
    SendReqArg* a = (SendReqArg*)arg;
    GG_Explorer* ex = a->ex;
    if (!ex->endpoint || !atomic_load(&ex->connected)) return -10;

    GG_CoapMessageOptionParam opts[16];
    size_t opt_count = 16;
    GG_Result r = GG_Coap_SplitPathOrQuery(a->path, '/', opts, &opt_count, GG_COAP_MESSAGE_OPTION_URI_PATH);
    if (GG_FAILED(r)) return -11;

    GG_CoapClientParameters params = {
        .ack_timeout = a->timeout_ms,
        .max_resend_count = 0
    };
    r = GG_CoapEndpoint_SendRequest(
        ex->endpoint,
        (GG_CoapMethod)a->method,
        opts, opt_count,
        a->payload, a->payload_len,
        &params,
        GG_CAST(ex, GG_CoapResponseListener),
        &ex->req_handle
    );
    return GG_FAILED(r) ? -12 : 0;
}

static int cancel_req_sync_cb(void* arg) {
    GG_Explorer* ex = (GG_Explorer*)arg;
    if (ex->endpoint && ex->req_handle != GG_COAP_INVALID_REQUEST_HANDLE) {
        GG_CoapEndpoint_CancelRequest(ex->endpoint, ex->req_handle);
        ex->req_handle = GG_COAP_INVALID_REQUEST_HANDLE;
    }
    return 0;
}

int gg_explorer_request(GG_Explorer* ex,
                        uint8_t method,
                        const char* path,
                        const uint8_t* payload,
                        size_t payload_len,
                        uint32_t timeout_ms,
                        uint8_t* out_code,
                        uint8_t* out_buf,
                        size_t out_buf_cap,
                        size_t* out_len) {
    if (!ex || !ex->loop || !path) return -1;

    pthread_mutex_lock(&ex->mu);
    ex->req_active = true;
    ex->req_done = false;
    ex->req_status = -1;
    ex->req_code = 0;
    ex->req_out_buf = out_buf;
    ex->req_out_cap = out_buf_cap;
    ex->req_out_len = 0;
    pthread_mutex_unlock(&ex->mu);

    SendReqArg arg = {
        .ex = ex,
        .method = method,
        .path = path,
        .payload = payload,
        .payload_len = payload_len,
        .timeout_ms = timeout_ms
    };
    int send_res = -1;
    if (GG_FAILED(GG_Loop_InvokeSync(ex->loop, send_req_sync_cb, &arg, &send_res)) || send_res != 0) {
        pthread_mutex_lock(&ex->mu);
        ex->req_active = false;
        pthread_mutex_unlock(&ex->mu);
        return send_res;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t ns = (uint64_t)ts.tv_nsec + (uint64_t)(timeout_ms + 300) * 1000000ULL;
    ts.tv_sec += (time_t)(ns / 1000000000ULL);
    ts.tv_nsec = (long)(ns % 1000000000ULL);

    pthread_mutex_lock(&ex->mu);
    while (!ex->req_done) {
        int wr = pthread_cond_timedwait(&ex->cv, &ex->mu, &ts);
        if (wr != 0) {
            ex->req_active = false;
            ex->req_status = -2;
            break;
        }
    }
    int status = ex->req_status;
    if (out_code) *out_code = ex->req_code;
    if (out_len) *out_len = ex->req_out_len;
    pthread_mutex_unlock(&ex->mu);

    if (status == -2) {
        int dummy = 0;
        GG_Loop_InvokeSync(ex->loop, cancel_req_sync_cb, ex, &dummy);
    }
    return status;
}

static int handoff_sync_cb(void* arg) {
    GG_Explorer* ex = (GG_Explorer*)arg;
    atomic_store(&ex->handoff_mode, true);
    return (int)build_stack_on_loop(ex);
}

void gg_explorer_handoff(GG_Explorer* ex) {
    if (!ex || !ex->loop) return;
    int dummy = 0;
    GG_Loop_InvokeSync(ex->loop, handoff_sync_cb, ex, &dummy);
}

void gg_explorer_destroy(GG_Explorer* ex) {
    if (!ex) return;
    atomic_store(&ex->muted, true);
    if (ex->loop) {
        GG_LoopMessage* term = GG_Loop_CreateTerminationMessage(ex->loop);
        if (term) GG_Loop_PostMessage(ex->loop, term, GG_TIMEOUT_INFINITE);
        pthread_join(ex->thread, NULL);
    }
    pthread_cond_destroy(&ex->cv);
    pthread_mutex_destroy(&ex->mu);
    free(ex);
}
