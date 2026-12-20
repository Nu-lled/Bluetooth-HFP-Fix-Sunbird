#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#include <pthread.h>
#include <jni.h>

/* ---- Sunbird Native ABI v1 (crates/runtime/src/native.rs) ---- */
typedef struct {
    uint32_t version;
    uintptr_t context;
    void (*log)(uintptr_t context, uint32_t level, const uint8_t *text, size_t len);
    int32_t (*hook)(uintptr_t context, void *target, void *detour, void **original);
    int32_t (*unhook)(uintptr_t context, void *target);
} SunbirdApi;

static const SunbirdApi *g_api = NULL;

static void sb_log(uint32_t level, const char *msg) {
    if (g_api && g_api->log && msg) {
        g_api->log(g_api->context, level, (const uint8_t *)msg, strlen(msg));
    }
}

/* ---- AAudio constants & state ---- */
#define AAUDIO_DIRECTION_OUTPUT 0
#define AAUDIO_USAGE_VOICE_COMMUNICATION 2
#define AAUDIO_USAGE_GAME 14
#define AAUDIO_SHARING_MODE_SHARED 1
#define AAUDIO_PERFORMANCE_MODE_LOW_LATENCY 12

#define MAX_TRACKED 64

typedef struct {
    void *builder;
    int32_t direction;
    bool is_input;
    int32_t usage;
    int32_t device_id;
    int32_t perf_mode;
    int32_t sharing_mode;
} BuilderState;

typedef struct {
    void *stream;
    int32_t orig_usage;
    int32_t orig_perf;
} StreamState;

static pthread_mutex_t g_aaudio_mu = PTHREAD_MUTEX_INITIALIZER;
static BuilderState g_builders[MAX_TRACKED];
static StreamState g_streams[MAX_TRACKED];
static __thread int g_in_internal = 0;

/* Original AAudio function pointers */
static void (*orig_setDirection)(void *, int32_t) = NULL;
static void (*orig_setInputPreset)(void *, int32_t) = NULL;
static void (*orig_setUsage)(void *, int32_t) = NULL;
static void (*orig_setPerformanceMode)(void *, int32_t) = NULL;
static void (*orig_setSharingMode)(void *, int32_t) = NULL;
static void (*orig_setDeviceId)(void *, int32_t) = NULL;
static int32_t (*orig_openStream)(void *, void **) = NULL;
static int32_t (*orig_deleteBuilder)(void *) = NULL;
static int32_t (*orig_getUsage)(void *) = NULL;
static int32_t (*orig_getPerformanceMode)(void *) = NULL;
static int32_t (*orig_closeStream)(void *) = NULL;

static int32_t (*fn_setBufferSizeInFrames)(void *, int32_t) = NULL;
static int32_t (*fn_getBufferSizeInFrames)(void *) = NULL;
static int32_t (*fn_getBufferCapacityInFrames)(void *) = NULL;
static int32_t (*fn_getFramesPerBurst)(void *) = NULL;
static int32_t (*fn_getSampleRate)(void *) = NULL;

static BuilderState *get_builder_locked(void *b) {
    int free_idx = -1;
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_builders[i].builder == b) return &g_builders[i];
        if (g_builders[i].builder == NULL && free_idx < 0) free_idx = i;
    }
    if (free_idx >= 0) {
        BuilderState *st = &g_builders[free_idx];
        memset(st, 0, sizeof(*st));
        st->builder = b;
        st->direction = AAUDIO_DIRECTION_OUTPUT;
        st->perf_mode = 10;
        st->sharing_mode = 1;
        return st;
    }
    return NULL;
}

static void remove_builder_locked(void *b) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_builders[i].builder == b) {
            g_builders[i].builder = NULL;
            return;
        }
    }
}

static void track_stream_locked(void *s, int32_t orig_usage, int32_t orig_perf) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_streams[i].stream == NULL || g_streams[i].stream == s) {
            g_streams[i].stream = s;
            g_streams[i].orig_usage = orig_usage;
            g_streams[i].orig_perf = orig_perf;
            return;
        }
    }
}

static StreamState *find_stream_locked(void *s) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_streams[i].stream == s) return &g_streams[i];
    }
    return NULL;
}

static void remove_stream_locked(void *s) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_streams[i].stream == s) {
            g_streams[i].stream = NULL;
            return;
        }
    }
}

/* ---- AAudio detours ---- */
static void detour_setDirection(void *b, int32_t dir) {
    pthread_mutex_lock(&g_aaudio_mu);
    BuilderState *st = get_builder_locked(b);
    if (st) {
        st->direction = dir;
        if (dir != AAUDIO_DIRECTION_OUTPUT) st->is_input = true;
    }
    pthread_mutex_unlock(&g_aaudio_mu);
    orig_setDirection(b, dir);
}

static void detour_setInputPreset(void *b, int32_t preset) {
    pthread_mutex_lock(&g_aaudio_mu);
    BuilderState *st = get_builder_locked(b);
    if (st) st->is_input = true;
    pthread_mutex_unlock(&g_aaudio_mu);
    orig_setInputPreset(b, preset);
}

static void detour_setUsage(void *b, int32_t usage) {
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st) st->usage = usage;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    orig_setUsage(b, usage);
}

static void detour_setPerformanceMode(void *b, int32_t mode) {
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st) st->perf_mode = mode;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    orig_setPerformanceMode(b, mode);
}

static void detour_setSharingMode(void *b, int32_t mode) {
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st) st->sharing_mode = mode;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    orig_setSharingMode(b, mode);
}

static void detour_setDeviceId(void *b, int32_t dev) {
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st) st->device_id = dev;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    orig_setDeviceId(b, dev);
}

static int32_t detour_openStream(void *b, void **stream_out) {
    bool rewrote = false;
    int32_t orig_usage = 0;
    int32_t orig_perf = 10;
    int32_t orig_dev = 0;

    pthread_mutex_lock(&g_aaudio_mu);
    BuilderState *st = get_builder_locked(b);
    if (st && st->direction == AAUDIO_DIRECTION_OUTPUT && !st->is_input &&
        st->usage == AAUDIO_USAGE_VOICE_COMMUNICATION) {
        orig_usage = st->usage;
        orig_perf = st->perf_mode;
        orig_dev = st->device_id;
        rewrote = true;
    }
    pthread_mutex_unlock(&g_aaudio_mu);

    if (rewrote) {
        g_in_internal = 1;
        orig_setUsage(b, AAUDIO_USAGE_GAME);
        if (orig_setPerformanceMode) orig_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        if (orig_setSharingMode) orig_setSharingMode(b, AAUDIO_SHARING_MODE_SHARED);
        if (orig_setDeviceId && orig_dev != 0) orig_setDeviceId(b, 0);
        g_in_internal = 0;
    }

    int32_t rc = orig_openStream(b, stream_out);

    if (rewrote && rc == 0 && stream_out && *stream_out) {
        void *s = *stream_out;
        pthread_mutex_lock(&g_aaudio_mu);
        track_stream_locked(s, orig_usage, orig_perf);
        pthread_mutex_unlock(&g_aaudio_mu);

        int32_t burst = fn_getFramesPerBurst ? fn_getFramesPerBurst(s) : -1;
        int32_t cap = fn_getBufferCapacityInFrames ? fn_getBufferCapacityInFrames(s) : -1;
        int32_t buf = fn_getBufferSizeInFrames ? fn_getBufferSizeInFrames(s) : -1;
        int32_t rate = fn_getSampleRate ? fn_getSampleRate(s) : 48000;

        if (fn_setBufferSizeInFrames && burst > 0 && burst <= 2400) {
            int32_t target = burst * 2;
            if (cap > 0 && target > cap) target = cap;
            if (target > 0 && target != buf) {
                buf = fn_setBufferSizeInFrames(s, target);
            }
        }

        char logbuf[160];
        snprintf(logbuf, sizeof(logbuf),
                 "[HFPFix] AAudio OUTPUT -> GAME+LOW_LATENCY (rate=%d burst=%d cap=%d buf=%d)",
                 rate, burst, cap, buf);
        sb_log(2, logbuf);
    }

    return rc;
}

static int32_t detour_deleteBuilder(void *b) {
    pthread_mutex_lock(&g_aaudio_mu);
    remove_builder_locked(b);
    pthread_mutex_unlock(&g_aaudio_mu);
    return orig_deleteBuilder(b);
}

static int32_t detour_getUsage(void *s) {
    int32_t u = orig_getUsage(s);
    if (!g_in_internal && u == AAUDIO_USAGE_GAME) {
        pthread_mutex_lock(&g_aaudio_mu);
        StreamState *st = find_stream_locked(s);
        if (st) u = st->orig_usage;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    return u;
}

static int32_t detour_getPerformanceMode(void *s) {
    int32_t p = orig_getPerformanceMode(s);
    if (!g_in_internal && p == AAUDIO_PERFORMANCE_MODE_LOW_LATENCY) {
        pthread_mutex_lock(&g_aaudio_mu);
        StreamState *st = find_stream_locked(s);
        if (st) p = st->orig_perf;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    return p;
}

static int32_t detour_closeStream(void *s) {
    pthread_mutex_lock(&g_aaudio_mu);
    remove_stream_locked(s);
    pthread_mutex_unlock(&g_aaudio_mu);
    return orig_closeStream(s);
}

/* ---- Binder (IAudioService) hook: blocks HFP/SCO without LSPlant/ART ---- */
static volatile int32_t g_tx_setMode = -1;
static volatile int32_t g_tx_setCommunicationDevice = -1;
static volatile int32_t g_tx_startBluetoothSco = -1;
static volatile int32_t g_tx_setBluetoothScoOn = -1;
static volatile int32_t g_tx_setSpeakerphoneOn = -1;

static const uint8_t *(*fn_parcel_data)(const void *) = NULL;
static size_t (*fn_parcel_dataSize)(const void *) = NULL;
static int32_t (*fn_parcel_writeInt32)(void *, int32_t) = NULL;
static int32_t (*orig_bp_transact)(void *, uint32_t, const void *, void *, uint32_t) = NULL;

/* UTF-16LE for "android.media.IAudioService" (27 chars = 54 bytes) */
static const uint16_t kAudioServiceUtf16[27] = {
    'a','n','d','r','o','i','d','.','m','e','d','i','a','.',
    'I','A','u','d','i','o','S','e','r','v','i','c','e'
};

static int find_audio_service_token_end(const uint8_t *buf, size_t len) {
    if (!buf || len < 60) return -1;
    size_t max_scan = len < 96 ? len - 54 : 42;
    for (size_t i = 0; i <= max_scan; i += 4) {
        if (memcmp(buf + i, kAudioServiceUtf16, 54) == 0) {
            /* 54 bytes + 2-byte NUL = 56 bytes (already 4-byte aligned) */
            size_t end = i + 56;
            return (end <= len) ? (int)end : -1;
        }
    }
    return -1;
}

static int32_t detour_bp_transact(void *self, uint32_t code, const void *data, void *reply, uint32_t flags) {
    int32_t c = (int32_t)code;
    bool is_target = (c == g_tx_setMode) ||
                     (c == g_tx_setCommunicationDevice) ||
                     (c == g_tx_startBluetoothSco) ||
                     (c == g_tx_setBluetoothScoOn) ||
                     (c == g_tx_setSpeakerphoneOn);

    if (is_target && data && fn_parcel_data && fn_parcel_dataSize) {
        const uint8_t *raw = fn_parcel_data(data);
        size_t sz = fn_parcel_dataSize(data);
        int arg_off = find_audio_service_token_end(raw, sz);
        if (arg_off >= 0) {
            int32_t arg0 = 0;
            if ((size_t)(arg_off + 4) <= sz) {
                memcpy(&arg0, raw + arg_off, sizeof(int32_t));
            }

            if (c == g_tx_setMode) {
                if (arg0 == 3 /* MODE_IN_COMMUNICATION */) {
                    if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                    return 0;
                }
            } else if (c == g_tx_setCommunicationDevice) {
                if (reply && fn_parcel_writeInt32) {
                    fn_parcel_writeInt32(reply, 0); /* no exception */
                    fn_parcel_writeInt32(reply, 1); /* return true */
                }
                return 0;
            } else if (c == g_tx_startBluetoothSco) {
                if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                return 0;
            } else if (c == g_tx_setBluetoothScoOn || c == g_tx_setSpeakerphoneOn) {
                if (arg0 != 0) {
                    if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                    return 0;
                }
            }
        }
    }

    return orig_bp_transact(self, code, data, reply, flags);
}

/* Resolve IAudioService$Stub transaction codes on a detached pthread (no app Java frames) */
static int32_t read_static_int(JNIEnv *env, jclass cls, const char *name) {
    jfieldID fid = (*env)->GetStaticFieldID(env, cls, name, "I");
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    return fid ? (*env)->GetStaticIntField(env, cls, fid) : -1;
}

static void *resolve_binder_codes_thread(void *arg) {
    (void)arg;
    typedef jint (*GetVMsFn)(JavaVM **, jsize, jsize *);
    GetVMsFn get_vms = (GetVMsFn)dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
    if (!get_vms) {
        void *art = dlopen("libart.so", RTLD_NOW | RTLD_NOLOAD);
        if (art) get_vms = (GetVMsFn)dlsym(art, "JNI_GetCreatedJavaVMs");
    }
    if (!get_vms) {
        sb_log(1, "[HFPFix] JNI_GetCreatedJavaVMs not found; Binder codes unresolved");
        return NULL;
    }

    JavaVM *vm = NULL;
    jsize count = 0;
    if (get_vms(&vm, 1, &count) != JNI_OK || count < 1 || !vm) return NULL;

    JNIEnv *env = NULL;
    if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK || !env) return NULL;

    jclass stub = (*env)->FindClass(env, "android/media/IAudioService$Stub");
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        stub = NULL;
    }
    if (stub) {
        g_tx_setMode = read_static_int(env, stub, "TRANSACTION_setMode");
        g_tx_setCommunicationDevice = read_static_int(env, stub, "TRANSACTION_setCommunicationDevice");
        g_tx_startBluetoothSco = read_static_int(env, stub, "TRANSACTION_startBluetoothSco");
        g_tx_setBluetoothScoOn = read_static_int(env, stub, "TRANSACTION_setBluetoothScoOn");
        g_tx_setSpeakerphoneOn = read_static_int(env, stub, "TRANSACTION_setSpeakerphoneOn");
        (*env)->DeleteLocalRef(env, stub);

        char buf[160];
        snprintf(buf, sizeof(buf),
                 "[HFPFix] Binder codes: setMode=%d setCommDev=%d startSco=%d setSco=%d setSpk=%d",
                 g_tx_setMode, g_tx_setCommunicationDevice, g_tx_startBluetoothSco,
                 g_tx_setBluetoothScoOn, g_tx_setSpeakerphoneOn);
        sb_log(2, buf);
    } else {
        sb_log(1, "[HFPFix] Could not find android.media.IAudioService$Stub");
    }

    (*vm)->DetachCurrentThread(vm);
    return NULL;
}

/* ---- Sunbird entrypoints ---- */
__attribute__((visibility("default")))
int32_t sunbird_native_init(const SunbirdApi *api) {
    if (!api || api->version < 1 || !api->hook) return -1;
    g_api = api;

    /* 1. Hook libaaudio.so */
    void *aaudio = dlopen("libaaudio.so", RTLD_NOW);
    if (aaudio) {
        void *p;
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_setDirection")))
            api->hook(api->context, p, (void *)detour_setDirection, (void **)&orig_setDirection);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_setInputPreset")))
            api->hook(api->context, p, (void *)detour_setInputPreset, (void **)&orig_setInputPreset);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_setUsage")))
            api->hook(api->context, p, (void *)detour_setUsage, (void **)&orig_setUsage);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_setPerformanceMode")))
            api->hook(api->context, p, (void *)detour_setPerformanceMode, (void **)&orig_setPerformanceMode);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_setSharingMode")))
            api->hook(api->context, p, (void *)detour_setSharingMode, (void **)&orig_setSharingMode);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_setDeviceId")))
            api->hook(api->context, p, (void *)detour_setDeviceId, (void **)&orig_setDeviceId);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_openStream")))
            api->hook(api->context, p, (void *)detour_openStream, (void **)&orig_openStream);
        if ((p = dlsym(aaudio, "AAudioStreamBuilder_delete")))
            api->hook(api->context, p, (void *)detour_deleteBuilder, (void **)&orig_deleteBuilder);
        if ((p = dlsym(aaudio, "AAudioStream_getUsage")))
            api->hook(api->context, p, (void *)detour_getUsage, (void **)&orig_getUsage);
        if ((p = dlsym(aaudio, "AAudioStream_getPerformanceMode")))
            api->hook(api->context, p, (void *)detour_getPerformanceMode, (void **)&orig_getPerformanceMode);
        if ((p = dlsym(aaudio, "AAudioStream_close")))
            api->hook(api->context, p, (void *)detour_closeStream, (void **)&orig_closeStream);

        fn_setBufferSizeInFrames = dlsym(aaudio, "AAudioStream_setBufferSizeInFrames");
        fn_getBufferSizeInFrames = dlsym(aaudio, "AAudioStream_getBufferSizeInFrames");
        fn_getBufferCapacityInFrames = dlsym(aaudio, "AAudioStream_getBufferCapacityInFrames");
        fn_getFramesPerBurst = dlsym(aaudio, "AAudioStream_getFramesPerBurst");
        fn_getSampleRate = dlsym(aaudio, "AAudioStream_getSampleRate");
        sb_log(2, "[HFPFix] libaaudio.so hooks active");
    } else {
        sb_log(0, "[HFPFix] Failed to open libaaudio.so");
    }

    /* 2. Hook libbinder.so (BpBinder::transact) */
    void *binder = dlopen("libbinder.so", RTLD_NOW);
    if (binder) {
        fn_parcel_data = dlsym(binder, "_ZNK7android6Parcel4dataEv");
        fn_parcel_dataSize = dlsym(binder, "_ZNK7android6Parcel8dataSizeEv");
        fn_parcel_writeInt32 = dlsym(binder, "_ZN7android6Parcel10writeInt32Ei");
        void *bp_transact = dlsym(binder, "_ZN7android8BpBinder8transactEjRKNS_6ParcelEPS1_j");
        if (bp_transact && fn_parcel_data && fn_parcel_dataSize && fn_parcel_writeInt32) {
            api->hook(api->context, bp_transact, (void *)detour_bp_transact, (void **)&orig_bp_transact);
            pthread_t tid;
            if (pthread_create(&tid, NULL, resolve_binder_codes_thread, NULL) == 0) {
                pthread_detach(tid);
            }
            sb_log(2, "[HFPFix] libbinder.so hook active");
        } else {
            sb_log(1, "[HFPFix] Missing libbinder.so symbols");
        }
    }

    return 0;
}

__attribute__((visibility("default")))
void sunbird_native_unload(void) {
    sb_log(2, "[HFPFix] Unloading");
    g_api = NULL;
}
