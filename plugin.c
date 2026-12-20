#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <jni.h>

#ifndef DT_GNU_HASH
#define DT_GNU_HASH 0x6ffffef5
#endif

/* ---- Sunbird Native ABI v1 (crates/runtime/src/native.rs) ---- */
typedef struct {
    uint32_t version;
    uintptr_t context;
    void (*log)(uintptr_t context, uint32_t level, const uint8_t *text, size_t len);
    int32_t (*hook)(uintptr_t context, void *target, void *detour, void **original);
    int32_t (*unhook)(uintptr_t context, void *target);
} SunbirdApi;

static SunbirdApi g_api;
static volatile bool g_api_valid = false;

static void sb_log(uint32_t level, const char *msg) {
    if (g_api_valid && g_api.log && msg) {
        g_api.log(g_api.context, level, (const uint8_t *)msg, strlen(msg));
    }
}

/* ---- Namespace-free ELF symbol lookup via dl_iterate_phdr ---- */
typedef struct {
    const char *lib_name;
    const char *sym_name;
    void *result;
    bool lib_found;
} ElfLookupCtx;

static bool ends_with(const char *str, const char *suffix) {
    if (!str || !suffix) return false;
    size_t slen = strlen(str);
    size_t flen = strlen(suffix);
    if (flen > slen) return false;
    return memcmp(str + slen - flen, suffix, flen) == 0;
}

static uint32_t gnu_hash_str(const char *s) {
    uint32_t h = 5381;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 5) + h + *p;
    }
    return h;
}

static uint32_t sysv_hash_str(const char *s) {
    uint32_t h = 0, g;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h = (h << 4) + *p;
        g = h & 0xf0000000u;
        if (g) h ^= g >> 24;
        h &= ~g;
    }
    return h;
}

static uintptr_t resolve_dyn_ptr(uintptr_t bias, uintptr_t val) {
    if (!val) return 0;
    return (val < bias) ? (bias + val) : val;
}

static int elf_lookup_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    ElfLookupCtx *ctx = (ElfLookupCtx *)data;
    if (!info->dlpi_name || !info->dlpi_name[0]) return 0;

    size_t nlen = strlen(info->dlpi_name);
    size_t llen = strlen(ctx->lib_name);
    if (!ends_with(info->dlpi_name, ctx->lib_name)) return 0;
    if (nlen > llen && info->dlpi_name[nlen - llen - 1] != '/') return 0;

    ctx->lib_found = true;
    uintptr_t bias = (uintptr_t)info->dlpi_addr;
    const ElfW(Dyn) *dyn = NULL;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn = (const ElfW(Dyn) *)(bias + info->dlpi_phdr[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    uintptr_t strtab_addr = 0;
    uintptr_t symtab_addr = 0;
    uintptr_t gnu_hash_addr = 0;
    uintptr_t sysv_hash_addr = 0;

    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_STRTAB:   strtab_addr    = resolve_dyn_ptr(bias, d->d_un.d_ptr); break;
            case DT_SYMTAB:   symtab_addr    = resolve_dyn_ptr(bias, d->d_un.d_ptr); break;
            case DT_GNU_HASH: gnu_hash_addr  = resolve_dyn_ptr(bias, d->d_un.d_ptr); break;
            case DT_HASH:     sysv_hash_addr = resolve_dyn_ptr(bias, d->d_un.d_ptr); break;
            default: break;
        }
    }

    if (!strtab_addr || !symtab_addr) return 0;
    const char *strtab = (const char *)strtab_addr;
    const ElfW(Sym) *symtab = (const ElfW(Sym) *)symtab_addr;

    if (gnu_hash_addr) {
        const uint32_t *gh = (const uint32_t *)gnu_hash_addr;
        uint32_t nbuckets = gh[0];
        uint32_t symoffset = gh[1];
        uint32_t bloom_size = gh[2];
        const uintptr_t *bloom = (const uintptr_t *)(gh + 4);
        const uint32_t *buckets = (const uint32_t *)(bloom + bloom_size);
        const uint32_t *chain = buckets + nbuckets;

        if (nbuckets > 0) {
            uint32_t h = gnu_hash_str(ctx->sym_name);
            uint32_t idx = buckets[h % nbuckets];
            if (idx >= symoffset) {
                for (;; idx++) {
                    uint32_t ch = chain[idx - symoffset];
                    if (((ch ^ h) & ~1u) == 0) {
                        const ElfW(Sym) *s = &symtab[idx];
                        if (s->st_shndx != SHN_UNDEF &&
                            strcmp(strtab + s->st_name, ctx->sym_name) == 0) {
                            ctx->result = (void *)(bias + s->st_value);
                            return 1;
                        }
                    }
                    if (ch & 1u) break;
                }
            }
        }
    }

    if (sysv_hash_addr) {
        const uint32_t *sh = (const uint32_t *)sysv_hash_addr;
        uint32_t nbucket = sh[0];
        uint32_t nchain = sh[1];
        const uint32_t *buckets = sh + 2;
        const uint32_t *chains = buckets + nbucket;

        if (nbucket > 0 && nchain > 0) {
            uint32_t h = sysv_hash_str(ctx->sym_name);
            for (uint32_t idx = buckets[h % nbucket];
                 idx != 0 && idx < nchain;
                 idx = chains[idx]) {
                const ElfW(Sym) *s = &symtab[idx];
                if (s->st_shndx != SHN_UNDEF &&
                    strcmp(strtab + s->st_name, ctx->sym_name) == 0) {
                    ctx->result = (void *)(bias + s->st_value);
                    return 1;
                }
            }
        }
    }

    return 0;
}

static void *find_loaded_symbol(const char *lib_name, const char *sym_name, bool *found_lib) {
    ElfLookupCtx ctx = { lib_name, sym_name, NULL, false };
    dl_iterate_phdr(elf_lookup_cb, &ctx);
    if (found_lib) *found_lib = ctx.lib_found;
    return ctx.result;
}

/* ---- AAudio constants & state ---- */
#define AAUDIO_DIRECTION_OUTPUT 0
#define AAUDIO_USAGE_MEDIA 1
#define AAUDIO_USAGE_VOICE_COMMUNICATION 2
#define AAUDIO_USAGE_GAME 14
#define AAUDIO_SHARING_MODE_SHARED 1
#define AAUDIO_PERFORMANCE_MODE_LOW_LATENCY 12
#define AAUDIO_INPUT_PRESET_GENERIC 1
#define AAUDIO_INPUT_PRESET_VOICE_RECOGNITION 6
#define AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION 7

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

    if (preset == AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION) {
        preset = AAUDIO_INPUT_PRESET_GENERIC;
        sb_log(2, "[HFPFix] AAudio INPUT preset VOICE_COMMUNICATION -> GENERIC");
    }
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
        if (orig_setUsage) orig_setUsage(b, AAUDIO_USAGE_GAME);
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

/* ---- Binder (IAudioService) hook: blocks HFP/SCO & audio-focus ducking ---- */
static volatile int32_t g_tx_setMode = -1;
static volatile int32_t g_tx_setCommunicationDevice = -1;
static volatile int32_t g_tx_startBluetoothSco = -1;
static volatile int32_t g_tx_setBluetoothScoOn = -1;
static volatile int32_t g_tx_setSpeakerphoneOn = -1;
static volatile int32_t g_tx_requestAudioFocus = -1;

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
    bool is_target = (c > 0) &&
                     ((c == g_tx_setMode) ||
                      (c == g_tx_setCommunicationDevice) ||
                      (c == g_tx_startBluetoothSco) ||
                      (c == g_tx_setBluetoothScoOn) ||
                      (c == g_tx_setSpeakerphoneOn) ||
                      (c == g_tx_requestAudioFocus));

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
                    sb_log(2, "[HFPFix] Blocked IAudioService.setMode(MODE_IN_COMMUNICATION)");
                    return 0;
                }
            } else if (c == g_tx_setCommunicationDevice) {
                if (reply && fn_parcel_writeInt32) {
                    fn_parcel_writeInt32(reply, 0); /* no exception */
                    fn_parcel_writeInt32(reply, 1); /* return true */
                }
                sb_log(2, "[HFPFix] Blocked IAudioService.setCommunicationDevice");
                return 0;
            } else if (c == g_tx_startBluetoothSco) {
                if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                sb_log(2, "[HFPFix] Blocked IAudioService.startBluetoothSco");
                return 0;
            } else if (c == g_tx_setBluetoothScoOn || c == g_tx_setSpeakerphoneOn) {
                if (arg0 != 0) {
                    if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                    sb_log(2, "[HFPFix] Blocked IAudioService SCO/speakerphone switch");
                    return 0;
                }
            } else if (c == g_tx_requestAudioFocus) {
                if (reply && fn_parcel_writeInt32) {
                    fn_parcel_writeInt32(reply, 0); /* no exception */
                    fn_parcel_writeInt32(reply, 1); /* AUDIOFOCUS_REQUEST_GRANTED */
                }
                sb_log(2, "[HFPFix] Blocked IAudioService.requestAudioFocus");
                return 0;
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
        get_vms = (GetVMsFn)find_loaded_symbol("libart.so", "JNI_GetCreatedJavaVMs", NULL);
    }
    if (!get_vms) {
        get_vms = (GetVMsFn)find_loaded_symbol("libnativehelper.so", "JNI_GetCreatedJavaVMs", NULL);
    }
    if (!get_vms) {
        sb_log(1, "[HFPFix] JNI_GetCreatedJavaVMs not found; Binder codes unresolved");
        return NULL;
    }

    JavaVM *vm = NULL;
    jsize count = 0;
    if (get_vms(&vm, 1, &count) != JNI_OK || count < 1 || !vm) {
        sb_log(1, "[HFPFix] JNI_GetCreatedJavaVMs returned no JavaVM");
        return NULL;
    }

    JNIEnv *env = NULL;
    if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK || !env) {
        sb_log(1, "[HFPFix] AttachCurrentThread failed");
        return NULL;
    }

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
        g_tx_requestAudioFocus = read_static_int(env, stub, "TRANSACTION_requestAudioFocus");
        (*env)->DeleteLocalRef(env, stub);

        char buf[200];
        snprintf(buf, sizeof(buf),
                 "[HFPFix] Binder codes: setMode=%d setCommDev=%d startSco=%d setSco=%d setSpk=%d reqFocus=%d",
                 g_tx_setMode, g_tx_setCommunicationDevice, g_tx_startBluetoothSco,
                 g_tx_setBluetoothScoOn, g_tx_setSpeakerphoneOn, g_tx_requestAudioFocus);
        sb_log(2, buf);
    } else {
        sb_log(1, "[HFPFix] Could not find android.media.IAudioService$Stub");
    }

    (*vm)->DetachCurrentThread(vm);
    return NULL;
}

static bool hook_sym(void *target, void *detour, void **orig) {
    if (!target || !g_api.hook) return false;
    return g_api.hook(g_api.context, target, detour, orig) == 0;
}

/* ---- Sunbird entrypoints ---- */
__attribute__((visibility("default")))
int32_t sunbird_native_init(const SunbirdApi *api) {
    if (!api || api->version < 1 || !api->hook) return -1;
    g_api = *api;
    g_api_valid = true;

    /* 1. Hook libaaudio.so */
    void *aaudio = dlopen("libaaudio.so", RTLD_NOW);
    if (aaudio) {
        int hooked = 0;
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setDirection"), (void *)detour_setDirection, (void **)&orig_setDirection);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setInputPreset"), (void *)detour_setInputPreset, (void **)&orig_setInputPreset);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setUsage"), (void *)detour_setUsage, (void **)&orig_setUsage);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setPerformanceMode"), (void *)detour_setPerformanceMode, (void **)&orig_setPerformanceMode);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setSharingMode"), (void *)detour_setSharingMode, (void **)&orig_setSharingMode);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setDeviceId"), (void *)detour_setDeviceId, (void **)&orig_setDeviceId);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_openStream"), (void *)detour_openStream, (void **)&orig_openStream);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_delete"), (void *)detour_deleteBuilder, (void **)&orig_deleteBuilder);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_getUsage"), (void *)detour_getUsage, (void **)&orig_getUsage);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_getPerformanceMode"), (void *)detour_getPerformanceMode, (void **)&orig_getPerformanceMode);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_close"), (void *)detour_closeStream, (void **)&orig_closeStream);

        fn_setBufferSizeInFrames = dlsym(aaudio, "AAudioStream_setBufferSizeInFrames");
        fn_getBufferSizeInFrames = dlsym(aaudio, "AAudioStream_getBufferSizeInFrames");
        fn_getBufferCapacityInFrames = dlsym(aaudio, "AAudioStream_getBufferCapacityInFrames");
        fn_getFramesPerBurst = dlsym(aaudio, "AAudioStream_getFramesPerBurst");
        fn_getSampleRate = dlsym(aaudio, "AAudioStream_getSampleRate");

        char buf[96];
        snprintf(buf, sizeof(buf), "[HFPFix] libaaudio.so hooks active (%d/11)", hooked);
        sb_log(2, buf);
    } else {
        sb_log(0, "[HFPFix] Failed to open libaaudio.so");
    }

    /* 2. Hook libbinder.so (BpBinder::transact) without namespace-blocked dlopen */
    bool binder_found = false;
    void *bp_transact = find_loaded_symbol(
        "libbinder.so", "_ZN7android8BpBinder8transactEjRKNS_6ParcelEPS1_j", &binder_found);
    fn_parcel_data = find_loaded_symbol("libbinder.so", "_ZNK7android6Parcel4dataEv", NULL);
    fn_parcel_dataSize = find_loaded_symbol("libbinder.so", "_ZNK7android6Parcel8dataSizeEv", NULL);
    fn_parcel_writeInt32 = find_loaded_symbol("libbinder.so", "_ZN7android6Parcel10writeInt32Ei", NULL);

    if (bp_transact && fn_parcel_data && fn_parcel_dataSize && fn_parcel_writeInt32) {
        if (hook_sym(bp_transact, (void *)detour_bp_transact, (void **)&orig_bp_transact)) {
            pthread_t tid;
            if (pthread_create(&tid, NULL, resolve_binder_codes_thread, NULL) == 0) {
                pthread_detach(tid);
            }
            sb_log(2, "[HFPFix] libbinder.so hook active");
        } else {
            sb_log(0, "[HFPFix] api->hook failed on BpBinder::transact");
        }
    } else {
        char buf[160];
        snprintf(buf, sizeof(buf),
                 "[HFPFix] libbinder.so lookup failed (lib=%d tx=%d data=%d size=%d w32=%d)",
                 binder_found, bp_transact != NULL, fn_parcel_data != NULL,
                 fn_parcel_dataSize != NULL, fn_parcel_writeInt32 != NULL);
        sb_log(0, buf);
    }

    return 0;
}

__attribute__((visibility("default")))
void sunbird_native_unload(void) {
    sb_log(2, "[HFPFix] Unloading");
    g_api_valid = false;
}
