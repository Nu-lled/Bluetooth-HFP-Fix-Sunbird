#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <jni.h>

#ifndef DT_GNU_HASH
#define DT_GNU_HASH 0x6ffffef5
#endif

/* Binder flat_binder_object header types (Android frameworks/native/libs/binder) */
#define BINDER_TYPE_BINDER 0x73622a85u
#define BINDER_TYPE_HANDLE 0x73682a85u
#define FLAT_BINDER_OBJ_SIZE 24u /* arm64 sizeof(flat_binder_object) */

/* ---- Sunbird Native ABI v1 (crates/runtime/src/native.rs) ---- */
typedef struct {
    uint32_t version;
    uintptr_t context;
    void (*log)(uintptr_t context, uint32_t level, const uint8_t *text, size_t len);
    int32_t (*hook)(uintptr_t context, void *target, void *detour, void **original);
    int32_t (*unhook)(uintptr_t context, void *target);
} SunbirdApi;

typedef void (*SunbirdReplyFn)(void *slot, const uint8_t *bytes, size_t len);

static SunbirdApi g_api;
static int32_t g_api_valid = 0;      /* Atomic release/acquire guard for g_api & active hooks */
static uint32_t g_plugin_gen = 0;    /* Atomic generation incremented on each init */

/* ---- Live settings (lock-free atomics read by audio & binder threads) ---- */
static int32_t g_route_mode = 0;             /* 0=A2DP Game (Low Latency), 1=A2DP Media (Normal) */
static int32_t g_sync_call_vol = 1;          /* 1=sync Call slider + compensate Media slider */
static int32_t g_comp_span_db = 36;          /* 0=Auto (system dB + fallback), 18..48=explicit AVRCP dB */
static int32_t g_gain_pct = 200;             /* Base boost: 100..400% */
static int32_t g_anti_ducking = 1;           /* 1=block IAudioService.requestAudioFocus */
static int32_t g_auto_level = 0;             /* 1=gentle voice AGC */
static int32_t g_mic_preset = 1;             /* 1=GENERIC, 6=VOICE_RECOGNITION, 0=Default */
static int32_t g_bt_only = 0;                /* 1=bypass hooks when no Bluetooth A2DP/BLE audio is active */

static int32_t g_effective_gain_x1000 = 2000;/* Computed linear gain * 1000 (0..24000) */
static int32_t g_active_out_streams = 0;
static int32_t g_bt_connected = 1;           /* Cached BT A2DP/BLE state (default 1 until first poll) */

/* Live telemetry for "Check Live Audio Status" */
static int32_t g_stat_call_vol = -1;
static int32_t g_stat_call_max = 0;
static int32_t g_stat_media_vol = -1;
static int32_t g_stat_media_max = 0;
static int32_t g_stat_avrcp_mode = 0;        /* 0=System dB, 1=AVRCP explicit/fallback */
static int32_t g_stat_active_mode = 0;

/* Worker thread lifecycle synchronization */
static pthread_mutex_t g_worker_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_worker_cv = PTHREAD_COND_INITIALIZER;
static pthread_t g_worker_tid;
static bool g_worker_joinable = false;
static bool g_worker_stop = false;
static bool g_worker_wake = false;

static void sb_log(uint32_t level, const char *msg) {
    if (__atomic_load_n(&g_api_valid, __ATOMIC_ACQUIRE) && g_api.log && msg) {
        g_api.log(g_api.context, level, (const uint8_t *)msg, strlen(msg));
    }
}

static inline bool hooks_active_for_bt(void) {
    if (__atomic_load_n(&g_bt_only, __ATOMIC_RELAXED) == 0) return true;
    return __atomic_load_n(&g_bt_connected, __ATOMIC_RELAXED) != 0;
}

static void worker_wake_now(void) {
    pthread_mutex_lock(&g_worker_mu);
    g_worker_wake = true;
    pthread_cond_signal(&g_worker_cv);
    pthread_mutex_unlock(&g_worker_mu);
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
                        if (s->st_shndx != SHN_UNDEF && s->st_value != 0 &&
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
                if (s->st_shndx != SHN_UNDEF && s->st_value != 0 &&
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

/* ---- Pure-C math helpers (no libm dependency) ---- */
static inline bool is_finite_f(float x) {
    uint32_t bits = 0;
    memcpy(&bits, &x, sizeof(bits));
    return (bits & 0x7f800000u) != 0x7f800000u;
}

static inline float abs_f(float x) {
    return x < 0.0f ? -x : x;
}

static float db_to_linear(float db) {
    if (!is_finite_f(db)) return 1.0f;
    if (db <= -90.0f) return 0.0f;
    if (db > 36.0f) db = 36.0f;
    float x = db * 0.1660964047f; /* db / (20 * log10(2)) */
    int n = (int)x;
    if (x < (float)n) n--;
    float f = x - (float)n;

    float pow2_f = 1.0f + f * (0.6931472f + f * (0.2402265f + f * 0.0666263f));
    float scale = 1.0f;
    if (n > 0) {
        for (int i = 0; i < n; i++) scale *= 2.0f;
    } else if (n < 0) {
        for (int i = 0; i < -n; i++) scale *= 0.5f;
    }
    return pow2_f * scale;
}

/* Smooth soft-clipper: finite-safe, linear up to 0.85, asymptotic saturation toward +/-1.0 */
static inline float soft_clip(float x) {
    if (!is_finite_f(x)) {
        if (x != x) return 0.0f; /* NaN */
        return x > 0.0f ? 1.0f : -1.0f;
    }
    if (x > 0.85f) {
        float t = x - 0.85f;
        return 0.85f + (0.15f * t) / (0.15f + t);
    } else if (x < -0.85f) {
        float t = -x - 0.85f;
        return -(0.85f + (0.15f * t) / (0.15f + t));
    }
    return x;
}

/* ---- AAudio constants & state ---- */
#define AAUDIO_DIRECTION_OUTPUT 0
#define AAUDIO_FORMAT_PCM_I16 1
#define AAUDIO_FORMAT_PCM_FLOAT 2
#define AAUDIO_USAGE_MEDIA 1
#define AAUDIO_USAGE_VOICE_COMMUNICATION 2
#define AAUDIO_USAGE_GAME 14
#define AAUDIO_SHARING_MODE_SHARED 1
#define AAUDIO_PERFORMANCE_MODE_NONE 10
#define AAUDIO_PERFORMANCE_MODE_LOW_LATENCY 12
#define AAUDIO_INPUT_PRESET_GENERIC 1
#define AAUDIO_INPUT_PRESET_VOICE_RECOGNITION 6
#define AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION 7

#define MAX_TRACKED 64

typedef int32_t (*AAudioDataCallbackFn)(void *stream, void *userData, void *audioData, int32_t numFrames);

typedef struct {
    bool active;
    bool orphaned;
    uint32_t gen;
    AAudioDataCallbackFn user_cb;
    void *user_data;
    int32_t format;
    int32_t channels;
    float current_gain;
    float agc_env;
    float agc_gain;
} CallbackSlot;

typedef struct {
    void *builder;
    int32_t direction;
    bool is_input;
    int32_t usage;
    int32_t device_id;
    int32_t perf_mode;
    AAudioDataCallbackFn user_cb;
    void *user_data;
} BuilderState;

typedef struct {
    void *stream;
    int32_t orig_usage;
    int32_t orig_perf;
    int32_t format;
    int32_t channels;
    float current_gain;
    float agc_env;
    float agc_gain;
    CallbackSlot *cb_slot;
} StreamState;

static pthread_mutex_t g_aaudio_mu = PTHREAD_MUTEX_INITIALIZER;
static BuilderState g_builders[MAX_TRACKED];
static StreamState g_streams[MAX_TRACKED];
static CallbackSlot g_cb_slots[MAX_TRACKED];
static __thread int g_in_internal = 0;

/* Hooked AAudio originals (12 hooks) */
static void (*orig_setDirection)(void *, int32_t) = NULL;
static void (*orig_setInputPreset)(void *, int32_t) = NULL;
static void (*orig_setUsage)(void *, int32_t) = NULL;
static void (*orig_setPerformanceMode)(void *, int32_t) = NULL;
static void (*orig_setDeviceId)(void *, int32_t) = NULL;
static void (*orig_setDataCallback)(void *, AAudioDataCallbackFn, void *) = NULL;
static int32_t (*orig_openStream)(void *, void **) = NULL;
static int32_t (*orig_deleteBuilder)(void *) = NULL;
static int32_t (*orig_getUsage)(void *) = NULL;
static int32_t (*orig_getPerformanceMode)(void *) = NULL;
static int32_t (*orig_closeStream)(void *) = NULL;
static int32_t (*orig_streamWrite)(void *, const void *, int32_t, int64_t) = NULL;

/* Plain dlsym AAudio helpers (no inline hook needed) */
static void (*fn_setSharingMode)(void *, int32_t) = NULL;
static int32_t (*fn_setBufferSizeInFrames)(void *, int32_t) = NULL;
static int32_t (*fn_getBufferCapacityInFrames)(void *) = NULL;
static int32_t (*fn_getFramesPerBurst)(void *) = NULL;
static int32_t (*fn_getSampleRate)(void *) = NULL;
static int32_t (*fn_getFormat)(void *) = NULL;
static int32_t (*fn_getChannelCount)(void *) = NULL;

static float read_target_gain(void) {
    if (!__atomic_load_n(&g_api_valid, __ATOMIC_ACQUIRE)) return 1.0f;

    if (__atomic_load_n(&g_sync_call_vol, __ATOMIC_RELAXED)) {
        int32_t g1000 = __atomic_load_n(&g_effective_gain_x1000, __ATOMIC_RELAXED);
        if (g1000 < 0) g1000 = 0;
        if (g1000 > 24000) g1000 = 24000;
        return (float)g1000 * 0.001f;
    }

    int32_t pct = __atomic_load_n(&g_gain_pct, __ATOMIC_RELAXED);
    if (pct < 100) pct = 100;
    if (pct > 400) pct = 400;
    return (float)pct * 0.01f;
}

static void apply_pcm_gain(void *audioData, int32_t numFrames, int32_t format,
                           int32_t channels, float *current_gain,
                           float *agc_env, float *agc_gain) {
    if (!audioData || numFrames <= 0 || channels <= 0) return;
    if (!__atomic_load_n(&g_api_valid, __ATOMIC_ACQUIRE)) return;

    int64_t total64 = (int64_t)numFrames * (int64_t)channels;
    if (total64 <= 0 || total64 > (1 << 20)) return;

    float base_target = read_target_gain();
    float agc_mult = 1.0f;

    /* Optional gentle Voice Auto-Leveler (AGC) */
    if (__atomic_load_n(&g_auto_level, __ATOMIC_RELAXED) && base_target > 0.001f && agc_env && agc_gain) {
        float peak = 0.0f;
        if (format == AAUDIO_FORMAT_PCM_I16) {
            const int16_t *s = (const int16_t *)audioData;
            for (int64_t i = 0; i < total64; i++) {
                float v = abs_f((float)s[i]) * (1.0f / 32768.0f);
                if (v > peak) peak = v;
            }
        } else if (format == AAUDIO_FORMAT_PCM_FLOAT) {
            const float *s = (const float *)audioData;
            for (int64_t i = 0; i < total64; i++) {
                float v = is_finite_f(s[i]) ? abs_f(s[i]) : 1.0f;
                if (v > peak) peak = v;
            }
        }

        /* Adapt only during active speech (> -36 dBFS) so silence stays quiet */
        if (peak > 0.015f) {
            float env = *agc_env;
            if (env <= 0.001f) env = peak;
            float alpha = (peak > env) ? 0.18f : 0.03f;
            env = env + alpha * (peak - env);
            *agc_env = env;

            float desired = 0.35f / (env + 0.001f);
            if (desired > 2.4f) desired = 2.4f;
            if (desired < 0.55f) desired = 0.55f;

            float cur_agc = (*agc_gain > 0.01f) ? *agc_gain : 1.0f;
            cur_agc = cur_agc + 0.12f * (desired - cur_agc);
            *agc_gain = cur_agc;
            agc_mult = cur_agc;
        } else {
            agc_mult = (*agc_gain > 0.01f) ? *agc_gain : 1.0f;
        }
    } else {
        if (agc_gain) *agc_gain = 1.0f;
        if (agc_env) *agc_env = 0.0f;
    }

    float target = base_target * agc_mult;
    if (target > 24.0f) target = 24.0f;

    float cur = current_gain ? *current_gain : target;
    if (cur < 0.0f) cur = target;

    /* Fast path: unity gain and settled */
    if (cur > 0.999f && cur < 1.001f && target > 0.999f && target < 1.001f) {
        if (current_gain) *current_gain = 1.0f;
        return;
    }

    /* Fast path: muted */
    if (cur < 0.0005f && target < 0.0005f) {
        size_t elem_sz = (format == AAUDIO_FORMAT_PCM_I16) ? sizeof(int16_t)
                       : (format == AAUDIO_FORMAT_PCM_FLOAT) ? sizeof(float) : 0;
        if (elem_sz > 0) memset(audioData, 0, (size_t)total64 * elem_sz);
        if (current_gain) *current_gain = 0.0f;
        return;
    }

    float step = (target - cur) / (float)numFrames;

    if (format == AAUDIO_FORMAT_PCM_I16) {
        int16_t *samples = (int16_t *)audioData;
        const float inv32768 = 1.0f / 32768.0f;
        float g = cur;
        for (int32_t f = 0; f < numFrames; f++) {
            float scale = g * inv32768;
            int32_t base = f * channels;
            for (int32_t c = 0; c < channels; c++) {
                float v = soft_clip((float)samples[base + c] * scale) * 32767.0f;
                int32_t iv = (int32_t)(v >= 0.0f ? (v + 0.5f) : (v - 0.5f));
                if (iv > 32767) iv = 32767;
                else if (iv < -32768) iv = -32768;
                samples[base + c] = (int16_t)iv;
            }
            g += step;
        }
    } else if (format == AAUDIO_FORMAT_PCM_FLOAT) {
        float *samples = (float *)audioData;
        float g = cur;
        for (int32_t f = 0; f < numFrames; f++) {
            int32_t base = f * channels;
            for (int32_t c = 0; c < channels; c++) {
                samples[base + c] = soft_clip(samples[base + c] * g);
            }
            g += step;
        }
    }

    if (current_gain) *current_gain = target;
}

static int32_t detour_audio_data_callback(void *stream, void *userData, void *audioData, int32_t numFrames) {
    CallbackSlot *slot = (CallbackSlot *)userData;
    if (!slot || !slot->user_cb) return 1; /* AAUDIO_CALLBACK_RESULT_STOP */

    int32_t rc = slot->user_cb(stream, slot->user_data, audioData, numFrames);
    if (rc != 0 || !audioData || numFrames <= 0) return rc;

    /* Transparent passthrough when plugin is disabled/unloaded or stream predates a reload */
    if (!__atomic_load_n(&g_api_valid, __ATOMIC_ACQUIRE)) return rc;
    if (slot->gen != __atomic_load_n(&g_plugin_gen, __ATOMIC_RELAXED)) return rc;

    int32_t fmt = __atomic_load_n(&slot->format, __ATOMIC_RELAXED);
    int32_t ch = __atomic_load_n(&slot->channels, __ATOMIC_RELAXED);
    if (fmt == 0 && fn_getFormat) {
        fmt = fn_getFormat(stream);
        __atomic_store_n(&slot->format, fmt, __ATOMIC_RELAXED);
    }
    if (ch <= 0 && fn_getChannelCount) {
        ch = fn_getChannelCount(stream);
        __atomic_store_n(&slot->channels, ch, __ATOMIC_RELAXED);
    }

    apply_pcm_gain(audioData, numFrames, fmt, ch,
                   &slot->current_gain, &slot->agc_env, &slot->agc_gain);
    return rc;
}

static CallbackSlot *alloc_cb_slot_locked(AAudioDataCallbackFn cb, void *user_data) {
    uint32_t gen = __atomic_load_n(&g_plugin_gen, __ATOMIC_RELAXED);
    /* Prefer completely unused slots so orphaned pre-unload callbacks stay untouched */
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (!g_cb_slots[i].active && !g_cb_slots[i].orphaned) {
            memset(&g_cb_slots[i], 0, sizeof(CallbackSlot));
            g_cb_slots[i].active = true;
            g_cb_slots[i].gen = gen;
            g_cb_slots[i].user_cb = cb;
            g_cb_slots[i].user_data = user_data;
            g_cb_slots[i].current_gain = -1.0f;
            g_cb_slots[i].agc_gain = 1.0f;
            return &g_cb_slots[i];
        }
    }
    return NULL;
}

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
        st->perf_mode = AAUDIO_PERFORMANCE_MODE_NONE;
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

static void track_stream_locked(void *s, int32_t orig_usage, int32_t orig_perf,
                                int32_t format, int32_t channels, CallbackSlot *cb_slot) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_streams[i].stream == NULL || g_streams[i].stream == s) {
            bool is_new = (g_streams[i].stream == NULL);
            g_streams[i].stream = s;
            g_streams[i].orig_usage = orig_usage;
            g_streams[i].orig_perf = orig_perf;
            g_streams[i].format = format;
            g_streams[i].channels = channels;
            g_streams[i].current_gain = -1.0f;
            g_streams[i].agc_env = 0.0f;
            g_streams[i].agc_gain = 1.0f;
            g_streams[i].cb_slot = cb_slot;
            if (is_new) __atomic_add_fetch(&g_active_out_streams, 1, __ATOMIC_RELAXED);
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

static CallbackSlot *remove_stream_locked(void *s) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_streams[i].stream == s) {
            CallbackSlot *slot = g_streams[i].cb_slot;
            g_streams[i].stream = NULL;
            g_streams[i].cb_slot = NULL;
            int32_t cur = __atomic_sub_fetch(&g_active_out_streams, 1, __ATOMIC_RELAXED);
            if (cur < 0) __atomic_store_n(&g_active_out_streams, 0, __ATOMIC_RELAXED);
            return slot;
        }
    }
    return NULL;
}

/* ---- AAudio detours ---- */
static void detour_setDirection(void *b, int32_t dir) {
    pthread_mutex_lock(&g_aaudio_mu);
    BuilderState *st = get_builder_locked(b);
    if (st) {
        st->direction = dir;
        st->is_input = (dir != AAUDIO_DIRECTION_OUTPUT);
    }
    pthread_mutex_unlock(&g_aaudio_mu);
    orig_setDirection(b, dir);
}

static void detour_setInputPreset(void *b, int32_t preset) {
    pthread_mutex_lock(&g_aaudio_mu);
    BuilderState *st = get_builder_locked(b);
    if (st) st->is_input = true;
    pthread_mutex_unlock(&g_aaudio_mu);

    if (hooks_active_for_bt()) {
        int32_t target = __atomic_load_n(&g_mic_preset, __ATOMIC_RELAXED);
        if (preset == AAUDIO_INPUT_PRESET_VOICE_COMMUNICATION && target != 0) {
            preset = target;
            char msg[80];
            snprintf(msg, sizeof(msg), "[HFPFix] AAudio INPUT preset VOICE_COMMUNICATION -> %d", preset);
            sb_log(2, msg);
        }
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

static void detour_setDeviceId(void *b, int32_t dev) {
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st) st->device_id = dev;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    orig_setDeviceId(b, dev);
}

static void detour_setDataCallback(void *b, AAudioDataCallbackFn cb, void *userData) {
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st) {
            st->user_cb = cb;
            st->user_data = userData;
        }
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    orig_setDataCallback(b, cb, userData);
}

static int32_t detour_openStream(void *b, void **stream_out) {
    bool tracked = false;
    int32_t orig_usage = 0;
    int32_t orig_perf = AAUDIO_PERFORMANCE_MODE_NONE;
    int32_t orig_dev = 0;
    int32_t mode = __atomic_load_n(&g_route_mode, __ATOMIC_RELAXED);
    CallbackSlot *cb_slot = NULL;

    if (hooks_active_for_bt()) {
        pthread_mutex_lock(&g_aaudio_mu);
        BuilderState *st = get_builder_locked(b);
        if (st && st->direction == AAUDIO_DIRECTION_OUTPUT && !st->is_input &&
            st->usage == AAUDIO_USAGE_VOICE_COMMUNICATION) {
            orig_usage = st->usage;
            orig_perf = st->perf_mode;
            orig_dev = st->device_id;
            tracked = true;
            if (st->user_cb && orig_setDataCallback) {
                cb_slot = alloc_cb_slot_locked(st->user_cb, st->user_data);
            }
        }
        pthread_mutex_unlock(&g_aaudio_mu);
    }

    if (tracked) {
        g_in_internal = 1;
        if (mode == 1) {
            /* A2DP Stereo (Normal Media fallback) */
            if (orig_setUsage) orig_setUsage(b, AAUDIO_USAGE_MEDIA);
            if (orig_setPerformanceMode) orig_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_NONE);
        } else {
            /* A2DP Stereo (Low Latency, default) */
            if (orig_setUsage) orig_setUsage(b, AAUDIO_USAGE_GAME);
            if (orig_setPerformanceMode) orig_setPerformanceMode(b, AAUDIO_PERFORMANCE_MODE_LOW_LATENCY);
        }
        if (fn_setSharingMode) fn_setSharingMode(b, AAUDIO_SHARING_MODE_SHARED);
        if (orig_setDeviceId && orig_dev != 0) orig_setDeviceId(b, 0);
        if (cb_slot && orig_setDataCallback) {
            orig_setDataCallback(b, detour_audio_data_callback, cb_slot);
        }
        g_in_internal = 0;
    }

    int32_t rc = orig_openStream(b, stream_out);

    if (tracked && rc == 0 && stream_out && *stream_out) {
        void *s = *stream_out;
        int32_t fmt = fn_getFormat ? fn_getFormat(s) : 0;
        int32_t ch = fn_getChannelCount ? fn_getChannelCount(s) : 0;
        if (cb_slot) {
            __atomic_store_n(&cb_slot->format, fmt, __ATOMIC_RELAXED);
            __atomic_store_n(&cb_slot->channels, ch, __ATOMIC_RELAXED);
        }

        /* Reset latched gain to safe baseline and wake JNI worker immediately */
        int32_t pct = __atomic_load_n(&g_gain_pct, __ATOMIC_RELAXED);
        if (pct < 100) pct = 100;
        if (pct > 400) pct = 400;
        __atomic_store_n(&g_effective_gain_x1000, pct * 10, __ATOMIC_RELAXED);
        __atomic_store_n(&g_stat_active_mode, mode, __ATOMIC_RELAXED);

        pthread_mutex_lock(&g_aaudio_mu);
        track_stream_locked(s, orig_usage, orig_perf, fmt, ch, cb_slot);
        pthread_mutex_unlock(&g_aaudio_mu);

        worker_wake_now();

        if (fn_getFramesPerBurst && fn_getBufferCapacityInFrames && fn_setBufferSizeInFrames) {
            int32_t burst = fn_getFramesPerBurst(s);
            int32_t cap = fn_getBufferCapacityInFrames(s);
            if (burst > 0 && cap > 0) {
                int32_t want = burst * 2;
                if (want > cap) want = cap;
                fn_setBufferSizeInFrames(s, want);
            }
        }

        int32_t sr = fn_getSampleRate ? fn_getSampleRate(s) : -1;
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "[HFPFix] Output stream opened (mode=%d sr=%d fmt=%d ch=%d cb=%d)",
                 mode, sr, fmt, ch, cb_slot != NULL);
        sb_log(2, msg);
    } else if (tracked && cb_slot) {
        pthread_mutex_lock(&g_aaudio_mu);
        cb_slot->active = false;
        pthread_mutex_unlock(&g_aaudio_mu);
    }

    return rc;
}

static int32_t detour_streamWrite(void *s, const void *buffer, int32_t numFrames, int64_t timeoutNanos) {
    int32_t fmt = 0;
    int32_t ch = 0;
    float cur_gain = -1.0f;
    float agc_env = 0.0f;
    float agc_gain = 1.0f;
    bool tracked = false;

    pthread_mutex_lock(&g_aaudio_mu);
    StreamState *st = find_stream_locked(s);
    if (st) {
        tracked = true;
        fmt = st->format;
        ch = st->channels;
        cur_gain = st->current_gain;
        agc_env = st->agc_env;
        agc_gain = st->agc_gain;
    }
    pthread_mutex_unlock(&g_aaudio_mu);

    if (tracked && buffer && numFrames > 0 && ch > 0 &&
        (fmt == AAUDIO_FORMAT_PCM_I16 || fmt == AAUDIO_FORMAT_PCM_FLOAT)) {
        size_t elem_sz = (fmt == AAUDIO_FORMAT_PCM_I16) ? sizeof(int16_t) : sizeof(float);
        size_t frame_bytes = (size_t)ch * elem_sz;
        uint8_t scratch[4096];

        if (frame_bytes > 0 && frame_bytes <= sizeof(scratch)) {
            int32_t max_chunk = (int32_t)(sizeof(scratch) / frame_bytes);
            const uint8_t *src = (const uint8_t *)buffer;
            int32_t written_total = 0;

            while (written_total < numFrames) {
                int32_t chunk = numFrames - written_total;
                if (chunk > max_chunk) chunk = max_chunk;
                size_t bytes = (size_t)chunk * frame_bytes;
                memcpy(scratch, src + (size_t)written_total * frame_bytes, bytes);
                apply_pcm_gain(scratch, chunk, fmt, ch, &cur_gain, &agc_env, &agc_gain);

                int32_t rc = orig_streamWrite(s, scratch, chunk, timeoutNanos);
                if (rc < 0) {
                    written_total = (written_total > 0) ? written_total : rc;
                    break;
                }
                written_total += rc;
                if (rc < chunk) break;
            }

            pthread_mutex_lock(&g_aaudio_mu);
            StreamState *st2 = find_stream_locked(s);
            if (st2) {
                st2->current_gain = cur_gain;
                st2->agc_env = agc_env;
                st2->agc_gain = agc_gain;
            }
            pthread_mutex_unlock(&g_aaudio_mu);
            return written_total;
        }
    }

    return orig_streamWrite(s, buffer, numFrames, timeoutNanos);
}

static int32_t detour_deleteBuilder(void *b) {
    pthread_mutex_lock(&g_aaudio_mu);
    remove_builder_locked(b);
    pthread_mutex_unlock(&g_aaudio_mu);
    return orig_deleteBuilder(b);
}

static int32_t detour_getUsage(void *s) {
    int32_t u = orig_getUsage(s);
    if (!g_in_internal && (u == AAUDIO_USAGE_GAME || u == AAUDIO_USAGE_MEDIA)) {
        pthread_mutex_lock(&g_aaudio_mu);
        StreamState *st = find_stream_locked(s);
        if (st) u = st->orig_usage;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    return u;
}

static int32_t detour_getPerformanceMode(void *s) {
    int32_t p = orig_getPerformanceMode(s);
    if (!g_in_internal) {
        pthread_mutex_lock(&g_aaudio_mu);
        StreamState *st = find_stream_locked(s);
        if (st) p = st->orig_perf;
        pthread_mutex_unlock(&g_aaudio_mu);
    }
    return p;
}

static int32_t detour_closeStream(void *s) {
    int32_t rc = orig_closeStream(s);
    pthread_mutex_lock(&g_aaudio_mu);
    CallbackSlot *slot = remove_stream_locked(s);
    if (slot) {
        slot->active = false;
        slot->orphaned = false;
    }
    pthread_mutex_unlock(&g_aaudio_mu);
    return rc;
}

/* ---- Binder (IAudioService) hook: blocks HFP/SCO & optional audio-focus ducking ---- */
static int32_t g_tx_setMode = -1;
static int32_t g_tx_setCommunicationDevice = -1;
static int32_t g_tx_startBluetoothSco = -1;
static int32_t g_tx_setBluetoothScoOn = -1;
static int32_t g_tx_setSpeakerphoneOn = -1;
static int32_t g_tx_requestAudioFocus = -1;

static const uint8_t *(*fn_parcel_data)(const void *) = NULL;
static size_t (*fn_parcel_dataSize)(const void *) = NULL;
static int32_t (*fn_parcel_writeInt32)(void *, int32_t) = NULL;
static int32_t (*orig_bp_transact)(void *, uint32_t, const void *, void *, uint32_t) = NULL;

static const uint16_t kAudioServiceUtf16[27] = {
    'a','n','d','r','o','i','d','.','m','e','d','i','a','.',
    'I','A','u','d','i','o','S','e','r','v','i','c','e'
};

static int find_audio_service_token_end(const uint8_t *buf, size_t len) {
    if (!buf || len < 60) return -1;
    size_t max_scan = len < 96 ? len - 54 : 42;
    for (size_t i = 0; i <= max_scan; i += 4) {
        if (memcmp(buf + i, kAudioServiceUtf16, 54) == 0) {
            size_t end = i + 56;
            return (end <= len) ? (int)end : -1;
        }
    }
    return -1;
}

static int32_t detour_bp_transact(void *self, uint32_t code, const void *data, void *reply, uint32_t flags) {
    int32_t c = (int32_t)code;
    if (c <= 0 || !hooks_active_for_bt()) {
        return orig_bp_transact(self, code, data, reply, flags);
    }

    int32_t tx_setMode = __atomic_load_n(&g_tx_setMode, __ATOMIC_RELAXED);
    int32_t tx_setCommDev = __atomic_load_n(&g_tx_setCommunicationDevice, __ATOMIC_RELAXED);
    int32_t tx_startSco = __atomic_load_n(&g_tx_startBluetoothSco, __ATOMIC_RELAXED);
    int32_t tx_setScoOn = __atomic_load_n(&g_tx_setBluetoothScoOn, __ATOMIC_RELAXED);
    int32_t tx_setSpkOn = __atomic_load_n(&g_tx_setSpeakerphoneOn, __ATOMIC_RELAXED);
    int32_t tx_reqFocus = __atomic_load_n(&g_tx_requestAudioFocus, __ATOMIC_RELAXED);

    bool is_target = (c == tx_setMode) || (c == tx_setCommDev) || (c == tx_startSco) ||
                     (c == tx_setScoOn) || (c == tx_setSpkOn) || (c == tx_reqFocus);

    if (is_target && data && fn_parcel_data && fn_parcel_dataSize) {
        const uint8_t *raw = fn_parcel_data(data);
        size_t sz = fn_parcel_dataSize(data);
        int arg_off = find_audio_service_token_end(raw, sz);
        if (arg_off >= 0) {
            int32_t arg0 = 0;
            if ((size_t)(arg_off + 4) <= sz) {
                memcpy(&arg0, raw + arg_off, sizeof(int32_t));
            }

            if (c == tx_setMode) {
                if (arg0 == 3 /* MODE_IN_COMMUNICATION */) {
                    if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                    sb_log(2, "[HFPFix] Blocked IAudioService.setMode(MODE_IN_COMMUNICATION)");
                    return 0;
                }
            } else if (c == tx_setCommDev) {
                if (reply && fn_parcel_writeInt32) {
                    fn_parcel_writeInt32(reply, 0);
                    fn_parcel_writeInt32(reply, 1);
                }
                sb_log(2, "[HFPFix] Blocked IAudioService.setCommunicationDevice");
                return 0;
            } else if (c == tx_startSco) {
                if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                sb_log(2, "[HFPFix] Blocked IAudioService.startBluetoothSco");
                return 0;
            } else if (c == tx_setScoOn) {
                if (arg0 != 0) {
                    if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                    sb_log(2, "[HFPFix] Blocked IAudioService.setBluetoothScoOn(true)");
                    return 0;
                }
            } else if (c == tx_setSpkOn) {
                /* Android 12+ signature: setSpeakerphoneOn(IBinder cb, boolean on, ...)
                   Android 8-11 signature: setSpeakerphoneOn(boolean on) */
                int32_t spk_on = arg0;
                uint32_t u0 = (uint32_t)arg0;
                if (u0 == BINDER_TYPE_BINDER || u0 == BINDER_TYPE_HANDLE) {
                    spk_on = 0;
                    if ((size_t)arg_off + FLAT_BINDER_OBJ_SIZE + 4u <= sz) {
                        memcpy(&spk_on, raw + arg_off + FLAT_BINDER_OBJ_SIZE, sizeof(int32_t));
                    }
                }
                if (spk_on != 0) {
                    if (reply && fn_parcel_writeInt32) fn_parcel_writeInt32(reply, 0);
                    sb_log(2, "[HFPFix] Blocked IAudioService.setSpeakerphoneOn(true)");
                    return 0;
                }
            } else if (c == tx_reqFocus) {
                if (__atomic_load_n(&g_anti_ducking, __ATOMIC_RELAXED) != 0) {
                    if (reply && fn_parcel_writeInt32) {
                        fn_parcel_writeInt32(reply, 0);
                        fn_parcel_writeInt32(reply, 1); /* AUDIOFOCUS_REQUEST_GRANTED */
                    }
                    sb_log(2, "[HFPFix] Blocked IAudioService.requestAudioFocus");
                    return 0;
                }
            }
        }
    }

    return orig_bp_transact(self, code, data, reply, flags);
}

/* ---- JNI helpers: Binder code resolution + Call/Media volume sync + BT state ---- */
static JavaVM *find_java_vm(void) {
    typedef jint (*GetVMsFn)(JavaVM **, jsize, jsize *);
    GetVMsFn get_vms = (GetVMsFn)dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
    if (!get_vms) get_vms = (GetVMsFn)find_loaded_symbol("libart.so", "JNI_GetCreatedJavaVMs", NULL);
    if (!get_vms) get_vms = (GetVMsFn)find_loaded_symbol("libnativehelper.so", "JNI_GetCreatedJavaVMs", NULL);
    if (!get_vms) return NULL;

    JavaVM *vm = NULL;
    jsize count = 0;
    if (get_vms(&vm, 1, &count) != JNI_OK || count < 1 || !vm) return NULL;
    return vm;
}

static int32_t read_static_int(JNIEnv *env, jclass cls, const char *name) {
    jfieldID fid = (*env)->GetStaticFieldID(env, cls, name, "I");
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    return fid ? (*env)->GetStaticIntField(env, cls, fid) : -1;
}

static bool resolve_binder_codes(JNIEnv *env) {
    if (!env) return false;
    if ((*env)->PushLocalFrame(env, 16) != 0) return false;

    bool ok = false;
    jclass stub = (*env)->FindClass(env, "android/media/IAudioService$Stub");
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        stub = NULL;
    }
    if (stub) {
        int32_t sm = read_static_int(env, stub, "TRANSACTION_setMode");
        int32_t cd = read_static_int(env, stub, "TRANSACTION_setCommunicationDevice");
        int32_t ss = read_static_int(env, stub, "TRANSACTION_startBluetoothSco");
        int32_t sb = read_static_int(env, stub, "TRANSACTION_setBluetoothScoOn");
        int32_t sp = read_static_int(env, stub, "TRANSACTION_setSpeakerphoneOn");
        int32_t rf = read_static_int(env, stub, "TRANSACTION_requestAudioFocus");

        __atomic_store_n(&g_tx_setMode, sm, __ATOMIC_RELAXED);
        __atomic_store_n(&g_tx_setCommunicationDevice, cd, __ATOMIC_RELAXED);
        __atomic_store_n(&g_tx_startBluetoothSco, ss, __ATOMIC_RELAXED);
        __atomic_store_n(&g_tx_setBluetoothScoOn, sb, __ATOMIC_RELAXED);
        __atomic_store_n(&g_tx_setSpeakerphoneOn, sp, __ATOMIC_RELAXED);
        __atomic_store_n(&g_tx_requestAudioFocus, rf, __ATOMIC_RELAXED);

        char buf[200];
        snprintf(buf, sizeof(buf),
                 "[HFPFix] Binder codes: setMode=%d setCommDev=%d startSco=%d setSco=%d setSpk=%d reqFocus=%d",
                 sm, cd, ss, sb, sp, rf);
        sb_log(2, buf);
        ok = (sm > 0);
    }
    (*env)->PopLocalFrame(env, NULL);
    return ok;
}

static bool worker_is_stopping(void) {
    pthread_mutex_lock(&g_worker_mu);
    bool s = g_worker_stop;
    pthread_mutex_unlock(&g_worker_mu);
    return s;
}

static bool worker_wait_ms(int ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&g_worker_mu);
    if (!g_worker_stop && !g_worker_wake) {
        pthread_cond_timedwait(&g_worker_cv, &g_worker_mu, &ts);
    }
    g_worker_wake = false;
    bool stopping = g_worker_stop;
    pthread_mutex_unlock(&g_worker_mu);
    return !stopping;
}

static bool query_bt_connected(JNIEnv *env, jobject am, jmethodID m_a2dp_on,
                               jmethodID m_get_devices, jmethodID m_dev_get_type) {
    if (m_a2dp_on) {
        jboolean on = (*env)->CallBooleanMethod(env, am, m_a2dp_on);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        } else if (on) {
            return true;
        }
    }

    if (m_get_devices && m_dev_get_type) {
        /* GET_DEVICES_OUTPUTS = 2; TYPE_BLUETOOTH_A2DP = 8, TYPE_BLE_HEADSET = 26 */
        jobjectArray arr = (jobjectArray)(*env)->CallObjectMethod(env, am, m_get_devices, (jint)2);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        } else if (arr) {
            jsize len = (*env)->GetArrayLength(env, arr);
            for (jsize i = 0; i < len; i++) {
                jobject dev = (*env)->GetObjectArrayElement(env, arr, i);
                if (dev) {
                    jint t = (*env)->CallIntMethod(env, dev, m_dev_get_type);
                    bool is_bt = false;
                    if ((*env)->ExceptionCheck(env)) {
                        (*env)->ExceptionClear(env);
                    } else if (t == 8 || t == 26) {
                        is_bt = true;
                    }
                    (*env)->DeleteLocalRef(env, dev);
                    if (is_bt) return true;
                }
            }
        }
    }
    return false;
}

static float stream_rel_db(JNIEnv *env, jobject am, jmethodID m_get_db,
                           jint stream_type, jint idx, jint min_idx, jint max_idx,
                           jint dev_type, bool use_system_db, float fallback_span_db,
                           bool *used_avrcp_curve) {
    if (used_avrcp_curve) *used_avrcp_curve = false;
    if (max_idx <= min_idx) return 0.0f;
    if (idx >= max_idx) return 0.0f;

    if (use_system_db && m_get_db) {
        jint probe_min = (min_idx > 0) ? min_idx : 1;
        if (probe_min > max_idx) probe_min = max_idx;

        jfloat db_cur = (*env)->CallFloatMethod(env, am, m_get_db, stream_type, idx, dev_type);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        } else {
            jfloat db_max = (*env)->CallFloatMethod(env, am, m_get_db, stream_type, max_idx, dev_type);
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionClear(env);
            } else {
                jfloat db_min = (*env)->CallFloatMethod(env, am, m_get_db, stream_type, probe_min, dev_type);
                if ((*env)->ExceptionCheck(env)) {
                    (*env)->ExceptionClear(env);
                } else if (is_finite_f(db_cur) && is_finite_f(db_max) && is_finite_f(db_min)) {
                    /* Only trust system dB table if it isn't flat (< 6 dB across range) */
                    if (max_idx <= probe_min || (db_max - db_min) >= 6.0f) {
                        float rel = db_cur - db_max;
                        if (rel > 0.0f) rel = 0.0f;
                        return rel;
                    }
                }
            }
        }
    }

    if (used_avrcp_curve) *used_avrcp_curve = true;
    float denom = (float)(max_idx - min_idx);
    float ratio = (denom > 0.0f) ? ((float)(idx - min_idx) / denom) : 1.0f;
    if (ratio < 0.0f) ratio = 0.0f;
    if (ratio > 1.0f) ratio = 1.0f;
    return -fallback_span_db * (1.0f - ratio);
}

static void *jni_worker_thread(void *arg) {
    (void)arg;
    JavaVM *vm = find_java_vm();
    if (!vm) {
        sb_log(1, "[HFPFix] JNI_GetCreatedJavaVMs not found; Binder codes & slider sync unavailable");
        return NULL;
    }

    JNIEnv *env = NULL;
    if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK || !env) {
        sb_log(1, "[HFPFix] AttachCurrentThread failed");
        return NULL;
    }

    /* 1. Ensure Binder transaction codes are resolved (if sync init couldn't attach) */
    if (__atomic_load_n(&g_tx_setMode, __ATOMIC_RELAXED) <= 0) {
        if (!resolve_binder_codes(env)) {
            sb_log(1, "[HFPFix] Could not resolve android.media.IAudioService$Stub");
        }
    }

    /* 2. Acquire AudioManager (cancelable via worker_wait_ms) */
    jobject am_global = NULL;
    jmethodID m_get_vol = NULL;
    jmethodID m_get_min = NULL;
    jmethodID m_get_max = NULL;
    jmethodID m_get_db = NULL;
    jmethodID m_a2dp_on = NULL;
    jmethodID m_get_devices = NULL;
    jmethodID m_dev_get_type = NULL;

    for (int attempt = 0; attempt < 20 && !am_global; attempt++) {
        if ((*env)->PushLocalFrame(env, 16) == 0) {
            jclass at_cls = (*env)->FindClass(env, "android/app/ActivityThread");
            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); at_cls = NULL; }
            if (at_cls) {
                jmethodID cur_app = (*env)->GetStaticMethodID(env, at_cls, "currentApplication", "()Landroid/app/Application;");
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); cur_app = NULL; }
                jobject app = cur_app ? (*env)->CallStaticObjectMethod(env, at_cls, cur_app) : NULL;
                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); app = NULL; }
                if (app) {
                    jclass ctx_cls = (*env)->FindClass(env, "android/content/Context");
                    jmethodID get_svc = ctx_cls ? (*env)->GetMethodID(env, ctx_cls, "getSystemService", "(Ljava/lang/String;)Ljava/lang/Object;") : NULL;
                    jstring audio_str = (*env)->NewStringUTF(env, "audio");
                    jobject am = (get_svc && audio_str) ? (*env)->CallObjectMethod(env, app, get_svc, audio_str) : NULL;
                    if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); am = NULL; }
                    if (am) {
                        jclass am_cls = (*env)->GetObjectClass(env, am);
                        m_get_vol = (*env)->GetMethodID(env, am_cls, "getStreamVolume", "(I)I");
                        m_get_max = (*env)->GetMethodID(env, am_cls, "getStreamMaxVolume", "(I)I");
                        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m_get_vol = NULL; }

                        m_get_min = (*env)->GetMethodID(env, am_cls, "getStreamMinVolume", "(I)I");
                        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m_get_min = NULL; }

                        m_get_db = (*env)->GetMethodID(env, am_cls, "getStreamVolumeDb", "(III)F");
                        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m_get_db = NULL; }

                        m_a2dp_on = (*env)->GetMethodID(env, am_cls, "isBluetoothA2dpOn", "()Z");
                        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m_a2dp_on = NULL; }

                        m_get_devices = (*env)->GetMethodID(env, am_cls, "getDevices", "(I)[Landroid/media/AudioDeviceInfo;");
                        if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m_get_devices = NULL; }
                        if (m_get_devices) {
                            jclass dev_cls = (*env)->FindClass(env, "android/media/AudioDeviceInfo");
                            if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); dev_cls = NULL; }
                            if (dev_cls) {
                                m_dev_get_type = (*env)->GetMethodID(env, dev_cls, "getType", "()I");
                                if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); m_dev_get_type = NULL; }
                            }
                        }

                        if (m_get_vol && m_get_max) {
                            am_global = (*env)->NewGlobalRef(env, am);
                        }
                    }
                }
            }
            (*env)->PopLocalFrame(env, NULL);
        }
        if (!am_global && !worker_wait_ms(250)) break;
    }

    if (!am_global) {
        sb_log(1, "[HFPFix] Could not acquire AudioManager; slider sync disabled");
        (*vm)->DetachCurrentThread(vm);
        return NULL;
    }

    sb_log(2, "[HFPFix] AudioManager volume sync ready");

    const jint STREAM_VOICE_CALL = 0;
    const jint STREAM_MUSIC = 3;
    const jint TYPE_BUILTIN_EARPIECE = 1;
    const jint TYPE_BLUETOOTH_A2DP = 8;

    int bt_tick = 0;
    while (!worker_is_stopping()) {
        bool bt_only = (__atomic_load_n(&g_bt_only, __ATOMIC_RELAXED) != 0);
        bool in_call = (__atomic_load_n(&g_active_out_streams, __ATOMIC_RELAXED) > 0);
        bool sync_on = (__atomic_load_n(&g_sync_call_vol, __ATOMIC_RELAXED) != 0);

        /* Poll BT status every ~500 ms when btOnly is enabled (or immediately on start) */
        if (bt_only && (bt_tick <= 0) && (*env)->PushLocalFrame(env, 32) == 0) {
            bool bt = query_bt_connected(env, am_global, m_a2dp_on, m_get_devices, m_dev_get_type);
            __atomic_store_n(&g_bt_connected, bt ? 1 : 0, __ATOMIC_RELAXED);
            (*env)->PopLocalFrame(env, NULL);
            bt_tick = 5;
        }

        if (in_call && sync_on) {
            if ((*env)->PushLocalFrame(env, 8) == 0) {
                jint call_vol = (*env)->CallIntMethod(env, am_global, m_get_vol, STREAM_VOICE_CALL);
                jint call_max = (*env)->CallIntMethod(env, am_global, m_get_max, STREAM_VOICE_CALL);
                jint media_vol = (*env)->CallIntMethod(env, am_global, m_get_vol, STREAM_MUSIC);
                jint media_max = (*env)->CallIntMethod(env, am_global, m_get_max, STREAM_MUSIC);
                jint call_min = 1;
                jint media_min = 0;
                if (m_get_min) {
                    call_min = (*env)->CallIntMethod(env, am_global, m_get_min, STREAM_VOICE_CALL);
                    media_min = (*env)->CallIntMethod(env, am_global, m_get_min, STREAM_MUSIC);
                }

                if ((*env)->ExceptionCheck(env)) {
                    (*env)->ExceptionClear(env);
                } else if (call_max > 0 && media_max > 0) {
                    if (call_min < 0 || call_min >= call_max) call_min = 0;
                    if (media_min < 0 || media_min >= media_max) media_min = 0;

                    __atomic_store_n(&g_stat_call_vol, (int32_t)call_vol, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_stat_call_max, (int32_t)call_max, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_stat_media_vol, (int32_t)media_vol, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_stat_media_max, (int32_t)media_max, __ATOMIC_RELAXED);

                    int32_t pct = __atomic_load_n(&g_gain_pct, __ATOMIC_RELAXED);
                    if (pct < 100) pct = 100;
                    if (pct > 400) pct = 400;
                    float base_boost = (float)pct * 0.01f;

                    int32_t span_cfg = __atomic_load_n(&g_comp_span_db, __ATOMIC_RELAXED);
                    bool use_sys_db = (span_cfg == 0);
                    float span_db = use_sys_db ? 36.0f : (float)span_cfg;
                    if (span_db < 18.0f) span_db = 18.0f;
                    if (span_db > 48.0f) span_db = 48.0f;

                    float effective = 0.0f;
                    bool used_avrcp = false;

                    if (call_vol > 0) {
                        float call_db = stream_rel_db(env, am_global, m_get_db,
                                                      STREAM_VOICE_CALL, call_vol, call_min, call_max,
                                                      TYPE_BUILTIN_EARPIECE, true, 30.0f, NULL);
                        float media_db = 0.0f;
                        if (media_vol > media_min) {
                            media_db = stream_rel_db(env, am_global, m_get_db,
                                                     STREAM_MUSIC, media_vol, media_min, media_max,
                                                     TYPE_BLUETOOTH_A2DP, use_sys_db, span_db, &used_avrcp);
                            if (media_db < -36.0f) media_db = -36.0f;
                        }
                        float comp_db = call_db - media_db;
                        effective = db_to_linear(comp_db) * base_boost;
                        if (effective > 24.0f) effective = 24.0f;
                        if (effective < 0.0f) effective = 0.0f;
                    }

                    __atomic_store_n(&g_stat_avrcp_mode, used_avrcp ? 1 : 0, __ATOMIC_RELAXED);
                    __atomic_store_n(&g_effective_gain_x1000, (int32_t)(effective * 1000.0f + 0.5f), __ATOMIC_RELAXED);
                }
                (*env)->PopLocalFrame(env, NULL);
            }
            bt_tick--;
            if (!worker_wait_ms(100)) break;
        } else {
            bt_tick = 0;
            if (!worker_wait_ms(500)) break;
        }
    }

    (*env)->DeleteGlobalRef(env, am_global);
    (*vm)->DetachCurrentThread(vm);
    return NULL;
}

static bool hook_sym(void *target, void *detour, void **orig) {
    if (!target || !g_api.hook) return false;
    return g_api.hook(g_api.context, target, detour, orig) == 0;
}

/* ---- Sunbird JS -> native call exports ---- */
static void apply_kv(const char *key, int val) {
    if (strcmp(key, "route") == 0) {
        if (val != 0 && val != 1) val = 0;
        __atomic_store_n(&g_route_mode, val, __ATOMIC_RELAXED);
    } else if (strcmp(key, "sync") == 0) {
        __atomic_store_n(&g_sync_call_vol, val ? 1 : 0, __ATOMIC_RELAXED);
    } else if (strcmp(key, "comp") == 0) {
        if (val != 0) {
            if (val < 18) val = 18;
            if (val > 48) val = 48;
        }
        __atomic_store_n(&g_comp_span_db, val, __ATOMIC_RELAXED);
    } else if (strcmp(key, "gain") == 0) {
        if (val < 100) val = 100;
        if (val > 400) val = 400;
        __atomic_store_n(&g_gain_pct, val, __ATOMIC_RELAXED);
        if (!__atomic_load_n(&g_sync_call_vol, __ATOMIC_RELAXED)) {
            __atomic_store_n(&g_effective_gain_x1000, val * 10, __ATOMIC_RELAXED);
        }
    } else if (strcmp(key, "duck") == 0) {
        __atomic_store_n(&g_anti_ducking, val ? 1 : 0, __ATOMIC_RELAXED);
    } else if (strcmp(key, "agc") == 0) {
        __atomic_store_n(&g_auto_level, val ? 1 : 0, __ATOMIC_RELAXED);
    } else if (strcmp(key, "mic") == 0) {
        if (val != 0 && val != AAUDIO_INPUT_PRESET_GENERIC && val != AAUDIO_INPUT_PRESET_VOICE_RECOGNITION) {
            val = AAUDIO_INPUT_PRESET_GENERIC;
        }
        __atomic_store_n(&g_mic_preset, val, __ATOMIC_RELAXED);
    } else if (strcmp(key, "btonly") == 0) {
        __atomic_store_n(&g_bt_only, val ? 1 : 0, __ATOMIC_RELAXED);
    }
}

__attribute__((visibility("default")))
void sunbird_set_config(const uint8_t *arg, size_t len, SunbirdReplyFn reply, void *slot) {
    if (!arg || len == 0) return;
    char buf[256];
    size_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    memcpy(buf, arg, n);
    buf[n] = '\0';

    char *p = buf;
    while (*p) {
        char *sep = strchr(p, ';');
        if (sep) *sep = '\0';
        char *eq = strchr(p, '=');
        if (eq) {
            *eq = '\0';
            int val = 0;
            if (sscanf(eq + 1, "%d", &val) == 1) {
                apply_kv(p, val);
            }
        }
        if (!sep) break;
        p = sep + 1;
    }

    worker_wake_now();

    char msg[192];
    snprintf(msg, sizeof(msg),
             "[HFPFix] Config: route=%d sync=%d comp=%d gain=%d%% duck=%d agc=%d mic=%d btonly=%d",
             __atomic_load_n(&g_route_mode, __ATOMIC_RELAXED),
             __atomic_load_n(&g_sync_call_vol, __ATOMIC_RELAXED),
             __atomic_load_n(&g_comp_span_db, __ATOMIC_RELAXED),
             __atomic_load_n(&g_gain_pct, __ATOMIC_RELAXED),
             __atomic_load_n(&g_anti_ducking, __ATOMIC_RELAXED),
             __atomic_load_n(&g_auto_level, __ATOMIC_RELAXED),
             __atomic_load_n(&g_mic_preset, __ATOMIC_RELAXED),
             __atomic_load_n(&g_bt_only, __ATOMIC_RELAXED));
    sb_log(2, msg);

    if (reply) reply(slot, (const uint8_t *)"ok", 2);
}

__attribute__((visibility("default")))
void sunbird_get_status(const uint8_t *arg, size_t len, SunbirdReplyFn reply, void *slot) {
    (void)arg;
    (void)len;
    if (!reply) return;

    int32_t streams = __atomic_load_n(&g_active_out_streams, __ATOMIC_RELAXED);
    int32_t mode = streams > 0 ? __atomic_load_n(&g_stat_active_mode, __ATOMIC_RELAXED)
                               : __atomic_load_n(&g_route_mode, __ATOMIC_RELAXED);
    const char *mode_name = (mode == 1) ? "A2DP Media" : "A2DP Game";
    const char *binder_warn = (__atomic_load_n(&g_tx_setMode, __ATOMIC_RELAXED) > 0) ? "" : " | Binder: MISSING";
    bool bt_only = (__atomic_load_n(&g_bt_only, __ATOMIC_RELAXED) != 0);
    const char *bt_str = bt_only
        ? (__atomic_load_n(&g_bt_connected, __ATOMIC_RELAXED) ? " | BT: On" : " | BT: Off")
        : "";

    char out[256];
    if (streams <= 0) {
        int32_t comp = __atomic_load_n(&g_comp_span_db, __ATOMIC_RELAXED);
        if (comp == 0) {
            snprintf(out, sizeof(out),
                     "Idle | %s | Boost %d%% | Comp Auto%s%s",
                     mode_name,
                     __atomic_load_n(&g_gain_pct, __ATOMIC_RELAXED),
                     bt_str, binder_warn);
        } else {
            snprintf(out, sizeof(out),
                     "Idle | %s | Boost %d%% | Comp %ddB%s%s",
                     mode_name,
                     __atomic_load_n(&g_gain_pct, __ATOMIC_RELAXED),
                     comp, bt_str, binder_warn);
        }
    } else {
        int32_t cv = __atomic_load_n(&g_stat_call_vol, __ATOMIC_RELAXED);
        int32_t cm = __atomic_load_n(&g_stat_call_max, __ATOMIC_RELAXED);
        int32_t mv = __atomic_load_n(&g_stat_media_vol, __ATOMIC_RELAXED);
        int32_t mm = __atomic_load_n(&g_stat_media_max, __ATOMIC_RELAXED);
        float gain = read_target_gain();
        bool sync_on = (__atomic_load_n(&g_sync_call_vol, __ATOMIC_RELAXED) != 0);
        int32_t avrcp = __atomic_load_n(&g_stat_avrcp_mode, __ATOMIC_RELAXED);

        if (sync_on) {
            snprintf(out, sizeof(out),
                     "In Call (%s) | Call %d/%d | Media %d/%d | Gain %.2fx [%s]%s%s",
                     mode_name, cv, cm, mv, mm, gain,
                     avrcp ? "AVRCP" : "dB", bt_str, binder_warn);
        } else {
            snprintf(out, sizeof(out),
                     "In Call (%s) | Gain %.2fx [Fixed]%s%s",
                     mode_name, gain, bt_str, binder_warn);
        }
    }

    reply(slot, (const uint8_t *)out, strlen(out));
}

/* ---- Sunbird entrypoints ---- */
__attribute__((visibility("default")))
int32_t sunbird_native_init(const SunbirdApi *api) {
    if (!api || api->version < 1 || !api->hook) return -1;

    /* Cleanly join any previously finished worker thread before re-initializing */
    pthread_mutex_lock(&g_worker_mu);
    if (g_worker_joinable) {
        g_worker_stop = true;
        pthread_cond_broadcast(&g_worker_cv);
        pthread_t old_tid = g_worker_tid;
        g_worker_joinable = false;
        pthread_mutex_unlock(&g_worker_mu);
        pthread_join(old_tid, NULL);
    } else {
        pthread_mutex_unlock(&g_worker_mu);
    }

    /* Reset per-session stream/builder tracking; preserve orphaned callback slots safely */
    pthread_mutex_lock(&g_aaudio_mu);
    __atomic_add_fetch(&g_plugin_gen, 1, __ATOMIC_RELAXED);
    memset(g_builders, 0, sizeof(g_builders));
    memset(g_streams, 0, sizeof(g_streams));
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_cb_slots[i].active) {
            g_cb_slots[i].orphaned = true;
            g_cb_slots[i].active = false;
        }
    }
    __atomic_store_n(&g_active_out_streams, 0, __ATOMIC_RELAXED);
    pthread_mutex_unlock(&g_aaudio_mu);

    g_api = *api;
    __atomic_store_n(&g_api_valid, 1, __ATOMIC_RELEASE);

    /* 1. Resolve IAudioService Binder codes synchronously before hooking */
    JavaVM *vm = find_java_vm();
    if (vm) {
        JNIEnv *env = NULL;
        bool attached = false;
        jint rc = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
        if (rc == JNI_EDETACHED) {
            if ((*vm)->AttachCurrentThread(vm, &env, NULL) == JNI_OK && env) {
                attached = true;
            }
        }
        if (env) resolve_binder_codes(env);
        if (attached) (*vm)->DetachCurrentThread(vm);
    }

    /* 2. Hook libaaudio.so (12 inline hooks + 7 helper lookups) */
    void *aaudio = dlopen("libaaudio.so", RTLD_NOW);
    if (aaudio) {
        int hooked = 0;
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setDirection"), (void *)detour_setDirection, (void **)&orig_setDirection);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setInputPreset"), (void *)detour_setInputPreset, (void **)&orig_setInputPreset);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setUsage"), (void *)detour_setUsage, (void **)&orig_setUsage);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setPerformanceMode"), (void *)detour_setPerformanceMode, (void **)&orig_setPerformanceMode);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setDeviceId"), (void *)detour_setDeviceId, (void **)&orig_setDeviceId);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_setDataCallback"), (void *)detour_setDataCallback, (void **)&orig_setDataCallback);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_openStream"), (void *)detour_openStream, (void **)&orig_openStream);
        hooked += hook_sym(dlsym(aaudio, "AAudioStreamBuilder_delete"), (void *)detour_deleteBuilder, (void **)&orig_deleteBuilder);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_getUsage"), (void *)detour_getUsage, (void **)&orig_getUsage);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_getPerformanceMode"), (void *)detour_getPerformanceMode, (void **)&orig_getPerformanceMode);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_close"), (void *)detour_closeStream, (void **)&orig_closeStream);
        hooked += hook_sym(dlsym(aaudio, "AAudioStream_write"), (void *)detour_streamWrite, (void **)&orig_streamWrite);

        fn_setSharingMode = dlsym(aaudio, "AAudioStreamBuilder_setSharingMode");
        fn_setBufferSizeInFrames = dlsym(aaudio, "AAudioStream_setBufferSizeInFrames");
        fn_getBufferCapacityInFrames = dlsym(aaudio, "AAudioStream_getBufferCapacityInFrames");
        fn_getFramesPerBurst = dlsym(aaudio, "AAudioStream_getFramesPerBurst");
        fn_getSampleRate = dlsym(aaudio, "AAudioStream_getSampleRate");
        fn_getFormat = dlsym(aaudio, "AAudioStream_getFormat");
        fn_getChannelCount = dlsym(aaudio, "AAudioStream_getChannelCount");

        char buf[96];
        snprintf(buf, sizeof(buf), "[HFPFix] libaaudio.so hooks active (%d/12)", hooked);
        sb_log(2, buf);
    } else {
        sb_log(0, "[HFPFix] Failed to open libaaudio.so");
    }

    /* 3. Hook libbinder.so (BpBinder::transact) */
    bool binder_found = false;
    void *bp_transact = find_loaded_symbol(
        "libbinder.so", "_ZN7android8BpBinder8transactEjRKNS_6ParcelEPS1_j", &binder_found);
    fn_parcel_data = find_loaded_symbol("libbinder.so", "_ZNK7android6Parcel4dataEv", NULL);
    fn_parcel_dataSize = find_loaded_symbol("libbinder.so", "_ZNK7android6Parcel8dataSizeEv", NULL);
    fn_parcel_writeInt32 = find_loaded_symbol("libbinder.so", "_ZN7android6Parcel10writeInt32Ei", NULL);

    if (bp_transact && fn_parcel_data && fn_parcel_dataSize && fn_parcel_writeInt32) {
        if (hook_sym(bp_transact, (void *)detour_bp_transact, (void **)&orig_bp_transact)) {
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

    /* 4. Start joinable JNI worker thread for Call/Media volume sync & BT state */
    pthread_mutex_lock(&g_worker_mu);
    g_worker_stop = false;
    g_worker_wake = true;
    if (pthread_create(&g_worker_tid, NULL, jni_worker_thread, NULL) == 0) {
        g_worker_joinable = true;
    } else {
        sb_log(1, "[HFPFix] Failed to start JNI worker thread");
    }
    pthread_mutex_unlock(&g_worker_mu);

    return 0;
}

__attribute__((visibility("default")))
void sunbird_native_unload(void) {
    sb_log(2, "[HFPFix] Unloading");
    __atomic_store_n(&g_api_valid, 0, __ATOMIC_RELEASE);

    pthread_mutex_lock(&g_worker_mu);
    g_worker_stop = true;
    pthread_cond_broadcast(&g_worker_cv);
    bool join = g_worker_joinable;
    pthread_t tid = g_worker_tid;
    g_worker_joinable = false;
    pthread_mutex_unlock(&g_worker_mu);

    if (join) {
        pthread_join(tid, NULL);
    }
}
