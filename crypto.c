#include "crypto.h"

static inline uint8_t mod256_int(int v) {
    return (uint8_t)(v & 0xFF);
}

// Clamp to (0, 1)
static inline float clamp_open01(float x) {
    const float eps = 1e-7f;
    if (x <= 0.0f) return eps;
    if (x >= 1.0f) return 1.0f - eps;
    return x;
}

// Convert x and r to floating point numbers
static inline float u32_to_unit_float(uint32_t w) {
    return clamp_open01((float)w / 4294967296.0f);
}

// Logistics-Sine-Cosine Mapping
static inline float lsc_step(float x, float r) {
    float y = cosf(PI_F * (4.0f * r * x * (1.0f - x) + r * sinf(PI_F * x) - 0.5f));
    // Map cosine output back into (0,1) deterministically for iteration.
    y = fabsf(y);
    return clamp_open01(y);
}

static inline float signal_F(float omega, float phi, float c, float primary) {
    return primary * sinf(omega * primary + phi) + c;
}

static inline void rotate_left_u8(uint8_t *a, size_t n, size_t shift) {
    if (n == 0) return;
    shift %= n;
    if (shift == 0) return;

    uint8_t tmp[256];
    // For MAX78000, replace with scratch buffer if n can exceed 256.
    // This helper is just a simple template.
    if (n > sizeof(tmp)) return;

    for (size_t i = 0; i < n; ++i) {
        tmp[i] = a[(i + shift) % n];
    }
    memcpy(a, tmp, n);
}

static inline uint32_t G_shift(uint32_t M, uint32_t n) {
    return M >> n;
}

// Initialize x and r keys
void lsc_init_key(const uint32_t words[10], lsc_key_t *key) {
    for (int i = 0; i < 5; ++i) {
        key->x[i] = u32_to_unit_float(words[i]);
        key->r[i] = u32_to_unit_float(words[i + 5]);
    }
}

/*
 * We derive omega, phi, c, primary0, step from five successive chaotic outputs.
 * 
 * Derive these inputs to the F function
 */
void derive_params_from_pair(float x0, float r0, lsc_params_t *p) {
    float t[5];
    float x = x0;
    for (int i = 0; i < 5; ++i) {
        x = lsc_step(x, r0);
        t[i] = x;
    }

    p->omega    = 2.0f * PI_F * t[0];
    p->phi      = 2.0f * PI_F * t[1];
    p->c        = 256.0f * t[2];
    p->primary0 = 256.0f * t[3];
    p->step     = 1.0f + 32.0f * t[4];
}

// Generate S0, S1, ..., S4
void generate_sequence(const lsc_params_t *p, size_t len, float *out) {
    for (size_t i = 0; i < len; ++i) {
        float primary = p->primary0 + (float)i * p->step;
        out[i] = signal_F(p->omega, p->phi, p->c, primary);
    }
}

static int cmp_float_index_pair(const void *a, const void *b) {
    const float *fa = (const float *)a;
    const float *fb = (const float *)b;
    if (fa[0] < fb[0]) return -1;
    if (fa[0] > fb[0]) return 1;
    if ((int)fa[1] < (int)fb[1]) return -1;
    if ((int)fa[1] > (int)fb[1]) return 1;
    return 0;
}

/*
 * Build Xscramble such that sorted[k] came from original index Xscramble[k].
 */
int build_permutation_from_sequence(const float *S, size_t len, uint32_t *perm) {
    float pairs[2 * 1024]; // template only for small lengths
    if (len > 1024) return -1;

    for (size_t i = 0; i < len; ++i) {
        pairs[2 * i + 0] = S[i];
        pairs[2 * i + 1] = (float)i;
    }

    qsort(pairs, len, sizeof(float) * 2, cmp_float_index_pair);

    for (size_t i = 0; i < len; ++i) {
        perm[i] = (uint32_t)pairs[2 * i + 1];
    }
    return 0;
}

void invert_permutation(const uint32_t *perm, size_t len, uint32_t *inv) {
    for (size_t i = 0; i < len; ++i) {
        inv[perm[i]] = (uint32_t)i;
    }
}

static inline uint8_t seq_to_byte(float s) {
    int v = (int)floorf(fabsf(s));
    return mod256_int(v);
}

void scramble_pixels(
    const uint8_t *plain, size_t len,
    const float *S0, const uint32_t *Xscramble,
    uint8_t *scrambled
) {
    for (size_t i = 0; i < len; ++i) {
        uint8_t mixed = mod256_int((int)plain[i] + (int)seq_to_byte(S0[i]));
        scrambled[Xscramble[i]] = mixed;
    }
}

void unscramble_pixels(
    const uint8_t *scrambled, size_t len,
    const float *S0, const uint32_t *Xsort,
    uint8_t *plain
) {
    uint8_t tmp[1024]; // template only
    if (len > sizeof(tmp)) return;

    for (size_t i = 0; i < len; ++i) {
        tmp[Xsort[i]] = scrambled[i];
    }
    for (size_t i = 0; i < len; ++i) {
        plain[i] = mod256_int((int)tmp[i] - (int)seq_to_byte(S0[i]));
    }
}

void scramble_sequence_by_S1(
    uint8_t *seq, size_t len,
    const uint32_t *perm
) {
    uint8_t tmp[1024];
    if (len > sizeof(tmp)) return;
    for (size_t i = 0; i < len; ++i) tmp[perm[i]] = seq[i];
    memcpy(seq, tmp, len);
}

/*
 * One diffusion round with Vp as main sequence and Vsp1,Vsp2 as secondary sequences.
 * Kp, Ksp1, Ksp2 are the corresponding key sequences.
 */
void diffuse_one_round(
    uint8_t *Vp, uint8_t *Vsp1, uint8_t *Vsp2,
    const uint8_t *Kp, const uint8_t *Ksp1, const uint8_t *Ksp2,
    size_t N
) {
    uint32_t rounds = (uint32_t)floor(log2((double)N)) + 1U;

    for (size_t i = 0; i < N; ++i) {
        Vsp1[i] = mod256_int(Vsp1[i] + Vp[i]   + Kp[i]);
        Vp[i]   = mod256_int(Vp[i]   + Vsp1[i] + Ksp1[i]);
        Vsp2[i] = mod256_int(Vsp2[i] + Vsp1[i] + Ksp1[i]);
        Vsp2[i] = mod256_int(Vsp2[i] + Vp[i]   + Kp[i]);
        Vp[i]   = mod256_int(Vp[i]   + Vsp2[i] + Ksp2[i]);
        Vsp1[i] = mod256_int(Vsp1[i] + Vsp2[i] + Ksp2[i]);
    }

    int last = 0;
    for (uint32_t n = 1; n <= rounds; ++n) {
        uint32_t new_shift = G_shift((uint32_t)N, n);

        if (last > 0) rotate_left_u8(Vp, N, (size_t)last);
        if (new_shift > 0) rotate_left_u8(Vp, N, new_shift);

        last = -(int)new_shift;

        for (size_t i = 0; i < N; ++i) {
            Vsp1[i] = mod256_int(Vsp1[i] + Vp[i]   + Kp[i]);
            Vp[i]   = mod256_int(Vp[i]   + Vsp1[i] + Ksp1[i]);
            Vsp2[i] = mod256_int(Vsp2[i] + Vsp1[i] + Ksp1[i]);
            Vsp2[i] = mod256_int(Vsp2[i] + Vp[i]   + Kp[i]);
            Vp[i]   = mod256_int(Vp[i]   + Vsp2[i] + Ksp2[i]);
            Vsp1[i] = mod256_int(Vsp1[i] + Vsp2[i] + Ksp2[i]);
        }
    }
}

/*
 * Scramble a byte sequence using the same style as image permutation.
 */
void permute_bytes(const uint8_t *src, size_t len, const uint32_t *perm, uint8_t *dst) {
    for (size_t i = 0; i < len; ++i) {
        dst[perm[i]] = src[i];
    }
}

/* =========================
   RGB split / join helpers
   Assumes flattened RGBRGBRGB...
   ========================= */

void split_rgb_interleaved(
    const uint8_t *src,
    size_t pixels,
    uint8_t *R,
    uint8_t *G,
    uint8_t *B
) {
    for (size_t i = 0; i < pixels; ++i) {
        R[i] = src[3 * i + 0];
        G[i] = src[3 * i + 1];
        B[i] = src[3 * i + 2];
    }
}

void join_rgb_interleaved(
    const uint8_t *R,
    const uint8_t *G,
    const uint8_t *B,
    size_t pixels,
    uint8_t *dst
) {
    for (size_t i = 0; i < pixels; ++i) {
        dst[3 * i + 0] = R[i];
        dst[3 * i + 1] = G[i];
        dst[3 * i + 2] = B[i];
    }
}

/* =========================
   Simple reversible diffusion
   ========================= */

/*
 * Encryption:
 *   c[i] = p[i] + key[i] + prev  (mod 256)
 *   prev = c[i]
 */
void diffuse_feedback_encrypt(uint8_t *buf, const uint8_t *key, size_t len, uint8_t iv) {
    uint8_t prev = iv;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = mod256_int((int)buf[i] + (int)key[i] + (int)prev);
        buf[i] = c;
        prev = c;
    }
}

/*
 * Decryption:
 *   p[i] = c[i] - key[i] - prev  (mod 256)
 *   prev = c[i]
 */
void diffuse_feedback_decrypt(uint8_t *buf, const uint8_t *key, size_t len, uint8_t iv) {
    uint8_t prev = iv;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = buf[i];
        uint8_t p = mod256_int((int)c - (int)key[i] - (int)prev);
        buf[i] = p;
        prev = c;
    }
}

/* =========================
   Full example encrypt / decrypt
   ========================= */

/*
 * Encrypts an RGB image flattened as RGBRGBRGB...
 *
 * Inputs:
 *   plain      : input bytes, length = width * height * 3
 *   width/height
 *   key_words  : 10 x uint32_t = 320-bit key material
 *
 * Output:
 *   cipher     : output buffer of same length
 *
 * Returns 0 on success, -1 on allocation failure.
 */
int lsc_encrypt_example(
    const uint8_t *plain,
    size_t width,
    size_t height,
    const uint32_t key_words[10],
    uint8_t *cipher
) {
    const size_t pixels = width * height;
    const size_t len = pixels * 3;

    lsc_key_t key;
    lsc_params_t params[5];

    float *S[5] = {0};
    uint8_t *tmp_scrambled = NULL;
    uint32_t *perm0 = NULL;
    uint32_t *perm1 = NULL;

    uint8_t *R = NULL, *G = NULL, *B = NULL;
    uint8_t *K2 = NULL, *K3 = NULL, *K4 = NULL;
    uint8_t *K2_perm = NULL, *K3_perm = NULL, *K4_perm = NULL;

    lsc_init_key(key_words, &key);

    for (int k = 0; k < 5; ++k) {
        derive_params_from_pair(key.x[k], key.r[k], &params[k]);
    }

    for (int k = 0; k < 5; ++k) {
        S[k] = (float *)malloc(len * sizeof(float));
        if (!S[k]) goto fail;
        generate_sequence(&params[k], len, S[k]);
    }

    perm0 = (uint32_t *)malloc(len * sizeof(uint32_t));
    perm1 = (uint32_t *)malloc(len * sizeof(uint32_t));
    tmp_scrambled = (uint8_t *)malloc(len);
    R = (uint8_t *)malloc(pixels);
    G = (uint8_t *)malloc(pixels);
    B = (uint8_t *)malloc(pixels);
    K2 = (uint8_t *)malloc(len);
    K3 = (uint8_t *)malloc(len);
    K4 = (uint8_t *)malloc(len);
    K2_perm = (uint8_t *)malloc(len);
    K3_perm = (uint8_t *)malloc(len);
    K4_perm = (uint8_t *)malloc(len);

    if (!perm0 || !perm1 || !tmp_scrambled || !R || !G || !B ||
        !K2 || !K3 || !K4 || !K2_perm || !K3_perm || !K4_perm) {
        goto fail;
    }

    if (build_permutation_from_sequence(S[0], len, perm0) != 0) goto fail;
    if (build_permutation_from_sequence(S[1], len, perm1) != 0) goto fail;

    /* Stage 1: add + permute with S0 */
    scramble_pixels(plain, len, S[0], perm0, tmp_scrambled);

    /* Stage 2: quantize S2,S3,S4 to byte key streams */
    for (size_t i = 0; i < len; ++i) {
        K2[i] = seq_to_byte(S[2][i]);
        K3[i] = seq_to_byte(S[3][i]);
        K4[i] = seq_to_byte(S[4][i]);
    }

    /* Stage 3: scramble S2,S3,S4 with S1-derived permutation */
    permute_bytes(K2, len, perm1, K2_perm);
    permute_bytes(K3, len, perm1, K3_perm);
    permute_bytes(K4, len, perm1, K4_perm);

    /* Stage 4: split scrambled image into RGB channels */
    split_rgb_interleaved(tmp_scrambled, pixels, R, G, B);

    /*
     * Stage 5: simple per-channel diffusion
     * Use one channel-sized segment from each scrambled key sequence.
     */
    diffuse_feedback_encrypt(R, K2_perm + 0 * pixels, pixels, 0x11);
    diffuse_feedback_encrypt(G, K3_perm + 1 * pixels, pixels, 0x22);
    diffuse_feedback_encrypt(B, K4_perm + 2 * pixels, pixels, 0x33);

    /* Stage 6: reassemble */
    join_rgb_interleaved(R, G, B, pixels, cipher);

    for (int k = 0; k < 5; ++k) free(S[k]);
    free(tmp_scrambled);
    free(perm0);
    free(perm1);
    free(R); free(G); free(B);
    free(K2); free(K3); free(K4);
    free(K2_perm); free(K3_perm); free(K4_perm);
    return 0;

fail:
    for (int k = 0; k < 5; ++k) free(S[k]);
    free(tmp_scrambled);
    free(perm0);
    free(perm1);
    free(R); free(G); free(B);
    free(K2); free(K3); free(K4);
    free(K2_perm); free(K3_perm); free(K4_perm);
    return -1;
}

/*
 * Reverse of lsc_encrypt_example()
 */
int lsc_decrypt_example(
    const uint8_t *cipher,
    size_t width,
    size_t height,
    const uint32_t key_words[10],
    uint8_t *plain
) {
    const size_t pixels = width * height;
    const size_t len = pixels * 3;

    lsc_key_t key;
    lsc_params_t params[5];

    float *S[5] = {0};
    uint8_t *tmp_scrambled = NULL;
    uint32_t *perm0 = NULL;
    uint32_t *perm1 = NULL;

    uint8_t *R = NULL, *G = NULL, *B = NULL;
    uint8_t *K2 = NULL, *K3 = NULL, *K4 = NULL;
    uint8_t *K2_perm = NULL, *K3_perm = NULL, *K4_perm = NULL;

    lsc_init_key(key_words, &key);

    for (int k = 0; k < 5; ++k) {
        derive_params_from_pair(key.x[k], key.r[k], &params[k]);
    }

    for (int k = 0; k < 5; ++k) {
        S[k] = (float *)malloc(len * sizeof(float));
        if (!S[k]) goto fail;
        generate_sequence(&params[k], len, S[k]);
    }

    perm0 = (uint32_t *)malloc(len * sizeof(uint32_t));
    perm1 = (uint32_t *)malloc(len * sizeof(uint32_t));
    tmp_scrambled = (uint8_t *)malloc(len);
    R = (uint8_t *)malloc(pixels);
    G = (uint8_t *)malloc(pixels);
    B = (uint8_t *)malloc(pixels);
    K2 = (uint8_t *)malloc(len);
    K3 = (uint8_t *)malloc(len);
    K4 = (uint8_t *)malloc(len);
    K2_perm = (uint8_t *)malloc(len);
    K3_perm = (uint8_t *)malloc(len);
    K4_perm = (uint8_t *)malloc(len);

    if (!perm0 || !perm1 || !tmp_scrambled || !R || !G || !B ||
        !K2 || !K3 || !K4 || !K2_perm || !K3_perm || !K4_perm) {
        goto fail;
    }

    if (build_permutation_from_sequence(S[0], len, perm0) != 0) goto fail;
    if (build_permutation_from_sequence(S[1], len, perm1) != 0) goto fail;

    for (size_t i = 0; i < len; ++i) {
        K2[i] = seq_to_byte(S[2][i]);
        K3[i] = seq_to_byte(S[3][i]);
        K4[i] = seq_to_byte(S[4][i]);
    }

    permute_bytes(K2, len, perm1, K2_perm);
    permute_bytes(K3, len, perm1, K3_perm);
    permute_bytes(K4, len, perm1, K4_perm);

    /* Split cipher into channels */
    split_rgb_interleaved(cipher, pixels, R, G, B);

    /* Reverse diffusion */
    diffuse_feedback_decrypt(R, K2_perm + 0 * pixels, pixels, 0x11);
    diffuse_feedback_decrypt(G, K3_perm + 1 * pixels, pixels, 0x22);
    diffuse_feedback_decrypt(B, K4_perm + 2 * pixels, pixels, 0x33);

    /* Reassemble the pre-diffusion scrambled image */
    join_rgb_interleaved(R, G, B, pixels, tmp_scrambled);

    /* Reverse add+permute using S0 */
    unscramble_pixels(tmp_scrambled, len, S[0], perm0, plain);

    for (int k = 0; k < 5; ++k) free(S[k]);
    free(tmp_scrambled);
    free(perm0);
    free(perm1);
    free(R); free(G); free(B);
    free(K2); free(K3); free(K4);
    free(K2_perm); free(K3_perm); free(K4_perm);
    return 0;

fail:
    for (int k = 0; k < 5; ++k) free(S[k]);
    free(tmp_scrambled);
    free(perm0);
    free(perm1);
    free(R); free(G); free(B);
    free(K2); free(K3); free(K4);
    free(K2_perm); free(K3_perm); free(K4_perm);
    return -1;
}