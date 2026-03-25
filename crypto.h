#define CRYPTO_H
#ifndef CRPYTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <string.h>

#define PI_F 3.14159265358979323846f

typedef struct {
    float x[5];
    float r[5];
} lsc_key_t;

typedef struct {
    float omega;
    float phi;
    float c;
    float primary0;
    float step;
} lsc_params_t;

int lsc_encrypt_example(
    const uint8_t *plain,
    size_t width,
    size_t height,
    const uint32_t key_words[10],
    uint8_t *cipher
);

int lsc_decrypt_example(
    const uint8_t *cipher,
    size_t width,
    size_t height,
    const uint32_t key_words[10],
    uint8_t *plain
);

#endif