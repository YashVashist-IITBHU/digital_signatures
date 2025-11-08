#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define ROTL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))

// Initial hash values (as defined in FIPS PUB 180-4)
static const uint32_t H0[5] = {
    0x67452301,
    0xEFCDAB89,
    0x98BADCFE,
    0x10325476,
    0xC3D2E1F0
};

// SHA-1 core function
void sha1(const uint8_t *message, size_t len, uint8_t digest[20]) {
    // ---- Padding ----
    uint64_t bit_len = len * 8;
    size_t padded_len = len + 1;
    while ((padded_len % 64) != 56) padded_len++;

    uint8_t *msg = calloc(padded_len + 8, 1);
    memcpy(msg, message, len);
    msg[len] = 0x80;
    for (int i = 0; i < 8; i++)
        msg[padded_len + i] = (bit_len >> (56 - 8*i)) & 0xff;

    // ---- Initialize hash ----
    uint32_t h[5];
    memcpy(h, H0, sizeof(h));

    // ---- Process 512-bit chunks ----
    for (size_t chunk = 0; chunk < padded_len + 8; chunk += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = (msg[chunk + 4*i] << 24)
                 | (msg[chunk + 4*i + 1] << 16)
                 | (msg[chunk + 4*i + 2] << 8)
                 | (msg[chunk + 4*i + 3]);
        }
        for (int i = 16; i < 80; i++)
            w[i] = ROTL(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

        uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4];

        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20) {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }

            uint32_t temp = ROTL(a,5) + f + e + k + w[i];
            e = d;
            d = c;
            c = ROTL(b,30);
            b = a;
            a = temp;
        }

        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
    }

    free(msg);

    // ---- Produce final digest ----
    for (int i = 0; i < 5; i++) {
        digest[4*i]   = (h[i] >> 24) & 0xff;
        digest[4*i+1] = (h[i] >> 16) & 0xff;
        digest[4*i+2] = (h[i] >> 8)  & 0xff;
        digest[4*i+3] = h[i] & 0xff;
    }
}

// ---- Test driver ----
int main() {
    const char *msg = "abc";
    uint8_t hash[20];
    sha1((const uint8_t*)msg, strlen(msg), hash);

    printf("SHA1(\"%s\") = ", msg);
    for (int i = 0; i < 20; i++)
        printf("%02x", hash[i]);
    printf("\n");

    return 0;
}
