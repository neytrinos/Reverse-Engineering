/*
 * author: Nailedog
 * data:   17.02.2026 11:48:23
 * */
#include <cpuid.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define CPU_LEVEL 1

#define F(x,y,z) ((x & y) | (~x & z))
#define G(x,y,z) ((x & z) | (y & ~z))
#define H(x,y,z) (x ^ y ^ z)
#define I(x,y,z) (y ^ (x | ~z))

#define ROTLEFT(a,b) (((a) << (b)) | ((a) >> (32-(b))))

typedef struct {
    uint32_t h[4];
    uint8_t  buffer[64];
    uint64_t length;
    size_t   buffer_len;
} MD5_CTX;

void md5_init(MD5_CTX *ctx);
void md5_update(MD5_CTX *ctx, const uint8_t *data, size_t len);
void md5_final(MD5_CTX *ctx, uint8_t digest[16]);

static void md5_transform(MD5_CTX *ctx, const uint8_t data[]) {
    static const uint32_t K[64] = {
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391
    };
    static const uint32_t s[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    };

    uint32_t a, b, c, d, m[16], i, j;

    for (i = 0, j = 0; i < 16; i++, j += 4)
        m[i] = (uint32_t)data[j] | ((uint32_t)data[j + 1] << 8) |
               ((uint32_t)data[j + 2] << 16) | ((uint32_t)data[j + 3] << 24);

    a = ctx->h[0];
    b = ctx->h[1];
    c = ctx->h[2];
    d = ctx->h[3];

    for (i = 0; i < 64; ++i) {
        uint32_t f, g;
        if (i < 16)      { f = F(b,c,d); g = i; }
        else if (i < 32) { f = G(b,c,d); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = H(b,c,d); g = (3 * i + 5) % 16; }
        else             { f = I(b,c,d); g = (7 * i)     % 16; }

        uint32_t temp = d;
        d = c;
        c = b;
        b = b + ROTLEFT(a + f + m[g] + K[i], s[i]);
        a = temp;
    }

    ctx->h[0] += a;
    ctx->h[1] += b;
    ctx->h[2] += c;
    ctx->h[3] += d;
}

void md5_init(MD5_CTX *ctx) {
    ctx->length     = 0;
    ctx->buffer_len = 0;
    ctx->h[0] = 0x67452301;
    ctx->h[1] = 0xefcdab89;
    ctx->h[2] = 0x98badcfe;
    ctx->h[3] = 0x10325476;
}

void md5_update(MD5_CTX *ctx, const uint8_t *data, size_t len) {
    ctx->length += len * 8;

    while(len--) {
        ctx->buffer[ctx->buffer_len++] = *data++;
        if(ctx->buffer_len == 64) {
            md5_transform(ctx, ctx->buffer);
            ctx->buffer_len = 0;
        }
    }
}

void md5_final(MD5_CTX *ctx, uint8_t digest[16]) {
    size_t i = ctx->buffer_len;

    ctx->buffer[i++] = 0x80;
    if(i > 56) {
        while(i < 64) ctx->buffer[i++] = 0;
        md5_transform(ctx, ctx->buffer);
        i = 0;
    }

    while(i < 56) ctx->buffer[i++] = 0;

    for(int j = 0; j < 8; j++)
        ctx->buffer[56 + j] = (ctx->length >> (8 * j)) & 0xff;

    md5_transform(ctx, ctx->buffer);

    for(i=0;i<4;i++){
        digest[i * 4]     = ctx->h[i] & 0xff;
        digest[i * 4 + 1] = (ctx->h[i] >> 8) & 0xff;
        digest[i * 4 + 2] = (ctx->h[i] >> 16) & 0xff;
        digest[i * 4 + 3] = (ctx->h[i] >> 24) & 0xff;
    }
}

int main(int argc, char* argv[]) {

	unsigned int  _eax = 0x0,
		      _ebx = 0x0,
		      _acx = 0x0,
		      _edx = 0x0;

	if(__get_cpuid(CPU_LEVEL, &_eax, &_ebx, &_acx, &_edx)) {
		unsigned int eax = (_eax << 24)
			               | (_eax >> 24)
				             | ((_eax & 0x0000FF00) << 8)
				             | ((_eax & 0x00FF0000) >> 8);

		unsigned int edx = (_edx << 24)
			               | (_edx >> 24)
				             | ((_edx & 0x0000FF00) << 8)
				             | ((_edx & 0x00FF0000) >> 8);

		char PSN[17];

		snprintf(PSN, sizeof(PSN), "%08X%08X", (unsigned long)eax, (unsigned long)edx);

		MD5_CTX ctx;
		uint8_t md5digest[16];
		md5_init(&ctx);
		md5_update(&ctx, (uint8_t*)PSN, 16);
		md5_final(&ctx, md5digest);

		char md5decode[33];
		for (int i = 0; i < 16; ++ i) {
			snprintf(md5decode + i * 2, 3, "%02x", md5digest[15 - i]);
		}

		md5decode[32] = '\0';

		printf("PSN: %s\n", PSN);
		printf("MD5 reversed: %s\n", md5decode);
	}

	return 0;
}
