/* Minimal shims so that functions extracted verbatim (via sed) from the
 * read-only reference tree compile standalone against OpenSSL.
 * Nothing here changes the algorithms; it only maps psync_* primitives. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <stdio.h>
#include <openssl/aes.h>
#include <openssl/sha.h>

#define likely(x) (x)
#define unlikely(x) (x)
#define likely_log(x) (x)
#define unlikely_log(x) (x)
#define debug(...) do {} while (0)
#define D_WARNING 0
#define D_NOTICE 0
#define D_ERROR 0

typedef unsigned long psync_uint_t;
typedef uint32_t psync_crypto_sectorid_t;

#define PSYNC_AES256_BLOCK_SIZE 16
#define PSYNC_AES256_KEY_SIZE 32
#define PSYNC_SHA512_BLOCK_LEN 128
#define PSYNC_SHA512_DIGEST_LEN 64
#define PSYNC_CRYPTO_SECTOR_SIZE 4096
#define PSYNC_CRYPTO_AUTH_SIZE (PSYNC_AES256_BLOCK_SIZE*2)
#define PSYNC_CRYPTO_MAX_HASH_TREE_LEVEL 6
#define PSYNC_CRYPTO_HASH_TREE_SECTORS (PSYNC_CRYPTO_SECTOR_SIZE/PSYNC_CRYPTO_AUTH_SIZE)

typedef SHA512_CTX psync_sha512_ctx;
#define psync_sha512_init(c) SHA512_Init(c)
#define psync_sha512_update(c, d, l) SHA512_Update((c), (d), (l))
#define psync_sha512_final(r, c) SHA512_Final((r), (c))
#define psync_sha512(d, l, r) SHA512((const unsigned char *)(d), (l), (r))

typedef AES_KEY *psync_aes256_encoder;
typedef AES_KEY *psync_aes256_decoder;

static inline void psync_aes256_encode_block(psync_aes256_encoder enc, const unsigned char *src, unsigned char *dst){
  AES_encrypt(src, dst, enc);
}
static inline void psync_aes256_decode_block(psync_aes256_decoder enc, const unsigned char *src, unsigned char *dst){
  AES_decrypt(src, dst, enc);
}
/* same as the non-HW versions in pssl-mbedtls.h:151-169 */
static inline void psync_aes256_encode_2blocks_consec(psync_aes256_encoder enc, const unsigned char *src, unsigned char *dst){
  AES_encrypt(src, dst, enc);
  AES_encrypt(src+PSYNC_AES256_BLOCK_SIZE, dst+PSYNC_AES256_BLOCK_SIZE, enc);
}
static inline void psync_aes256_decode_2blocks_consec(psync_aes256_decoder enc, const unsigned char *src, unsigned char *dst){
  AES_decrypt(src, dst, enc);
  AES_decrypt(src+PSYNC_AES256_BLOCK_SIZE, dst+PSYNC_AES256_BLOCK_SIZE, enc);
}
static inline void psync_aes256_decode_4blocks_consec_xor(psync_aes256_decoder enc, const unsigned char *src, unsigned char *dst, unsigned char *bxor){
  unsigned long i;
  AES_decrypt(src, dst, enc);
  AES_decrypt(src+PSYNC_AES256_BLOCK_SIZE, dst+PSYNC_AES256_BLOCK_SIZE, enc);
  AES_decrypt(src+PSYNC_AES256_BLOCK_SIZE*2, dst+PSYNC_AES256_BLOCK_SIZE*2, enc);
  AES_decrypt(src+PSYNC_AES256_BLOCK_SIZE*3, dst+PSYNC_AES256_BLOCK_SIZE*3, enc);
  for (i=0; i<PSYNC_AES256_BLOCK_SIZE*4/sizeof(unsigned long); i++)
    ((unsigned long *)dst)[i]^=((unsigned long *)bxor)[i];
}

static void psync_ssl_memclean(void *ptr, size_t len){ memset(ptr, 0, len); }
/* deterministic replacement for the nonce RNG: hands out g_next_rnd */
static unsigned char g_next_rnd[16];
static void psync_ssl_rand_weak(unsigned char *buf, int num){ memcpy(buf, g_next_rnd, (size_t)num); }

#define psync_new_cnt(type, cnt) ((type *)malloc(sizeof(type)*(cnt)))
#define psync_malloc malloc
#define psync_free free
