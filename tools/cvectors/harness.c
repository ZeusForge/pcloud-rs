/*
 * Known-answer vector generator for pcloudcc-rs.
 *
 * The crypto, layout and codec functions are the ORIGINAL C code, extracted
 * verbatim from the read-only reference tree by build.sh (see gen/). This file
 * only drives them with fixed inputs and prints the results, one vector per
 * line, as space-separated key=value pairs (binary values in lowercase hex).
 *
 * Nonces normally come from psync_ssl_rand_weak(); here they are fixed via
 * g_next_rnd (shim.h) so the output is deterministic.
 */
#include "shim.h"
#include <openssl/evp.h>
#include <ctype.h>
#include "pcrypto_types.h"
#include "pcrypto_extract.c"
#include "pfscrypto_extract.c"
#include "plibs_extract.c"

static void phex(const char *k, const unsigned char *d, size_t n){
  size_t i;
  printf(" %s=", k);
  for (i=0; i<n; i++) printf("%02x", d[i]);
}

static unsigned char AESK[32], MACK[128];
static AES_KEY ek, dk;

static psync_crypto_aes256_text_encoder_t text_enc(AES_KEY *k){
  psync_crypto_aes256_text_encoder_t t=malloc(sizeof(*t)+128);
  t->encoder=k; t->ivlen=128; memcpy(t->iv, MACK, 128);
  return t;
}

static psync_crypto_aes256_sector_encoder_decoder_t sector_enc(void){
  psync_crypto_aes256_sector_encoder_decoder_t s=malloc(sizeof(*s)+128);
  s->encoder=&ek; s->decoder=&dk; s->ivlen=128; memcpy(s->iv, MACK, 128);
  return s;
}

static void fill(unsigned char *b, size_t n, unsigned seed){
  size_t i;
  for (i=0; i<n; i++) b[i]=(unsigned char)((i*31u+seed*7u+11u)&0xff);
}

static void print_offsets(const char *tag, uint64_t arg, psync_crypto_offsets_t *o){
  int i;
  printf("%s arg=%llu plain=%llu master=%llu need=%u levels=%u", tag, (unsigned long long)arg,
         (unsigned long long)o->plainsize, (unsigned long long)o->masterauthoff,
         (unsigned)o->needmasterauth, (unsigned)o->treelevels);
  printf(" offs=");
  for (i=0; i<PSYNC_CRYPTO_MAX_HASH_TREE_LEVEL; i++) printf("%s%llu", i?",":"", (unsigned long long)o->lastauthsectoroff[i]);
  printf(" lens=");
  for (i=0; i<PSYNC_CRYPTO_MAX_HASH_TREE_LEVEL; i++) printf("%s%u", i?",":"", (unsigned)o->lastauthsectorlen[i]);
  printf("\n");
}

static void vectors_layout(void){
  static const uint64_t S=4096, T=128;
  const uint64_t sizes[]={0, 1, 15, 16, 17, 4095, 4096, 4097, 8192, 8193, 100000,
    T*S-1, T*S, T*S+1, (T+1)*S, 2*T*S+5, T*T*S-1, T*T*S, T*T*S+1, T*T*S+S*3+7,
    3*T*T*S+12345, T*T*T*S+1, 1000000007ULL, 5000000000ULL};
  const uint32_t sids[]={0, 1, 127, 128, 129, 255, 256, 16383, 16384, 16385, 20000, 2097151, 2097152, 3000000};
  size_t i, j;
  for (i=0; i<sizeof(sizes)/sizeof(sizes[0]); i++){
    psync_crypto_offsets_t o, c;
    uint64_t cs;
    psync_fs_crypto_offsets_by_plainsize(sizes[i], &o);
    print_offsets("byplain", sizes[i], &o);
    cs=psync_fs_crypto_crypto_size(sizes[i]);
    printf("cryptosize plain=%llu crypto=%llu back=%llu\n", (unsigned long long)sizes[i],
           (unsigned long long)cs, (unsigned long long)psync_fs_crypto_plain_size(cs));
    psync_fs_crypto_offsets_by_cryptosize(cs, &c);
    print_offsets("bycrypto", cs, &c);
    if (sizes[i]){
      uint64_t nsect=(sizes[i]+S-1)/S, probe[6];
      probe[0]=0; probe[1]=nsect-1; probe[2]=nsect/2; probe[3]=nsect>128?128:0; probe[4]=nsect>129?nsect-129:0;
      probe[5]=nsect>16384?16384:nsect/3;
      for (j=0; j<6; j++){
        uint32_t l;
        for (l=0; l<=o.treelevels; l++){
          uint64_t off; uint32_t sz, aid;
          psync_fs_crypto_get_auth_sector_off((psync_crypto_sectorid_t)probe[j], l, &o, &off, &sz, &aid);
          printf("authsect plain=%llu sector=%llu level=%u off=%llu size=%u aid=%u\n", (unsigned long long)sizes[i],
                 (unsigned long long)probe[j], (unsigned)l, (unsigned long long)off, (unsigned)sz, (unsigned)aid);
        }
      }
    }
  }
  for (i=0; i<sizeof(sids)/sizeof(sids[0]); i++)
    printf("dataoff sector=%u off=%llu dsid=%u\n", (unsigned)sids[i],
           (unsigned long long)psync_fs_crypto_data_offset_by_sectorid(sids[i]),
           (unsigned)psync_fs_crypto_data_sectorid_by_sectorid(sids[i]));
  for (i=0; i<4; i++)
    for (j=0; j<5; j++)
      if (j<130)
        printf("authoff level=%u id=%u off=%llu\n", (unsigned)i, (unsigned)(j*61),
               (unsigned long long)psync_fs_crypto_auth_offset((uint32_t)i, (uint32_t)(j*61)));
}

static void vectors_names(void){
  const char *names[]={"a", "hello.txt", "exactly16bytes!!", "seventeen bytes!!", "Crypto Folder",
    "0123456789abcdefghijklmnopqrstuv", "0123456789abcdefghijklmnopqrstuvw",
    "\xc3\xa4\xc3\xb6\xc3\xbc \xe2\x82\xac unicode name \xf0\x9f\x93\x81.pdf",
    "a fairly long file name that spans several AES blocks - 2026 (final) v3.tar.gz"};
  psync_crypto_aes256_text_encoder_t e=text_enc(&ek), d=text_enc(&dk);
  size_t i;
  for (i=0; i<sizeof(names)/sizeof(names[0]); i++){
    unsigned char *out, *b32, *dec;
    size_t ol, bl;
    psync_crypto_aes256_encode_text(e, (const unsigned char *)names[i], strlen(names[i]), &out, &ol);
    b32=psync_base32_encode(out, ol, &bl);
    dec=psync_crypto_aes256_decode_text(d, out, ol);
    printf("name");
    phex("plain", (const unsigned char *)names[i], strlen(names[i]));
    phex("enc", out, ol);
    printf(" b32=%s roundtrip=%d\n", b32, dec && !strcmp((char *)dec, names[i]));
    free(out); free(b32); free(dec);
  }
}

static void vectors_sectors(void){
  const size_t lens[]={1, 5, 15, 16, 17, 31, 32, 33, 100, 1000, 4080, 4095, 4096};
  const uint64_t ids[]={0, 1, 7, 128, 4294967294ULL};
  psync_crypto_aes256_sector_encoder_decoder_t s=sector_enc();
  unsigned char plain[4096], cipher[4096], back[4096], auth[32];
  size_t i, j;
  for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++)
    for (j=0; j<sizeof(ids)/sizeof(ids[0]); j++){
      int r;
      fill(plain, lens[i], (unsigned)(i*5+j));
      fill(g_next_rnd, 16, (unsigned)(100+i*3+j));
      psync_crypto_aes256_encode_sector(s, plain, lens[i], cipher, auth, ids[j]);
      memset(back, 0, sizeof(back));
      r=psync_crypto_aes256_decode_sector(s, cipher, lens[i], back, auth, ids[j]);
      printf("sector id=%llu", (unsigned long long)ids[j]);
      phex("rnd", g_next_rnd, 16);
      phex("plain", plain, lens[i]);
      phex("cipher", cipher, lens[i]);
      phex("auth", auth, 32);
      printf(" decode=%d match=%d\n", r, !memcmp(back, plain, lens[i]));
    }
  {
    const size_t slens[]={32, 64, 1000, 4096};
    for (i=0; i<4; i++){
      fill(plain, slens[i], (unsigned)(50+i));
      psync_crypto_sign_auth_sector(s, plain, slens[i], auth);
      printf("sign");
      phex("data", plain, slens[i]);
      phex("auth", auth, 32);
      printf("\n");
    }
  }
}

static void vectors_ctr(void){
  const size_t lens[]={1, 16, 33, 100, 1200};
  unsigned char key[32], iv[16], buf[1200], orig[1200];
  AES_KEY ck;
  psync_crypto_aes256_key_struct_t c;
  size_t i;
  fill(key, 32, 77); fill(iv, 16, 78);
  iv[0]=0xfe; iv[1]=0xff; /* make the low counter bytes interesting */
  AES_set_encrypt_key(key, 256, &ck);
  c.encoder=&ck; memcpy(c.iv, iv, 16);
  for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++){
    fill(orig, lens[i], (unsigned)(80+i));
    memcpy(buf, orig, lens[i]);
    psync_crypto_aes256_ctr_encode_decode_inplace(&c, buf, lens[i], 0);
    printf("ctr");
    phex("key", key, 32); phex("iv", iv, 16); phex("plain", orig, lens[i]); phex("cipher", buf, lens[i]);
    printf("\n");
  }
}

static void vectors_codecs(void){
  const size_t lens[]={0, 1, 2, 3, 4, 5, 6, 7, 10, 16, 31, 168};
  unsigned char d[200];
  size_t i;
  for (i=0; i<sizeof(lens)/sizeof(lens[0]); i++){
    unsigned char *e32, *e64;
    size_t l32, l64;
    fill(d, lens[i], (unsigned)(200+i));
    e32=psync_base32_encode(d, lens[i], &l32);
    e64=psync_base64_encode(d, lens[i], &l64);
    printf("codec"); phex("data", d, lens[i]);
    printf(" b32=%s b64=%s\n", lens[i]?(char *)e32:"-", lens[i]?(char *)e64:"-");
    free(e32); free(e64);
  }
}

static void vectors_kdf(void){
  /* independent OpenSSL PBKDF2-HMAC-SHA512 (same parameters as pssl-mbedtls.c:547-553) */
  const char *pass="correct horse battery staple";
  unsigned char salt[64], out[48];
  fill(salt, 64, 99);
  PKCS5_PBKDF2_HMAC(pass, (int)strlen(pass), salt, 64, 20000, EVP_sha512(), 48, out);
  printf("pbkdf2"); phex("pass", (const unsigned char *)pass, strlen(pass)); phex("salt", salt, 64);
  printf(" iter=20000"); phex("out", out, 48); printf("\n");
}

static void vectors_pwdigest(void){
  /* re-implements pdiff.c:164-178 with OpenSSL SHA1 */
  const char *user="Some.User@Example.COM", *pass="p4ss w0rd", *digest="abcDEF0123456789digest";
  unsigned char sha1bin[20], uc[64];
  char sha1hex[41];
  size_t ul=strlen(user), i;
  SHA_CTX ctx;
  for (i=0; i<ul; i++) uc[i]=(unsigned char)tolower(user[i]);
  SHA1(uc, ul, sha1bin);
  for (i=0; i<20; i++) sprintf(sha1hex+2*i, "%02x", sha1bin[i]);
  SHA1_Init(&ctx);
  SHA1_Update(&ctx, pass, strlen(pass));
  SHA1_Update(&ctx, sha1hex, 40);
  SHA1_Update(&ctx, digest, strlen(digest));
  SHA1_Final(sha1bin, &ctx);
  for (i=0; i<20; i++) sprintf(sha1hex+2*i, "%02x", sha1bin[i]);
  printf("pwdigest"); phex("user", (const unsigned char *)user, ul); phex("pass", (const unsigned char *)pass, strlen(pass));
  phex("digest", (const unsigned char *)digest, strlen(digest)); printf(" out=%s\n", sha1hex);
}

int main(void){
  size_t i;
  for (i=0; i<32; i++) AESK[i]=(unsigned char)(i*7+1);
  for (i=0; i<128; i++) MACK[i]=(unsigned char)(i*13+5);
  AES_set_encrypt_key(AESK, 256, &ek);
  AES_set_decrypt_key(AESK, 256, &dk);
  printf("# pcloudcc-rs C known-answer vectors (generated by tools/cvectors/build.sh)\n");
  printf("key"); phex("aes", AESK, 32); phex("mac", MACK, 128); printf("\n");
  vectors_layout();
  vectors_names();
  vectors_sectors();
  vectors_ctr();
  vectors_codecs();
  vectors_kdf();
  vectors_pwdigest();
  return 0;
}
