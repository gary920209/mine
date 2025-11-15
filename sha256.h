#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>

// Type definitions
typedef unsigned char BYTE;
typedef unsigned int WORD;

// SHA256 result type - use a union to access as words or bytes
typedef union {
    WORD h[8];      // 8 x 32-bit words
    BYTE b[32];     // 32 bytes
} SHA256;

// 80-byte Block Header with explicit fields
typedef union {
    BYTE data[80];
    struct {
        WORD version;       // 4 bytes (offset 0)
        BYTE prevhash[32];  // 32 bytes (offset 4)
        BYTE merkle_root[32]; // 32 bytes (offset 36)
        WORD ntime;         // 4 bytes (offset 68)
        WORD nbits;         // 4 bytes (offset 72)
        WORD nonce;         // 4 bytes (offset 76)
    };
} HashBlock;

// SHA256 context structure
typedef struct {
    BYTE data[64];
    WORD datalen;
    unsigned long long bitlen;
    WORD state[8];
} SHA256_CTX;

#ifdef __cplusplus
extern "C" {
#endif

// Host Function Prototypes
void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const BYTE data[], size_t len);
void sha256_final(SHA256_CTX *ctx, BYTE hash[]);
void sha256(SHA256 *output, const BYTE *input, size_t len);

#ifdef __cplusplus
}
#endif

// GPU functions (C++ linkage when compiled with nvcc)
#ifdef __CUDACC__
// Device function - declare here so it's visible to all .cu files
__device__ void sha256_dev(SHA256 *ctx, const BYTE *msg, size_t len);

void sha256_gpu_batch(SHA256 *results, const BYTE *messages, size_t message_len, int num_messages);
void sha256_gpu(SHA256 *results, const BYTE *messages, size_t *lengths, int num_messages);
void sha256_gpu_mining(SHA256 *results, const HashBlock *base_block, WORD start_nonce, int num_nonces);
void batch_double_sha256_gpu(SHA256 *results, HashBlock *blocks, int count);
#endif

#endif // SHA256_H
