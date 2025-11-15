// sha256.cu
// This sha256 implementation is based on sha256 wiki page
// please refer to:
//     https://en.wikipedia.org/wiki/SHA-2

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cuda_runtime.h>
#include "sha256.h" // Include the header with all definitions

// Forward declarations for functions inside sha256.cu
void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const BYTE data[], size_t len);
void sha256_final(SHA256_CTX *ctx, BYTE hash[]);

// Always compile host-side implementations

// circular shift - wiki:
//     https://en.wikipedia.org/wiki/Circular_shift
#define _rotl(v, s) ((v)<<(s) | (v)>>(32-(s)))
#define _rotr(v, s) ((v)>>(s) | (v)<<(32-(s)))

#define _swap(x, y) (((x)^=(y)), ((y)^=(x)), ((x)^=(y)))

// Only wrap actual C-linkage functions
#ifdef __cplusplus
extern "C"{
#endif  //__cplusplus

static const WORD k[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

void sha256_transform(SHA256 *ctx, const BYTE *msg)
{
	WORD a, b, c, d, e, f, g, h;
	WORD i, j;
	
	// Create a 64-entry message schedule array w[0..63] of 32-bit words
	WORD w[64];
	// Copy chunk into first 16 words w[0..15] of the message schedule array
	for(i=0, j=0;i<16;++i, j+=4)
	{
		w[i] = (msg[j]<<24) | (msg[j+1]<<16) | (msg[j+2]<<8) | (msg[j+3]);
	}
	
	// Extend the first 16 words into the remaining 48 words w[16..63] of the message schedule array:
	for(i=16;i<64;++i)
	{
		WORD s0 = (_rotr(w[i-15], 7)) ^ (_rotr(w[i-15], 18)) ^ (w[i-15]>>3);
		WORD s1 = (_rotr(w[i-2], 17)) ^ (_rotr(w[i-2], 19))  ^ (w[i-2]>>10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	
	
	// Initialize working variables to current hash value
	a = ctx->h[0];
	b = ctx->h[1];
	c = ctx->h[2];
	d = ctx->h[3];
	e = ctx->h[4];
	f = ctx->h[5];
	g = ctx->h[6];
	h = ctx->h[7];
	
	// Compress function main loop:
	const WORD *k_ptr = k;
	
	for(i=0;i<64;++i)
	{
		WORD S0 = (_rotr(a, 2)) ^ (_rotr(a, 13)) ^ (_rotr(a, 22));
		WORD S1 = (_rotr(e, 6)) ^ (_rotr(e, 11)) ^ (_rotr(e, 25));
		WORD ch = (e & f) ^ ((~e) & g);
		WORD maj = (a & b) ^ (a & c) ^ (b & c);
		WORD temp1 = h + S1 + ch + k_ptr[i] + w[i];
		WORD temp2 = S0 + maj;
		
		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}
	
	// Add the compressed chunk to the current hash value
	ctx->h[0] += a;
	ctx->h[1] += b;
	ctx->h[2] += c;
	ctx->h[3] += d;
	ctx->h[4] += e;
	ctx->h[5] += f;
	ctx->h[6] += g;
	ctx->h[7] += h;
	
}

void sha256(SHA256 *ctx, const BYTE *msg, size_t len)
{
	// Initialize hash values:
	ctx->h[0] = 0x6a09e667;
	ctx->h[1] = 0xbb67ae85;
	ctx->h[2] = 0x3c6ef372;
	ctx->h[3] = 0xa54ff53a;
	ctx->h[4] = 0x510e527f;
	ctx->h[5] = 0x9b05688c;
	ctx->h[6] = 0x1f83d9ab;
	ctx->h[7] = 0x5be0cd19;
	
	
	WORD i, j;
	size_t remain = len % 64;
	size_t total_len = len - remain;
	
	// Process the message in successive 512-bit chunks
	for(i=0;i<total_len;i+=64)
	{
		sha256_transform(ctx, &msg[i]);
	}
	
	// Process remain data
	BYTE m[64] = {};
	for(i=total_len, j=0;i<len;++i, ++j)
	{
		m[j] = msg[i];
	}
	
	// Append a single '1' bit
	m[j++] = 0x80;  //1000 0000
	
	// Append K '0' bits
	if(j > 56)
	{
		sha256_transform(ctx, m);
		for(i=0;i<64;++i) m[i] = 0;
	}
	
	// Append L as a 64-bit big-endian integer
	unsigned long long L = len * 8;  //bits
	m[63] = L;
	m[62] = L >> 8;
	m[61] = L >> 16;
	m[60] = L >> 24;
	m[59] = L >> 32;
	m[58] = L >> 40;
	m[57] = L >> 48;
	m[56] = L >> 56;
	sha256_transform(ctx, m);
	
	// Produce the final hash value (little-endian to big-endian)
	for(i=0;i<32;i+=4)
	{
        _swap(ctx->b[i], ctx->b[i+3]);
        _swap(ctx->b[i+1], ctx->b[i+2]);
	}
}

#ifdef __cplusplus
}
#endif  //__cplusplus

// Unit test
#ifdef __SHA256_UNITTEST__
	#define print_hash(x) printf("sha256 hash: "); for(int i=0;i<32;++i)printf("%02X", (x).b[i]);
	#define print_msg(x) printf("%s", ((x) ? "Pass":"Failed"))

int main(int argc, char **argv)
{
	SHA256 ctx;
	
	// ------------------ Stage 1: abc
	printf("------- Stage 1 : abc -------\n");
	BYTE abc[] = "abc";
	BYTE abcans[] = {0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 
					 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23, 
					 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 
					 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD};
	size_t abclen = sizeof(abc) - 1;
	sha256(&ctx, abc, abclen);
	print_hash(ctx);
	printf("\nResult: ");
	print_msg(!memcmp(abcans, ctx.b, 32));
	printf("\n\n");
	
	// ------------------ Stage 2: len55
	printf("------ Stage 2 : len55 ------\n");
	BYTE len55[] = "1234567890123456789012345678901234567890123456789012345";
	BYTE len55ans[] = {0x03, 0xC3, 0xA7, 0x0E, 0x99, 0xED, 0x5E, 0xEC, 
					   0xCD, 0x80, 0xF7, 0x37, 0x71, 0xFC, 0xF1, 0xEC, 
					   0xE6, 0x43, 0xD9, 0x39, 0xD9, 0xEC, 0xC7, 0x6F, 
					   0x25, 0x54, 0x4B, 0x02, 0x33, 0xF7, 0x08, 0xE9};
	size_t len55len = sizeof(len55) - 1;
	sha256(&ctx, len55, len55len);
	print_hash(ctx);
	printf("\nResult: ");
	print_msg(!memcmp(len55ans, ctx.b, 32));
	printf("\n\n");
	
	// ------------------ Stage 3: len290
	printf("----- Stage 3 : len290 ------\n");
	BYTE len290[] = "ads;flkjas;dlkfjads;flkjads;flkafdlkjhfdalkjgadslfkjhadsjhfveroi"
					"uhwerpiuhwerptoiuywerptoiuywterypoihslgkjhdxzflgknbzsfdlkgjhsdfp"
					"gikjhwepgoiuhywertpiuywerptiuywrtoiuhwserlkjhsfdlgkjbsfd,nkmbxcv"
					".bkmnxflkjbnfdslgkjhsgpoiuhserpiuywerpituywetrpoiuhywerlkjbsfd,g"
					"nkbxsflkdjbsdflkjhsgfdluhsdgliuher";
	BYTE len290ans[] = {0xBD, 0xB5, 0xD4, 0xC1, 0xFB, 0x45, 0x1A, 0xD2, 
						0xFC, 0x8E, 0x62, 0x26, 0xF9, 0x5C, 0x6B, 0x58, 
						0x31, 0x53, 0x90, 0x1B, 0xE3, 0x74, 0xC2, 0x60, 
						0xC8, 0xA7, 0x46, 0x09, 0xC6, 0x89, 0x24, 0x60};
	size_t len290len = sizeof(len290) - 1;
	sha256(&ctx, len290, len290len);
	print_hash(ctx);
	printf("\nResult: ");
	print_msg(!memcmp(len290ans, ctx.b, 32));
	printf("\n\n");
	
	return 0;
}
#endif  //__SHA256_UNITTEST__

#undef _rotl
#undef _rotr

// GPU device functions follow

#ifdef __CUDACC__
// GPU device functions (must be defined before kernels that use them)

#define _rotr_dev(v, s) ((v)>>(s) | (v)<<(32-(s)))
#define _swap_dev(x, y) (((x)^=(y)), ((y)^=(x)), ((x)^=(y)))

__constant__ WORD k_dev[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

__device__ void sha256_transform_dev(SHA256 *ctx, const BYTE *msg)
{
	WORD a, b, c, d, e, f, g, h;
	WORD i, j;
	
	WORD w[64];
	for(i=0, j=0;i<16;++i, j+=4)
	{
		w[i] = (msg[j]<<24) | (msg[j+1]<<16) | (msg[j+2]<<8) | (msg[j+3]);
	}
	
	for(i=16;i<64;++i)
	{
		WORD s0 = (_rotr_dev(w[i-15], 7)) ^ (_rotr_dev(w[i-15], 18)) ^ (w[i-15]>>3);
		WORD s1 = (_rotr_dev(w[i-2], 17)) ^ (_rotr_dev(w[i-2], 19))  ^ (w[i-2]>>10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	
	// Use ctx->h[index] to access word array
	a = ctx->h[0];
	b = ctx->h[1];
	c = ctx->h[2];
	d = ctx->h[3];
	e = ctx->h[4];
	f = ctx->h[5];
	g = ctx->h[6];
	h = ctx->h[7];
	
	for(i=0;i<64;++i)
	{
		WORD S0 = (_rotr_dev(a, 2)) ^ (_rotr_dev(a, 13)) ^ (_rotr_dev(a, 22));
		WORD S1 = (_rotr_dev(e, 6)) ^ (_rotr_dev(e, 11)) ^ (_rotr_dev(e, 25));
		WORD ch = (e & f) ^ ((~e) & g);
		WORD maj = (a & b) ^ (a & c) ^ (b & c);
		WORD temp1 = h + S1 + ch + k_dev[i] + w[i];
		WORD temp2 = S0 + maj;
		
		h = g;
		g = f;
		f = e;
		e = d + temp1;
		d = c;
		c = b;
		b = a;
		a = temp1 + temp2;
	}
	
	ctx->h[0] += a;
	ctx->h[1] += b;
	ctx->h[2] += c;
	ctx->h[3] += d;
	ctx->h[4] += e;
	ctx->h[5] += f;
	ctx->h[6] += g;
	ctx->h[7] += h;
}

__device__ void sha256_dev(SHA256 *ctx, const BYTE *msg, size_t len)
{
	// Initialize hash values using ctx->h[index]
	ctx->h[0] = 0x6a09e667;
	ctx->h[1] = 0xbb67ae85;
	ctx->h[2] = 0x3c6ef372;
	ctx->h[3] = 0xa54ff53a;
	ctx->h[4] = 0x510e527f;
	ctx->h[5] = 0x9b05688c;
	ctx->h[6] = 0x1f83d9ab;
	ctx->h[7] = 0x5be0cd19;
	
	WORD i, j;
	size_t remain = len % 64;
	size_t total_len = len - remain;
	
	// Process 512-bit chunks
	for(i=0;i<total_len;i+=64)
	{
		sha256_transform_dev(ctx, &msg[i]);
	}
	
	// Process remainder
	BYTE m[64];
	for(i=0;i<64;++i) m[i] = 0;
	
	for(i=total_len, j=0;i<len;++i, ++j)
	{
		m[j] = msg[i];
	}
	
	m[j++] = 0x80;
	
	if(j > 56)
	{
		sha256_transform_dev(ctx, m);
		for(i=0;i<64;++i) m[i] = 0;
	}
	
	// Append length
	unsigned long long L = len * 8;
	m[63] = L;
	m[62] = L >> 8;
	m[61] = L >> 16;
	m[60] = L >> 24;
	m[59] = L >> 32;
	m[58] = L >> 40;
	m[57] = L >> 48;
	m[56] = L >> 56;
	sha256_transform_dev(ctx, m);
	
	// Convert to big-endian using ctx->b
	for(i=0;i<32;i+=4)
	{
        _swap_dev(ctx->b[i], ctx->b[i+3]);
        _swap_dev(ctx->b[i+1], ctx->b[i+2]);
	}
}

// GPU kernel implementation
__global__ void sha256_gpu_kernel(SHA256 *results, const BYTE *messages, size_t *lengths, int num_messages)
{
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    
    if (idx < num_messages) {
        // Calculate offset for this thread's message
        size_t offset = 0;
        for (int i = 0; i < idx; i++) {
            offset += lengths[i];
        }
        
        // Use device version of sha256
        sha256_dev(&results[idx], &messages[offset], lengths[idx]);
    }
}

// Optimized kernel for batch processing same-length messages
__global__ void sha256_gpu_kernel_batch(SHA256 *results, const BYTE *messages, size_t message_len, int num_messages)
{
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    
    if (idx < num_messages) {
        const BYTE *msg = messages + (idx * message_len);
        sha256_dev(&results[idx], msg, message_len);
    }
}

// Specialized kernel for mining (varying only nonce)
__global__ void sha256_gpu_kernel_mining(SHA256 *results, const HashBlock *blocks, WORD start_nonce, int num_nonces)
{
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    
    if (idx < num_nonces) {
        HashBlock local_block = blocks[0];
        local_block.nonce = start_nonce + idx;
        
        sha256_dev(&results[idx], (const BYTE*)&local_block, sizeof(HashBlock));
    }
}

// GPU wrapper functions
void sha256_gpu(SHA256 *results, const BYTE *messages, size_t *lengths, int num_messages)
{
    SHA256 *d_results;
    BYTE *d_messages;
    size_t *d_lengths;
    
    // Calculate total message size
    size_t total_size = 0;
    for (int i = 0; i < num_messages; i++) {
        total_size += lengths[i];
    }
    
    // Allocate GPU memory
    cudaMalloc(&d_results, num_messages * sizeof(SHA256));
    cudaMalloc(&d_messages, total_size * sizeof(BYTE));
    cudaMalloc(&d_lengths, num_messages * sizeof(size_t));
    
    // Copy data to GPU
    cudaMemcpy(d_messages, messages, total_size * sizeof(BYTE), cudaMemcpyHostToDevice);
    cudaMemcpy(d_lengths, lengths, num_messages * sizeof(size_t), cudaMemcpyHostToDevice);
    
    // Launch kernel
    int block_size = 256;
    int grid_size = (num_messages + block_size - 1) / block_size;
    sha256_gpu_kernel<<<grid_size, block_size>>>(d_results, d_messages, d_lengths, num_messages);
    
    // Copy results back to CPU
    cudaMemcpy(results, d_results, num_messages * sizeof(SHA256), cudaMemcpyDeviceToHost);
    
    // Cleanup GPU memory
    cudaFree(d_results);
    cudaFree(d_messages);
    cudaFree(d_lengths);
    
    // Wait for GPU to finish
    cudaDeviceSynchronize();
}

// Batch processing wrapper - all messages same length
void sha256_gpu_batch(SHA256 *results, const BYTE *messages, size_t message_len, int num_messages)
{
    SHA256 *d_results;
    BYTE *d_messages;
    
    // Allocate GPU memory
    cudaMalloc(&d_results, num_messages * sizeof(SHA256));
    cudaMalloc(&d_messages, num_messages * message_len * sizeof(BYTE));
    
    // Copy messages to GPU
    cudaMemcpy(d_messages, messages, num_messages * message_len * sizeof(BYTE), cudaMemcpyHostToDevice);
    
    // Launch kernel with optimized parameters
    int block_size = 512;  // Larger block size for better occupancy
    int grid_size = (num_messages + block_size - 1) / block_size;
    
    sha256_gpu_kernel_batch<<<grid_size, block_size>>>(d_results, d_messages, message_len, num_messages);
    
    // Copy results back
    cudaMemcpy(results, d_results, num_messages * sizeof(SHA256), cudaMemcpyDeviceToHost);
    
    // Cleanup
    cudaFree(d_results);
    cudaFree(d_messages);
    
    cudaDeviceSynchronize();
}

// Mining-optimized wrapper
void sha256_gpu_mining(SHA256 *results, const HashBlock *base_block, WORD start_nonce, int num_nonces)
{
    SHA256 *d_results;
    HashBlock *d_blocks;
    
    // Allocate GPU memory
    cudaMalloc(&d_results, num_nonces * sizeof(SHA256));
    cudaMalloc(&d_blocks, sizeof(HashBlock));
    
    // Copy base block to GPU
    cudaMemcpy(d_blocks, base_block, sizeof(HashBlock), cudaMemcpyHostToDevice);
    
    // Launch kernel
    int block_size = 512;
    int grid_size = (num_nonces + block_size - 1) / block_size;
    
    sha256_gpu_kernel_mining<<<grid_size, block_size>>>(d_results, d_blocks, start_nonce, num_nonces);
    
    // Copy results back
    cudaMemcpy(results, d_results, num_nonces * sizeof(SHA256), cudaMemcpyDeviceToHost);
    
    // Cleanup
    cudaFree(d_results);
    cudaFree(d_blocks);
    
    cudaDeviceSynchronize();
}

// Add batch double SHA256 function
void batch_double_sha256_gpu(SHA256 *results, HashBlock *blocks, int count)
{
    if (count <= 0) return;
    
    // Allocate intermediate results
    SHA256 *intermediate = new SHA256[count];
    
    // First hash: Hash the block headers
    sha256_gpu_batch(intermediate, (BYTE*)blocks, sizeof(HashBlock), count);
    
    // Second hash: Hash the intermediate results
    sha256_gpu_batch(results, (BYTE*)intermediate, sizeof(SHA256), count);
    
    delete[] intermediate;
}
#endif