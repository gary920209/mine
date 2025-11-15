// hw4.cu
//***********************************************************************************
// 2018.04.01 created by Zexlus1126
//
//    Example 002
// This is a simple demonstration on calculating merkle root from merkle branch 
// and solving a block (#286819) which the information is downloaded from Block Explorer 
//***********************************************************************************

#include <iostream>
#include <fstream>
#include <string>

#include <cstdio>
#include <cstring>
#include <ctime>
#include <chrono>

#include <cassert>

#include "sha256.h"

#define CUDA_CHECK(x) do { cudaError_t e = (x); if (e != cudaSuccess) { \
    fprintf(stderr, "CUDA error %s:%d: %s\n", __FILE__, __LINE__, cudaGetErrorString(e)); exit(1); }} while(0)

// Forward declare the device SHA256 function
__device__ void sha256_dev(SHA256 *ctx, const BYTE *msg, size_t len);

#define CUDA_THREADS_PER_BLOCK 256  // Reduced for stability
#define MINING_BATCH_SIZE 67108864ULL  // 64M - more reasonable batch size

////////////////////////   CUDA Device Functions   ///////////////////////

__device__ void device_double_sha256(SHA256 *sha256_ctx, unsigned char *bytes, int len) {
    SHA256 tmp;
    sha256_dev(&tmp, (BYTE*)bytes, len);
    sha256_dev(sha256_ctx, (BYTE*)&tmp, sizeof(tmp));
}

__device__ int device_little_endian_bit_comparison(const unsigned char *a, const unsigned char *b, size_t byte_len)
{
    for(int i=byte_len-1;i>=0;--i)
    {
        if(a[i] < b[i])
            return -1;
        else if(a[i] > b[i])
            return 1;
    }
    return 0;
}

__global__ void find_nonce_kernel(HashBlock block, unsigned char *target, unsigned int start_nonce, 
                                   unsigned int *found_nonce, int *found_flag)
{
    unsigned int idx = blockIdx.x * blockDim.x + threadIdx.x;
    unsigned int nonce = start_nonce + idx;
    
    __shared__ unsigned char shared_target[32];
    
    if(threadIdx.x < 32) {
        shared_target[threadIdx.x] = target[threadIdx.x];
    }
    __syncthreads();  
    
    HashBlock local_block = block;
    local_block.nonce = nonce;
    
    SHA256 sha256_ctx;
    device_double_sha256(&sha256_ctx, (unsigned char*)&local_block, sizeof(HashBlock));
    
    if(device_little_endian_bit_comparison(sha256_ctx.b, shared_target, 32) < 0)
    {
        atomicExch(found_flag, 1);
        atomicMin(found_nonce, nonce);
    }
}

// Optimized kernel for batch processing
__global__ void find_nonce_optimized_kernel(HashBlock *blocks, unsigned char *target, 
                                           unsigned int start_nonce, int batch_size,
                                           unsigned int *found_nonce, int *found_flag)
{
    unsigned int idx = blockIdx.x * blockDim.x + threadIdx.x;
    
    if (idx >= batch_size || *found_flag) return;  // Add early exit check
    
    __shared__ unsigned char shared_target[32];
    
    if(threadIdx.x < 32) {
        shared_target[threadIdx.x] = target[threadIdx.x];
    }
    __syncthreads();
    
    // Each thread gets a block with different nonce
    HashBlock local_block = blocks[0];
    local_block.nonce = start_nonce + idx;
    
    SHA256 sha256_ctx;
    device_double_sha256(&sha256_ctx, (unsigned char*)&local_block, sizeof(HashBlock));
    
    if(device_little_endian_bit_comparison(sha256_ctx.b, shared_target, 32) < 0)
    {
        int old = atomicExch(found_flag, 1);
        if (old == 0) {  // Only first thread updates nonce
            atomicExch(found_nonce, local_block.nonce);
        }
    }
}

// Kernel to concatenate pairs for Merkle tree layer
__global__ void concat_pairs_kernel(BYTE *out_concat, BYTE *in_hashes, int num_hashes) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    int pairs = (num_hashes + 1) / 2;
    if (idx >= pairs) return;

    // Copy left child
    for (int j = 0; j < 32; j += 4) {  // Unrolled copy for speed
        *((unsigned int*)(out_concat + idx * 64 + j)) = *((unsigned int*)(in_hashes + (idx * 2) * 32 + j));
    }

    // Copy right child (duplicate if odd)
    int right_idx = (idx * 2 + 1 < num_hashes) ? idx * 2 + 1 : idx * 2;
    for (int j = 0; j < 32; j += 4) {
        *((unsigned int*)(out_concat + idx * 64 + 32 + j)) = *((unsigned int*)(in_hashes + right_idx * 32 + j));
    }
}

////////////////////////   Utils   ///////////////////////

//convert one hex-codec char to binary
unsigned char decode(unsigned char c)
{
    switch(c)
    {
        case 'a':
            return 0x0a;
        case 'b':
            return 0x0b;
        case 'c':
            return 0x0c;
        case 'd':
            return 0x0d;
        case 'e':
            return 0x0e;
        case 'f':
            return 0x0f;
        case '0' ... '9':
            return c-'0';
        default:
            return 0;
    }
}


// convert hex string to binary
//
// in: input string
// string_len: the length of the input string
//      '\0' is not included in string_len!!!
// out: output bytes array
void convert_string_to_little_endian_bytes(unsigned char* out, char *in, size_t string_len)
{
    assert(string_len % 2 == 0);

    size_t s = 0;
    size_t b = string_len/2-1;

    for(; s < string_len; s+=2, --b)
    {
        out[b] = (unsigned char)(decode(in[s])<<4) + decode(in[s+1]);
    }
}

// print out binary array (from highest value) in the hex format
void print_hex(unsigned char* hex, size_t len)
{
    for(int i=0;i<len;++i)
    {
        printf("%02x", hex[i]);
    }
}


// print out binar array (from lowest value) in the hex format
void print_hex_inverse(unsigned char* hex, size_t len)
{
    for(int i=len-1;i>=0;--i)
    {
        printf("%02x", hex[i]);
    }
}

int little_endian_bit_comparison(const unsigned char *a, const unsigned char *b, size_t byte_len)
{
    // compared from lowest bit
    for(int i=byte_len-1;i>=0;--i)
    {
        if(a[i] < b[i])
            return -1;
        else if(a[i] > b[i])
            return 1;
    }
    return 0;
}

void getline(char *str, size_t len, FILE *fp)
{

    int i=0;
    while( i<len && (str[i] = fgetc(fp)) != EOF && str[i++] != '\n');
    str[len-1] = '\0';
}

////////////////////////   Hash   ///////////////////////

void double_sha256(SHA256 *sha256_ctx, unsigned char *bytes, size_t len)
{
    SHA256 tmp;
    sha256(&tmp, (BYTE*)bytes, len);
    sha256(sha256_ctx, (BYTE*)&tmp, sizeof(tmp));
}


////////////////////   Merkle Root   /////////////////////


// CPU version (original)
void calc_merkle_root_cpu(unsigned char *root, int count, char **branch)
{
    size_t total_count = count; // merkle branch
    unsigned char *raw_list = new unsigned char[(total_count+1)*32];
    unsigned char **list = new unsigned char*[total_count+1];

    // copy each branch to the list
    for(int i=0;i<total_count; ++i)
    {
        list[i] = raw_list + i * 32;
        //convert hex string to bytes array and store them into the list
        convert_string_to_little_endian_bytes(list[i], branch[i], 64);
    }

    list[total_count] = raw_list + total_count*32;


    // calculate merkle root
    while(total_count > 1)
    {
        
        // hash each pair
        int i, j;

        if(total_count % 2 == 1)  //odd, 
        {
            memcpy(list[total_count], list[total_count-1], 32);
        }

        for(i=0, j=0;i<total_count;i+=2, ++j)
        {
            // this part is slightly tricky,
            //   because of the implementation of the double_sha256,
            //   we can avoid the memory begin overwritten during our sha256d calculation
            // double_sha:
            //     tmp = hash(list[0]+list[1])
            //     list[0] = hash(tmp)
            double_sha256((SHA256*)list[j], list[i], 64);
        }

        total_count = j;
    }

    memcpy(root, list[0], 32);

    delete[] raw_list;
    delete[] list;
}

// GPU version for Merkle root calculation
void calc_merkle_root_gpu(unsigned char *root, int count, char **branch) {
    if (count <= 4) {  // Use CPU for very small trees
        calc_merkle_root_cpu(root, count, branch);
        return;
    }

    // Convert hex branches to little-endian bytes on CPU
    unsigned char *host_leaves = new unsigned char[count * 32];
    for (int i = 0; i < count; i++) {
        convert_string_to_little_endian_bytes(host_leaves + i * 32, branch[i], 64);
    }

    // Allocate GPU buffers
    SHA256 *d_current, *d_next;
    BYTE *d_intermediate;
    
    CUDA_CHECK(cudaMalloc(&d_current, count * sizeof(SHA256)));
    CUDA_CHECK(cudaMalloc(&d_next, count * sizeof(SHA256)));
    CUDA_CHECK(cudaMalloc(&d_intermediate, count * 64));  // For concatenated pairs

    // Copy leaves to GPU as SHA256 structures
    CUDA_CHECK(cudaMemcpy(d_current, host_leaves, count * 32, cudaMemcpyHostToDevice));

    int current_size = count;

    while (current_size > 1) {
        int pairs = (current_size + 1) / 2;

        // Launch concat kernel to prepare pairs
        int grid_size = (pairs + CUDA_THREADS_PER_BLOCK - 1) / CUDA_THREADS_PER_BLOCK;
        concat_pairs_kernel<<<grid_size, CUDA_THREADS_PER_BLOCK>>>(
            d_intermediate, (BYTE*)d_current, current_size);
        CUDA_CHECK(cudaGetLastError());
        CUDA_CHECK(cudaDeviceSynchronize());

        // Perform double SHA256: hash each 64-byte pair twice
        // First hash
        SHA256 *temp_results;
        CUDA_CHECK(cudaMalloc(&temp_results, pairs * sizeof(SHA256)));
        sha256_gpu_batch(temp_results, d_intermediate, 64, pairs);
        
        // Second hash
        sha256_gpu_batch(d_next, (BYTE*)temp_results, 32, pairs);
        
        CUDA_CHECK(cudaFree(temp_results));

        // Swap buffers
        SHA256 *temp = d_current;
        d_current = d_next;
        d_next = temp;

        current_size = pairs;
    }

    // Copy root back to host
    CUDA_CHECK(cudaMemcpy(root, d_current, 32, cudaMemcpyDeviceToHost));

    // Cleanup
    CUDA_CHECK(cudaFree(d_current));
    CUDA_CHECK(cudaFree(d_next));
    CUDA_CHECK(cudaFree(d_intermediate));
    delete[] host_leaves;
}

void solve(FILE *fin, FILE *fout)
{
    if (!fin || !fout) {
        fprintf(stderr, "Error: Invalid file pointers in solve()\n");
        return;
    }
    
    auto start_total = std::chrono::high_resolution_clock::now();

    // **** read data *****
    char version[9] = {0};
    char prevhash[65] = {0};
    char ntime[9] = {0};
    char nbits[9] = {0};
    int tx = 0;
    char *raw_merkle_branch = nullptr;
    char **merkle_branch = nullptr;

    getline(version, 9, fin);
    if (strlen(version) == 0) {
        fprintf(stderr, "Error: Failed to read version\n");
        return;
    }
    
    getline(prevhash, 65, fin);
    getline(ntime, 9, fin);
    getline(nbits, 9, fin);
    
    if (fscanf(fin, "%d\n", &tx) != 1 || tx <= 0 || tx > 100000) {
        fprintf(stderr, "Error: Invalid transaction count: %d\n", tx);
        return;
    }
    
    printf("start hashing (tx count: %d)\n", tx);

    raw_merkle_branch = new char [tx * 65];
    merkle_branch = new char *[tx];
    
    for(int i=0;i<tx;++i)
    {
        merkle_branch[i] = raw_merkle_branch + i * 65;
        getline(merkle_branch[i], 65, fin);
        merkle_branch[i][64] = '\0';
    }

    // **** calculate merkle root - use CPU for safety ****
    auto start_merkle = std::chrono::high_resolution_clock::now();
    
    unsigned char merkle_root[32];
    // Use CPU version to avoid segfault for now
    calc_merkle_root_cpu(merkle_root, tx, merkle_branch);
    
    auto end_merkle = std::chrono::high_resolution_clock::now();
    auto merkle_time = std::chrono::duration_cast<std::chrono::microseconds>(end_merkle - start_merkle);
    printf("Merkle root calculation time (CPU): %.3f ms\n", merkle_time.count() / 1000.0);

    printf("merkle root(little): ");
    print_hex(merkle_root, 32);
    printf("\n");

    printf("merkle root(big):    ");
    print_hex_inverse(merkle_root, 32);
    printf("\n");


    // **** solve block ****
    printf("Block info (big): \n");
    printf("  version:  %s\n", version);
    printf("  pervhash: %s\n", prevhash);
    printf("  merkleroot: "); print_hex_inverse(merkle_root, 32); printf("\n");
    printf("  nbits:    %s\n", nbits);
    printf("  ntime:    %s\n", ntime);
    printf("  nonce:    ???\n\n");

    HashBlock block;

    // convert to byte array in little-endian
    convert_string_to_little_endian_bytes((unsigned char *)&block.version, version, 8);
    convert_string_to_little_endian_bytes(block.prevhash,                  prevhash,    64);
    memcpy(block.merkle_root, merkle_root, 32);
    convert_string_to_little_endian_bytes((unsigned char *)&block.nbits,   nbits,     8);
    convert_string_to_little_endian_bytes((unsigned char *)&block.ntime,   ntime,     8);
    block.nonce = 0;
    
    
    // ********** calculate target value *********
    // calculate target value from encoded difficulty which is encoded on "nbits"
    unsigned int exp = block.nbits >> 24;
    unsigned int mant = block.nbits & 0xffffff;
    unsigned char target_hex[32] = {};
    
    unsigned int shift = 8 * (exp - 3);
    unsigned int sb = shift / 8;
    unsigned int rb = shift % 8;
    
    // little-endian
    target_hex[sb    ] = (mant << rb);
    target_hex[sb + 1] = (mant >> (8-rb));
    target_hex[sb + 2] = (mant >> (16-rb));
    target_hex[sb + 3] = (mant >> (24-rb));
    
    
    printf("Target value (big): ");
    print_hex_inverse(target_hex, 32);
    printf("\n");


    // ********** find nonce on GPU with large batches **************
    auto start_mining = std::chrono::high_resolution_clock::now();
    
    // Allocate device memory
    unsigned char *d_target;
    unsigned int *d_found_nonce;
    int *d_found_flag;
    HashBlock *d_block;
    
    CUDA_CHECK(cudaMalloc(&d_target, 32));
    CUDA_CHECK(cudaMalloc(&d_found_nonce, sizeof(unsigned int)));
    CUDA_CHECK(cudaMalloc(&d_found_flag, sizeof(int)));
    CUDA_CHECK(cudaMalloc(&d_block, sizeof(HashBlock)));
    
    CUDA_CHECK(cudaMemcpy(d_target, target_hex, 32, cudaMemcpyHostToDevice));
    CUDA_CHECK(cudaMemcpy(d_block, &block, sizeof(HashBlock), cudaMemcpyHostToDevice));
    
    unsigned int h_found_nonce = 0xffffffff;
    int h_found_flag = 0;
    unsigned long long start = 0;
    bool found = false;
    float total_gpu_time = 0.0f;
    unsigned long long total_hashes = 0;
    
    // Create CUDA events for timing
    cudaEvent_t gpu_start, gpu_stop;
    CUDA_CHECK(cudaEventCreate(&gpu_start));
    CUDA_CHECK(cudaEventCreate(&gpu_stop));
    
    printf("Starting optimized GPU mining with batch size %llu...\n", MINING_BATCH_SIZE);
    
    while (start <= 0xffffffffULL && !found) {
        unsigned long long remaining = 0x100000000ULL - start;
        unsigned long long this_batch = (remaining < MINING_BATCH_SIZE) ? remaining : MINING_BATCH_SIZE;
        
        // Ensure batch size fits in int
        if (this_batch > INT_MAX) {
            this_batch = INT_MAX;
        }
        
        h_found_flag = 0;
        CUDA_CHECK(cudaMemcpy(d_found_nonce, &h_found_nonce, sizeof(unsigned int), cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_found_flag, &h_found_flag, sizeof(int), cudaMemcpyHostToDevice));
        
        // Calculate grid size with safety check
        int block_size = CUDA_THREADS_PER_BLOCK;
        int grid_size = ((int)this_batch + block_size - 1) / block_size;
        
        // Cap grid size to prevent excessive kernel launch
        if (grid_size > 65535) {
            grid_size = 65535;
            this_batch = (unsigned long long)grid_size * block_size;
        }
        
        // Time GPU kernel
        CUDA_CHECK(cudaEventRecord(gpu_start));  // Fix: was cudaEvent_RECORD
        find_nonce_optimized_kernel<<<grid_size, block_size>>>(
            d_block, d_target, (unsigned int)start, (int)this_batch, d_found_nonce, d_found_flag);
        CUDA_CHECK(cudaEventRecord(gpu_stop));  // Fix: was cudaEvent_RECORD
        
        CUDA_CHECK(cudaGetLastError());
        CUDA_CHECK(cudaDeviceSynchronize());
        
        float kernel_time;
        CUDA_CHECK(cudaEventElapsedTime(&kernel_time, gpu_start, gpu_stop));
        total_gpu_time += kernel_time;
        total_hashes += this_batch;
        
        CUDA_CHECK(cudaMemcpy(&h_found_flag, d_found_flag, sizeof(int), cudaMemcpyDeviceToHost));
        
        if (h_found_flag) {
            CUDA_CHECK(cudaMemcpy(&h_found_nonce, d_found_nonce, sizeof(unsigned int), cudaMemcpyDeviceToHost));
            block.nonce = h_found_nonce;
            found = true;
            printf("Found nonce: %u\n", h_found_nonce);
            break;
        }
        
        start += this_batch;
        
        if (start % (MINING_BATCH_SIZE * 4) == 0 || start == this_batch) {
            printf("Searched up to #%llu (batch: %.2f ms, %.2f MH/s)\n", 
                   start, kernel_time, (this_batch / 1000000.0) / (kernel_time / 1000.0));
        }
        
        // Safety check to prevent infinite loop
        if (start == 0) break; // Overflow occurred
    }
    
    // Print timing statistics
    printf("\n=== TIMING STATISTICS ===\n");
    printf("Total GPU kernel time: %.3f ms\n", total_gpu_time);
    printf("Total hashes computed: %llu\n", total_hashes);
    if (total_gpu_time > 0) {
        printf("GPU hash rate: %.2f MH/s\n", (total_hashes / 1000000.0) / (total_gpu_time / 1000.0));
    }
    
    // Clean up
    CUDA_CHECK(cudaEventDestroy(gpu_start));
    CUDA_CHECK(cudaEventDestroy(gpu_stop));
    CUDA_CHECK(cudaFree(d_target));
    CUDA_CHECK(cudaFree(d_found_nonce));
    CUDA_CHECK(cudaFree(d_found_flag));
    CUDA_CHECK(cudaFree(d_block));
    
    if (!found) {
        printf("ERROR: No valid nonce found in full search space!\n");
        fprintf(fout, "ffffffff\n");
        delete[] merkle_branch;
        delete[] raw_merkle_branch;
        return;
    }
    
    // Verify final result
    SHA256 sha256_ctx;
    double_sha256(&sha256_ctx, (unsigned char*)&block, sizeof(block));
    printf("Found Solution!!\n");
    printf("hash #%10u (big): ", block.nonce);
    print_hex_inverse(sha256_ctx.b, 32);
    printf("\n");

    // print result
    printf("\n");

    //little-endian
    printf("hash(little): ");
    print_hex(sha256_ctx.b, 32);
    printf("\n");

    //big-endian
    printf("hash(big):    ");
    print_hex_inverse(sha256_ctx.b, 32);
    printf("\n\n");

    for(int i=0;i<4;++i)
    {
        fprintf(fout, "%02x", ((unsigned char*)&block.nonce)[i]);
    }
    fprintf(fout, "\n");

    auto end_total = std::chrono::high_resolution_clock::now();
    auto total_time = std::chrono::duration_cast<std::chrono::milliseconds>(end_total - start_total);
    printf("Total solve time: %.3f ms\n\n", total_time.count());

    delete[] merkle_branch;
    delete[] raw_merkle_branch;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: cuda_miner <in> <out>\n");
        return 1;
    }
    
    // Test CUDA availability
    int deviceCount = 0;
    cudaError_t error = cudaGetDeviceCount(&deviceCount);
    if (error != cudaSuccess || deviceCount == 0) {
        fprintf(stderr, "No CUDA devices found!\n");
        return 1;
    }
    printf("Found %d CUDA device(s)\n", deviceCount);
    
    FILE *fin = fopen(argv[1], "r");
    if (!fin) {
        fprintf(stderr, "Error: Cannot open input file '%s'\n", argv[1]);
        return 1;
    }
    
    FILE *fout = fopen(argv[2], "w");
    if (!fout) {
        fprintf(stderr, "Error: Cannot open output file '%s'\n", argv[2]);
        fclose(fin);
        return 1;
    }

    int totalblock;
    if (fscanf(fin, "%d\n", &totalblock) != 1) {
        fprintf(stderr, "Error: Failed to read total block count\n");
        fclose(fin);
        fclose(fout);
        return 1;
    }
    
    printf("Processing %d block(s)\n", totalblock);
    fprintf(fout, "%d\n", totalblock);
    fflush(fout);

    for(int i=0;i<totalblock;++i)
    {
        printf("\n=== Processing block %d/%d ===\n", i+1, totalblock);
        solve(fin, fout);
        fflush(fout);
    }
    
    fclose(fin);
    fclose(fout);
    printf("\nAll blocks processed successfully!\n");

    return 0;
}