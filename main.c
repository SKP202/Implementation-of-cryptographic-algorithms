#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <gmp.h>
#include <time.h>   // For RSA key generation
#include <unistd.h> // For getopt in RSA main

#define SKIPJACK_BLOCK_SIZE 8
#define SKIPJACK_KEY_SIZE 10
#define CTR_NONCE_SIZE 8 // Not strictly used in the skipjack_process_file but good for context

#define GOST_BLOCK_SIZE 8
#define GOST_KEY_SIZE 32

// Definitions from rsa_source.c
#define RSA_KEYBITS 1024
#define RSA_EXPONENT 65537

// FTable for Skipjack
uint8_t FTable[256] = {
    0xa3, 0xd7, 0x09, 0x83, 0xf8, 0x48, 0xf6, 0xf4,
    0xb3, 0x21, 0x15, 0x78, 0x99, 0xb1, 0xaf, 0xf9,
    0xe7, 0x2d, 0x4d, 0x8a, 0xce, 0x4c, 0xca, 0x2e,
    0x52, 0x95, 0xd9, 0x1e, 0x4e, 0x38, 0x44, 0x28,
    0x0a, 0xdf, 0x02, 0xa0, 0x17, 0xf1, 0x60, 0x68,
    0x12, 0xb7, 0x7a, 0xc3, 0xe9, 0xfa, 0x3d, 0x53,
    0x96, 0x84, 0x6b, 0xba, 0xf2, 0x63, 0x9a, 0x19,
    0x7c, 0xae, 0xe5, 0xf5, 0xf7, 0x16, 0x6a, 0xa2,
    0x39, 0xb6, 0x7b, 0x0f, 0xc1, 0x93, 0x81, 0x1b,
    0xee, 0xb4, 0x1a, 0xea, 0xd0, 0x91, 0x2f, 0xb8,
    0x55, 0xb9, 0xda, 0x85, 0x3f, 0x41, 0xbf, 0xe0,
    0x5a, 0x58, 0x80, 0x5f, 0x66, 0x0b, 0xd8, 0x90,
    0x35, 0xd5, 0xc0, 0xa7, 0x33, 0x06, 0x65, 0x69,
    0x45, 0x00, 0x94, 0x56, 0x6d, 0x98, 0x9b, 0x76,
    0x97, 0xfc, 0xb2, 0xc2, 0xb0, 0xfe, 0xdb, 0x20,
    0xe1, 0xeb, 0xd6, 0xe4, 0xdd, 0x47, 0x4a, 0x1d,
    0x42, 0xed, 0x9e, 0x6e, 0x49, 0x3c, 0xcd, 0x43,
    0x27, 0xd2, 0x07, 0xd4, 0xde, 0xc7, 0x67, 0x18,
    0x89, 0xcb, 0x30, 0x1f, 0x8d, 0xc6, 0x8f, 0xaa,
    0xc8, 0x74, 0xdc, 0xc9, 0x5d, 0x5c, 0x31, 0xa4,
    0x70, 0x88, 0x61, 0x2c, 0x9f, 0x0d, 0x2b, 0x87,
    0x50, 0x82, 0x54, 0x64, 0x26, 0x7d, 0x03, 0x40,
    0x34, 0x4b, 0x1c, 0x73, 0xd1, 0xc4, 0xfd, 0x3b,
    0xcc, 0xfb, 0x7f, 0xab, 0xe6, 0x3e, 0x5b, 0xa5,
    0xad, 0x04, 0x23, 0x9c, 0x14, 0x51, 0x22, 0xf0,
    0x29, 0x79, 0x71, 0x7e, 0xff, 0x8c, 0x0e, 0xe2,
    0x0c, 0xef, 0xbc, 0x72, 0x75, 0x6f, 0x37, 0xa1,
    0xec, 0xd3, 0x8e, 0x62, 0x8b, 0x86, 0x10, 0xe8,
    0x08, 0x77, 0x11, 0xbe, 0x92, 0x4f, 0x24, 0xc5,
    0x32, 0x36, 0x9d, 0xcf, 0xf3, 0xa6, 0xbb, 0xac,
    0x5e, 0x6c, 0xa9, 0x13, 0x57, 0x25, 0xb5, 0xe3,
    0xbd, 0xa8, 0x3a, 0x01, 0x05, 0x59, 0x2a, 0x46
};

// SBOX for GOST
static const uint8_t SBOX[8][16] = {
    {4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3},
    {14,11,4,12,6,13,15,10,2,3,8,1,0,7,5,9},
    {5,8,1,13,10,3,4,2,14,15,12,7,6,0,9,11},
    {7,13,10,1,0,8,9,15,14,4,6,12,11,2,5,3},
    {6,12,7,1,5,15,13,8,4,10,9,14,0,3,11,2},
    {4,11,10,0,7,2,1,13,3,6,8,5,9,12,15,14},
    {13,11,4,1,3,15,5,9,0,10,14,7,6,8,2,12},
    {1,15,13,0,5,10,3,14,9,4,8,6,7,2,12,11}
};

// Skipjack function prototypes
void G_skipjack(uint16_t w, int round, uint8_t *key, uint16_t *out); // Renamed to avoid conflict if another G exists
void skipjack_encrypt_block(uint8_t *block, uint8_t *key);
void xor_blocks(uint8_t *out, uint8_t *in1, uint8_t *in2, size_t len);
void increment_ctr(uint8_t *ctr);
void skipjack_process_file(const char *input_file, const char *key_file, const char *output_file, int encrypt);

// GOST function prototypes
uint32_t f_gost(uint32_t half, uint32_t key); // Renamed to avoid conflict
void gost_encrypt_block(uint32_t *n1, uint32_t *n2, const uint32_t *key);
void gost_decrypt_block(uint32_t *n1, uint32_t *n2, const uint32_t *key);
void xor_block_gost(uint8_t *a, const uint8_t *b); // Renamed
void gost_encrypt_file(const char *infile, const char *outfile, uint32_t *key, uint8_t *iv);
void gost_decrypt_file(const char *infile, const char *outfile, uint32_t *key, uint8_t *iv);
void gost_read_key(const char *keyfile, uint32_t *key);

// RSA (GMP-based) function prototypes from rsa_source.c
void rsa_genkey(const char *keyfile);
void rsa_encrypt_file(const char *infile, const char *keyfile, const char *outfile);
void rsa_decrypt_file(const char *infile, const char *keyfile, const char *outfile);

void print_usage();

// Skipjack Implementation
void G_skipjack(uint16_t w, int round, uint8_t *key, uint16_t *out) {
    uint8_t g1 = (w >> 8) & 0xFF;
    uint8_t g2 = w & 0xFF;

    for (int i = 0; i < 4; i++) { // Rule A (original code has 2 rounds, spec usually has 4)
        uint8_t temp = FTable[g2 ^ key[(4 * round + i) % SKIPJACK_KEY_SIZE]];
        uint8_t new_g1 = temp ^ g1;
        g1 = g2;
        g2 = new_g1;
    }
    *out = ((uint16_t)g1 << 8) | g2;
}

void skipjack_encrypt_block(uint8_t *block, uint8_t *key) {
    uint16_t w1 = (block[0] << 8) | block[1];
    uint16_t w2 = (block[2] << 8) | block[3];
    uint16_t w3 = (block[4] << 8) | block[5];
    uint16_t w4 = (block[6] << 8) | block[7];

    for (int round = 0; round < 32; round++) { // Standard 32 rounds
        uint16_t temp_g_out;
        G_skipjack(w1, round, key, &temp_g_out);

        uint16_t prev_w4 = w4;
        w4 = w3;
        w3 = w2;
        w2 = temp_g_out ^ prev_w4 ^ (uint16_t)(round + 1); // round counter is 1-based in some specs
        w1 = prev_w4; // This is w1 = w4 (old) according to FIPS PUB 185 G(w1) ^ w4 ^ round counter
                               // The provided code structure was w4 = w3; w3 = w2; w2 = w1; w1 = temp_g_out ^ old_w4 ^ round;
                               // Correcting based on common Skipjack structure.
                               // Re-evaluating: The user's original was:
                               // G(w1, round, key, &temp); temp ^= w4 ^ round; w4 = w3; w3 = w2; w2 = w1; w1 = temp;
                               // This seems to be a valid interpretation of the Feistel-like network.
                               // Let's stick to the user's original logic for w1, w2, w3, w4 update.
    }
     // Sticking to user's original round update logic.
    for (int round = 0; round < 32; round++) {
        uint16_t temp;
        G_skipjack(w1, round, key, &temp);
        temp ^= w4 ^ (uint16_t)round; // Using round as 0-indexed as per user's code.
        w4 = w3; w3 = w2; w2 = w1; w1 = temp;
    }


    block[0] = (w1 >> 8) & 0xFF; block[1] = w1 & 0xFF;
    block[2] = (w2 >> 8) & 0xFF; block[3] = w2 & 0xFF;
    block[4] = (w3 >> 8) & 0xFF; block[5] = w3 & 0xFF;
    block[6] = (w4 >> 8) & 0xFF; block[7] = w4 & 0xFF;
}

void xor_blocks(uint8_t *out, uint8_t *in1, uint8_t *in2, size_t len) {
    for (size_t i = 0; i < len; i++)
        out[i] = in1[i] ^ in2[i];
}

void increment_ctr(uint8_t *ctr) {
    for (int i = SKIPJACK_BLOCK_SIZE - 1; i >= 0; i--) {
        if (++ctr[i]) break; // Corrected: was SKIPJACK_KEY_SIZE -1, should be BLOCK_SIZE
    }
}

void skipjack_process_file(const char *input_file, const char *key_file, const char *output_file, int encrypt) {
    FILE *fin = fopen(input_file, "rb");
    FILE *fkey = fopen(key_file, "rb");
    FILE *fout = fopen(output_file, "wb");

    if (!fin) {
        perror("Error opening input file for Skipjack");
        if(fkey) fclose(fkey);
        if(fout) fclose(fout);
        exit(1);
    }
    if (!fkey) {
        perror("Error opening key file for Skipjack");
        fclose(fin);
        if(fout) fclose(fout);
        exit(1);
    }
    if (!fout) {
        perror("Error opening output file for Skipjack");
        fclose(fin);
        fclose(fkey);
        exit(1);
    }

    uint8_t key[SKIPJACK_KEY_SIZE];
    if (fread(key, 1, SKIPJACK_KEY_SIZE, fkey) != SKIPJACK_KEY_SIZE) {
        fprintf(stderr, "Error: Skipjack key file is not %d bytes.\n", SKIPJACK_KEY_SIZE);
        fclose(fin); fclose(fkey); fclose(fout);
        exit(1);
    }

    uint8_t ctr[SKIPJACK_BLOCK_SIZE] = {0}; // Initialize IV/nonce to all zeros for CTR
    uint8_t block[SKIPJACK_BLOCK_SIZE], keystream_block[SKIPJACK_BLOCK_SIZE], out_block[SKIPJACK_BLOCK_SIZE];
    size_t read_len;

    // For CTR mode, encryption and decryption are the same process
    while ((read_len = fread(block, 1, SKIPJACK_BLOCK_SIZE, fin)) > 0) {
        memcpy(keystream_block, ctr, SKIPJACK_BLOCK_SIZE); // Copy current CTR value
        skipjack_encrypt_block(keystream_block, key);      // Encrypt CTR value to get keystream block

        // XOR plaintext with keystream block
        // If read_len is less than block size (last block), only XOR the valid bytes
        for (size_t i = 0; i < read_len; ++i) {
            out_block[i] = block[i] ^ keystream_block[i];
        }

        fwrite(out_block, 1, read_len, fout);
        increment_ctr(ctr); // Increment CTR for next block
    }

    fclose(fin);
    fclose(fkey);
    fclose(fout);
}

// GOST Implementation
uint32_t f_gost(uint32_t half, uint32_t key) {
    uint32_t temp = (half + key); // Modulo 2^32 is implicit for uint32_t
    uint32_t result = 0;

    for (int i = 0; i < 8; i++) {
        uint8_t sbox_input = (temp >> (4 * i)) & 0xF; // Get the i-th 4-bit chunk
        uint8_t sbox_output = SBOX[i][sbox_input];
        result |= ((uint32_t)sbox_output << (4 * i));
    }
    // Cyclic left shift by 11 bits
    return (result << 11) | (result >> (32 - 11));
}

void gost_encrypt_block(uint32_t *n1, uint32_t *n2, const uint32_t *key) {
    uint32_t left = *n1;
    uint32_t right = *n2;
    uint32_t temp;

    // 24 rounds with specific key scheduling for encryption
    for (int i = 0; i < 24; i++) {
        temp = right;
        right = left ^ f_gost(right, key[i % 8]);
        left = temp;
    }
    // Last 8 rounds with reverse key order
    for (int i = 0; i < 8; i++) {
        temp = right;
        right = left ^ f_gost(right, key[7 - (i % 8)]);
        left = temp;
    }
    *n1 = left; // Result is (L, R) after 32 rounds
    *n2 = right;
}

void gost_decrypt_block(uint32_t *n1, uint32_t *n2, const uint32_t *key) {
    uint32_t left = *n1;
    uint32_t right = *n2;
    uint32_t temp;

    // First 8 rounds with normal key order (reverse of last 8 encryption rounds)
    for (int i = 0; i < 8; i++) {
        temp = right;
        right = left ^ f_gost(right, key[i % 8]); // Key order is k0..k7
        left = temp;
    }
    // Next 24 rounds with reverse key order (reverse of first 24 encryption rounds)
    for (int i = 0; i < 24; i++) {
        temp = right;
        right = left ^ f_gost(right, key[7 - (i % 8)]); // Key order is k7..k0
        left = temp;
    }
    *n1 = left;
    *n2 = right;
}

void xor_block_gost(uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < GOST_BLOCK_SIZE; i++)
        a[i] ^= b[i];
}

void gost_encrypt_file(const char *infile, const char *outfile, uint32_t *key, uint8_t *iv) {
    FILE *in = fopen(infile, "rb");
    FILE *out = fopen(outfile, "wb");

    if (!in) {
        perror("Error opening input file for GOST encryption");
        if(out) fclose(out);
        exit(1);
    }
    if (!out) {
        perror("Error opening output file for GOST encryption");
        fclose(in);
        exit(1);
    }

    uint8_t buffer[GOST_BLOCK_SIZE];
    uint8_t cbc_prev_block[GOST_BLOCK_SIZE];
    memcpy(cbc_prev_block, iv, GOST_BLOCK_SIZE); // Initialize with IV

    size_t bytes_read;
    bool last_block = false;

    while (!last_block) {
        bytes_read = fread(buffer, 1, GOST_BLOCK_SIZE, in);

        if (bytes_read < GOST_BLOCK_SIZE) { // Last block or empty file
            last_block = true;
            // PKCS#7 padding: if bytes_read is 0 and it's the first block, pad a full block
            // otherwise, pad remaining bytes.
            uint8_t padding_val = GOST_BLOCK_SIZE - bytes_read;
            if (bytes_read == 0 && ftell(in) == 0) { // Empty file, or file size multiple of block size
                 padding_val = GOST_BLOCK_SIZE;
                 for(size_t i=0; i< GOST_BLOCK_SIZE; ++i) buffer[i] = padding_val;
            } else {
                 for (size_t i = bytes_read; i < GOST_BLOCK_SIZE; ++i) {
                    buffer[i] = padding_val;
                }
            }
             bytes_read = GOST_BLOCK_SIZE; // Process a full block for padding
        }

        xor_block_gost(buffer, cbc_prev_block); // CBC mode: P_i XOR C_{i-1}

        uint32_t *block_ptr = (uint32_t *)buffer;
        gost_encrypt_block(&block_ptr[0], &block_ptr[1], key); // Encrypt the block

        fwrite(buffer, 1, GOST_BLOCK_SIZE, out);
        memcpy(cbc_prev_block, buffer, GOST_BLOCK_SIZE); // Update cbc_prev_block for next iteration C_i

        if (last_block && bytes_read < GOST_BLOCK_SIZE && !(bytes_read == 0 && ftell(in) == 0) ) break; // break if padded and it wasn't an empty file case
        if (feof(in) && bytes_read < GOST_BLOCK_SIZE) break; // End of file and partial block read before padding
        if (feof(in) && bytes_read == GOST_BLOCK_SIZE && !last_block) { // If EOF is reached but we read a full block, we might need padding
            // Check if we need to add a padding block
            fseek(in, 0, SEEK_END);
            long sz = ftell(in);
            fseek(in, -bytes_read, SEEK_CUR); // Go back
            if (sz % GOST_BLOCK_SIZE == 0 && !last_block) { // File size is a multiple, so add a padding block
                last_block = true; // ensure we process one more padding block
                uint8_t padding_val = GOST_BLOCK_SIZE;
                for(size_t i=0; i< GOST_BLOCK_SIZE; ++i) buffer[i] = padding_val;
                bytes_read = GOST_BLOCK_SIZE;

                xor_block_gost(buffer, cbc_prev_block);
                gost_encrypt_block(&block_ptr[0], &block_ptr[1], key);
                fwrite(buffer, 1, GOST_BLOCK_SIZE, out);
                memcpy(cbc_prev_block, buffer, GOST_BLOCK_SIZE);
            }
        }
         if (feof(in)) break; // General break condition
    }
    fclose(in);
    fclose(out);
}


void gost_decrypt_file(const char *infile, const char *outfile, uint32_t *key, uint8_t *iv) {
    FILE *in = fopen(infile, "rb");
    FILE *out = fopen(outfile, "wb");

    if (!in) {
        perror("Failed to open input file for GOST decryption");
        if(out) fclose(out);
        return;
    }
    if (!out) {
        perror("Failed to open output file for GOST decryption");
        fclose(in);
        return;
    }

    uint8_t buffer[GOST_BLOCK_SIZE];
    uint8_t cbc_prev_block[GOST_BLOCK_SIZE];
    uint8_t decrypted_block[GOST_BLOCK_SIZE];
    memcpy(cbc_prev_block, iv, GOST_BLOCK_SIZE);

    fseek(in, 0, SEEK_END);
    long filesize = ftell(in);
    fseek(in, 0, SEEK_SET);

    if (filesize == 0) { // Empty ciphertext file
        fclose(in); fclose(out);
        return;
    }
    if (filesize % GOST_BLOCK_SIZE != 0) {
        fprintf(stderr, "Ciphertext file size is not a multiple of block size. Possible corruption.\n");
        fclose(in); fclose(out);
        return;
    }

    long total_blocks = filesize / GOST_BLOCK_SIZE;
    size_t bytes_written = 0;

    for (long i = 0; i < total_blocks; ++i) {
        size_t bytes_read = fread(buffer, 1, GOST_BLOCK_SIZE, in);
        if (bytes_read != GOST_BLOCK_SIZE) {
            // Should not happen if filesize is a multiple of block size and not zero
            fprintf(stderr, "Error reading full block from ciphertext.\n");
            break;
        }

        memcpy(decrypted_block, buffer, GOST_BLOCK_SIZE); // Store current ciphertext block

        uint32_t *block_ptr = (uint32_t *)decrypted_block;
        gost_decrypt_block(&block_ptr[0], &block_ptr[1], key); // Decrypt

        xor_block_gost(decrypted_block, cbc_prev_block); // CBC: D_k(C_i) XOR C_{i-1}

        memcpy(cbc_prev_block, buffer, GOST_BLOCK_SIZE); // Update cbc_prev_block for next iter (C_i)

        if (i == total_blocks - 1) { // Last block, handle PKCS#7 unpadding
            uint8_t padding_val = decrypted_block[GOST_BLOCK_SIZE - 1];
            bool valid_padding = true;
            if (padding_val == 0 || padding_val > GOST_BLOCK_SIZE) {
                valid_padding = false; // Invalid padding value
            } else {
                for (int j = 0; j < padding_val; ++j) {
                    if (decrypted_block[GOST_BLOCK_SIZE - 1 - j] != padding_val) {
                        valid_padding = false;
                        break;
                    }
                }
            }

            if (valid_padding) {
                fwrite(decrypted_block, 1, GOST_BLOCK_SIZE - padding_val, out);
                bytes_written += (GOST_BLOCK_SIZE - padding_val);
            } else {
                // If padding is invalid, some implementations might error out or write the full block.
                // The original code wrote the full block with a warning. Let's stick to that.
                fprintf(stderr, "Warning: Invalid padding detected on last block. Writing full block.\n");
                fwrite(decrypted_block, 1, GOST_BLOCK_SIZE, out);
                bytes_written += GOST_BLOCK_SIZE;
            }
        } else {
            fwrite(decrypted_block, 1, GOST_BLOCK_SIZE, out);
            bytes_written += GOST_BLOCK_SIZE;
        }
    }

    fclose(in);
    fclose(out);
}


void gost_read_key(const char *keyfile, uint32_t *key) {
    FILE *f = fopen(keyfile, "rb");
    if (!f) {
        perror("Error opening GOST key file");
        exit(1);
    }
    size_t bytes_read = fread(key, 1, GOST_KEY_SIZE, f);
    if (bytes_read != GOST_KEY_SIZE) {
        fprintf(stderr, "Error: GOST key file is not %d bytes.\n", GOST_KEY_SIZE);
        fclose(f);
        exit(1);
    }
    fclose(f);
}


// RSA (GMP-based) Implementation from rsa_source.c
void rsa_genkey(const char *keyfile) { //
    gmp_randstate_t st;
    mpz_t p, q, n, phi, e, d, t1, t2;
    FILE *kf = fopen(keyfile, "wb");
    if (!kf) {
        perror("Error opening key file for RSA key generation");
        exit(1);
    }
    gmp_randinit_default(st);
    gmp_randseed_ui(st, (unsigned long)time(NULL) ^ (unsigned long)getpid()); // Added getpid for more entropy
    mpz_inits(p, q, n, phi, e, d, t1, t2, NULL);
    mpz_set_ui(e, RSA_EXPONENT);

    // Generate p
    mpz_urandomb(p, st, RSA_KEYBITS/2);
    mpz_setbit(p, RSA_KEYBITS/2-1); // Ensure it has the correct bit length
    mpz_nextprime(p, p);

    // Generate q, ensuring p != q
    do {
        mpz_urandomb(q, st, RSA_KEYBITS/2);
        mpz_setbit(q, RSA_KEYBITS/2-1); // Ensure it has the correct bit length
        mpz_nextprime(q, q);
    } while (mpz_cmp(p,q) == 0);

    mpz_mul(n, p, q);       // n = p*q
    mpz_sub_ui(t1, p, 1);   // t1 = p-1
    mpz_sub_ui(t2, q, 1);   // t2 = q-1
    mpz_mul(phi, t1, t2);   // phi = (p-1)*(q-1)

    if (mpz_invert(d, e, phi) == 0) { // Calculate d such that e*d = 1 (mod phi)
        fprintf(stderr, "Error: Modular inverse does not exist for RSA key generation (e and phi not coprime).\n");
        fclose(kf);
        mpz_clears(p, q, n, phi, e, d, t1, t2, NULL);
        gmp_randclear(st);
        exit(1);
    }

    gmp_fprintf(kf, "%Zx\n%Zx\n%Zx\n", n, e, d); // Save n, e, d to keyfile in hex
    fclose(kf);
    mpz_clears(p, q, n, phi, e, d, t1, t2, NULL);
    gmp_randclear(st);
    printf("RSA key pair generated and saved to %s\n", keyfile);
}

void rsa_encrypt_file(const char *infile, const char *keyfile, const char *outfile) { //
    FILE *kf = fopen(keyfile, "rb");
    FILE *inf = fopen(infile, "rb");
    FILE *outf = fopen(outfile, "wb");
    mpz_t n, e, m, c;
    size_t file_len, block_size_bytes, bytes_read_from_file;
    unsigned char *buffer;

    if (!kf) { perror("Error opening RSA key file for encryption"); if(inf) fclose(inf); if(outf) fclose(outf); exit(1); }
    if (!inf) { perror("Error opening input file for RSA encryption"); fclose(kf); if(outf) fclose(outf); exit(1); }
    if (!outf) { perror("Error opening output file for RSA encryption"); fclose(kf); fclose(inf); exit(1); }

    mpz_inits(n, e, m, c, NULL);
    if (gmp_fscanf(kf, "%Zx\n%Zx\n", n, e) != 2) { // Read n and e from keyfile
        fprintf(stderr, "Error reading RSA public key (n, e) from key file.\n");
        fclose(kf); fclose(inf); fclose(outf); mpz_clears(n,e,m,c,NULL); exit(1);
    }
    // Private key 'd' is not needed for encryption, so we don't try to read it here.
    fclose(kf);

    block_size_bytes = (mpz_sizeinbase(n, 2) + 7) / 8; // Size of modulus n in bytes
                                                        // This is the max size of m and also the size of c

    // For RSA, the message m must be < n.
    // A simple padding: PKCS#1 v1.5 type 2 (encryption)
    // Block format: 00 || 02 || PS || 00 || D
    // PS is at least 8 bytes of non-zero random bytes. D is message.
    // Here, we are doing raw RSA on blocks of infile.
    // Max data per block is block_size_bytes - 11 for PKCS#1 v1.5 padding type 2.
    // The original rsa_source.c uses a simpler scheme: reads up to bs bytes (bs = (mpz_sizeinbase(n, 2) - 1) / 8 )
    // and imports that as m. This is not standard padding but we'll follow it for now to match rsa_source.c.
    // A key difference: rsa_source.c's bs calculation is (mpz_sizeinbase(n,2) - 1)/8 which is slightly smaller.
    // Let's use `block_size_bytes - 1` as the max data to import to ensure m < n.
    // Or, more simply, ensure the input file is small enough.

    size_t data_block_size = block_size_bytes -1; // Max bytes of data to read to ensure m < n for raw RSA.
                                                // This could be more robust with proper padding.
    if (data_block_size <=0) {
        fprintf(stderr, "RSA key size too small.\n");
        fclose(inf); fclose(outf); mpz_clears(n,e,m,c,NULL); exit(1);
    }


    buffer = malloc(data_block_size);
    if (!buffer) {
        perror("Failed to allocate buffer for RSA encryption");
        fclose(inf); fclose(outf); mpz_clears(n,e,m,c,NULL); exit(1);
    }

    printf("Encrypting with RSA (GMP). Output block size: %zu bytes.\n", block_size_bytes);

    while ((bytes_read_from_file = fread(buffer, 1, data_block_size, inf)) > 0) {
        mpz_import(m, bytes_read_from_file, 1, sizeof(unsigned char), 0, 0, buffer); // Import data as mpz_t m

        if (mpz_cmp(m, n) >= 0) {
             fprintf(stderr, "Error: Message block is too large (>= modulus n) even after restricting read size. This shouldn't happen with data_block_size = block_size_bytes -1.\n");
             free(buffer); fclose(inf); fclose(outf); mpz_clears(n,e,m,c,NULL); exit(1);
        }

        mpz_powm(c, m, e, n); // c = m^e mod n

        // Export c. mpz_out_raw writes the magnitude of c as raw bytes.
        // We need to ensure it's always block_size_bytes long, padding with leading zeros if necessary.
        size_t written_bytes;
        unsigned char *out_buf = mpz_export(NULL, &written_bytes, 1, sizeof(unsigned char), 0, 0, c);

        if (written_bytes < block_size_bytes) {
            for(size_t i = 0; i < block_size_bytes - written_bytes; ++i) {
                fputc(0, outf); // Pad with leading zeros
            }
        }
        fwrite(out_buf, 1, written_bytes, outf);
        free(out_buf);
    }

    free(buffer);
    fclose(inf);
    fclose(outf);
    mpz_clears(n, e, m, c, NULL);
    printf("RSA encryption complete.\n");
}

void rsa_decrypt_file(const char *infile, const char *keyfile, const char *outfile) { //
    FILE *kf = fopen(keyfile, "rb");
    FILE *inf = fopen(infile, "rb");
    FILE *outf = fopen(outfile, "wb");
    mpz_t n, e, d, m, c; // e is not used for decryption but often stored with d
    size_t block_size_bytes;
    unsigned char *buffer;

    if (!kf) { perror("Error opening RSA key file for decryption"); if(inf) fclose(inf); if(outf) fclose(outf); exit(1); }
    if (!inf) { perror("Error opening input file for RSA decryption"); fclose(kf); if(outf) fclose(outf); exit(1); }
    if (!outf) { perror("Error opening output file for RSA decryption"); fclose(kf); fclose(inf); exit(1); }

    mpz_inits(n, e, d, m, c, NULL);
    if (gmp_fscanf(kf, "%Zx\n%Zx\n%Zx\n", n, e, d) != 3) { // Read n, e, d from keyfile
         fprintf(stderr, "Error reading RSA private key (n, e, d) from key file.\n");
        fclose(kf); fclose(inf); fclose(outf); mpz_clears(n,e,d,m,c,NULL); exit(1);
    }
    fclose(kf);

    block_size_bytes = (mpz_sizeinbase(n, 2) + 7) / 8; // Size of modulus n in bytes, also ciphertext block size

    buffer = malloc(block_size_bytes);
     if (!buffer) {
        perror("Failed to allocate buffer for RSA decryption");
        fclose(inf); fclose(outf); mpz_clears(n,e,d,m,c,NULL); exit(1);
    }

    printf("Decrypting with RSA (GMP). Input block size: %zu bytes.\n", block_size_bytes);

    size_t bytes_read_from_file;
    while ((bytes_read_from_file = fread(buffer, 1, block_size_bytes, inf)) > 0) {
        if (bytes_read_from_file != block_size_bytes) {
            fprintf(stderr, "Error: Incomplete RSA block read from input file. Expected %zu bytes, got %zu.\n", block_size_bytes, bytes_read_from_file);
            break; // Or handle as error
        }

        mpz_import(c, bytes_read_from_file, 1, sizeof(unsigned char), 0, 0, buffer); // Import ciphertext block as mpz_t c
        mpz_powm(m, c, d, n); // m = c^d mod n

        // Export m. The size of exported m can vary.
        size_t len_m;
        unsigned char *decrypted_data_buf = mpz_export(NULL, &len_m, 1, sizeof(unsigned char), 0, 0, m);
        fwrite(decrypted_data_buf, 1, len_m, outf);
        free(decrypted_data_buf);
    }

    free(buffer);
    fclose(inf);
    fclose(outf);
    mpz_clears(n, e, d, m, c, NULL);
    printf("RSA decryption complete.\n");
}


void print_usage() {
    printf("Usage:\n");
    printf("  crypto <algorithm> -e|-d -i <input_file> -k <key_file> -o <output_file>\n");
    printf("  crypto rsa -g -k <key_file_to_save>\n");
    printf("\nAlgorithms:\n");
    printf("  skipjack: Block cipher with 8-byte blocks and 10-byte key (CTR mode).\n");
    printf("  gost:     Block cipher with 8-byte blocks and 32-byte key (CBC mode with PKCS#7 padding).\n");
    printf("  rsa:      Asymmetric cipher (%d-bit key, GMP-based).\n", RSA_KEYBITS);
    printf("            -g mode generates a new RSA key pair.\n");
    printf("            Encryption/Decryption processes file in blocks.\n");
    printf("\nExamples:\n");
    printf("  Encrypt with Skipjack: crypto skipjack -e -i plaintext.txt -k sk_key.bin -o ciphertext.bin\n");
    printf("  Decrypt with GOST:     crypto gost -d -i ciphertext.bin -k gost_key.bin -o decrypted.txt\n");
    printf("  Generate RSA key:      crypto rsa -g -k rsa_key.pem\n");
    printf("  Encrypt with RSA:      crypto rsa -e -i message.txt -k rsa_key.pem -o rsa_cipher.bin\n");
    printf("  Decrypt with RSA:      crypto rsa -d -i rsa_cipher.bin -k rsa_key.pem -o rsa_decrypted.txt\n");
}


int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const char *algorithm = argv[1];
    int encrypt_mode = -1; // -1: not set, 0: decrypt, 1: encrypt
    int genkey_mode = 0;   // 0: no, 1: yes (for RSA)
    char *infile = NULL, *keyfile = NULL, *outfile = NULL;

    // Special handling for RSA key generation: crypto rsa -g -k keyfile
    if (strcmp(algorithm, "rsa") == 0 && argc == 5 && strcmp(argv[2], "-g") == 0 && strcmp(argv[3], "-k") == 0) {
        genkey_mode = 1;
        keyfile = argv[4];
    } else if (argc >= 8) { // Standard encrypt/decrypt: crypto algo -e|-d -i in -k key -o out
        int opt_idx = 2;
        if (strcmp(argv[opt_idx], "-e") == 0) {
            encrypt_mode = 1;
        } else if (strcmp(argv[opt_idx], "-d") == 0) {
            encrypt_mode = 0;
        } else {
            fprintf(stderr, "Error: Missing or invalid mode (-e or -d).\n");
            print_usage();
            return 1;
        }
        opt_idx++;

        for (int i = opt_idx; i < argc; ++i) {
            if (strcmp(argv[i], "-i") == 0) {
                if (i + 1 < argc) infile = argv[++i];
                else { /* error */ }
            } else if (strcmp(argv[i], "-k") == 0) {
                if (i + 1 < argc) keyfile = argv[++i];
                else { /* error */ }
            } else if (strcmp(argv[i], "-o") == 0) {
                if (i + 1 < argc) outfile = argv[++i];
                else { /* error */ }
            }
        }
         if (!infile || !keyfile || !outfile || encrypt_mode == -1) {
            fprintf(stderr, "Error: Missing required arguments for encryption/decryption.\n");
            print_usage();
            return 1;
        }

    }
     else {
        print_usage();
        return 1;
    }


    if (strcmp(algorithm, "skipjack") == 0) {
        if (genkey_mode) {
            fprintf(stderr, "Error: Key generation (-g) is not supported for Skipjack.\n");
            print_usage(); return 1;
        }
        if (encrypt_mode == -1 || !infile || !keyfile || !outfile) {
             fprintf(stderr, "Error: Missing arguments for Skipjack operation.\n"); print_usage(); return 1;
        }
        printf("Selected algorithm: Skipjack\n");
        skipjack_process_file(infile, keyfile, outfile, encrypt_mode);
    } else if (strcmp(algorithm, "gost") == 0) {
         if (genkey_mode) {
            fprintf(stderr, "Error: Key generation (-g) is not supported for GOST.\n");
            print_usage(); return 1;
        }
        if (encrypt_mode == -1 || !infile || !keyfile || !outfile) {
             fprintf(stderr, "Error: Missing arguments for GOST operation.\n"); print_usage(); return 1;
        }
        printf("Selected algorithm: GOST\n");
        uint32_t gost_key[GOST_KEY_SIZE / sizeof(uint32_t)]; // 8 * uint32_t
        gost_read_key(keyfile, gost_key);
        // Standard IV for GOST, can be made configurable or random
        uint8_t iv[GOST_BLOCK_SIZE] = {0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef};


        if (encrypt_mode) {
            gost_encrypt_file(infile, outfile, gost_key, iv);
        } else {
            gost_decrypt_file(infile, outfile, gost_key, iv);
        }
    } else if (strcmp(algorithm, "rsa") == 0) {
        printf("Selected algorithm: RSA\n");
        if (genkey_mode) {
            if (!keyfile) {fprintf(stderr, "Error: -k <keyfile> required for RSA key generation.\n"); print_usage(); return 1;}
            rsa_genkey(keyfile); //
        } else {
            if (encrypt_mode == -1 || !infile || !keyfile || !outfile) {
                 fprintf(stderr, "Error: Missing arguments for RSA encryption/decryption.\n"); print_usage(); return 1;
            }
            if (encrypt_mode) {
                rsa_encrypt_file(infile, keyfile, outfile); //
            } else {
                rsa_decrypt_file(infile, keyfile, outfile); //
            }
        }
    } else {
        fprintf(stderr, "Error: Unknown algorithm '%s'.\n", algorithm);
        print_usage();
        return 1;
    }

    printf("Operation completed successfully for %s.\n", algorithm);
    return 0;
}