/*
 * Name: Tan Yi Ling
 * Student ID: 242UC244PD
 * Assignment: Cryptography Q9 - Brute Force Hashing
 * Part: Person 2
 */

// Use the C-style printf format on Windows (MinGW)
#define __USE_MINGW_ANSI_STDIO 1
// Fixed-size number types, e.g. uint32_t
#include <stdint.h>
// Input and output: printf, fopen
#include <stdio.h>
// General tools: atoi, strtoull
#include <stdlib.h>
// String and memory tools: memcpy, strlen
#include <string.h>
// Character checks: isdigit, isxdigit
#include <ctype.h>
// Folder functions: mkdir
#include <sys/stat.h>

// If we compile on Windows
#ifdef _WIN32
// Windows threads and timer
#include <windows.h>
// Windows folder function
#include <direct.h>
// MKDIR means "create a folder" on Windows
#define MKDIR(p) _mkdir(p)
// Otherwise (Linux / Mac)
#else
// System functions, e.g. CPU count
#include <unistd.h>
// Threads on Linux / Mac
#include <pthread.h>
// Timer on Linux / Mac
#include <time.h>
// MKDIR means "create a folder" with normal permission
#define MKDIR(p) mkdir((p), 0755)
// End of the system check
#endif

// If LANES is not set yet
#ifndef LANES
// Hash 8 nonces at the same time (SIMD)
#define LANES 8
// End of check
#endif

// default Person 2 information (overridden by input/person2_input.txt when readable)
// Default name
#define DEFAULT_NAME "Tan Yi Ling"
// Default student ID
#define DEFAULT_SID  "242UC244PD"
// Path of the input file
#define INPUT_PATH   "input/person2_input.txt"
// Main output folder
#define OUTPUT_DIR1  "output"
// My output folder
#define OUTPUT_DIR2  "output/person2"
// Path of the result file
#define OUTPUT_PATH  "output/person2/Assign1InputFile2.txt"
// The file must be exactly 128 bytes
#define FILE_SIZE 128

// aligned(4): the compiler uses unaligned vector loads/stores, which avoids a known
// stack-alignment crash of AVX code on Windows (MinGW) at almost no speed cost.
// vu = a vector holding 8 numbers of 32 bits
typedef uint32_t vu __attribute__((vector_size(4 * LANES), aligned(4)));
// Rotate the bits of x to the right by n
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

// Store the name
static char g_name[64] = DEFAULT_NAME;
// Store the student ID
static char g_sid[64]  = DEFAULT_SID;

// K = the 64 fixed constants of SHA-256
static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
// IV = the 8 starting hash values of SHA-256
static const uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

// The first 64 bytes of the file (holds the nonce)
static uint8_t  g_block0[64];       // template of block 0 (nonce digits patched per lane)
// Position where the nonce starts
static int      g_off;              // offset of the nonce in the file
// Ready-made values for block 2 and block 3 (they never change)
static vu       g_kw1[64], g_kw2[64]; // K[i]+W[i] for the two constant blocks, broadcast
// Block 1 words, copied into all 8 lanes
static vu       g_w0const[16];

// scalar schedule, only used once to prepare the constant blocks
// Prepare K + W for one fixed block
static void sched_kw(const uint8_t *p, uint32_t *kw) {
    // W = the 64 words of the message schedule
    uint32_t w[64];
    // First 16 words: join every 4 bytes into one word
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i]<<24 | p[4*i+1]<<16 | p[4*i+2]<<8 | p[4*i+3];
    // Make the other 48 words
    for (int i = 16; i < 64; i++) {
        // s0 = mix the bits of an older word
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        // s1 = mix the bits of a recent word
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        // New word = old words + s0 + s1
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    // Add K to W now, to save time later
    for (int i = 0; i < 64; i++) kw[i] = K[i] + w[i];
}

// SHA-256 compression: 64 rounds, for 8 lanes together
static inline void rounds(vu s[8], const vu *kw) {
    // Copy the current hash into 8 working variables
    vu a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
    // Do 64 rounds
    for (int i = 0; i < 64; i++) {
        // S1 = mix the bits of e
        vu S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        // ch = e chooses bits from f or g
        vu ch = (e & f) ^ (~e & g);
        // t1 = first temporary sum
        vu t1 = h + S1 + ch + kw[i];
        // S0 = mix the bits of a
        vu S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        // mj = majority bit of a, b, c
        vu mj = (a & b) ^ (a & c) ^ (b & c);
        // Shift all variables by one step and add the new values
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+S0+mj;
    }
    // Add the result back into the hash
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

// Process block 1 (it changes with every nonce)
static inline void block0(vu s[8], const vu w16[16]) {
    // kw = K + W, w = message schedule
    vu kw[64]; vu w[64];
    // Copy the first 16 words
    for (int i = 0; i < 16; i++) w[i] = w16[i];
    // Make the other 48 words
    for (int i = 16; i < 64; i++) {
        // s0 = mix the bits of an older word
        vu s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        // s1 = mix the bits of a recent word
        vu s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        // New word = old words + s0 + s1
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    // Add the constants K
    for (int i = 0; i < 64; i++) kw[i] = w[i] + K[i];
    // Run the 64 rounds
    rounds(s, kw);
}


// Hash LANES consecutive nonces (base, base+1, ...). out[word][lane] = SHA-256 words.
// Hash 8 nonces in one call
static void hash_batch(uint64_t base, uint32_t out[8][LANES]) {
    // Characters used to write hex
    static const char hx[] = "0123456789abcdef";
    // Words of block 1 for each lane
    uint32_t wv[16][LANES];
    // Temporary 64-byte block
    uint8_t blk[64];
    // Set all words to 0
    for (int i = 0; i < 16; i++) for (int l = 0; l < LANES; l++) wv[i][l] = 0;
    // Prepare each lane
    for (int l = 0; l < LANES; l++) {
        // Copy the block template
        memcpy(blk, g_block0, 64);
        // Each lane gets the next nonce
        uint64_t nonce = base + l;
        // Write the nonce as 16 hex characters into the block
        for (int i = 0; i < 16; i++) blk[g_off + i] = hx[(nonce >> (60 - 4 * i)) & 15];
        // Only words 5 to 9 are different between lanes
        for (int w = 5; w <= 9; w++)      // only words 5..9 (bytes 20..39) contain the nonce
            // Join 4 bytes into one word
            wv[w][l] = (uint32_t)blk[4*w] << 24 | blk[4*w+1] << 16 | blk[4*w+2] << 8 | blk[4*w+3];
    }
    // The 16 input words as vectors
    vu w16[16];
    // Fill all 16 words
    for (int i = 0; i < 16; i++) {
        // Words 5-9 use lane values, the others use fixed values
        if (i >= 5 && i <= 9) memcpy(&w16[i], wv[i], sizeof(vu)); else w16[i] = g_w0const[i];
    }
    // Start every lane with the initial hash values
    vu s[8]; for (int i = 0; i < 8; i++) s[i] = (vu){} + IV[i];
    // Hash the first 64 bytes
    block0(s, w16);        // block 1: contains the nonce
    // Hash the second 64 bytes
    rounds(s, g_kw1);      // block 2: constant padding zeros
    // Hash the padding block
    rounds(s, g_kw2);      // block 3: SHA-256 padding
    // Copy the final hashes to the output
    for (int i = 0; i < 8; i++) memcpy(out[i], &s[i], sizeof(vu));
}

// ---- 256-bit helpers (8 big-endian 32-bit words) ----
// d = |h - 0x8000...0|
// Find how far hash h is from the target
static void dist(const uint32_t h[8], uint32_t d[8]) {
    // Target = 0x8000...000
    uint32_t t[8] = {0x80000000u,0,0,0,0,0,0,0};
    // a = bigger number, b = smaller number (set below)
    const uint32_t *a = h, *b = t; int cmp = 0;
    // Compare h with the target, from the highest word
    for (int i = 0; i < 8; i++) if (h[i] != t[i]) { cmp = h[i] > t[i] ? 1 : -1; break; }
    // If h is smaller, swap so we never get a negative result
    if (cmp < 0) { a = t; b = h; }
    // br = borrow
    int64_t br = 0;
    // Subtract from the lowest word to the highest
    for (int i = 7; i >= 0; i--) {
        // Subtract one word and the borrow
        int64_t v = (int64_t)a[i] - (int64_t)b[i] - br;
        // If negative, borrow from the next word
        if (v < 0) { v += 4294967296LL; br = 1; } else br = 0;
        // Save this word of the distance
        d[i] = (uint32_t)v;
    }
}
// Is distance a smaller than distance b?
static int dless(const uint32_t a[8], const uint32_t b[8]) {
    // The first different word decides
    for (int i = 0; i < 8; i++) if (a[i] != b[i]) return a[i] < b[i];
    // They are equal, so not smaller
    return 0;
}

// ---- brute force worker ----
// Job of one thread: its range and its best result
typedef struct { uint64_t start, count; int id, nt; uint32_t bestd[8], besth[8]; uint64_t bestn; int have; } job_t;

// One thread searches its own part
static void search(job_t *j) {
    // Start with the biggest distance, no result yet
    memset(j->bestd, 0xff, 32); j->have = 0;
    // Numbers per thread: round up so no nonce is missed
    uint64_t per = ((j->count + j->nt - 1) / j->nt + LANES - 1) / LANES * LANES;
    // First nonce of this thread
    uint64_t lo  = j->start + per * j->id;
    // End of the whole search
    uint64_t end = j->start + j->count;
    // End of this thread, without going past the total
    uint64_t hi  = lo + per; if (hi > end) hi = end; if (lo > end) lo = end;
    // Loop 8 nonces at a time
    for (uint64_t base = lo; base < hi; base += LANES) {
        // Place for 8 hash results
        uint32_t out[8][LANES];
        // Hash 8 nonces
        hash_batch(base, out);
        // Check each result
        for (int l = 0; l < LANES; l++) {
            // Skip nonces outside the range
            if (base + l >= hi) continue;       // last batch: ignore lanes beyond the requested attempts
            // First word of the hash
            uint32_t h0 = out[0][l];
            // Rough distance using only the first word
            uint32_t top = h0 >= 0x80000000u ? h0 - 0x80000000u : 0x80000000u - h0;
            // Too far from the target, so skip it (saves time)
            if ((uint64_t)top > (uint64_t)j->bestd[0] + 1) continue;   // quick filter on the top word
            // Full hash and full distance
            uint32_t h[8], d[8];
            // Take the hash of this lane
            for (int i = 0; i < 8; i++) h[i] = out[i][l];
            // Calculate the exact distance
            dist(h, d);
            // If closer than the best, save distance, hash and nonce
            if (dless(d, j->bestd)) { memcpy(j->bestd, d, 32); memcpy(j->besth, h, 32); j->bestn = base + l; j->have = 1; }
        }
    }
}

// Windows version
#ifdef _WIN32
// Thread function: run the search
static DWORD WINAPI worker(LPVOID p) { search((job_t *)p); return 0; }
// Get the number of CPU threads
static int cpu_count(void) { SYSTEM_INFO si; GetSystemInfo(&si); return (int)si.dwNumberOfProcessors; }
// Get the current time in seconds
static double now_sec(void) {
    // Read the timer speed and the timer count
    LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    // Count divided by speed = seconds
    return (double)c.QuadPart / (double)f.QuadPart;
}
// Linux / Mac version
#else
// Thread function: run the search
static void *worker(void *p) { search((job_t *)p); return NULL; }
// Get the number of CPU threads
static int cpu_count(void) { return (int)sysconf(_SC_NPROCESSORS_ONLN); }
// Get the current time in seconds
static double now_sec(void) {
    // Read a clock that only moves forward
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    // Seconds plus nanoseconds
    return t.tv_sec + t.tv_nsec / 1e9;
}
// End of system-specific code
#endif

// ---- input / output helpers ----
// read "Name;StudentID;..." from input/person2_input.txt (keeps the defaults if unreadable)
// Read name and ID from the input file
static void load_input(void) {
    // Open the input file
    FILE *f = fopen(INPUT_PATH, "rb");
    // No file: keep the default values
    if (!f) return;
    // Read up to 128 bytes, then close
    char buf[FILE_SIZE + 1]; size_t n = fread(buf, 1, FILE_SIZE, f); fclose(f);
    // Mark the end of the text
    buf[n] = 0;
    // Find the first ';' (end of name)
    char *p1 = strchr(buf, ';'); if (!p1) return;
    // Find the second ';' (end of ID)
    char *p2 = strchr(p1 + 1, ';'); if (!p2) return;
    // Length of the name and of the ID
    size_t ln = (size_t)(p1 - buf), ls = (size_t)(p2 - p1 - 1);
    // Empty or too long: keep the defaults
    if (ln == 0 || ls == 0 || ln > 40 || ls > 40) return;
    // Save the name
    memcpy(g_name, buf, ln); g_name[ln] = 0;
    // Save the ID
    memcpy(g_sid, p1 + 1, ls); g_sid[ls] = 0;
}

// distance of the file already saved in OUTPUT_PATH (returns 0 if missing / not valid)
// Get the distance of the result saved before
static int existing_distance(uint32_t d[8], const char *prefix) {
    // Open the old result file
    FILE *f = fopen(OUTPUT_PATH, "rb");
    // No old file
    if (!f) return 0;
    // Read the old file, then close
    char buf[FILE_SIZE + 1]; size_t n = fread(buf, 1, FILE_SIZE + 1, f); fclose(f);
    // Wrong size or wrong name/ID: ignore it
    if (n != FILE_SIZE || memcmp(buf, prefix, g_off) != 0) return 0;
    // Take the old nonce (16 hex characters)
    char hexs[17]; memcpy(hexs, buf + g_off, 16); hexs[16] = 0;
    // Make sure they are all hex characters
    for (int i = 0; i < 16; i++) if (!isxdigit((unsigned char)hexs[i])) return 0;
    // Place for the hash
    uint32_t out[8][LANES], h[8];
    // Hash the old nonce again
    hash_batch(strtoull(hexs, NULL, 16), out);
    // Take the result of the first lane
    for (int i = 0; i < 8; i++) h[i] = out[i][0];
    // Calculate its distance
    dist(h, d);
    // An old result was found
    return 1;
}

// read an unsigned number from text, ignoring commas / spaces / underscores ("104,112,568")
// Turn text into a number
static int parse_number(const char *s, int base, uint64_t *v) {
    // Clean digits are stored here
    char digits[40]; int k = 0;
    // Read one character at a time
    for (; *s && k < 39; s++) {
        // Ignore commas, underscores and spaces
        if (*s == ',' || *s == '_' || *s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') continue;
        // Reject invalid characters
        if (!isxdigit((unsigned char)*s) || (base == 10 && !isdigit((unsigned char)*s))) return 0;
        // Keep the digit
        digits[k++] = *s;
    }
    // No digits: invalid
    if (k == 0) return 0;
    // Convert the digits into a number
    digits[k] = 0; *v = strtoull(digits, NULL, base);
    // Success
    return 1;
}

// The program starts here
int main(int argc, char **argv) {
    // Number of nonces to try, and the first nonce
    uint64_t attempts = 0, start = 0;
    // Number of threads (0 = automatic)
    int nt = 0;
    // Load name and ID
    load_input();

    // (B) number of attempts: from the command line or typed by the user
    // If values are given in the command line
    if (argc > 1) {
        // 1st value: number of attempts
        if (!parse_number(argv[1], 10, &attempts)) { fprintf(stderr, "Invalid number of attempts.\n"); return 1; }
        // 2nd value (optional): start nonce in hex
        if (argc > 2 && !parse_number(argv[2], 16, &start)) { fprintf(stderr, "Invalid start nonce (hex).\n"); return 1; }
        // 3rd value (optional): number of threads
        if (argc > 3) nt = atoi(argv[3]);
    // Otherwise, ask the user
    } else {
        // Buffer for the typed text
        char line[128];
        // Ask for the number of attempts
        printf("Enter number of attempts: ");
        // Show the message immediately
        fflush(stdout);
        // Read and check the number
        if (!fgets(line, sizeof line, stdin) || !parse_number(line, 10, &attempts)) { fprintf(stderr, "Invalid number of attempts.\n"); return 1; }
        // Ask for the start nonce
        printf("Enter start nonce in hex (press Enter for 0): ");
        // Show the message immediately
        fflush(stdout);
        // If something was typed, it must be valid hex
        if (fgets(line, sizeof line, stdin) && line[0] != '\n' && line[0] != '\r' && !parse_number(line, 16, &start)) {
            // Show an error and stop
            fprintf(stderr, "Invalid start nonce (hex).\n"); return 1;
        }
    }
    // Attempts cannot be 0
    if (attempts == 0) { fprintf(stderr, "Number of attempts must be greater than 0.\n"); return 1; }
    // The range must fit in 64 bits (overflow check)
    if (start + attempts < start) { fprintf(stderr, "start nonce + attempts exceeds the 64-bit nonce space.\n"); return 1; }
    // Use all CPU threads by default
    if (nt <= 0) nt = cpu_count();
    // At least 1 thread
    if (nt < 1) nt = 1;
    // At most 64 threads
    if (nt > 64) nt = 64;

    // build the 128-byte file template: Name;StudentID;Nonce(16 hex);000...0
    // The 128-byte file content
    char content[FILE_SIZE + 1];
    // Write "Name;ID;0000000000000000;"
    int len = snprintf(content, sizeof content, "%s;%s;%016llx;", g_name, g_sid, 0ULL);
    // Position of the nonce = after name, ID and two ';'
    g_off = (int)strlen(g_name) + 1 + (int)strlen(g_sid) + 1;
    // Stop if the data is too long
    if (len >= FILE_SIZE) { fprintf(stderr, "Input data exceeds 128 bytes.\n"); return 1; }
    // Fill the rest of the file with '0'
    memset(content + len, '0', FILE_SIZE - len); content[FILE_SIZE] = 0;
    // Save block 1 as the template
    memcpy(g_block0, content, 64);
    // b1 = second 64 bytes of the file
    uint8_t b1[64], b2[64]; memcpy(b1, content + 64, 64);
    // b2 = padding block: 0x80, zeros, then the length in bits (1024)
    memset(b2, 0, 64); b2[0] = 0x80; b2[62] = (FILE_SIZE * 8) >> 8; b2[63] = (FILE_SIZE * 8) & 255;
    // Temporary K + W values
    uint32_t kw[64];
    // Prepare block 2 once, copy to all lanes
    sched_kw(b1, kw); for (int i = 0; i < 64; i++) g_kw1[i] = (vu){} + kw[i];
    // Prepare block 3 once, copy to all lanes
    sched_kw(b2, kw); for (int i = 0; i < 64; i++) g_kw2[i] = (vu){} + kw[i];
    // Go through the 16 words of block 1
    for (int i = 0; i < 16; i++) {
        // Join 4 bytes into one word
        uint32_t w = (uint32_t)g_block0[4*i] << 24 | g_block0[4*i+1] << 16 | g_block0[4*i+2] << 8 | g_block0[4*i+3];
        // Copy the word to all lanes
        g_w0const[i] = (vu){} + w;
    }

    // Show the search settings
    printf("Name: %s | ID: %s | lanes: %d | threads: %d | attempts: %llu | start nonce: %016llx\n",
           g_name, g_sid, LANES, nt, (unsigned long long)attempts, (unsigned long long)start);

    // (A) brute force + (C) timer
    // One job for each thread
    static job_t jobs[64];
// Windows
#ifdef _WIN32
    // Thread handles on Windows
    HANDLE th[64];
// Linux / Mac
#else
    // Thread IDs on Linux / Mac
    pthread_t th[64];
// End of check
#endif
    // Start the timer
    double t0 = now_sec();
    // Create the threads
    for (int i = 0; i < nt; i++) {
        // Give each thread its job
        jobs[i] = (job_t){ .start = start, .count = attempts, .id = i, .nt = nt };
// Windows
#ifdef _WIN32
        // Start a Windows thread
        th[i] = CreateThread(NULL, 0, worker, &jobs[i], 0, NULL);
// Linux / Mac
#else
        // Start a Linux / Mac thread
        pthread_create(&th[i], NULL, worker, &jobs[i]);
// End of check
#endif
    }
    // Wait for every thread to finish
    for (int i = 0; i < nt; i++) {
// Windows
#ifdef _WIN32
        // Wait, then close the thread
        WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]);
// Linux / Mac
#else
        // Wait for the thread
        pthread_join(th[i], NULL);
// End of check
#endif
    }
    // Time used = now - start time
    double el = now_sec() - t0;

    // Index of the best thread (-1 = none)
    int bi = -1;
    // Find the thread with the smallest distance
    for (int i = 0; i < nt; i++) if (jobs[i].have && (bi < 0 || dless(jobs[i].bestd, jobs[bi].bestd))) bi = i;
    // Stop if nothing was found
    if (bi < 0) { puts("No result."); return 1; }

    // (D) display the nonce
    // Show the best nonce
    printf("Nonce   : %016llx\nSHA-256 : ", (unsigned long long)jobs[bi].bestn);
    // Show its hash
    for (int i = 0; i < 8; i++) printf("%08x", jobs[bi].besth[i]);
    // Label for the distance
    printf("\nDistance: ");
    // Show the distance from the target
    for (int i = 0; i < 8; i++) printf("%08x", jobs[bi].bestd[i]);
    // Show time and speed (million hashes per second)
    printf("\nTime    : %.3f s  (%.2f MH/s)\n", el, attempts / el / 1e6);

    // save to output/person2/Assign1InputFile2.txt (only if closer than the file already there)
    // Distance of the old result
    uint32_t oldd[8];
    // If the old result is equal or better
    if (existing_distance(oldd, content) && !dless(jobs[bi].bestd, oldd)) {
        // Do not overwrite it
        printf("Not saved: %s already holds a result that is equal or closer to the target.\n", OUTPUT_PATH);
        // End the program
        return 0;
    }
    // Copy the file template
    char out[FILE_SIZE + 1]; memcpy(out, content, FILE_SIZE);
    // Put the best nonce into the file
    snprintf(out + g_off, 17, "%016llx", (unsigned long long)jobs[bi].bestn); out[g_off + 16] = ';';
    // Create the output folders
    MKDIR(OUTPUT_DIR1); MKDIR(OUTPUT_DIR2);
    // Open the result file for writing
    FILE *f = fopen(OUTPUT_PATH, "wb");
    // Show an error if it cannot open
    if (!f) { fprintf(stderr, "Cannot write %s\n", OUTPUT_PATH); return 1; }
    // Write 128 bytes, then close
    fwrite(out, 1, FILE_SIZE, f); fclose(f);
    // Tell the user it is saved
    printf("Saved   : %s\n", OUTPUT_PATH);
    // Program finished successfully
    return 0;
}