// =====================================================================
// person1.c - Q9 Brute force hashing, 1st person
// GOAL : find a nonce so that SHA-256 of the 128-byte file is as close as
//        possible to 0x000...0, i.e. the SMALLEST possible hash value.
// FILE : Name;StudentID;Nonce(16 hex chars);000...0   (exactly 128 bytes)
// Based on the Person 2 program (SIMD + multithreading); only the target,
// names and the nonce position handling were changed.
// =====================================================================
#define __USE_MINGW_ANSI_STDIO 1   // make printf understand %llu / %llx on Windows (MinGW)
#include <stdint.h>                // fixed-size integers: uint8_t, uint32_t, uint64_t
#include <stdio.h>                 // printf, fopen, fread, fwrite, snprintf
#include <stdlib.h>                // strtoull, atoi
#include <string.h>                // memcpy, memset, memcmp, strchr, strlen
#include <ctype.h>                 // isxdigit, isdigit
#include <sys/stat.h>              // mkdir (to create the output folder)

#ifdef _WIN32                      // ---- Windows-only includes ----
#include <windows.h>               // Windows threads and high-resolution timer
#include <direct.h>                // _mkdir
#define MKDIR(p) _mkdir(p)         // create a folder (Windows version)
#else                              // ---- Linux / macOS includes ----
#include <unistd.h>                // sysconf() to count CPU cores
#include <pthread.h>               // POSIX threads
#include <time.h>                  // clock_gettime() for the timer
#define MKDIR(p) mkdir((p), 0755)  // create a folder (Linux/macOS version)
#endif

#ifndef LANES                      // how many nonces are hashed at the same time (SIMD width)
#define LANES 8                    // 8 x 32-bit = 256-bit AVX2 register
#endif

#ifndef CHUNK_SIZE                 // the run is split into chunks; the best result is saved after each chunk
#define CHUNK_SIZE (1ULL << 32)    // 4,294,967,296 attempts per chunk (so a crash loses little work)
#endif

// ---- Person 1 settings (used if input/person1_input.txt cannot be read) ----
#define DEFAULT_NAME  "NUR ALISHA DAMIA BINTI SHAMSUL ANUAR"   // your name (1st person)
#define DEFAULT_SID   "242UC244S4"                             // your student ID
#define INPUT_PATH    "input/person1_input.txt"                // optional file holding "Name;ID;..."
#define OUTPUT_DIR1   "output"                                 // parent output folder
#define OUTPUT_DIR2   "output/person1"                         // Person 1 output folder
#define OUTPUT_PATH   "output/person1/Assign1InputFile1.txt"   // best file found so far
#define PROGRESS_PATH "output/person1/progress.txt"            // remembers the next start nonce
#define FILE_SIZE     128                                      // the assignment file is exactly 128 bytes

// A "vector" of LANES 32-bit numbers: one operation works on all lanes at once (SIMD).
// aligned(4) avoids a known crash with AVX on Windows/MinGW at almost no speed cost.
typedef uint32_t vu __attribute__((vector_size(4 * LANES), aligned(4)));
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))   // rotate right by n bits (SHA-256 uses this a lot)

static char g_name[64] = DEFAULT_NAME;   // name used in the file
static char g_sid[64]  = DEFAULT_SID;    // student ID used in the file

// SHA-256 round constants (fixed by the standard)
static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
// SHA-256 starting values (fixed by the standard)
static const uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

static uint8_t g_block0[64];              // first 64 bytes of the file (nonce is patched in per lane)
static int     g_off;                     // byte position where the 16 nonce characters start
static int     g_wlo, g_whi;              // first/last 32-bit word of block 0 that contains nonce bytes
static vu      g_kw1[64], g_kw2[64];      // K[i]+W[i] for the 2nd data block and the padding block (constant)
static vu      g_w0const[16];             // the 16 words of block 0 (constant parts), copied to every lane

// Message schedule for a block that never changes. Done once; result = K[i]+W[i] for 64 rounds.
static void sched_kw(const uint8_t *p, uint32_t *kw) {
    uint32_t w[64];                                                   // the 64 schedule words
    for (int i = 0; i < 16; i++)                                      // first 16 words = the block bytes
        w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {                                   // expand to 64 words
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);    // SHA-256 sigma0
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);     // SHA-256 sigma1
        w[i] = w[i-16] + s0 + w[i-7] + s1;                            // new word
    }
    for (int i = 0; i < 64; i++) kw[i] = K[i] + w[i];                 // pre-add the round constant
}

// The 64 SHA-256 rounds on LANES hashes at once. s = running hash state, kw = K[i]+W[i].
static inline void rounds(vu s[8], const vu *kw) {
    vu a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];      // load the 8 state words
    for (int i = 0; i < 64; i++) {                                    // 64 rounds
        vu S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);                     // Sigma1(e)
        vu ch = (e & f) ^ (~e & g);                                   // choose function
        vu t1 = h + S1 + ch + kw[i];                                  // temp value 1
        vu S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);                     // Sigma0(a)
        vu mj = (a & b) ^ (a & c) ^ (b & c);                          // majority function
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+S0+mj;             // shift the state along
    }
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;   // add result to the state
}

// Process block 0 (the block that contains the nonce): schedule + rounds for every lane.
static inline void block0(vu s[8], const vu w16[16]) {
    vu kw[64]; vu w[64];                                              // schedule storage
    for (int i = 0; i < 16; i++) w[i] = w16[i];                       // first 16 words come from the file
    for (int i = 16; i < 64; i++) {                                   // expand to 64 words (per lane)
        vu s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        vu s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 64; i++) kw[i] = w[i] + K[i];                 // add round constants
    rounds(s, kw);                                                    // run the 64 rounds
}

// Hash LANES consecutive nonces: base, base+1, ... base+LANES-1.
// out[word][lane] = the 8 words of the SHA-256 result for each lane.
static void hash_batch(uint64_t base, uint32_t out[8][LANES]) {
    static const char hx[] = "0123456789abcdef";                      // digits for the hex nonce text
    uint32_t wv[16][LANES];                                           // message words that differ per lane
    uint8_t blk[64];                                                  // working copy of block 0
    memset(wv, 0, sizeof wv);                                         // start with zeros
    for (int l = 0; l < LANES; l++) {                                 // one pass per lane
        memcpy(blk, g_block0, 64);                                    // start from the template
        uint64_t nonce = base + l;                                    // this lane's nonce
        for (int i = 0; i < 16; i++)                                  // write the nonce as 16 hex characters
            blk[g_off + i] = hx[(nonce >> (60 - 4 * i)) & 15];
        for (int w = g_wlo; w <= g_whi; w++)                          // only the words that hold nonce bytes
            wv[w][l] = (uint32_t)blk[4*w] << 24 | (uint32_t)blk[4*w+1] << 16 | (uint32_t)blk[4*w+2] << 8 | blk[4*w+3];
    }
    vu w16[16];                                                       // the 16 message words as vectors
    for (int i = 0; i < 16; i++) {
        if (i >= g_wlo && i <= g_whi) memcpy(&w16[i], wv[i], sizeof(vu));   // per-lane words
        else w16[i] = g_w0const[i];                                         // same for every lane
    }
    vu s[8];
    for (int i = 0; i < 8; i++) s[i] = (vu){} + IV[i];                // start state = SHA-256 initial values
    block0(s, w16);                                                   // data block 1 (contains the nonce)
    rounds(s, g_kw1);                                                 // data block 2 (constant zeros)
    rounds(s, g_kw2);                                                 // block 3 = SHA-256 padding (constant)
    for (int i = 0; i < 8; i++) memcpy(out[i], &s[i], sizeof(vu));    // hand the 8 result words back
}

// Hash a single nonce (uses lane 0 of a batch). h = 8 words of the SHA-256 result.
static void hash_one(uint64_t nonce, uint32_t h[8]) {
    uint32_t out[8][LANES];                                           // batch result
    hash_batch(nonce, out);                                           // lane 0 = this nonce
    for (int i = 0; i < 8; i++) h[i] = out[i][0];                     // copy lane 0
}

// Is the 256-bit number a smaller than b? (8 words, most significant word first)
static int less256(const uint32_t a[8], const uint32_t b[8]) {
    for (int i = 0; i < 8; i++)                                       // compare word by word
        if (a[i] != b[i]) return a[i] < b[i];                         // first difference decides
    return 0;                                                         // equal -> not smaller
}

// ---- worker: one per thread, searches its own slice of the nonce range ----
typedef struct {
    uint64_t start, count;     // range for this chunk
    int id, nt;                // thread number and number of threads
    uint32_t besth[8];         // best (smallest) hash found by this thread
    uint64_t bestn;            // nonce that produced it
    int have;                  // 1 if this thread found anything
} job_t;

static void search(job_t *j) {
    memset(j->besth, 0xff, 32); j->have = 0;                          // best = biggest possible value at first
    uint64_t per = ((j->count + j->nt - 1) / j->nt + LANES - 1) / LANES * LANES;   // slice size, multiple of LANES
    uint64_t end = j->start + j->count;                               // end of the whole range
    uint64_t lo  = j->start + per * j->id;                            // this thread's first nonce
    uint64_t hi  = lo + per;                                          // this thread's end (exclusive)
    if (lo > end) lo = end;                                           // do not go past the range
    if (hi > end) hi = end;
    for (uint64_t base = lo; base < hi; base += LANES) {              // LANES nonces per step
        uint32_t out[8][LANES];
        hash_batch(base, out);                                        // hash LANES nonces together
        for (int l = 0; l < LANES; l++) {                             // look at each result
            if (base + l >= hi) continue;                             // ignore lanes beyond the requested attempts
            if (out[0][l] > j->besth[0]) continue;                    // quick reject: top word already bigger than our best
            uint32_t h[8];
            for (int i = 0; i < 8; i++) h[i] = out[i][l];             // full 256-bit hash of this lane
            if (less256(h, j->besth)) {                               // smaller than our best? (smaller = closer to 0)
                memcpy(j->besth, h, 32); j->bestn = base + l; j->have = 1;   // remember it
            }
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI worker(LPVOID p) { search((job_t *)p); return 0; }                 // thread entry (Windows)
static int cpu_count(void) { SYSTEM_INFO si; GetSystemInfo(&si); return (int)si.dwNumberOfProcessors; }
static double now_sec(void) {                                                           // seconds, high resolution
    LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}
#else
static void *worker(void *p) { search((job_t *)p); return NULL; }                       // thread entry (Linux/macOS)
static int cpu_count(void) { return (int)sysconf(_SC_NPROCESSORS_ONLN); }
static double now_sec(void) {                                                           // seconds, high resolution
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
#endif

static job_t jobs[64];                                            // one job record per thread (max 64)

// Run one chunk [start, start+count) on nt threads. Returns the index of the best job, or -1.
static int run_chunk(uint64_t start, uint64_t count, int nt) {
#ifdef _WIN32
    HANDLE th[64];
#else
    pthread_t th[64];
#endif
    for (int i = 0; i < nt; i++) {                                    // start the threads
        jobs[i] = (job_t){ .start = start, .count = count, .id = i, .nt = nt };
#ifdef _WIN32
        th[i] = CreateThread(NULL, 0, worker, &jobs[i], 0, NULL);
#else
        pthread_create(&th[i], NULL, worker, &jobs[i]);
#endif
    }
    for (int i = 0; i < nt; i++) {                                    // wait until all threads finish
#ifdef _WIN32
        WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]);
#else
        pthread_join(th[i], NULL);
#endif
    }
    int bi = -1;                                                      // pick the smallest hash among threads
    for (int i = 0; i < nt; i++)
        if (jobs[i].have && (bi < 0 || less256(jobs[i].besth, jobs[bi].besth))) bi = i;
    return bi;
}

// ---- input / output helpers ----
// Read "Name;StudentID;..." from input/person1_input.txt (keeps the defaults if it cannot be read).
static void load_input(void) {
    FILE *f = fopen(INPUT_PATH, "rb");                                // open the input file
    if (!f) return;                                                   // not there -> use defaults
    char buf[FILE_SIZE + 1]; size_t n = fread(buf, 1, FILE_SIZE, f); fclose(f);
    buf[n] = 0;                                                       // make it a C string
    char *p1 = strchr(buf, ';'); if (!p1) return;                     // end of the name
    char *p2 = strchr(p1 + 1, ';'); if (!p2) return;                  // end of the student ID
    size_t ln = (size_t)(p1 - buf), ls = (size_t)(p2 - p1 - 1);       // lengths of name and ID
    if (ln == 0 || ls == 0 || ln > 40 || ls > 40) return;             // sanity check
    memcpy(g_name, buf, ln); g_name[ln] = 0;                          // store the name
    memcpy(g_sid, p1 + 1, ls); g_sid[ls] = 0;                         // store the student ID
}

// Read the best file saved by an earlier run. Returns 1 if valid and gives its hash and nonce.
static int load_existing(const char *content, uint32_t h[8], uint64_t *nonce) {
    FILE *f = fopen(OUTPUT_PATH, "rb");                               // open the saved file
    if (!f) return 0;                                                 // none yet
    char buf[FILE_SIZE + 1]; size_t n = fread(buf, 1, FILE_SIZE + 1, f); fclose(f);
    if (n != FILE_SIZE) return 0;                                     // must be exactly 128 bytes
    if (memcmp(buf, content, g_off) != 0) return 0;                   // name and ID must match
    if (memcmp(buf + g_off + 16, content + g_off + 16, FILE_SIZE - g_off - 16) != 0) return 0;   // rest must match
    char hexs[17]; memcpy(hexs, buf + g_off, 16); hexs[16] = 0;       // the 16 nonce characters
    for (int i = 0; i < 16; i++) if (!isxdigit((unsigned char)hexs[i])) return 0;   // must all be hex
    *nonce = strtoull(hexs, NULL, 16);                                // text -> number
    hash_one(*nonce, h);                                              // its SHA-256 hash
    return 1;
}

// Write the 128-byte result file for the given nonce.
static int save_result(const char *content, uint64_t nonce) {
    char out[FILE_SIZE + 1]; memcpy(out, content, FILE_SIZE);         // start from the template
    snprintf(out + g_off, 17, "%016llx", (unsigned long long)nonce);  // patch in the nonce (16 hex digits)
    out[g_off + 16] = ';';                                            // snprintf wrote a 0 here; restore the ';'
    MKDIR(OUTPUT_DIR1); MKDIR(OUTPUT_DIR2);                           // make sure the folders exist
    FILE *f = fopen(OUTPUT_PATH, "wb");                               // "wb" = binary, so no extra newline byte
    if (!f) return 0;                                                 // cannot write
    fwrite(out, 1, FILE_SIZE, f); fclose(f);                          // exactly 128 bytes
    return 1;
}

// Remember where to continue next time.
static void write_progress(uint64_t next) {
    FILE *f = fopen(PROGRESS_PATH, "w");                              // text file
    if (!f) return;
    fprintf(f, "Next start nonce (hex): %016llx\n", (unsigned long long)next);
    fclose(f);
}

// Read an unsigned number from text; ignores commas, spaces, underscores ("104,112,568").
static int parse_number(const char *s, int base, uint64_t *v) {
    char digits[40]; int k = 0;
    for (; *s && k < 39; s++) {
        if (*s == ',' || *s == '_' || *s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') continue;   // skip separators
        if (!isxdigit((unsigned char)*s) || (base == 10 && !isdigit((unsigned char)*s))) return 0;      // invalid character
        digits[k++] = *s;
    }
    if (k == 0) return 0;                                             // nothing typed
    digits[k] = 0; *v = strtoull(digits, NULL, base);                 // text -> number
    return 1;
}

int main(int argc, char **argv) {
    uint64_t attempts = 0, start = 0;                                 // (B) number of attempts, start nonce
    int nt = 0;                                                       // number of threads (0 = auto)
    load_input();                                                     // read name/ID from the input file if present

    // (B) the user chooses the number of attempts: command line or typed
    if (argc > 1) {                                                   // usage: person1 <attempts> [start_hex] [threads]
        if (!parse_number(argv[1], 10, &attempts)) { fprintf(stderr, "Invalid number of attempts.\n"); return 1; }
        if (argc > 2 && !parse_number(argv[2], 16, &start)) { fprintf(stderr, "Invalid start nonce (hex).\n"); return 1; }
        if (argc > 3) nt = atoi(argv[3]);
    } else {                                                          // otherwise ask the user
        char line[128];
        printf("Enter number of attempts: "); fflush(stdout);
        if (!fgets(line, sizeof line, stdin) || !parse_number(line, 10, &attempts)) { fprintf(stderr, "Invalid number of attempts.\n"); return 1; }
        printf("Enter start nonce in hex (press Enter for 0): "); fflush(stdout);
        if (fgets(line, sizeof line, stdin) && line[0] != '\n' && line[0] != '\r' && !parse_number(line, 16, &start)) {
            fprintf(stderr, "Invalid start nonce (hex).\n"); return 1;
        }
    }
    if (attempts == 0) { fprintf(stderr, "Number of attempts must be greater than 0.\n"); return 1; }
    if (start + attempts < start) { fprintf(stderr, "start nonce + attempts exceeds the 64-bit nonce space.\n"); return 1; }
    if (nt <= 0) nt = cpu_count();                                    // default: one thread per CPU core
    if (nt < 1) nt = 1;
    if (nt > 64) nt = 64;

    // Build the 128-byte template: Name;StudentID;Nonce(16 hex);000...0
    char content[FILE_SIZE + 1];
    int len = snprintf(content, sizeof content, "%s;%s;%016llx;", g_name, g_sid, 0ULL);   // nonce = 0 for now
    g_off = (int)strlen(g_name) + 1 + (int)strlen(g_sid) + 1;         // where the nonce characters start
    if (len >= FILE_SIZE) { fprintf(stderr, "Input data exceeds 128 bytes.\n"); return 1; }
    if (g_off + 16 > 64) {                                            // this program assumes the nonce is inside the first 64 bytes
        fprintf(stderr, "Name + ID too long: the nonce must end within the first 64 bytes (name+ID <= 46 characters).\n");
        return 1;
    }
    memset(content + len, '0', FILE_SIZE - len); content[FILE_SIZE] = 0;   // pad with '0' characters up to 128 bytes
    g_wlo = g_off / 4;                                                // first word containing nonce bytes
    g_whi = (g_off + 15) / 4;                                         // last word containing nonce bytes
    memcpy(g_block0, content, 64);                                    // template of block 0
    uint8_t b1[64], b2[64]; memcpy(b1, content + 64, 64);             // block 1 = bytes 64..127 (constant)
    memset(b2, 0, 64); b2[0] = 0x80;                                  // block 2 = SHA-256 padding: 0x80 then zeros
    b2[62] = (FILE_SIZE * 8) >> 8; b2[63] = (FILE_SIZE * 8) & 255;    // ... and the message length in bits (1024)
    uint32_t kw[64];
    sched_kw(b1, kw); for (int i = 0; i < 64; i++) g_kw1[i] = (vu){} + kw[i];   // precompute K+W for block 1 (broadcast to all lanes)
    sched_kw(b2, kw); for (int i = 0; i < 64; i++) g_kw2[i] = (vu){} + kw[i];   // precompute K+W for block 2
    for (int i = 0; i < 16; i++) {                                    // constant words of block 0
        uint32_t w = (uint32_t)g_block0[4*i] << 24 | (uint32_t)g_block0[4*i+1] << 16 | (uint32_t)g_block0[4*i+2] << 8 | g_block0[4*i+3];
        g_w0const[i] = (vu){} + w;
    }

    printf("Name: %s | ID: %s | lanes: %d | threads: %d | attempts: %llu | start nonce: %016llx\n",
           g_name, g_sid, LANES, nt, (unsigned long long)attempts, (unsigned long long)start);

    // The best result so far: starts from the file saved by an earlier run (if any).
    uint32_t gbest[8]; uint64_t gnonce = 0; int have_best = 0;
    if (load_existing(content, gbest, &gnonce)) {
        have_best = 1;
        printf("Existing best file found: nonce %016llx\n", (unsigned long long)gnonce);
    }

    // (A) brute force, in chunks, with (C) a timer
    double t0 = now_sec();                                            // start the timer
    uint64_t done = 0;                                                // attempts finished so far
    while (done < attempts) {
        uint64_t n = attempts - done; if (n > CHUNK_SIZE) n = CHUNK_SIZE;   // size of this chunk
        int bi = run_chunk(start + done, n, nt);                      // search the chunk
        if (bi >= 0 && (!have_best || less256(jobs[bi].besth, gbest))) {    // better than everything so far?
            memcpy(gbest, jobs[bi].besth, 32); gnonce = jobs[bi].bestn; have_best = 1;
            if (!save_result(content, gnonce)) { fprintf(stderr, "Cannot write %s\n", OUTPUT_PATH); return 1; }
            printf("New best | nonce = %016llx | sha256 = ", (unsigned long long)gnonce);   // (D) show the nonce
            for (int i = 0; i < 8; i++) printf("%08x", gbest[i]);
            printf("\n");
        }
        done += n;                                                    // update the counter
        write_progress(start + done);                                 // remember where to continue
        printf("Progress: %llu / %llu attempts | %.1f s\n", (unsigned long long)done, (unsigned long long)attempts, now_sec() - t0);
        fflush(stdout);
    }
    double el = now_sec() - t0;                                       // total time spent

    if (!have_best) { puts("No result."); return 1; }
    printf("\nBest nonce : %016llx\nBest SHA-256: ", (unsigned long long)gnonce);   // (D) final nonce
    for (int i = 0; i < 8; i++) printf("%08x", gbest[i]);
    printf("\nTime       : %.3f s  (%.2f MH/s)\n", el, attempts / el / 1e6);        // (C) time and speed
    printf("Best file  : %s\n", OUTPUT_PATH);
    printf("Next start nonce (hex): %016llx\n", (unsigned long long)(start + attempts));   // use this next run
    return 0;
}