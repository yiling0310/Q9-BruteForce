
#define __USE_MINGW_ANSI_STDIO 1
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#define MKDIR(p) mkdir((p), 0755)
#endif

#ifndef LANES
#define LANES 8
#endif

// default Person 2 information (overridden by input/person2_input.txt when readable)
#define DEFAULT_NAME "Tan Yi Ling"
#define DEFAULT_SID  "242UC244PD"
#define INPUT_PATH   "input/person2_input.txt"
#define OUTPUT_DIR1  "output"
#define OUTPUT_DIR2  "output/person2"
#define OUTPUT_PATH  "output/person2/Assign1InputFile2.txt"
#define FILE_SIZE 128

// aligned(4): the compiler uses unaligned vector loads/stores, which avoids a known
// stack-alignment crash of AVX code on Windows (MinGW) at almost no speed cost.
typedef uint32_t vu __attribute__((vector_size(4 * LANES), aligned(4)));
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static char g_name[64] = DEFAULT_NAME;
static char g_sid[64]  = DEFAULT_SID;

static const uint32_t K[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static const uint32_t IV[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                               0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};

static uint8_t  g_block0[64];       // template of block 0 (nonce digits patched per lane)
static int      g_off;              // offset of the nonce in the file
static vu       g_kw1[64], g_kw2[64]; // K[i]+W[i] for the two constant blocks, broadcast
static vu       g_w0const[16];

// scalar schedule, only used once to prepare the constant blocks
static void sched_kw(const uint8_t *p, uint32_t *kw) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i]<<24 | p[4*i+1]<<16 | p[4*i+2]<<8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 64; i++) kw[i] = K[i] + w[i];
}

static inline void rounds(vu s[8], const vu *kw) {
    vu a=s[0],b=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];
    for (int i = 0; i < 64; i++) {
        vu S1 = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        vu ch = (e & f) ^ (~e & g);
        vu t1 = h + S1 + ch + kw[i];
        vu S0 = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        vu mj = (a & b) ^ (a & c) ^ (b & c);
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+S0+mj;
    }
    s[0]+=a; s[1]+=b; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;
}

static inline void block0(vu s[8], const vu w16[16]) {
    vu kw[64]; vu w[64];
    for (int i = 0; i < 16; i++) w[i] = w16[i];
    for (int i = 16; i < 64; i++) {
        vu s0 = ROR(w[i-15],7) ^ ROR(w[i-15],18) ^ (w[i-15] >> 3);
        vu s1 = ROR(w[i-2],17) ^ ROR(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    for (int i = 0; i < 64; i++) kw[i] = w[i] + K[i];
    rounds(s, kw);
}


// Hash LANES consecutive nonces (base, base+1, ...). out[word][lane] = SHA-256 words.
static void hash_batch(uint64_t base, uint32_t out[8][LANES]) {
    static const char hx[] = "0123456789abcdef";
    uint32_t wv[16][LANES];
    uint8_t blk[64];
    for (int i = 0; i < 16; i++) for (int l = 0; l < LANES; l++) wv[i][l] = 0;
    for (int l = 0; l < LANES; l++) {
        memcpy(blk, g_block0, 64);
        uint64_t nonce = base + l;
        for (int i = 0; i < 16; i++) blk[g_off + i] = hx[(nonce >> (60 - 4 * i)) & 15];
        for (int w = 5; w <= 9; w++)      // only words 5..9 (bytes 20..39) contain the nonce
            wv[w][l] = (uint32_t)blk[4*w] << 24 | blk[4*w+1] << 16 | blk[4*w+2] << 8 | blk[4*w+3];
    }
    vu w16[16];
    for (int i = 0; i < 16; i++) {
        if (i >= 5 && i <= 9) memcpy(&w16[i], wv[i], sizeof(vu)); else w16[i] = g_w0const[i];
    }
    vu s[8]; for (int i = 0; i < 8; i++) s[i] = (vu){} + IV[i];
    block0(s, w16);        // block 1: contains the nonce
    rounds(s, g_kw1);      // block 2: constant padding zeros
    rounds(s, g_kw2);      // block 3: SHA-256 padding
    for (int i = 0; i < 8; i++) memcpy(out[i], &s[i], sizeof(vu));
}

// ---- 256-bit helpers (8 big-endian 32-bit words) ----
// d = |h - 0x8000...0|
static void dist(const uint32_t h[8], uint32_t d[8]) {
    uint32_t t[8] = {0x80000000u,0,0,0,0,0,0,0};
    const uint32_t *a = h, *b = t; int cmp = 0;
    for (int i = 0; i < 8; i++) if (h[i] != t[i]) { cmp = h[i] > t[i] ? 1 : -1; break; }
    if (cmp < 0) { a = t; b = h; }
    int64_t br = 0;
    for (int i = 7; i >= 0; i--) {
        int64_t v = (int64_t)a[i] - (int64_t)b[i] - br;
        if (v < 0) { v += 4294967296LL; br = 1; } else br = 0;
        d[i] = (uint32_t)v;
    }
}
static int dless(const uint32_t a[8], const uint32_t b[8]) {
    for (int i = 0; i < 8; i++) if (a[i] != b[i]) return a[i] < b[i];
    return 0;
}

// ---- brute force worker ----
typedef struct { uint64_t start, count; int id, nt; uint32_t bestd[8], besth[8]; uint64_t bestn; int have; } job_t;

static void search(job_t *j) {
    memset(j->bestd, 0xff, 32); j->have = 0;
    uint64_t per = (j->count / j->nt + LANES - 1) / LANES * LANES;
    uint64_t lo  = j->start + per * j->id;
    uint64_t end = j->start + j->count;
    uint64_t hi  = lo + per; if (hi > end) hi = end; if (lo > end) lo = end;
    for (uint64_t base = lo; base < hi; base += LANES) {
        uint32_t out[8][LANES];
        hash_batch(base, out);
        for (int l = 0; l < LANES; l++) {
            if (base + l >= hi) continue;       // last batch: ignore lanes beyond the requested attempts
            uint32_t h0 = out[0][l];
            uint32_t top = h0 >= 0x80000000u ? h0 - 0x80000000u : 0x80000000u - h0;
            if ((uint64_t)top > (uint64_t)j->bestd[0] + 1) continue;   // quick filter on the top word
            uint32_t h[8], d[8];
            for (int i = 0; i < 8; i++) h[i] = out[i][l];
            dist(h, d);
            if (dless(d, j->bestd)) { memcpy(j->bestd, d, 32); memcpy(j->besth, h, 32); j->bestn = base + l; j->have = 1; }
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI worker(LPVOID p) { search((job_t *)p); return 0; }
static int cpu_count(void) { SYSTEM_INFO si; GetSystemInfo(&si); return (int)si.dwNumberOfProcessors; }
static double now_sec(void) {
    LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
}
#else
static void *worker(void *p) { search((job_t *)p); return NULL; }
static int cpu_count(void) { return (int)sysconf(_SC_NPROCESSORS_ONLN); }
static double now_sec(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
#endif

// ---- input / output helpers ----
// read "Name;StudentID;..." from input/person2_input.txt (keeps the defaults if unreadable)
static void load_input(void) {
    FILE *f = fopen(INPUT_PATH, "rb");
    if (!f) return;
    char buf[FILE_SIZE + 1]; size_t n = fread(buf, 1, FILE_SIZE, f); fclose(f);
    buf[n] = 0;
    char *p1 = strchr(buf, ';'); if (!p1) return;
    char *p2 = strchr(p1 + 1, ';'); if (!p2) return;
    size_t ln = (size_t)(p1 - buf), ls = (size_t)(p2 - p1 - 1);
    if (ln == 0 || ls == 0 || ln > 40 || ls > 40) return;
    memcpy(g_name, buf, ln); g_name[ln] = 0;
    memcpy(g_sid, p1 + 1, ls); g_sid[ls] = 0;
}

// distance of the file already saved in OUTPUT_PATH (returns 0 if missing / not valid)
static int existing_distance(uint32_t d[8], const char *prefix) {
    FILE *f = fopen(OUTPUT_PATH, "rb");
    if (!f) return 0;
    char buf[FILE_SIZE + 1]; size_t n = fread(buf, 1, FILE_SIZE + 1, f); fclose(f);
    if (n != FILE_SIZE || memcmp(buf, prefix, g_off) != 0) return 0;
    char hexs[17]; memcpy(hexs, buf + g_off, 16); hexs[16] = 0;
    for (int i = 0; i < 16; i++) if (!isxdigit((unsigned char)hexs[i])) return 0;
    uint32_t out[8][LANES], h[8];
    hash_batch(strtoull(hexs, NULL, 16), out);
    for (int i = 0; i < 8; i++) h[i] = out[i][0];
    dist(h, d);
    return 1;
}

// read an unsigned number from text, ignoring commas / spaces / underscores ("104,112,568")
static int parse_number(const char *s, int base, uint64_t *v) {
    char digits[40]; int k = 0;
    for (; *s && k < 39; s++) {
        if (*s == ',' || *s == '_' || *s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') continue;
        if (!isxdigit((unsigned char)*s) || (base == 10 && !isdigit((unsigned char)*s))) return 0;
        digits[k++] = *s;
    }
    if (k == 0) return 0;
    digits[k] = 0; *v = strtoull(digits, NULL, base);
    return 1;
}

int main(int argc, char **argv) {
    uint64_t attempts = 0, start = 0;
    int nt = 0;
    load_input();

    // (B) number of attempts: from the command line or typed by the user
    if (argc > 1) {
        if (!parse_number(argv[1], 10, &attempts)) { fprintf(stderr, "Invalid number of attempts.\n"); return 1; }
        if (argc > 2 && !parse_number(argv[2], 16, &start)) { fprintf(stderr, "Invalid start nonce (hex).\n"); return 1; }
        if (argc > 3) nt = atoi(argv[3]);
    } else {
        char line[128];
        printf("Enter number of attempts: ");
        fflush(stdout);
        if (!fgets(line, sizeof line, stdin) || !parse_number(line, 10, &attempts)) { fprintf(stderr, "Invalid number of attempts.\n"); return 1; }
        printf("Enter start nonce in hex (press Enter for 0): ");
        fflush(stdout);
        if (fgets(line, sizeof line, stdin) && line[0] != '\n' && line[0] != '\r' && !parse_number(line, 16, &start)) {
            fprintf(stderr, "Invalid start nonce (hex).\n"); return 1;
        }
    }
    if (attempts == 0) { fprintf(stderr, "Number of attempts must be greater than 0.\n"); return 1; }
    if (start + attempts < start) { fprintf(stderr, "start nonce + attempts exceeds the 64-bit nonce space.\n"); return 1; }
    if (nt <= 0) nt = cpu_count();
    if (nt < 1) nt = 1;
    if (nt > 64) nt = 64;

    // build the 128-byte file template: Name;StudentID;Nonce(16 hex);000...0
    char content[FILE_SIZE + 1];
    int len = snprintf(content, sizeof content, "%s;%s;%016llx;", g_name, g_sid, 0ULL);
    g_off = (int)strlen(g_name) + 1 + (int)strlen(g_sid) + 1;
    if (len >= FILE_SIZE) { fprintf(stderr, "Input data exceeds 128 bytes.\n"); return 1; }
    memset(content + len, '0', FILE_SIZE - len); content[FILE_SIZE] = 0;
    memcpy(g_block0, content, 64);
    uint8_t b1[64], b2[64]; memcpy(b1, content + 64, 64);
    memset(b2, 0, 64); b2[0] = 0x80; b2[62] = (FILE_SIZE * 8) >> 8; b2[63] = (FILE_SIZE * 8) & 255;
    uint32_t kw[64];
    sched_kw(b1, kw); for (int i = 0; i < 64; i++) g_kw1[i] = (vu){} + kw[i];
    sched_kw(b2, kw); for (int i = 0; i < 64; i++) g_kw2[i] = (vu){} + kw[i];
    for (int i = 0; i < 16; i++) {
        uint32_t w = (uint32_t)g_block0[4*i] << 24 | g_block0[4*i+1] << 16 | g_block0[4*i+2] << 8 | g_block0[4*i+3];
        g_w0const[i] = (vu){} + w;
    }

    printf("Name: %s | ID: %s | lanes: %d | threads: %d | attempts: %llu | start nonce: %016llx\n",
           g_name, g_sid, LANES, nt, (unsigned long long)attempts, (unsigned long long)start);

    // (A) brute force + (C) timer
    static job_t jobs[64];
#ifdef _WIN32
    HANDLE th[64];
#else
    pthread_t th[64];
#endif
    double t0 = now_sec();
    for (int i = 0; i < nt; i++) {
        jobs[i] = (job_t){ .start = start, .count = attempts, .id = i, .nt = nt };
#ifdef _WIN32
        th[i] = CreateThread(NULL, 0, worker, &jobs[i], 0, NULL);
#else
        pthread_create(&th[i], NULL, worker, &jobs[i]);
#endif
    }
    for (int i = 0; i < nt; i++) {
#ifdef _WIN32
        WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]);
#else
        pthread_join(th[i], NULL);
#endif
    }
    double el = now_sec() - t0;

    int bi = -1;
    for (int i = 0; i < nt; i++) if (jobs[i].have && (bi < 0 || dless(jobs[i].bestd, jobs[bi].bestd))) bi = i;
    if (bi < 0) { puts("No result."); return 1; }

    // (D) display the nonce
    printf("Nonce   : %016llx\nSHA-256 : ", (unsigned long long)jobs[bi].bestn);
    for (int i = 0; i < 8; i++) printf("%08x", jobs[bi].besth[i]);
    printf("\nDistance: ");
    for (int i = 0; i < 8; i++) printf("%08x", jobs[bi].bestd[i]);
    printf("\nTime    : %.3f s  (%.2f MH/s)\n", el, attempts / el / 1e6);

    // save to output/person2/Assign1InputFile2.txt (only if closer than the file already there)
    uint32_t oldd[8];
    if (existing_distance(oldd, content) && !dless(jobs[bi].bestd, oldd)) {
        printf("Not saved: %s already holds a result that is equal or closer to the target.\n", OUTPUT_PATH);
        return 0;
    }
    char out[FILE_SIZE + 1]; memcpy(out, content, FILE_SIZE);
    snprintf(out + g_off, 17, "%016llx", (unsigned long long)jobs[bi].bestn); out[g_off + 16] = ';';
    MKDIR(OUTPUT_DIR1); MKDIR(OUTPUT_DIR2);
    FILE *f = fopen(OUTPUT_PATH, "wb");
    if (!f) { fprintf(stderr, "Cannot write %s\n", OUTPUT_PATH); return 1; }
    fwrite(out, 1, FILE_SIZE, f); fclose(f);
    printf("Saved   : %s\n", OUTPUT_PATH);
    return 0;
}
