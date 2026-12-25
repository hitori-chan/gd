/* gd QA corpus: known functions, data, strings and constants. No headers so
 * it cross-compiles freestanding. */
int printf(const char *fmt, ...);
int puts(const char *s);

struct point { int x; int y; const char *label; };

static const unsigned int sha256_k[8] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5 };
static const unsigned char aes_sbox[16] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76 };

const char *qa_marker = "gd-qa-marker-string";
const char *qa_password_prompt = "Enter password for qa: ";
volatile unsigned long long qa_magic = 0xDEADBEEFCAFEBABEULL;
int qa_counter = 7;

int qa_add(int a, int b) { return a + b; }
static int qa_mul(int a, int b) { return a * b; }

int qa_fib(int n) { return n < 2 ? n : qa_fib(n - 1) + qa_fib(n - 2); }

int qa_dist2(struct point *p) { return p->x * p->x + p->y * p->y; }

unsigned int qa_crc32(const unsigned char *buf, int len) {
    unsigned int crc = 0xFFFFFFFFu;
    for (int i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int k = 0; k < 8; k++)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

const char *qa_classify(int v) {
    switch (v) {
    case 0: return "zero";
    case 1: return "one";
    case 2: return "two";
    case 3: return "three";
    case 4: return "four";
    case 5: return "five";
    case 6: return "six";
    default: return "many";
    }
}

unsigned int qa_mix(unsigned int x) {
    return x ^ sha256_k[x & 7] ^ aes_sbox[x & 15];
}

typedef int (*binop)(int, int);
int qa_apply(binop f, int a, int b) { return f(a, b); }

int qa_compute(int a, int b) {
    int r = qa_add(a, b);
    r = qa_mul(r, 2);
    r += qa_apply(qa_add, r, qa_counter);
    return r;
}

int main(int argc, char **argv) {
    struct point p = { 3, 4, "pt" };
    int v = qa_compute(argc, 21);
    printf("%s %d %d %s %u %u\n", qa_marker, v, qa_dist2(&p), qa_classify(argc),
           qa_crc32((const unsigned char *)qa_marker, 8), qa_mix((unsigned)v));
    if (argc > 5) puts(qa_password_prompt);
    printf("%llx %d\n", qa_magic, qa_fib(10));
    return v & 1;
}
