/* An index in the shapes compilers give it: the comment at a function's end
 * lists places it reads and writes, and no other function does. `!`: its
 * index can't lead there.
 *
 * Built with: gcc -O2 -fno-pic -no-pie -static -nostdlib -fno-stack-protector -Wl,-e,mask
 *   -fcf-protection=none -fno-toplevel-reorder -o indexes_x86_64 indexes.c
 * clang --target=aarch64-linux-gnu -O2 -fPIC -fvisibility=hidden -shared -nostdlib -fuse-ld=lld
 *   -Wl,--unresolved-symbols=ignore-all -o indexes_aarch64.so indexes.c
 * clang --target=armv7-linux-gnueabihf -O2 -fno-pic -ffreestanding -c indexes.c -o indexes_armv7.o */
typedef unsigned char u8; typedef signed char s8; typedef unsigned short u16;
#define T(name) int name[1024]
T(i_first); T(i_mask); T(i_bytes); T(i_by16); T(i_signed); T(i_align); T(i_quarter); T(i_three); T(i_rest); T(i_bit); T(i_letter); T(i_nibble); T(i_back); T(i_two); T(i_wide); T(i_end);
#pragma GCC visibility push(default)
/* their addresses in the code lie beside the program's memory: before the first table, behind the last */
int first(u8 *p) { return i_first[*p - 'A']; } // i_first+0x0 r, i_first+0x2f8 r, i_first+0x2fc !
int end(int i) { return i_end[1030 - (i & 7) * 2]; } // i_end+0xff8 r, i_end+0xfe8 r, i_end+0xffc !
int mask(int i) { return i_mask[(i & 31) + 16]; } // i_mask+0x40 r, i_mask+0xbc r, i_mask+0xc0 !, i_mask+0x3c !
int bytes(u8 *p) { return i_bytes[*p]; } // i_bytes+0x0 r, i_bytes+0x3fc r, i_bytes+0x400 !, i_by16+0x0 !
int by16(int i) { return *(int *)((char *)i_by16 + (u8)(i * 16)); } // i_by16+0x10 r, i_by16+0xf0 r, i_by16+0x14 !, i_by16+0x100 !
int its_sign(s8 *p) { return i_signed[512 + *p]; } // i_signed+0x600 r, i_signed+0x9fc r, i_signed+0x5fc !, i_signed+0xa00 !
int align(s8 *p) { return i_align[512 + (*p & ~3)]; } // i_align+0x600 r, i_align+0x7f0 r, i_align+0x9f0 r, i_align+0x804 !, i_align+0xa00 !
int quarter(s8 *p) { return i_quarter[512 + (*p >> 2)]; } // i_quarter+0x780 r, i_quarter+0x87c r, i_quarter+0x77c !, i_quarter+0x880 !
int three(s8 *p) { return i_three[400 + *p * 3]; } // i_three+0x640 r, i_three+0x634 r, i_three+0x63c !, i_three+0x40 r, i_three+0xc34 r, i_three+0xc40 !
int rest(unsigned i) { return i_rest[i % 10 + 3]; } // i_rest+0xc r, i_rest+0x30 r, i_rest+0x34 !, i_rest+0x8 !
int bit(int a, int b) { return i_bit[8 + 4 * (a < b)]; } // i_bit+0x20 r, i_bit+0x30 r, i_bit+0x24 !, i_bit+0x40 !
int letter(u8 *p) { return i_letter[*p - 'A']; } // i_letter+0x0 r, i_letter+0x64 r, i_letter+0x2f8 r, i_letter+0x2fc !
void nibble(u8 *p, int v) { i_nibble[*p >> 4] = v; } // i_nibble+0x0 w, i_nibble+0x3c w, i_nibble+0x40 !
int back(u16 i) { return i_back[900 - (i & 7) * 2]; } // i_back+0xe10 r, i_back+0xdd8 r, i_back+0xe0c !, i_back+0xe14 !
int both(int a, int b) { return i_two[(a & 3) * 16 + (b & 3)]; } // i_two+0x0 r, i_two+0xcc r, i_two+0xd0 !
long wide(int i) { return *(long *)&i_wide[(i & 3) * 8]; } // i_wide+0x60 r, i_wide+0x80 !, i_wide+0x10 !
