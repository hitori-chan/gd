/* Test fixture of gd (tests/e2e): a universal Mach-O object, each slice
 * with a function named for its architecture.
 * Built with: for a in x86_64 arm64e; do
 *               clang --target=$a-apple-macos14 -O1 -c -o $a.o fat.c; done
 *             llvm-lipo -create x86_64.o arm64e.o -output fat.o */
#ifdef __x86_64__
int on_x86_64(int n) { return n * 3; }
#else
int on_arm64e(int n) { return n * 5; }
#endif
