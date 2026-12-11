#include <stdio.h>
#include <string.h>

void secret(void) { puts("secret function reached!"); }

void vuln(const char *s) {
    char buf[16];
    strcpy(buf, s);               /* UNSAFE: no bounds check */
    printf("copied: %s\n", buf);
}

int main(void) {
    vuln("hello");                /* safe input, overflow nahi hoga */
    return 0;
}
