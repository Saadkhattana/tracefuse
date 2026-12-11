#include <stdio.h>
#include <string.h>

void vuln(const char *s) {
    char buf[16];
    strcpy(buf, s);
}

int main(void) {
    char input[100];
    if (fgets(input, sizeof input, stdin))
        vuln(input);
    return 0;
}
