#include <stdio.h>

void vuln(char *user_input) {
    printf(user_input);           /* UNSAFE: user input seedha format string ban gaya.
                                      "%x %x %x" se stack leak hota hai,
                                      "%n" se stack par likha ja sakta hai. */
}

int main(void) {
    char input[100];
    if (fgets(input, sizeof input, stdin))
        vuln(input);
    return 0;
}
