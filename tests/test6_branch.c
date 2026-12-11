#include <stdio.h>
#include <stdlib.h>

void handle_even(int n) { printf("Even number: %d\n", n); }
void handle_odd(int n)  { printf("Odd number: %d\n", n); }
void handle_big(int n)  { printf("Big number: %d\n", n); }
void never_called(void) { printf("This should never run\n"); }

int main(void) {
    char line[32];
    int n = 0;
    if (fgets(line, sizeof(line), stdin)) {
        n = atoi(line);
    }
    if (n > 100) {
        handle_big(n);
    } else if (n % 2 == 0) {
        handle_even(n);
    } else {
        handle_odd(n);
    }
    for (int i = 0; i < 3; i++) {
        printf("loop %d\n", i);
    }
    return 0;
}
