#include <stdio.h>

int fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }

int main(void) {
    int a = 5;
    if (a > 3) printf("fact(%d) = %d\n", a, fact(a));
    else       printf("small\n");
    return 0;
}
