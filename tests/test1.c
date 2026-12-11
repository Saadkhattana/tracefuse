#include <stdio.h>

int square(int x) { return x * x; }

int classify(int n) {
    if (n % 2 == 0) return square(n);
    else return n + 100;
}

int never_called(void) {          /* coverage demo: yeh kabhi run nahi hoga */
    return 999;
}

int main(void) {
    int total = 0;
    for (int i = 0; i < 5; i++)
        total += classify(i);
    printf("total = %d\n", total);
    return 0;
}
