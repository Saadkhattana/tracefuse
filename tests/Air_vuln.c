#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void secret_function(void) {
    printf("You should not be able to call me directly!\n");
}

void vulnerable_copy(char *input) {
    char buffer[16];
    strcpy(buffer, input);   // classic stack buffer overflow
    printf("Buffer now holds: %s\n", buffer);
}

void vulnerable_format(char *input) {
    printf(input);           // format string vulnerability
    printf("\n");
}

int main(int argc, char *argv[]) {
    char line[256];

    printf("Enter mode (1=overflow, 2=format): ");
    if (!fgets(line, sizeof(line), stdin)) return 0;
    int mode = atoi(line);

    char payload[200];
    printf("Enter payload: ");
    if (!fgets(payload, sizeof(payload), stdin)) return 0;
    payload[strcspn(payload, "\n")] = 0;   // strip newline

    if (mode == 1) {
        vulnerable_copy(payload);
    } else if (mode == 2) {
        vulnerable_format(payload);
    } else {
        printf("Unknown mode\n");
    }

    return 0;
}
