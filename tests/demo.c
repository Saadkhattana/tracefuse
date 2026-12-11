#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// yeh function kabhi call nahi hoga - "dead code" dikhane ke liye
void admin_backdoor(void) {
    printf("ADMIN ACCESS GRANTED\n");
}

// safe function - koi overflow nahi
void greet_user(char *name) {
    printf("Hello, %s! Welcome to the system.\n", name);
}

// vulnerable function - strcpy bina bounds check ke
void login(char *username) {
    char local_buffer[16];
    strcpy(local_buffer, username);   // <-- yahan overflow hoga
    printf("Login attempt for: %s\n", local_buffer);
}

int main(void) {
    char input[256];

    printf("=== DEMO LOGIN SYSTEM ===\n");
    printf("Enter username: ");

    if (!fgets(input, sizeof(input), stdin)) {
        return 1;
    }
    input[strcspn(input, "\n")] = 0;   // newline hatao

    greet_user(input);
    login(input);

    printf("Session ended.\n");
    return 0;
}
