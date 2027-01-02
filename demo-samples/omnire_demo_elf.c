#include <stdio.h>
#include <stdlib.h>

/*
 * Harmless OmniRE hackathon demo binary.
 * Purpose: Showcase ELF header/mitigation parsing, Capstone disassembly,
 * RIP-relative .rodata string resolution, CFG branching (T/F edges),
 * and isolated Unicorn emulation.
 *
 * Try emulating `verify_token` with RDI = 0x539 (1337) vs RDI = 0x1.
 */
static const char *MSG_GRANTED = "OMNIRE_ACCESS_GRANTED: demo token accepted";
static const char *MSG_DENIED  = "OMNIRE_ACCESS_DENIED: invalid demo token";
static const char *DEMO_URL    = "https://example.invalid/omnire-demo";

__attribute__((noinline))
int verify_token(int code) {
    int checksum = (code ^ 0x42) + 7;
    if (code == 0x539) {
        return checksum | 0x1;
    }
    return 0;
}

__attribute__((noinline))
const char *evaluate_status(int code) {
    if (verify_token(code)) {
        return MSG_GRANTED;
    }
    return MSG_DENIED;
}

int main(int argc, char **argv) {
    int code = (argc > 1) ? atoi(argv[1]) : 0;
    const char *msg = evaluate_status(code);
    printf("%s (ref: %s)\n", msg, DEMO_URL);
    return (msg == MSG_GRANTED) ? 0 : 1;
}
