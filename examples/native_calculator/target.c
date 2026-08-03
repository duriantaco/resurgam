#include <stdio.h>

int main(void) {
    long value;

    if (scanf(" { \"x\" : %ld }", &value) != 1) {
        fputs("{\"error\":\"invalid input\"}\n", stderr);
        return 2;
    }
    printf("{\"result\":%ld}\n", (value * 2) + 1);
    return 0;
}
