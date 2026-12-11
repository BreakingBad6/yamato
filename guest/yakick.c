#include <time.h>
int main(void)
{
    struct timespec long_ago = {0, 0};
    return clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &long_ago, NULL) ? 1 : 0;
}
