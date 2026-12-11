#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
static void child_gone(int sig)
{
    (void)sig;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
}
int main(void)
{
    signal(SIGCHLD, child_gone);
    for (;;) {
        while (waitpid(-1, NULL, WNOHANG) > 0) {
        }
        pause();
    }
}
