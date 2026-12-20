#ifndef _SYS_PIDFD_H
#define _SYS_PIDFD_H
#include <abi-bits/pid_t.h>
#include <signal.h>
#ifdef __cplusplus
extern "C" {
#endif
int pidfd_open(pid_t pid, unsigned int flags);
pid_t pidfd_getpid(int fd);
int pidfd_send_signal(int pidfd, int sig, siginfo_t *info, unsigned int flags);
#ifdef __cplusplus
}
#endif
#endif
