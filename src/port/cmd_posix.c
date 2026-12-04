/* cmd_posix.c
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfFDO.
 *
 * wolfFDO is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfFDO is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

#define _POSIX_C_SOURCE 200112L

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cmd_posix.h>

static void close_fd(int* fd)
{
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static int posix_start(void* ctx, const char* const* argv)
{
    WOLFFDO_CMD_POSIX* r = (WOLFFDO_CMD_POSIX*)ctx;
    int outPipe[2] = { -1, -1 };
    int errPipe[2] = { -1, -1 };
    pid_t pid;

    if ((r == NULL) || (r->pid > 0) || (argv == NULL) || (argv[0] == NULL)) {
        return -1;
    }
    if (pipe(outPipe) != 0) {
        return -1;
    }
    if (pipe(errPipe) != 0) {
        close(outPipe[0]);
        close(outPipe[1]);
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(outPipe[0]); close(outPipe[1]);
        close(errPipe[0]); close(errPipe[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(outPipe[1], STDOUT_FILENO);
        dup2(errPipe[1], STDERR_FILENO);
        close(outPipe[0]); close(outPipe[1]);
        close(errPipe[0]); close(errPipe[1]);
        execvp(argv[0], (char* const*)argv);
        _exit(127);
    }
    close(outPipe[1]);
    close(errPipe[1]);
    (void)fcntl(outPipe[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(errPipe[0], F_SETFL, O_NONBLOCK);
    r->pid = (int)pid;
    r->outFd = outPipe[0];
    r->errFd = errPipe[0];
    r->exited = 0;
    r->exitCode = 0;
    return 0;
}

/* what is there right now, dropped when the caller has no buffer */
static void drain(int* fd, uint8_t* buf, size_t sz, size_t* len)
{
    uint8_t drop[128];
    ssize_t n;

    *len = 0u;
    while (*fd >= 0) {
        if ((buf != NULL) && (*len < sz)) {
            n = read(*fd, buf + *len, sz - *len);
        }
        else {
            n = read(*fd, drop, sizeof(drop));
        }
        if (n > 0) {
            if ((buf != NULL) && (*len < sz)) {
                *len += (size_t)n;
            }
            continue;
        }
        if ((n < 0) && ((errno == EAGAIN) || (errno == EINTR))) {
            break;
        }
        /* EOF or error: the stream is finished */
        close_fd(fd);
    }
}

static int posix_poll(void* ctx, uint8_t* out, size_t outSz, size_t* outLen,
                      uint8_t* err, size_t errSz, size_t* errLen,
                      int* exitCode, int* done)
{
    WOLFFDO_CMD_POSIX* r = (WOLFFDO_CMD_POSIX*)ctx;
    int status = 0;
    pid_t w;

    if ((r == NULL) || (r->pid <= 0)) {
        return -1;
    }
    drain(&r->outFd, out, outSz, outLen);
    drain(&r->errFd, err, errSz, errLen);
    if (!r->exited) {
        w = waitpid((pid_t)r->pid, &status, WNOHANG);
        if (w == (pid_t)r->pid) {
            r->exited = 1;
            if (WIFEXITED(status)) {
                r->exitCode = WEXITSTATUS(status);
            }
            else if (WIFSIGNALED(status)) {
                r->exitCode = 128 + WTERMSIG(status);
            }
            else {
                r->exitCode = -1;
            }
        }
    }
    *done = r->exited && (r->outFd < 0) && (r->errFd < 0);
    if (*done) {
        *exitCode = r->exitCode;
        r->pid = 0;
    }
    return 0;
}

static int posix_stop(void* ctx)
{
    WOLFFDO_CMD_POSIX* r = (WOLFFDO_CMD_POSIX*)ctx;
    int status;

    if ((r != NULL) && (r->pid > 0)) {
        if (!r->exited) {
            (void)kill((pid_t)r->pid, SIGKILL);
            (void)waitpid((pid_t)r->pid, &status, 0);
        }
        close_fd(&r->outFd);
        close_fd(&r->errFd);
        r->pid = 0;
    }
    return 0;
}

const WOLFFDO_CMD_RUNNER wolfFDO_CmdPosix = { posix_start, posix_poll,
                                              posix_stop };

int wolfFDO_CmdPosixInit(WOLFFDO_CMD_POSIX* r)
{
    if (r == NULL) {
        return WOLFFDO_E_INVALID_ARG;
    }
    memset(r, 0, sizeof(*r));
    r->outFd = -1;
    r->errFd = -1;
    return WOLFFDO_SUCCESS;
}
