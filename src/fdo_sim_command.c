/* fdo_sim_command.c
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

/* fdo.command device module (fdo-sim): the Owner sends command, args (an
 * encoded [tstr...] that may arrive in pieces), may_fail, return_stdout,
 * return_stderr and execute; the device starts the command through the
 * port, returns its output round by round while the exchange carries on,
 * and exitcode when it ends. Signals are not supported. */

#include <string.h>
#include "fdo_internal.h"

#ifndef WOLFFDO_NO_COMMAND

#define CMD_MODULE "fdo.command"

static void cmd_reset(WOLFFDO_COMMAND* c)
{
    if (c->running) {
        (void)c->runner->stop(c->runCtx);
        c->running = 0;
    }
    c->cmd[0] = '\0';
    c->argsLen = 0u;
    c->mayFail = 0;
    c->wantStdout = 0;
    c->wantStderr = 0;
}

/* argv from the command and the received [tstr...], NUL separated copies */
static int build_argv(WOLFFDO_COMMAND* c)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* s = NULL;
    size_t sLen = 0u;
    size_t count = 0u;
    size_t used = 0u;
    size_t i;
    int ret = WOLFFDO_SUCCESS;

    c->argv[0] = c->cmd;
    if (c->argsLen > 0u) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, c->args, c->argsLen));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(&ctx, &count));
        }
        if ((ret == WOLFFDO_SUCCESS) && (count > WOLFFDO_MAX_CMD_ARGC)) {
            ret = WOLFFDO_E_LIMIT;
        }
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&ctx, &s, &sLen));
        if ((ret == WOLFFDO_SUCCESS) &&
            ((used + sLen + 1u) > sizeof(c->argStr))) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(c->argStr + used, s, sLen);
            c->argStr[used + sLen] = '\0';
            c->argv[1u + i] = c->argStr + used;
            used += sLen + 1u;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        c->argv[1u + count] = NULL;
    }
    return ret;
}

/* One look at the running command: its new output goes out now, exitcode
 * once it has ended. */
static int cmd_progress(WOLFFDO_COMMAND* c, WOLFFDO_TO2* to2)
{
    size_t outLen = 0u;
    size_t errLen = 0u;
    int exitCode = 0;
    int done = 0;
    int ret = WOLFFDO_SUCCESS;

    if (c->runner->poll(c->runCtx, c->wantStdout ? c->out : NULL,
                        sizeof(c->out), &outLen,
                        c->wantStderr ? c->err : NULL, sizeof(c->err),
                        &errLen, &exitCode, &done) != 0) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if ((ret == WOLFFDO_SUCCESS) && c->wantStdout && (outLen > 0u)) {
        ret = wolfFDO_To2QueueBstr(to2, CMD_MODULE ":stdout", c->out,
                                   outLen);
    }
    if ((ret == WOLFFDO_SUCCESS) && c->wantStderr && (errLen > 0u)) {
        ret = wolfFDO_To2QueueBstr(to2, CMD_MODULE ":stderr", c->err,
                                   errLen);
    }
    if ((ret == WOLFFDO_SUCCESS) && done) {
        c->running = 0;
        ret = wolfFDO_To2QueueInt(to2, CMD_MODULE ":exitcode", exitCode);
        if ((ret == WOLFFDO_SUCCESS) && (exitCode != 0) && !c->mayFail) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        cmd_reset(c);
    }
    else if (ret != WOLFFDO_SUCCESS) {
        cmd_reset(c);
    }
    return ret;
}

static int cmd_execute(WOLFFDO_COMMAND* c, WOLFFDO_TO2* to2)
{
    int ret;

    /* one command at a time, and only a named one */
    if (c->running || (c->cmd[0] == '\0')) {
        cmd_reset(c);
        ret = WOLFFDO_E_PROTOCOL;
    }
    else {
        ret = build_argv(c);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (c->runner->start(c->runCtx, c->argv) != 0) {
            /* could not even start: report it the way a shell would */
            ret = wolfFDO_To2QueueInt(to2, CMD_MODULE ":exitcode", 127);
            if ((ret == WOLFFDO_SUCCESS) && !c->mayFail) {
                ret = WOLFFDO_E_PROTOCOL;
            }
            cmd_reset(c);
        }
        else {
            c->running = 1;
            ret = cmd_progress(c, to2);
        }
    }
    return ret;
}

static int cmd_poll(void* ctx, WOLFFDO_TO2* to2, int* busy)
{
    WOLFFDO_COMMAND* c = (WOLFFDO_COMMAND*)ctx;
    int ret = WOLFFDO_SUCCESS;

    if (c->running) {
        ret = cmd_progress(c, to2);
    }
    *busy = c->running;
    return ret;
}

static int cmd_recv(void* ctx, WOLFFDO_TO2* to2, const char* msg,
                    size_t msgLen, const uint8_t* val, size_t valLen)
{
    WOLFFDO_COMMAND* c = (WOLFFDO_COMMAND*)ctx;
    WOLFCOSE_CBOR_CTX dec;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    int flag = 0;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&dec, val, valLen));
    if (ret != WOLFFDO_SUCCESS) {
        /* unreachable: val is a decoded item */
    }
    else if (wolfFDO_StrIs(msg, msgLen, "active")) {
        ret = wolfFDO_CborDecodeBool(&dec, &flag);
        cmd_reset(c);
        if ((ret == WOLFFDO_SUCCESS) && flag) {
            ret = wolfFDO_To2QueueBool(to2, CMD_MODULE ":active", 1);
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "command")) {
        cmd_reset(c);
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&dec, &p, &pLen));
        if ((ret == WOLFFDO_SUCCESS) && (pLen >= sizeof(c->cmd))) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(c->cmd, p, pLen);
            c->cmd[pLen] = '\0';
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "args")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&dec, &p, &pLen));
        if ((ret == WOLFFDO_SUCCESS) &&
            ((c->argsLen + pLen) > sizeof(c->args))) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(c->args + c->argsLen, p, pLen);
            c->argsLen += pLen;
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "may_fail")) {
        ret = wolfFDO_CborDecodeBool(&dec, &c->mayFail);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "return_stdout")) {
        ret = wolfFDO_CborDecodeBool(&dec, &c->wantStdout);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "return_stderr")) {
        ret = wolfFDO_CborDecodeBool(&dec, &c->wantStderr);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "execute")) {
        ret = cmd_execute(c, to2);
    }
    else {
        /* sig and anything newer: parse and ignore */
    }
    return ret;
}

/* a command still running when TO2 ends is stopped */
static void cmd_end(void* ctx)
{
    cmd_reset((WOLFFDO_COMMAND*)ctx);
}

int wolfFDO_CommandInit(WOLFFDO_COMMAND* c, const WOLFFDO_CMD_RUNNER* runner,
                        void* runCtx, WOLFFDO_MODULE* mod)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((c != NULL) && (runner != NULL) && (runner->start != NULL) &&
        (runner->poll != NULL) && (runner->stop != NULL) && (mod != NULL)) {
        memset(c, 0, sizeof(*c));
        c->runner = runner;
        c->runCtx = runCtx;
        mod->name = CMD_MODULE;
        mod->recv = cmd_recv;
        mod->poll = cmd_poll;
        mod->end = cmd_end;
        mod->ctx = c;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

#endif /* !WOLFFDO_NO_COMMAND */
