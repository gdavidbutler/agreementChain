/*
 * sqlite-vfs-ac - SQLite over agreementChain
 * Copyright (C) 2026 G. David Butler <gdb@dbSystems.com>
 *
 * This file is part of agreementChain
 *
 * sqlite-vfs-ac is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * sqlite-vfs-ac is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#ifndef ACSEAT_H
#define ACSEAT_H

#include <stdio.h>

/*
 * A host's seat: the application of an agreementChain seat.  Processes
 * connect to it through acvfs.c.  It proposes each call they make, and
 * makes every call the chain delivers, each seat's alike, on SQLite's
 * "unix" VFS and the files in its directory.  The caller owns the loop,
 * the clock, the wire and the agreementChain seat.
 */

struct acseat;
struct ac;
struct acCb;
struct pollfd;

/* dir holds this seat's files, the same at every seat at the go; sock is
 * the socket to listen on.  0 on failure */
struct acseat *acseatNew(const char *dir, const char *sock);

/* the callbacks for acInit, all but send, which is the caller's */
void acseatCb(struct acseat *, struct acCb *);

/* the agreementChain seat acInit made of them.  0, or -1 on failure */
int acseatAc(struct acseat *, struct ac *);

/* where to write each thing delivered, a line each, the same lines at
 * every seat: position, seat, process, file, op, first argument, result.
 * A call in parts has a line for each, and its result on its last.
 * Op 0 is a seat not in the subset, or with argument 1 a lock lost by it */
void acseatLog(struct acseat *, FILE *);

/* the descriptors to poll, at most max, to p; their count */
int acseatFds(struct acseat *, struct pollfd *p, int max);

/* what poll said of them; acWork is to be called after */
void acseatIo(struct acseat *, const struct pollfd *p, int n);

/* the operator's end of the chain, asked for at this seat: its processes
 * have only failures, their files are closed as a process's that ended
 * are, and then acEnd (ac.h) is called.  The chain ends at one link, at
 * the soonest once more than t seats have asked and surely once all have,
 * every seat having made the same calls */
void acseatEnd(struct acseat *);

/* the positions delivered here */
unsigned long acseatApplied(const struct acseat *);

/* this seat's answers were not the others', or it could not do what was
 * delivered: it is silent, one of t, its socket gone */
int acseatStopped(const struct acseat *);

/* after acFree of its agreementChain seat */
void acseatFree(struct acseat *);

#endif
