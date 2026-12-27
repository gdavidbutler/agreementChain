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

#ifndef ACCALL_H
#define ACCALL_H

/*
 * The calls a process's VFS (acvfs.c) asks its seat (acseat.c) for, and
 * the seat proposes.  Every integer is big-endian: the seats need not
 * share an architecture.
 *
 * On the process's connection, a call is a 4-byte length, then the op,
 * the file and the arguments; its answer a 4-byte length, then the
 * 4-byte SQLite result code and the answer's data, which only SQLITE_OK
 * and SQLITE_IOERR_SHORT_READ carry.  On the chain a proposal is the hash
 * of its seat's answers so far, then a call or nothing.  A call is the op,
 * the process, the file and the same arguments.  The process is its seat's
 * number for the connection, the file the process's number for an open
 * file, 0 where the call names none.
 *
 * A call longer than a proposal goes on the chain in parts, each with the
 * op, the process and the file and the next of the arguments, every part
 * but the last with AC_MORE on its op.  It is made when the last lands.
 *
 *   op          arguments              answer
 *   AC_OPEN     flags(4) name          outFlags(4)
 *   AC_CLOSE
 *   AC_READ     amount(4) offset(8)    amount bytes
 *   AC_WRITE    offset(8) bytes
 *   AC_TRUNCATE size(8)
 *   AC_SYNC     flags(4)
 *   AC_SIZE                            size(8)
 *   AC_LOCK     level(4)
 *   AC_UNLOCK   level(4)
 *   AC_RESERVED                        reserved(4)
 *   AC_DELETE   syncDir(4) name        file 0
 *   AC_ACCESS   flags(4) name          result(4), file 0
 */
#define AC_OPEN     1
#define AC_CLOSE    2
#define AC_READ     3
#define AC_WRITE    4
#define AC_TRUNCATE 5
#define AC_SYNC     6
#define AC_SIZE     7
#define AC_LOCK     8
#define AC_UNLOCK   9
#define AC_RESERVED 10
#define AC_DELETE   11
#define AC_ACCESS   12

#define AC_MORE     0x80

#define AC_ASK      5                   /* a call's head on a connection: op, file */
#define AC_HEAD     9                   /* and on the chain: op, process, file */

/* the longest name: one directory entry, the same bytes at every seat */
#define AC_NAME     255

/* the longest a call's arguments, or a read, may be.  SQLite's longest is
 * a 64 KiB page and a few bytes with it */
#define AC_DATA     (1U << 17)

#define AC_GET32(b) ((unsigned long)(b)[0] << 24 | (unsigned long)(b)[1] << 16 | (unsigned long)(b)[2] << 8 | (b)[3])
#define AC_PUT32(b, v) ((b)[0] = (v) >> 24 & 0xff, (b)[1] = (v) >> 16 & 0xff, (b)[2] = (v) >> 8 & 0xff, (b)[3] = (v) & 0xff)

#endif
