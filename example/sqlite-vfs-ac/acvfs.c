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

/*
 * acvfs: a version 1 VFS whose every call on a named file is asked of
 * this host's seat, and answered once it is delivered on the chain.
 *
 * Compiling, as SQLite's own VFS extensions are (ext/misc/cksumvfs.c).
 * To load at run time, it is a shared library:
 *
 *   cc -fPIC -shared -o acvfs.so acvfs.c
 *
 * To link with a program, compile it with -DSQLITE_ACVFS_STATIC, and
 * either call sqlite3_register_acvfs(0) once, or have SQLite do it, by
 * compiling that with -DSQLITE_EXTRA_INIT=sqlite3_register_acvfs.
 *
 * Loading.  sqlite3_load_extension() wants a connection, any one:
 * sqlite3_open(":memory:", &db), load "./acvfs.so" and close it.  The VFS
 * stays.
 *
 * Using.  It is not made the default.  A database is opened by a URI,
 *
 *   file:db?vfs=acvfs&socket=/its/sock
 *
 * where socket is the UNIX domain socket this host's seat listens on.
 * The name has no '/', and is the same bytes at every seat.  A process
 * has one seat: socket= may be left out once a URI has named it, as
 * ATTACH 'db2' does, and another is SQLITE_CANTOPEN.  A file with no
 * name is the process's own temporary, and goes to the default VFS.
 *
 * The socket is a parameter of a database's URI, and only xOpen may look
 * for one: xDelete and xAccess are given a name and no more, and so is the
 * xOpen of a super-journal.  So it is the process that has a seat, and one
 * URI names it for every file.
 *
 * A process has one connection to its seat, made at its first call.  It
 * is who the process is to the seats: its files and locks are the
 * connection's, and its end is the process's end.  So no other process
 * may hold a copy: it closes on exec, and a forked child closes its copy
 * and makes its own.  A connection that breaks is not made again, since
 * the seats have closed this process's files.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#ifdef SQLITE_ACVFS_STATIC
#include "sqlite3.h"
#else
#include "sqlite3ext.h"
SQLITE_EXTENSION_INIT1
#endif
#include "accall.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

struct file {
  sqlite3_file base;
  unsigned long h;
};

static sqlite3_vfs *Lower;
static struct sockaddr_un Addr;
static pthread_mutex_t Mu = PTHREAD_MUTEX_INITIALIZER; /* the connection, one call at a time */
static unsigned long Files;             /* the last file number */
static int Fd = -1;                     /* the connection: -1 not made, -2 broken */

/* around a fork: no call is half made in the child */
static void
before(
  void
){
  pthread_mutex_lock(&Mu);
}

static void
parent(
  void
){
  pthread_mutex_unlock(&Mu);
}

static void
child(
  void
){
  if (Fd >= 0)
    close(Fd);
  Fd = -1;
  pthread_mutex_unlock(&Mu);
}

/* one call: the seat's socket or 0 for the one named before; its op, file,
 * fixed arguments and bytes; its answer's data, max bytes, to out */
static int
ask(
  const char *sock
 ,int op
 ,unsigned long h
 ,const unsigned char *arg
 ,unsigned int al
 ,const void *data
 ,unsigned int dl
 ,void *out
 ,unsigned int max
){
  unsigned char hd[4 + AC_ASK];
  const unsigned char *p;
  unsigned char *o;
  unsigned long l;
  long r;
  int rc;
  int i;

  pthread_mutex_lock(&Mu);
  /* another socket may be named until one is connected to */
  if (sock && strcmp(sock, Addr.sun_path)) {
    if (Fd != -1 || !*sock || strlen(sock) >= sizeof (Addr.sun_path)) {
      pthread_mutex_unlock(&Mu);
      sqlite3_log(SQLITE_CANTOPEN, "acvfs: socket=%s: %s", sock, Fd != -1 ? "this process has another" : "not a socket's name");
      return (SQLITE_CANTOPEN);
    }
    strcpy(Addr.sun_path, sock);
  }
  if (!*Addr.sun_path) {
    pthread_mutex_unlock(&Mu);
    sqlite3_log(SQLITE_CANTOPEN, "acvfs: no socket= in the URI");
    return (SQLITE_CANTOPEN);
  }
  if (Fd == -1) {
    if ((Fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0) {
      Fd = -1;
      goto fail;
    }
    i = 1;
    if (fcntl(Fd, F_SETFD, FD_CLOEXEC) < 0
#ifdef SO_NOSIGPIPE
     || setsockopt(Fd, SOL_SOCKET, SO_NOSIGPIPE, &i, sizeof (i)) < 0
#endif
    )
      goto undial;
    if (connect(Fd, (struct sockaddr *)&Addr, sizeof (Addr)) < 0) {
      struct pollfd pf;
      socklen_t sl;

      /* interrupted, it goes on: wait for its end */
      if (errno != EINTR)
        goto undial;
      pf.fd = Fd;
      pf.events = POLLOUT;
      while (poll(&pf, 1, -1) < 0 && errno == EINTR);
      sl = sizeof (i);
      if (getsockopt(Fd, SOL_SOCKET, SO_ERROR, &i, &sl) < 0 || i)
        goto undial;
    }
  }
  if (Fd < 0)
    goto fail;
  l = AC_ASK + al + dl;
  AC_PUT32(hd, l);
  hd[4] = op;
  AC_PUT32(hd + 5, h);
  for (i = 0; i < 3; ++i) {
    p = !i ? hd : i == 1 ? arg : data;
    for (l = !i ? sizeof (hd) : i == 1 ? al : dl; l; p += r, l -= r)
      if ((r = send(Fd, p, l, MSG_NOSIGNAL)) < 0) {
        if (errno != EINTR)
          goto broken;
        r = 0;
      }
  }
  rc = SQLITE_IOERR;
  dl = 0;
  for (i = 0; i < 2; ++i) {
    o = !i ? hd : out;
    for (l = !i ? 8 : dl; l; o += r, l -= r)
      if ((r = read(Fd, o, l)) <= 0) {
        if (!r || errno != EINTR)
          goto broken;
        r = 0;
      }
    if (!i) {
      rc = AC_GET32(hd + 4);
      if ((l = AC_GET32(hd)) < 4 || (l -= 4) != (rc == SQLITE_OK || rc == SQLITE_IOERR_SHORT_READ ? max : 0))
        goto broken;
      dl = l;
    }
  }
  pthread_mutex_unlock(&Mu);
  return (rc);
undial:
  close(Fd);
  Fd = -1;
  goto fail;
broken:
  close(Fd);
  Fd = -2;
fail:
  pthread_mutex_unlock(&Mu);
  return (SQLITE_IOERR);
}

static int
xClose(
  sqlite3_file *f
){
  return (ask(0, AC_CLOSE, ((struct file *)f)->h, 0, 0, 0, 0, 0, 0));
}

static int
xRead(
  sqlite3_file *f
 ,void *b
 ,int n
 ,sqlite3_int64 o
){
  unsigned char a[12];

  AC_PUT32(a, n);
  AC_PUT32(a + 4, o >> 32);
  AC_PUT32(a + 8, o);
  return (ask(0, AC_READ, ((struct file *)f)->h, a, sizeof (a), 0, 0, b, n));
}

static int
xWrite(
  sqlite3_file *f
 ,const void *b
 ,int n
 ,sqlite3_int64 o
){
  unsigned char a[8];

  AC_PUT32(a, o >> 32);
  AC_PUT32(a + 4, o);
  return (ask(0, AC_WRITE, ((struct file *)f)->h, a, sizeof (a), b, n, 0, 0));
}

static int
xTruncate(
  sqlite3_file *f
 ,sqlite3_int64 z
){
  unsigned char a[8];

  AC_PUT32(a, z >> 32);
  AC_PUT32(a + 4, z);
  return (ask(0, AC_TRUNCATE, ((struct file *)f)->h, a, sizeof (a), 0, 0, 0, 0));
}

static int
xSync(
  sqlite3_file *f
 ,int flags
){
  unsigned char a[4];

  AC_PUT32(a, flags);
  return (ask(0, AC_SYNC, ((struct file *)f)->h, a, sizeof (a), 0, 0, 0, 0));
}

static int
xFileSize(
  sqlite3_file *f
 ,sqlite3_int64 *z
){
  unsigned char o[8];
  int rc;

  if ((rc = ask(0, AC_SIZE, ((struct file *)f)->h, 0, 0, 0, 0, o, sizeof (o))) == SQLITE_OK)
    *z = (sqlite3_int64)AC_GET32(o) << 32 | AC_GET32(o + 4);
  return (rc);
}

static int
xLock(
  sqlite3_file *f
 ,int level
){
  unsigned char a[4];

  AC_PUT32(a, level);
  return (ask(0, AC_LOCK, ((struct file *)f)->h, a, sizeof (a), 0, 0, 0, 0));
}

static int
xUnlock(
  sqlite3_file *f
 ,int level
){
  unsigned char a[4];

  AC_PUT32(a, level);
  return (ask(0, AC_UNLOCK, ((struct file *)f)->h, a, sizeof (a), 0, 0, 0, 0));
}

static int
xCheckReservedLock(
  sqlite3_file *f
 ,int *res
){
  unsigned char o[4];
  int rc;

  if ((rc = ask(0, AC_RESERVED, ((struct file *)f)->h, 0, 0, 0, 0, o, sizeof (o))) == SQLITE_OK)
    *res = AC_GET32(o);
  return (rc);
}

/* these three are the same at every seat, whatever its disk, the last two
 * being what the "unix" VFS answers.  Other than its characteristics SQLite
 * would journal, and spill its cache, not as it does alone */
static int
xFileControl(
  sqlite3_file *f
 ,int op
 ,void *arg
){
  (void)f;
  /* the shell's .vfsname, answered as a shim does */
  if (op == SQLITE_FCNTL_VFSNAME)
    return ((*(char **)arg = sqlite3_mprintf("acvfs/unix")) ? SQLITE_OK : SQLITE_NOMEM);
  return (SQLITE_NOTFOUND);
}

static int
xSectorSize(
  sqlite3_file *f
){
  (void)f;
  return (4096);
}

static int
xDeviceCharacteristics(
  sqlite3_file *f
){
  (void)f;
  return (SQLITE_IOCAP_POWERSAFE_OVERWRITE | SQLITE_IOCAP_SUBPAGE_READ);
}

static const sqlite3_io_methods Io = {
  1
 ,xClose
 ,xRead
 ,xWrite
 ,xTruncate
 ,xSync
 ,xFileSize
 ,xLock
 ,xUnlock
 ,xCheckReservedLock
 ,xFileControl
 ,xSectorSize
 ,xDeviceCharacteristics
 ,0, 0, 0, 0, 0, 0
};

static int
xOpen(
  sqlite3_vfs *v
 ,sqlite3_filename z
 ,sqlite3_file *f
 ,int flags
 ,int *out
){
  unsigned char a[4];
  unsigned char o[4];
  unsigned long h;
  int rc;

  (void)v;
  if (!z)
    return (Lower->xOpen(Lower, z, f, flags, out));
  f->pMethods = 0;
  pthread_mutex_lock(&Mu);
  h = ++Files;
  pthread_mutex_unlock(&Mu);
  AC_PUT32(a, flags);
  if ((rc = ask(sqlite3_uri_parameter(z, "socket"), AC_OPEN, h, a, sizeof (a), z, strlen(z), o, sizeof (o))) != SQLITE_OK)
    return (rc);
  if (out)
    *out = AC_GET32(o);
  ((struct file *)f)->h = h;
  f->pMethods = &Io;
  return (SQLITE_OK);
}

static int
xDelete(
  sqlite3_vfs *v
 ,const char *z
 ,int syncDir
){
  unsigned char a[4];

  (void)v;
  AC_PUT32(a, syncDir);
  return (ask(0, AC_DELETE, 0, a, sizeof (a), z, strlen(z), 0, 0));
}

static int
xAccess(
  sqlite3_vfs *v
 ,const char *z
 ,int flags
 ,int *res
){
  unsigned char a[4];
  unsigned char o[4];
  int rc;

  (void)v;
  AC_PUT32(a, flags);
  if ((rc = ask(0, AC_ACCESS, 0, a, sizeof (a), z, strlen(z), o, sizeof (o))) == SQLITE_OK)
    *res = AC_GET32(o);
  return (rc);
}

/* a name is itself: the same bytes at every seat */
static int
xFullPathname(
  sqlite3_vfs *v
 ,const char *z
 ,int n
 ,char *o
){
  (void)v;
  if (strchr(z, '/') || (int)strlen(z) >= n)
    return (SQLITE_CANTOPEN);
  strcpy(o, z);
  return (SQLITE_OK);
}

static void *
xDlOpen(
  sqlite3_vfs *v
 ,const char *z
){
  (void)v;
  return (Lower->xDlOpen(Lower, z));
}

static void
xDlError(
  sqlite3_vfs *v
 ,int n
 ,char *z
){
  (void)v;
  Lower->xDlError(Lower, n, z);
}

static void
(*xDlSym(
  sqlite3_vfs *v
 ,void *l
 ,const char *z
))(void){
  (void)v;
  return (Lower->xDlSym(Lower, l, z));
}

static void
xDlClose(
  sqlite3_vfs *v
 ,void *l
){
  (void)v;
  Lower->xDlClose(Lower, l);
}

static int
xRandomness(
  sqlite3_vfs *v
 ,int n
 ,char *b
){
  (void)v;
  return (Lower->xRandomness(Lower, n, b));
}

static int
xSleep(
  sqlite3_vfs *v
 ,int us
){
  (void)v;
  return (Lower->xSleep(Lower, us));
}

static int
xCurrentTime(
  sqlite3_vfs *v
 ,double *t
){
  sqlite3_int64 ms;
  int rc;

  (void)v;
  /* SQLite compiled with SQLITE_OMIT_DEPRECATED has no xCurrentTime */
  if (Lower->iVersion < 2 || !Lower->xCurrentTimeInt64)
    return (Lower->xCurrentTime(Lower, t));
  if ((rc = Lower->xCurrentTimeInt64(Lower, &ms)) == SQLITE_OK)
    *t = ms / 86400000.0;
  return (rc);
}

static int
xGetLastError(
  sqlite3_vfs *v
 ,int n
 ,char *z
){
  (void)v;
  return (Lower->xGetLastError(Lower, n, z));
}

static sqlite3_vfs Vfs = {
  1
 ,0
 ,AC_NAME - 12                          /* SQLite adds a suffix of at most 12 */
 ,0
 ,"acvfs"
 ,0
 ,xOpen
 ,xDelete
 ,xAccess
 ,xFullPathname
 ,xDlOpen
 ,xDlError
 ,xDlSym
 ,xDlClose
 ,xRandomness
 ,xSleep
 ,xCurrentTime
 ,xGetLastError
 ,0, 0, 0, 0
};

static int
regist(
  void
){
  /* SQLite asks again if it was shut down */
  if (sqlite3_vfs_find("acvfs"))
    return (SQLITE_OK);
  if (!(Lower = sqlite3_vfs_find(0)) || pthread_atfork(before, parent, child))
    return (SQLITE_ERROR);
  Addr.sun_family = AF_UNIX;
  Vfs.szOsFile = Lower->szOsFile > (int)sizeof (struct file) ? Lower->szOsFile : (int)sizeof (struct file);
  return (sqlite3_vfs_register(&Vfs, 0));
}

#ifdef SQLITE_ACVFS_STATIC
int sqlite3_register_acvfs(const char *);

int
sqlite3_register_acvfs(
  const char *unused
){
  (void)unused;
  return (regist());
}
#else
int sqlite3_acvfs_init(sqlite3 *, char **, const sqlite3_api_routines *);

/* sqlite3_load_extension() calls it by this name, made from the file's */
int
sqlite3_acvfs_init(
  sqlite3 *db
 ,char **err
 ,const sqlite3_api_routines *pApi
){
  int rc;

  SQLITE_EXTENSION_INIT2(pApi);
  (void)db;
  (void)err;
  if ((rc = regist()) == SQLITE_OK)
    rc = SQLITE_OK_LOAD_PERMANENTLY;
  return (rc);
}
#endif
