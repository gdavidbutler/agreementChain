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
 * fake: 3t + 1 seats on agreementChain's fake, in one process and one
 * loop.  Seat i's files are in dir/i, its socket is dir/i.sock and its
 * log dir/i.log.
 *
 *   fake knobs dir
 *
 * knobs are acfake.h's, t= the first.  It prints "ready", then takes commands, a line
 * each, on its standard input until "quit" or its end:
 *   cut i, heal i, out i, in i    acFakeCut and acFakeOut, on and off
 *   cutafter i k                  acFakeCutAfter
 *   killafter i k pid             SIGKILL to pid as the k-th payload of
 *                                 seat i from now lands, before its answer
 *   iscut i                       1 where the seat is cut now, else 0
 *   lie i how                     seat i's proposals carry a false hash:
 *                                 1 the same at every liar, 2 no two the
 *                                 same, 3 one of those, the true one, or
 *                                 for its hash alone, less than one; 0 no
 *                                 more
 *   fail i op past                seat i's VFS fails: op 1 its reads, 2 its
 *                                 writes, 3 its syncs, 4 its writes past
 *                                 that many bytes, the disk full; 0 no more
 *   pos                           a line: each seat's positions delivered,
 *                                 then a bit for each seat stopped
 * It ends itself past 170 s or 512 MB.
 */

#ifdef __linux__
#define _DEFAULT_SOURCE
#endif

#include <sys/resource.h>
#include <sys/time.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ac.h"
#include "acfake.h"
#include "acseat.h"
#include "rmd128.h"
#include "sha256.h"
#include "sqlite3.h"

#define MAXN 7

static int N;

static void *rmd128Alloc(void) { return (malloc(rmd128tsize())); }
static void *sha256Alloc(void) { return (malloc(sha256tsize())); }

static const struct acHash Rmd128 = {
  "rmd128", rmd128Alloc, rmd128tsize, (void (*)(void *))rmd128init
, (void (*)(void *, const unsigned char *, unsigned int))rmd128update
, (void (*)(void *, unsigned char *))rmd128final, rmd128ktsize
, (void (*)(void *, const unsigned char *, unsigned int))rmd128kinit
, (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd128khmac, rmd128hkdf, RMD128_SZ, 4 };
static const struct acHash Sha256 = {
  "sha256", sha256Alloc, sha256tsize, (void (*)(void *))sha256init
, (void (*)(void *, const unsigned char *, unsigned int))sha256update
, (void (*)(void *, unsigned char *))sha256final, sha256ktsize
, (void (*)(void *, const unsigned char *, unsigned int))sha256kinit
, (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha256khmac, sha256hkdf, SHA256_SZ, 5 };

static struct { int left; pid_t pid; } Kill[MAXN];
static int Lie[MAXN];
static struct { long past; int op; } Fail[MAXN];
static void (*Chain)(void *, const struct acChain *);
static unsigned int (*Propose)(void *, unsigned char *, unsigned int);
static struct acseat *Seat[MAXN];

/* the "unix" VFS, and its files' methods with a seat's failures before
 * them, two to a seat: a journal's know no locks */
static sqlite3_vfs *Unix;
static const sqlite3_io_methods *Real;
static sqlite3_io_methods Shim[2 * MAXN];

static int
xRead(
  sqlite3_file *f
 ,void *b
 ,int l
 ,sqlite3_int64 o
){
  return (Fail[(f->pMethods - Shim) / 2].op == 1 ? SQLITE_IOERR_READ : Real->xRead(f, b, l, o));
}

static int
xWrite(
  sqlite3_file *f
 ,const void *b
 ,int l
 ,sqlite3_int64 o
){
  int i;

  i = (f->pMethods - Shim) / 2;
  return (Fail[i].op == 2 ? SQLITE_IOERR_WRITE : Fail[i].op == 4 && o + l > Fail[i].past ? SQLITE_FULL
          : Real->xWrite(f, b, l, o));
}

static int
xSync(
  sqlite3_file *f
 ,int g
){
  return (Fail[(f->pMethods - Shim) / 2].op == 3 ? SQLITE_IOERR_FSYNC : Real->xSync(f, g));
}

/* a seat's file is dir/i/name */
static int
xOpen(
  sqlite3_vfs *v
 ,sqlite3_filename z
 ,sqlite3_file *f
 ,int g
 ,int *o
){
  int rc;
  int i;

  (void)v;
  if ((rc = Unix->xOpen(Unix, z, f, g, o)) == SQLITE_OK) {
    i = 2 * (strrchr(z, '/')[-1] - '0') + !(g & SQLITE_OPEN_MAIN_DB);
    Real = f->pMethods;
    Shim[i] = *Real;
    Shim[i].xRead = xRead;
    Shim[i].xWrite = xWrite;
    Shim[i].xSync = xSync;
    f->pMethods = Shim + i;
  }
  return (rc);
}

static unsigned int
cbPropose(
  void *v
 ,unsigned char *m
 ,unsigned int max
){
  unsigned int l;
  int how;
  int i;

  for (i = 0; Seat[i] != v; ++i);
  l = Propose(v, m, max);
  if (!l || !(how = Lie[i]))
    return (l);
  if (how == 3)
    how = arc4random_uniform(4);
  if (how == 1)
    memset(m, 0xa5, SHA256_SZ);
  else if (how == 2)
    arc4random_buf(m, SHA256_SZ);
  else if (how == 3 && l == SHA256_SZ)  /* a call of its own is still one */
    l = 1 + arc4random_uniform(SHA256_SZ - 1);
  return (l);
}

/* the seat's own report, after a kill that is due at it */
static void
cbChain(
  void *v
 ,const struct acChain *r
){
  int i;

  for (i = 0; Seat[i] != v; ++i);
  if (Kill[i].left && r->subset[0] >> i & 1 && r->kind[i] == AC_PAYLOAD && !--Kill[i].left)
    kill(Kill[i].pid, SIGKILL);
  Chain(v, r);
}

/* the fake has no wire */
static int
cbSend(
  void *v
 ,unsigned char dest
 ,const unsigned char *d
 ,unsigned int l
){
  (void)v;
  (void)dest;
  (void)d;
  (void)l;
  return (1);
}

int
main(
  int argc
 ,char *argv[]
){
  static struct pollfd pf[1024];
  sqlite3_vfs shim;
  unsigned char genesis[SHA256_SZ];
  unsigned char psk[AC_PSK];
  char path[1024];
  char sock[1024];
  char line[256];
  struct rusage ru;
  struct timeval tv;
  struct acPar par;
  struct acCb cb;
  struct acFake *fk;
  struct ac *a[MAXN];
  struct acseat *s[MAXN];
  FILE *log[MAXN];
  unsigned long u;
  long to;
  long w;
  int off[MAXN];
  int cnt[MAXN];
  int i;
  int j;
  int k;
  int m;

  if (argc != 3 || sscanf(argv[1], "t=%d", &k) != 1 || k < 1 || (N = 3 * k + 1) > MAXN) {
    fprintf(stderr, "usage: %s t=knobs dir\n", argv[0]);
    return (1);
  }
  alarm(170);
  setvbuf(stdin, 0, _IONBF, 0);
  if (sqlite3_initialize() || !(Unix = sqlite3_vfs_find("unix")))
    return (1);
  shim = *Unix;
  shim.xOpen = xOpen;
  if (sqlite3_vfs_register(&shim, 1))
    return (1);
  arc4random_buf(genesis, sizeof (genesis));
  if (!(fk = acFakeNew(N, argv[1], genesis, SHA256_SZ, RMD128_SZ)))
    return (1);
  memset(&par, 0, sizeof (par));
  par.commit = par.kdf = &Sha256;
  par.sign = &Rmd128;
  par.bwLimit = 2500000;
  par.abandon = 100;
  par.dgramMax = 508;                   /* what a host whose long is 32 bits takes too */
  par.n = N;
  par.t = k;
  for (i = 0; i < N; ++i) {
    sprintf(path, "%s/%d", argv[2], i);
    sprintf(sock, "%s/%d.sock", argv[2], i);
    if (!(s[i] = acseatNew(path, sock)))
      return (1);
    strcat(path, ".log");
    if (!(log[i] = fopen(path, "w")))
      return (1);
    setvbuf(log[i], 0, _IOLBF, 0);
    acseatLog(s[i], log[i]);
    acseatCb(s[i], &cb);
    cb.send = cbSend;
    Seat[i] = s[i];
    Chain = cb.chain;
    cb.chain = cbChain;
    Propose = cb.propose;
    cb.propose = cbPropose;
    par.self = i;
    if (!(a[i] = acInit(&par, &cb)))
      return (1);
    if (acseatAc(s[i], a[i]))
      return (1);
  }
  for (i = 0; i < N; ++i)
    for (j = i + 1; j < N; ++j) {
      arc4random_buf(psk, sizeof (psk));
      if (acDeal(a[i], j, psk, acPub(a[j])) || acDeal(a[j], i, psk, acPub(a[i])))
        return (1);
    }
  gettimeofday(&tv, 0);
  u = tv.tv_sec * 1000000UL + tv.tv_usec;
  for (i = 0; i < N; ++i)
    if (acGo(a[i], genesis, u))
      return (1);
  printf("ready\n");
  fflush(stdout);
  for (;;) {
    getrusage(RUSAGE_SELF, &ru);
#ifdef __APPLE__
    ru.ru_maxrss /= 1024;
#endif
    if (ru.ru_maxrss > 512L * 1024) {
      fprintf(stderr, "fake: past its memory\n");
      return (1);
    }
    gettimeofday(&tv, 0);
    u = tv.tv_sec * 1000000UL + tv.tv_usec;
    to = 50000;
    for (i = 0; i < N; ++i)
      if ((w = acWork(a[i], u)) >= 0 && w < to)
        to = w;
    pf[0].fd = 0;
    pf[0].events = POLLIN;
    pf[0].revents = 0;
    for (m = 1, i = 0; i < N; ++i) {
      off[i] = m;
      m += cnt[i] = acseatFds(s[i], pf + m, sizeof (pf) / sizeof (pf[0]) - m);
    }
    if (poll(pf, m, (int)((to + 999) / 1000)) < 0)
      continue;
    for (i = 0; i < N; ++i)
      acseatIo(s[i], pf + off[i], cnt[i]);
    if (!pf[0].revents)
      continue;
    if (!fgets(line, sizeof (line), stdin) || !strcmp(line, "quit\n"))
      break;
    if (sscanf(line, "cutafter %d %d", &i, &k) == 2)
      acFakeCutAfter(fk, i, k);
    else if (sscanf(line, "cut %d", &i) == 1)
      acFakeCut(fk, i, 1);
    else if (sscanf(line, "heal %d", &i) == 1)
      acFakeCut(fk, i, 0);
    else if (sscanf(line, "out %d", &i) == 1)
      acFakeOut(fk, i, 1);
    else if (sscanf(line, "in %d", &i) == 1)
      acFakeOut(fk, i, 0);
    else if (sscanf(line, "killafter %d %d %d", &i, &k, &j) == 3) {
      Kill[i].left = k;
      Kill[i].pid = j;
    } else if (sscanf(line, "lie %d %d", &i, &k) == 2)
      Lie[i] = k;
    else if (sscanf(line, "fail %d %d %d", &i, &k, &j) == 3) {
      Fail[i].op = k;
      Fail[i].past = j;
    } else if (sscanf(line, "iscut %d", &i) == 1) {
      printf("%d\n", acFakeCutNow(fk, i));
      fflush(stdout);
    } else if (!strcmp(line, "pos\n")) {
      for (k = 0, i = 0; i < N; ++i) {
        k |= acseatStopped(s[i]) << i;
        printf("%lu ", acseatApplied(s[i]));
      }
      printf("%d\n", k);
      fflush(stdout);
    } else
      fprintf(stderr, "fake: ? %s", line);
  }
  for (i = 0; i < N; ++i) {
    acFree(a[i]);
    acseatFree(s[i]);
    fclose(log[i]);
  }
  acFakeFree(fk);
  return (0);
}
