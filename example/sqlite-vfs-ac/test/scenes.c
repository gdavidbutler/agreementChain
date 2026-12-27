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
 * scenes: one scene of the lock path, played by processes that make the
 * VFS's calls and judged from the seats' logs.
 *
 *   scenes scene knobs dir     from the directory fake was built in
 *
 * 1  processes at every seat, two at one of them, compete
 * 2  a holder of EXCLUSIVE is killed, its seat present
 * 3  a holder of EXCLUSIVE's seat is cut, and healed
 * 4  a holder's seat is out of a subset, and nobody wants the lock
 * 5  a holder forks and is killed, its child living on
 * 6  as 3, cut as a call of the holder's lands, so it does not know
 *
 * It exits 0 where the scene played as it says and every log is the same
 * and keeps the rules (judge, below).  Each process ends itself in time.
 */

#ifdef __linux__
#define _DEFAULT_SOURCE
#endif

#include "drive.h"

#define DBFLAGS (SQLITE_OPEN_MAIN_DB | SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)

struct line {
  unsigned long pos, seat, k, h, v;
  int op, rc;
};

static int Np;
static struct line *Log;
static int Nl;

static int
hear(
  struct proc *p
){
  char b[64];

  MUST(hears(p, b, sizeof (b), 20000));
  return (atoi(b));
}

static int
say(
  struct proc *p
 ,const char *s
){
  tell(p, s);
  return (hear(p));
}

/* a process at a seat: a command a line, its result code a line
 *   o slot name   xOpen          c slot        xClose
 *   l slot level  xLock          u slot level  xUnlock
 *   f name        fork: the child opens and closes name, and lives on;
 *                 the child's pid, then its result
 *   r seed times  compete for file 0's locks; the calls refused */
static struct proc *
process(
  int seat
){
  char line[256];
  char name[256];
  char sock[256];
  const char *uri[2];
  struct proc *p;
  sqlite3_vfs *v;
  sqlite3_file *f[4];
  unsigned int r;
  int out;
  int bad;
  int rc;
  int a;
  int b;
  int i;

  p = P + Np++;
  if (spawn(p))
    return (p);
  sprintf(sock, "%s/%d.sock", Dir, seat);
  uri[0] = "socket";
  uri[1] = sock;
  if (sqlite3_register_acvfs(0) != SQLITE_OK || !(v = sqlite3_vfs_find("acvfs")))
    _exit(1);
  for (i = 0; i < 4; ++i)
    f[i] = calloc(1, v->szOsFile);
  while (fgets(line, sizeof (line), stdin)) {
    a = b = 0;
    rc = -1;
    if (sscanf(line, "o %d %255s", &a, name) == 2)
      rc = v->xOpen(v, sqlite3_create_filename(name, "", "", 1, uri), f[a], DBFLAGS, &out);
    else if (sscanf(line, "l %d %d", &a, &b) == 2)
      rc = f[a]->pMethods->xLock(f[a], b);
    else if (sscanf(line, "u %d %d", &a, &b) == 2)
      rc = f[a]->pMethods->xUnlock(f[a], b);
    else if (sscanf(line, "c %d", &a) == 1)
      rc = f[a]->pMethods->xClose(f[a]);
    else if (sscanf(line, "f %255s", name) == 1) {
      int w[2];

      if (pipe(w) || (a = fork()) < 0)
        _exit(1);
      if (!a) {
        alarm(170);
        if ((rc = v->xOpen(v, sqlite3_create_filename(name, "", "", 1, uri), f[1], DBFLAGS, &out)) == SQLITE_OK)
          rc = f[1]->pMethods->xClose(f[1]);
        if (write(w[1], &rc, sizeof (rc)) != sizeof (rc))
          _exit(1);
        for (;;)
          pause();
      }
      if (read(w[0], &rc, sizeof (rc)) != sizeof (rc))
        _exit(1);
      printf("%d\n", a);
    } else if (sscanf(line, "r %d %d", &a, &b) == 2) {
      for (bad = 0, r = a * 2654435761U + 1; b--; ) {
        r = r * 1103515245 + 12345;
        /* as SQLite climbs: SHARED, RESERVED or not, EXCLUSIVE */
        if ((rc = f[0]->pMethods->xLock(f[0], SQLITE_LOCK_SHARED)) == SQLITE_OK && r >> 16 & 1) {
          if ((rc = f[0]->pMethods->xLock(f[0], SQLITE_LOCK_RESERVED)) == SQLITE_OK)
            for (i = 0; i < 20 && (rc = f[0]->pMethods->xLock(f[0], SQLITE_LOCK_EXCLUSIVE)) == SQLITE_BUSY; ++i);
        }
        if (rc != SQLITE_OK && rc != SQLITE_BUSY)
          ++bad;
        if (r >> 17 & 1)
          (void)f[0]->pMethods->xUnlock(f[0], SQLITE_LOCK_SHARED);
        if (f[0]->pMethods->xUnlock(f[0], SQLITE_LOCK_NONE) != SQLITE_OK)
          _exit(1);
      }
      rc = bad;
    }
    printf("%d\n", rc);
    memory();
  }
  _exit(0);
}

/*
 * Every seat has delivered the same positions, and wrote the same log.
 * In it:
 *   - a seat out of a subset loses there every lock its processes hold,
 *     and no other lock is lost
 *   - a process that lost a lock is refused all but xClose and
 *     xUnlock(NONE) until every file it lost is unlocked or closed
 *   - nobody holds a lock beside EXCLUSIVE
 */
static void
judge(
  void
){
  static struct { unsigned long seat, k, h; int held, lost; } f[4096];
  char b[256];
  char name[1024];
  FILE *a;
  struct line l;
  int n;
  int i;
  int j;
  int me;
  int lost;

  (void)settle();
  sprintf(name, "%s/0.log", Dir);
  MUST((a = fopen(name, "r")));
  for (n = 0; fgets(b, sizeof (b), a); ) {
    MUST(sscanf(b, "%lu %lu %lu %lu %d %lu %d", &l.pos, &l.seat, &l.k, &l.h, &l.op, &l.v, &l.rc) == 7);
    MUST((Log = realloc(Log, (Nl + 1) * sizeof (*Log))));
    Log[Nl++] = l;
  }
  fclose(a);
  for (i = 0; i < Nl; ++i) {
    l = Log[i];
    if (!l.op && !l.v) {
      /* absent: the losses follow, each held file's */
      for (j = 0; j < n; ++j)
        if (f[j].seat == l.seat && f[j].held) {
          for (me = i + 1; me < Nl && !Log[me].op && Log[me].v && Log[me].seat == l.seat; ++me)
            if (Log[me].k == f[j].k && Log[me].h == f[j].h)
              break;
          MUST(me < Nl && !Log[me].op && Log[me].v && Log[me].seat == l.seat);
        }
      continue;
    }
    for (me = lost = 0, j = 0; j < n; ++j)
      if (f[j].seat == l.seat && f[j].k == l.k) {
        if (f[j].h == l.h)
          me = j + 1;
        if (f[j].lost)
          lost = 1;
      }
    if (!l.op) {
      MUST(me && f[me - 1].held && !l.rc);
      f[me - 1].held = 0;
      f[me - 1].lost = 1;
      continue;
    }
    MUST(l.rc == SQLITE_OK || l.rc == SQLITE_BUSY || l.rc == SQLITE_IOERR);
    if (lost && l.op != 2 && !(l.op == 9 && !l.v))
      MUST(l.rc == SQLITE_IOERR);
    else
      MUST(l.rc != SQLITE_IOERR);
    if (l.rc)
      continue;
    if (l.op == 1) {
      MUST(n < 4096);
      f[n].seat = l.seat;
      f[n].k = l.k;
      f[n].h = l.h;
      f[n].held = f[n].lost = 0;
      ++n;
    } else if (l.op == 2)
      f[me - 1] = f[--n];
    else if (l.op == 8) {
      f[me - 1].held = l.v > (unsigned long)f[me - 1].held ? (int)l.v : f[me - 1].held;
      for (j = 0; j < n; ++j)
        MUST(j == me - 1 || !f[j].held || (f[j].held < SQLITE_LOCK_EXCLUSIVE && l.v < SQLITE_LOCK_EXCLUSIVE));
    } else if (l.op == 9) {
      if ((int)l.v < f[me - 1].held)
        f[me - 1].held = l.v;
      if (!l.v)
        f[me - 1].lost = 0;
    }
  }
}

/* the log's next line from i of this seat, op, argument and result; -1
 * for any argument or result */
static int
find(
  int i
 ,int seat
 ,int op
 ,int v
 ,int rc
){
  for (; i < Nl; ++i)
    if ((int)Log[i].seat == seat && Log[i].op == op && (v < 0 || (int)Log[i].v == v) && (rc < 0 || Log[i].rc == rc))
      return (i);
  return (-1);
}

int
main(
  int argc
 ,char *argv[]
){
  char b[256];
  struct proc *a;
  struct proc *c;
  struct proc *d;
  pid_t kid;
  int scene;
  int i;
  int j;
  int k;
  int n;

  if (argc != 4)
    return (2);
  j = k = 0;
  scene = atoi(argv[1]);
  Dir = argv[3];
  fakeStart(argv[2]);

  if (scene == 1) {
    for (i = 0; i <= N; ++i) {
      process(i % N);
      MUST(!say(P + i, "o 0 db"));
    }
    for (i = 0; i <= N; ++i) {
      sprintf(b, "r %d 25", i + 1);
      tell(P + i, b);
    }
    for (i = 0; i <= N; ++i) {
      MUST(hears(P + i, b, sizeof (b), 90000));
      printf("refused %s ", b);
    }
    for (i = 0; i <= N; ++i)
      MUST(!say(P + i, "c 0"));
    judge();
    for (i = SQLITE_LOCK_SHARED; i <= SQLITE_LOCK_EXCLUSIVE; ++i)
      if (i != SQLITE_LOCK_PENDING) {
        for (n = k = j = 0; j < Nl; ++j)
          if (Log[j].op == 8 && (int)Log[j].v == i) {
            n += Log[j].rc == SQLITE_OK;
            k += Log[j].rc == SQLITE_BUSY;
          }
        MUST(n && k);
        printf("level %d: ok %d busy %d ", i, n, k);
      }
    for (n = j = 0; j < Nl; ++j)
      n += !Log[j].op && Log[j].v;
    printf("lost %d\n", n);
    goto end;
  }

  /* the rest: a, at seat 0, holds EXCLUSIVE; c is at seat 1, d at 0 */
  a = process(0);
  c = process(1);
  d = process(0);
  MUST(!say(a, "o 0 db") && !say(c, "o 0 db") && !say(d, "o 0 db"));
  MUST(!say(a, "l 0 1") && !say(a, "l 0 2"));
  if (scene != 6)
    MUST(!say(a, "l 0 4"));

  if (scene == 2 || scene == 5) {
    kid = 0;
    if (scene == 5) {
      MUST((kid = say(a, "f other")) > 0);
      MUST(!hear(a));
    }
    MUST(say(c, "l 0 1") == SQLITE_BUSY && say(d, "l 0 1") == SQLITE_BUSY);
    MUST(!kill(a->pid, SIGKILL) && waitpid(a->pid, 0, 0) == a->pid);
    a->pid = 0;
    /* both ask until the close lands */
    for (i = 0; i < 200 && (n = say(c, "l 0 1")) == SQLITE_BUSY; ++i);
    for (; i < 200 && (n = say(d, "l 0 1")) == SQLITE_BUSY; ++i);
    if (kid) {
      MUST(!kill(kid, 0));
      if (n)
        kill(kid, SIGKILL);
    }
    MUST(!n);
    MUST(!say(c, "l 0 2") && !say(d, "u 0 0") && !say(c, "l 0 4"));
    if (kid) {
      MUST(!kill(kid, 0));
      kill(kid, SIGKILL);
    }
    judge();
    /* a's xClose, which a never made, comes before anyone's lock */
    MUST((i = find(0, 0, 8, 4, 0)) >= 0);
    for (k = i + 1; k < Nl && !(Log[k].op == 2 && Log[k].seat == Log[i].seat && Log[k].k == Log[i].k); ++k)
      MUST(Log[k].op != 8 || Log[k].rc == SQLITE_BUSY);
    MUST(k < Nl);
    for (n = j = 0; j < Nl; ++j)
      n += !Log[j].op && Log[j].v;
    MUST(!n);                           /* seat 0 stayed: this is the way it was lost */
    goto end;
  }

  if (scene == 3 || scene == 6) {
    if (scene == 6) {
      tell(&Fake, "cutafter 0 1");
      tell(a, "l 0 4");
      /* in the next link: not c's, where seat 0 may bring no call */
      do {
        tell(&Fake, "iscut 0");
        MUST(hears(&Fake, b, sizeof (b), 20000));
      } while (*b != '1');
    } else
      tell(&Fake, "cut 0");
    for (i = 0; i < 200 && (n = say(c, "l 0 1")) == SQLITE_BUSY; ++i);
    MUST(!n && !say(c, "l 0 2") && !say(c, "l 0 4"));
    /* cut off, a is told nothing */
    if (scene == 3)
      tell(a, "o 1 other");
    MUST(!hears(a, b, sizeof (b), 300));
    tell(&Fake, "heal 0");
    /* a call that landed is answered as it landed, one after the loss refused */
    MUST(hear(a) == (scene == 6 ? SQLITE_OK : SQLITE_IOERR));
    MUST(say(a, "o 1 other") == SQLITE_IOERR && say(a, "l 0 4") == SQLITE_IOERR && say(a, "u 0 1") == SQLITE_IOERR);
    MUST(!say(a, "u 0 0"));
    MUST(say(a, "l 0 1") == SQLITE_BUSY && !say(c, "u 0 0"));
    MUST(!say(a, "l 0 1") && !say(a, "l 0 2") && !say(a, "l 0 4") && !say(a, "o 1 other"));
    judge();
    MUST((i = find(0, 0, 8, 4, 0)) >= 0 && (j = find(i, 0, 0, 1, 0)) >= 0 && (k = find(i, 1, 8, 1, 0)) >= 0);
    MUST(Log[k].pos > Log[j].pos);
    goto end;
  }

  if (scene == 4) {
    tell(&Fake, "out 0");
    /* the chain goes on over another file */
    for (i = 0; i < 3; ++i)
      MUST(!say(c, "o 1 other") && !say(c, "c 1"));
    tell(&Fake, "in 0");
    MUST(say(a, "o 1 other") == SQLITE_IOERR);
    MUST(!say(a, "u 0 0") && !say(a, "o 1 other") && !say(a, "l 0 1"));
    judge();
    MUST((i = find(0, 0, 8, 4, 0)) >= 0 && (j = find(i, 0, 0, 1, 0)) >= 0);
    for (k = i; k < j; ++k)
      MUST(Log[k].op != 8 || Log[k].seat == 0);
    goto end;
  }
  return (2);

end:
  fakeEnd();
  return (0);
}
