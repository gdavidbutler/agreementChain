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
 * acseat: one host's seat.  The model is several processes on one host
 * sharing files through SQLite's "unix" VFS.  Here they are on several
 * hosts, and what that one host's kernel does for them, the chain does:
 *
 * Order.  A process's call is proposed, and has not happened until it is
 * delivered.  Left out of a subset, the same bytes are proposed again.
 * One too long for a proposal takes several, and happens at its last.
 * Calls are made in the order of the links and, in a link, of the seats.
 *
 * The same files.  Every seat makes every delivered call on its own copy
 * through its own unix VFS, on a file it holds open for the process that
 * opened it.  The copies start alike, so the answers are alike, and the
 * seat that proposed a call answers its process with its own.  What the
 * VFS decides, a lock among the rest, is decided there and not here.
 *
 * Answers compared.  A copy can still be damaged: a stray write, a program
 * using the file by SQLite alone, a disk that fails.  So a seat keeps one
 * running hash of all its VFS has answered, and all it proposes starts
 * with that hash; with no call it proposes the hash alone.  A position is
 * launched only once the one before it is delivered here, so in a link
 * every hash is as of the same position.  One that more than t members
 * carry is a correct seat's:
 *   - It is this seat's.  The answers it covers go to their processes,
 *     which until then wait: none acts on an answer only this seat gave.
 *   - It is not.  This seat's copy or disk is not what the others have,
 *     and it stops.  An error is no reason to: one that every seat has is
 *     an answer, as it is on one host.  Where two are carried by more
 *     than t, as at t = 0 any two are, more than t copies are bad, no
 *     seat can say which, and all of them stop.
 *   - There is none, as in a link of key rotations.  The next may have one.
 * A seat with an answer waiting has a reason to launch the next position;
 * with none, and no call, it has not, and an idle chain stays idle.
 *
 * Locks lost.  A process's locks end in one of two ways it did not ask:
 *   - The process ends.  Its seat sees its connection end, and proposes
 *     the closes it never made.
 *   - Its seat is not in a link's subset.  Every seat sees that at the
 *     same link, and once that link's calls are made it unlocks every
 *     file the seat's processes hold locked.  The others may take the
 *     locks from the next link.  Nobody says that seat failed: it is one
 *     of t there, perhaps only late, and finds the same link when it
 *     comes to it.  Its process believes it still holds the lock, so its
 *     calls are refused, alike at every seat, until it has unlocked or
 *     closed every file it lost: a late write, or delete of a journal,
 *     would undo what the next holder relies on.
 */

/* glibc names arc4random_buf only outside strict ISO C */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sqlite3.h"
#include "ac.h"
#include "accall.h"
#include "acseat.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* a process, by its connection.  Kept past its end until its files are
 * closed */
struct conn {
  struct conn *next;
  unsigned char *rx;                    /* the call arriving, rl bytes, rn here */
  unsigned char *tx;                    /* the answer leaving, tl bytes, tn gone */
  unsigned long k;                      /* the process's number */
  unsigned long rl;
  unsigned long rn;
  unsigned long tl;
  unsigned long tn;
  int fd;                               /* -1 ended */
  int calls;                            /* its calls not yet delivered */
  int wait;                             /* the answer is not yet confirmed */
  unsigned char hd[4];
};

/* a call to propose */
struct call {
  struct call *next;
  struct conn *c;
  unsigned int len;
  unsigned char b[1];
};

/* a file open for a process of any seat */
struct hnd {
  struct hnd *next;
  sqlite3_file *f;
  sqlite3_filename path;
  unsigned long k;
  unsigned long h;
  unsigned int seat;
  char held;                            /* a lock taken and not yet unlocked to NONE */
  char lost;                            /* unlocked by a subset without its seat */
};

/* a seat's call arriving in parts: its head, and the arguments so far */
struct part {
  unsigned char *b;                     /* 0 none */
  unsigned int len;
};

/* a position whose reports are coming in */
struct pos {
  struct pos *next;
  struct conn *own;                     /* whose call this seat's is, 0 none */
  unsigned char **msg;                  /* by seat: its hash, and any call */
  unsigned int *len;
  unsigned char *got;                   /* by seat: its report is in */
  unsigned char *subset;
  unsigned long seq;
  int chained;                          /* the chain's report is in */
  int end;                              /* and it is the last */
  unsigned char prev[AC_HASH_MAX];
};

struct acseat {
  struct ac *ac;
  const struct acHash *suite;
  void *hash;                           /* its context */
  sqlite3_vfs *lower;
  char *dir;
  FILE *log;
  struct conn *conns;
  struct call *qh;                      /* calls to propose, the head until it lands */
  struct call **qt;
  struct hnd *hnds;
  struct part *parts;                   /* by seat */
  struct pos *pos;
  unsigned long procs;                  /* the last process number */
  unsigned long seq;                    /* positions folded */
  unsigned long applied;                /* and delivered */
  unsigned int n;
  unsigned int t;
  unsigned int self;
  unsigned int max;                     /* the longest call, or part */
  unsigned int csz;
  int lfd;
  int asked;                            /* the last proposal had the head in it */
  int stopped;
  int ending;                           /* acEnd to be called once no process is left */
  unsigned char sum[AC_HASH_MAX];       /* of every answer to the last delivered */
  char sock[sizeof (((struct sockaddr_un *)0)->sun_path)];
};

/* its processes have only failures from here */
static void
shut(
  struct acseat *s
){
  struct conn *c;

  if (s->lfd < 0)
    return;
  close(s->lfd);
  s->lfd = -1;
  (void)unlink(s->sock);
  *s->sock = 0;
  for (c = s->conns; c; c = c->next)
    if (c->fd >= 0) {
      close(c->fd);
      c->fd = -1;
    }
}

/* this seat cannot do what the others do: from here it does nothing, a
 * silence to them */
static void
stop(
  struct acseat *s
){
  s->stopped = 1;
  acQuiet(s->ac);
  shut(s);
}

/* propose a call, in parts where it is longer than a proposal.  They are
 * queued together, so a seat's calls land one after another */
static void
queue(
  struct acseat *s
 ,struct conn *c
 ,int op
 ,unsigned long h
 ,const unsigned char *a
 ,unsigned int al
){
  struct call *q;
  unsigned int l;

  do {
    l = al < s->max - AC_HEAD ? al : s->max - AC_HEAD;
    if (!(q = malloc(sizeof (*q) + AC_HEAD + l))) {
      stop(s);
      return;
    }
    q->next = 0;
    q->c = c;
    q->len = AC_HEAD + l;
    q->b[0] = l < al ? op | AC_MORE : op;
    AC_PUT32(q->b + 1, c->k);
    AC_PUT32(q->b + 5, h);
    if (l)
      memcpy(q->b + AC_HEAD, a, l);
    a += l;
    *s->qt = q;
    s->qt = &q->next;
    ++c->calls;
  } while (al -= l);
  (void)acAvailable(s->ac);
}

/* a process ended, and every call it made is delivered: propose the
 * closes it never made, and once they are delivered forget it */
static void
ended(
  struct acseat *s
 ,struct conn *c
){
  struct conn **cp;
  struct hnd *x;

  for (x = s->hnds; x && !s->stopped; x = x->next)
    if (x->seat == s->self && x->k == c->k)
      queue(s, c, AC_CLOSE, x->h, 0, 0);
  if (c->calls || s->stopped)
    return;
  for (cp = &s->conns; *cp != c; cp = &(*cp)->next);
  *cp = c->next;
  free(c->rx);
  free(c->tx);
  free(c);
}

static void
flush(
  struct conn *c
){
  long r;

  while (c->fd >= 0 && !c->wait && c->tn < c->tl) {
    if ((r = send(c->fd, c->tx + c->tn, c->tl - c->tn, MSG_NOSIGNAL)) < 0) {
      if (errno == EINTR)
        continue;
      return;                           /* full, or broken as its read will say */
    }
    c->tn += r;
  }
}

/* make the calls of every position whose reports are all in, in order */
static void
deliver(
  struct acseat *s
){
  struct pos **pp;
  struct pos *p;
  struct hnd **xp;
  struct hnd **mp;
  struct hnd *x;
  struct part *q;
  struct conn *c;
  const unsigned char *a;
  const unsigned char *b;
  unsigned char *whole;
  unsigned char *d;
  char *full;
  unsigned long k;
  unsigned long h;
  unsigned long v;
  unsigned int i;
  unsigned int j;
  unsigned int l;
  unsigned int ol;
  int lost;
  int op;
  int of;
  int rc;
  sqlite3_int64 z;
  unsigned char o[8];
  unsigned char r[4];

next:
  for (pp = &s->pos; (p = *pp) && !(p->chained && p->seq == s->applied); pp = &p->next);
  if (!p || s->stopped)
    return;
  for (j = 0; j < s->n; ++j)
    if (j != s->self && p->subset[j / 8] >> j % 8 & 1 && !p->got[j])
      return;
  /* before anything is done here, is what was done right? */
  for (of = 0, j = 0; j < s->n; ++j) {
    if (p->len[j] < s->csz)
      continue;
    for (l = i = 0; i < s->n; ++i)
      l += p->len[i] >= s->csz && !memcmp(p->msg[i], p->msg[j], s->csz);
    if (l <= s->t)
      continue;
    if (memcmp(p->msg[j], s->sum, s->csz))
      goto halt;
    of = 1;
  }
  if (of) {
    for (c = s->conns; c; c = c->next)
      if (c->wait) {
        c->wait = 0;
        flush(c);
      }
  }
  for (j = 0; j < s->n; ++j) {
    if (p->len[j] <= s->csz)
      continue;
    c = j == s->self ? p->own : 0;
    b = p->msg[j] + s->csz;
    l = p->len[j] - s->csz;
    rc = SQLITE_IOERR;
    ol = 0;
    op = b[0];
    k = h = v = 0;
    whole = 0;
    full = 0;
    d = o;
    if (l < AC_HEAD)
      goto done;
    k = AC_GET32(b + 1);
    h = AC_GET32(b + 5);
    /* a part of no call its seat began, or past the longest, is refused
     * and the call with it */
    q = s->parts + j;
    if (op & AC_MORE || q->b) {
      if (q->b && ((op | AC_MORE) != q->b[0] || memcmp(b + 1, q->b + 1, AC_HEAD - 1)))
        goto refuse;
      if (!q->b) {
        if (!(q->b = malloc(AC_HEAD + AC_DATA)))
          goto halt;
        memcpy(q->b, b, AC_HEAD);
        q->len = AC_HEAD;
      }
      if (l - AC_HEAD > AC_HEAD + AC_DATA - q->len) {
refuse:
        free(q->b);
        q->b = 0;
        goto done;
      }
      memcpy(q->b + q->len, b + AC_HEAD, l - AC_HEAD);
      q->len += l - AC_HEAD;
      if (op & AC_MORE) {
        rc = SQLITE_OK;
        goto done;
      }
      b = whole = q->b;
      l = q->len;
      q->b = 0;
    }
    a = b + AC_HEAD;
    l -= AC_HEAD;
    if (l >= 4)
      v = AC_GET32(a);
    /* the file named, and whether the process has yet to find it lost
     * its locks */
    for (mp = 0, lost = 0, xp = &s->hnds; (x = *xp); xp = &x->next)
      if (x->seat == j && x->k == k) {
        if (x->h == h)
          mp = xp;
        if (x->lost)
          lost = 1;
      }
    x = mp ? *mp : 0;
    if (lost && op != AC_CLOSE && !(op == AC_UNLOCK && l == 4 && v == SQLITE_LOCK_NONE))
      goto done;
    /* a call names a file that is open, or one in the directory */
    if (op == AC_OPEN || op == AC_DELETE || op == AC_ACCESS) {
      if (x || l <= 4 || l > 4 + AC_NAME || memchr(a + 4, '/', l - 4) || memchr(a + 4, 0, l - 4))
        goto done;
      if (!(full = malloc(strlen(s->dir) + 1 + l - 4 + 1)))
        goto halt;
      strcpy(full, s->dir);
      strcat(full, "/");
      full[strlen(s->dir) + 1 + l - 4] = 0;
      memcpy(full + strlen(s->dir) + 1, a + 4, l - 4);
    } else if (!x)
      goto done;
    /* no offset or size is negative: the "unix" VFS would read out of
     * its memory at one */
    switch (op) {

    case AC_OPEN:
      if ((x = calloc(1, sizeof (*x)))) {
        x->f = calloc(1, s->lower->szOsFile);
        x->path = sqlite3_create_filename(full, "", "", 0, 0);
      }
      if (!x || !x->f || !x->path) {
        if (x) {
          free(x->f);
          sqlite3_free_filename(x->path);
          free(x);
        }
        goto halt;
      }
      of = 0;
      if ((rc = s->lower->xOpen(s->lower, x->path, x->f, (int)v, &of)) != SQLITE_OK) {
        if (x->f->pMethods)
          x->f->pMethods->xClose(x->f);
        free(x->f);
        sqlite3_free_filename(x->path);
        free(x);
        break;
      }
      x->seat = j;
      x->k = k;
      x->h = h;
      x->next = s->hnds;
      s->hnds = x;
      AC_PUT32(o, of);
      ol = 4;
      break;

    case AC_CLOSE:
      if (l)
        break;
      rc = x->f->pMethods->xClose(x->f);
      *mp = x->next;
      free(x->f);
      sqlite3_free_filename(x->path);
      free(x);
      break;

    case AC_LOCK:
      if (l != 4 || v < SQLITE_LOCK_SHARED || v > SQLITE_LOCK_EXCLUSIVE)
        break;
      if ((rc = x->f->pMethods->xLock(x->f, (int)v)) == SQLITE_OK)
        x->held = 1;
      break;

    case AC_UNLOCK:
      if (l != 4 || v > SQLITE_LOCK_SHARED)
        break;
      if ((rc = x->f->pMethods->xUnlock(x->f, (int)v)) == SQLITE_OK && v == SQLITE_LOCK_NONE)
        x->held = x->lost = 0;
      break;

    case AC_READ:
      if (l != 12 || !v || v > AC_DATA || a[4] & 0x80)
        break;
      if (!(d = malloc(v)))
        goto halt;
      z = (sqlite3_int64)((sqlite3_uint64)AC_GET32(a + 4) << 32 | AC_GET32(a + 8));
      if ((rc = x->f->pMethods->xRead(x->f, d, (int)v, z)) == SQLITE_OK || rc == SQLITE_IOERR_SHORT_READ)
        ol = v;
      break;

    case AC_WRITE:
      if (l <= 8 || a[0] & 0x80)
        break;
      z = (sqlite3_int64)((sqlite3_uint64)v << 32 | AC_GET32(a + 4));
      rc = x->f->pMethods->xWrite(x->f, a + 8, (int)(l - 8), z);
      break;

    case AC_TRUNCATE:
      if (l != 8 || a[0] & 0x80)
        break;
      z = (sqlite3_int64)((sqlite3_uint64)v << 32 | AC_GET32(a + 4));
      rc = x->f->pMethods->xTruncate(x->f, z);
      break;

    case AC_SYNC:
      if (l == 4)
        rc = x->f->pMethods->xSync(x->f, (int)v);
      break;

    case AC_SIZE:
      z = 0;
      if (l || (rc = x->f->pMethods->xFileSize(x->f, &z)) != SQLITE_OK)
        break;
      AC_PUT32(o, z >> 32);
      AC_PUT32(o + 4, z);
      ol = 8;
      break;

    case AC_RESERVED:
      of = 0;
      if (l || (rc = x->f->pMethods->xCheckReservedLock(x->f, &of)) != SQLITE_OK)
        break;
      AC_PUT32(o, of);
      ol = 4;
      break;

    case AC_DELETE:
      rc = s->lower->xDelete(s->lower, full, (int)v);
      break;

    case AC_ACCESS:
      of = 0;
      if ((rc = s->lower->xAccess(s->lower, full, (int)v, &of)) != SQLITE_OK)
        break;
      AC_PUT32(o, of);
      ol = 4;
      break;

    default:
      break;
    }
done:
    AC_PUT32(r, rc);
    s->suite->init(s->hash);
    s->suite->update(s->hash, s->sum, s->csz);
    s->suite->update(s->hash, r, sizeof (r));
    s->suite->update(s->hash, d, ol);
    s->suite->final(s->hash, s->sum);
    if (s->log)
      fprintf(s->log, "%lu %u %lu %lu %d %lu %d\n", s->applied, j, k, h, op, v, rc);
    free(full);
    free(whole);
    if (c) {
      --c->calls;
      if (c->fd < 0) {
        if (!c->calls)
          ended(s, c);
      } else if (!(op & AC_MORE)) {
        if (!(c->tx = realloc(c->tx, 8 + ol)))
          goto halt;
        AC_PUT32(c->tx, 4 + ol);
        AC_PUT32(c->tx + 4, rc);
        memcpy(c->tx + 8, d, ol);
        c->tl = 8 + ol;
        c->tn = 0;
        c->wait = 1;
      }
    }
    if (d != o)
      free(d);
  }
  /* each seat not in the subset: its processes' locks end here */
  for (j = 0; j < s->n; ++j) {
    if (p->subset[j / 8] >> j % 8 & 1)
      continue;
    if (s->log)
      fprintf(s->log, "%lu %u 0 0 0 0 0\n", s->applied, j);
    for (x = s->hnds; x; x = x->next)
      if (x->seat == j && x->held) {
        rc = x->f->pMethods->xUnlock(x->f, SQLITE_LOCK_NONE);
        x->held = 0;
        x->lost = 1;
        AC_PUT32(r, rc);
        s->suite->init(s->hash);
        s->suite->update(s->hash, s->sum, s->csz);
        s->suite->update(s->hash, r, sizeof (r));
        s->suite->final(s->hash, s->sum);
        if (s->log)
          fprintf(s->log, "%lu %u %lu %lu 0 1 %d\n", s->applied, j, x->k, x->h, rc);
      }
  }
  /* nothing comes after the last link: what it answered is never confirmed */
  if (p->end)
    shut(s);
  *pp = p->next;
  for (j = 0; j < s->n; ++j)
    free(p->msg[j]);
  free(p->msg);
  free(p->len);
  free(p->got);
  free(p->subset);
  free(p);
  ++s->applied;
  /* the next launches only after this: a call to propose, or an answer to
   * have confirmed, is a reason to */
  for (c = s->conns; c && (!c->wait || c->fd < 0); c = c->next);
  if (c || s->qh)
    (void)acAvailable(s->ac);
  if (s->ending && !s->conns) {
    s->ending = 0;
    acEnd(s->ac);
  }
  goto next;
halt:
  stop(s);
}

/* the position named prev, made if this is its first report */
static struct pos *
posGet(
  struct acseat *s
 ,const unsigned char *prev
){
  struct pos *p;

  for (p = s->pos; p; p = p->next)
    if (!memcmp(p->prev, prev, s->csz))
      return (p);
  if (!(p = calloc(1, sizeof (*p))))
    return (0);
  p->msg = calloc(s->n, sizeof (*p->msg));
  p->len = calloc(s->n, sizeof (*p->len));
  p->got = calloc(s->n, 1);
  p->subset = calloc((s->n + 7) / 8, 1);
  if (!p->msg || !p->len || !p->got || !p->subset) {
    free(p->msg);
    free(p->len);
    free(p->got);
    free(p->subset);
    free(p);
    return (0);
  }
  memcpy(p->prev, prev, s->csz);
  p->next = s->pos;
  s->pos = p;
  return (p);
}

static void
cbChain(
  void *v
 ,const struct acChain *r
){
  struct acseat *s;
  struct pos *p;
  struct call *q;
  unsigned char *b;

  s = v;
  if (s->stopped)
    return;
  if (!(p = posGet(s, r->prev)))
    goto halt;
  memcpy(p->subset, r->subset, (s->n + 7) / 8);
  p->seq = s->seq++;
  p->chained = 1;
  p->end = r->end;
  /* this seat's own landed, as it was last asked for it: its hash, still
   * the same, and the head, or no call though one may be queued since */
  if (p->subset[s->self / 8] >> s->self % 8 & 1 && r->kind[s->self] == AC_PAYLOAD) {
    q = s->asked ? s->qh : 0;
    if (!(b = malloc(s->csz + (q ? q->len : 0))))
      goto halt;
    p->msg[s->self] = b;
    p->len[s->self] = s->csz;
    memcpy(b, s->sum, s->csz);
    if (q) {
      memcpy(b + s->csz, q->b, q->len);
      p->len[s->self] += q->len;
      p->own = q->c;
      if (!(s->qh = q->next))
        s->qt = &s->qh;
      free(q);
    }
  }
  deliver(s);
  return;
halt:
  stop(s);
}

static void
cbMessage(
  void *v
 ,const struct acMessage *r
){
  struct acseat *s;
  struct pos *p;

  s = v;
  if (s->stopped)
    return;
  if (!(p = posGet(s, r->prev)))
    goto halt;
  p->got[r->member] = 1;
  if (r->verdict == AC_PASS && r->kind == AC_PAYLOAD && r->len) {
    if (!(p->msg[r->member] = malloc(r->len)))
      goto halt;
    memcpy(p->msg[r->member], r->msg, r->len);
    p->len[r->member] = r->len;
  }
  deliver(s);
  return;
halt:
  stop(s);
}

static void
cbReleased(
  void *v
 ,unsigned int position
 ,unsigned int tick
){
  (void)v;
  (void)position;
  (void)tick;
}

static void
cbRandom(
  void *v
 ,unsigned char *b
 ,unsigned int l
){
  (void)v;
  arc4random_buf(b, l);
}

static unsigned int
cbPropose(
  void *v
 ,unsigned char *m
 ,unsigned int max
){
  struct acseat *s;

  (void)max;                            /* queue makes no longer part */
  s = v;
  if (s->stopped)
    return (0);
  memcpy(m, s->sum, s->csz);
  if (!(s->asked = s->qh != 0))
    return (s->csz);
  memcpy(m + s->csz, s->qh->b, s->qh->len);
  return (s->csz + s->qh->len);
}

void
acseatCb(
  struct acseat *s
 ,struct acCb *cb
){
  memset(cb, 0, sizeof (*cb));
  cb->ctx = s;
  cb->chain = cbChain;
  cb->message = cbMessage;
  cb->released = cbReleased;
  cb->random = cbRandom;
  cb->propose = cbPropose;
}

int
acseatAc(
  struct acseat *s
 ,struct ac *ac
){
  const struct acPar *p;

  s->ac = ac;
  p = acPar(ac);
  s->n = p->n;
  s->t = p->t;
  s->self = p->self;
  s->csz = p->commitSz;
  s->suite = p->commit;
  if (p->msgMax <= s->csz + AC_HEAD)
    return (-1);
  s->max = p->msgMax - s->csz;
  return ((s->hash = s->suite->alloc()) && (s->parts = calloc(s->n, sizeof (*s->parts))) ? 0 : -1);
}

void
acseatLog(
  struct acseat *s
 ,FILE *f
){
  s->log = f;
}

struct acseat *
acseatNew(
  const char *dir
 ,const char *sock
){
  struct sockaddr_un u;
  struct acseat *s;

  if (sqlite3_initialize() != SQLITE_OK || strlen(sock) >= sizeof (u.sun_path) || !(s = calloc(1, sizeof (*s))))
    return (0);
  s->lfd = -1;
  s->qt = &s->qh;
  if (!(s->lower = sqlite3_vfs_find("unix")) || !(s->dir = realpath(dir, 0))
   || strlen(s->dir) + 1 + AC_NAME > (unsigned int)s->lower->mxPathname)
    goto fail;
  memset(&u, 0, sizeof (u));
  u.sun_family = AF_UNIX;
  strcpy(u.sun_path, sock);
  (void)unlink(sock);
  if ((s->lfd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0 || fcntl(s->lfd, F_SETFD, FD_CLOEXEC) < 0
   || fcntl(s->lfd, F_SETFL, O_NONBLOCK) < 0 || bind(s->lfd, (struct sockaddr *)&u, sizeof (u)) < 0)
    goto fail;
  strcpy(s->sock, sock);
  if (listen(s->lfd, 128) < 0)
    goto fail;
  return (s);
fail:
  acseatFree(s);
  return (0);
}

int
acseatFds(
  struct acseat *s
 ,struct pollfd *p
 ,int max
){
  struct conn *c;
  int n;

  if (s->stopped || max < 1)
    return (0);
  p->fd = s->lfd;
  p->events = POLLIN;
  p->revents = 0;
  for (n = 1, c = s->conns; c && n < max; c = c->next)
    if (c->fd >= 0) {
      p[n].fd = c->fd;
      p[n].events = !c->wait && c->tn < c->tl ? POLLIN | POLLOUT : POLLIN;
      p[n++].revents = 0;
    }
  return (n);
}

void
acseatIo(
  struct acseat *s
 ,const struct pollfd *p
 ,int n
){
  struct conn *c;
  long r;
  int fd;
  int i;

  for (i = 0; i < n && !s->stopped; ++i) {
    if (!p[i].revents)
      continue;
    if (p[i].fd == s->lfd) {
      while ((fd = accept(s->lfd, 0, 0)) >= 0) {
        r = 1;
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fcntl(fd, F_SETFL, O_NONBLOCK) < 0
#ifdef SO_NOSIGPIPE
         || setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &r, sizeof (int)) < 0
#endif
         || !(c = calloc(1, sizeof (*c)))) {
          close(fd);
          continue;
        }
        c->fd = fd;
        c->k = ++s->procs;
        c->next = s->conns;
        s->conns = c;
      }
      continue;
    }
    for (c = s->conns; c && c->fd != p[i].fd; c = c->next);
    if (!c)
      continue;
    flush(c);
    for (;;) {
      if (c->rn < 4)
        r = read(c->fd, c->hd + c->rn, 4 - c->rn);
      else
        r = read(c->fd, c->rx + c->rn - 4, c->rl + 4 - c->rn);
      if (r < 0 && errno == EINTR)
        continue;
      if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        break;
      if (r <= 0)
        goto end;
      if ((c->rn += r) < 4)
        continue;
      if (!c->rx && ((c->rl = AC_GET32(c->hd)) < AC_ASK || c->rl > AC_ASK + AC_DATA || !(c->rx = malloc(c->rl))))
        goto end;
      if (c->rn < c->rl + 4)
        continue;
      /* a process waits for each answer, and asks for a call, not a part */
      if (c->calls || c->wait || c->rx[0] & AC_MORE)
        goto end;
      queue(s, c, c->rx[0], AC_GET32(c->rx + 1), c->rx + AC_ASK, c->rl - AC_ASK);
      if (s->stopped)
        return;
      free(c->rx);
      c->rx = 0;
      c->rn = 0;
    }
    continue;
end:
    close(c->fd);
    c->fd = -1;
    if (!c->calls)
      ended(s, c);
  }
}

void
acseatEnd(
  struct acseat *s
){
  struct conn *c;
  struct conn *n;

  if (s->lfd < 0)
    return;
  /* as if every process ended: their files are closed, and their locks
   * with them, before this seat has nothing more to say */
  shut(s);
  for (c = s->conns; c; c = n) {
    n = c->next;
    if (!c->calls)
      ended(s, c);
  }
  if (s->conns)
    s->ending = 1;
  else
    acEnd(s->ac);
}

unsigned long
acseatApplied(
  const struct acseat *s
){
  return (s->applied);
}

int
acseatStopped(
  const struct acseat *s
){
  return (s->stopped);
}

void
acseatFree(
  struct acseat *s
){
  struct conn *c;
  struct call *q;
  struct hnd *x;
  struct pos *p;
  unsigned int j;

  if (s->lfd >= 0)
    close(s->lfd);
  if (*s->sock)
    (void)unlink(s->sock);
  while ((c = s->conns)) {
    s->conns = c->next;
    if (c->fd >= 0)
      close(c->fd);
    free(c->rx);
    free(c->tx);
    free(c);
  }
  while ((q = s->qh)) {
    s->qh = q->next;
    free(q);
  }
  while ((x = s->hnds)) {
    s->hnds = x->next;
    x->f->pMethods->xClose(x->f);
    free(x->f);
    sqlite3_free_filename(x->path);
    free(x);
  }
  while ((p = s->pos)) {
    s->pos = p->next;
    for (j = 0; j < s->n; ++j)
      free(p->msg[j]);
    free(p->msg);
    free(p->len);
    free(p->got);
    free(p->subset);
    free(p);
  }
  for (j = 0; s->parts && j < s->n; ++j)
    free(s->parts[j].b);
  free(s->parts);
  free(s->hash);
  free(s->dir);
  free(s);
}
