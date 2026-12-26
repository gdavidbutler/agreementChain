/*
 * agreementChain - one seat of a chain of agreements
 * Copyright (C) 2026 G. David Butler <gdb@dbSystems.com>
 *
 * This file is part of agreementChain
 *
 * agreementChain is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * agreementChain is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/*
 * acfake: agreementChain's seat as ac.h states it to its caller, faked
 * in one process, so a caller written to ac.h runs here unchanged and
 * links the real ac.o later.  n seats of which up to t may be Byzantine,
 * n > 3t, n >= 3.  How to build an application on it, and what that
 * leaves for the end, is acfake.h's.
 *
 * The caller's side of the contract is enforced where a call moves the
 * seat: its reports and asks fire only inside that seat's acWork, and
 * acWork, acInput, acAvailable, acEnd, acQuiet or acFree from another
 * thread while one is inside acWork aborts, as does acInput, acWork or
 * acFree from inside a callback (acAvailable, acEnd and acQuiet are
 * allowed there; acDeal and acGo, past the go, are refused as ever);
 * every pointer a report carries is a copy
 * written over once the callback returns, so a caller that keeps one
 * reads garbage; a chain report's hash column is the plugged commit
 * role's hash of each payload's bytes, which is how a caller finds its
 * own payload landed, and its link the commit hash of the one before,
 * the subset bitmap and every member's hash, as ac.h folds it.
 *
 * What a caller sees: a position launches at a seat once the one before
 * has folded there, every member's message of it reported there (the
 * launch gate), and the seat has a reason: its caller said it has
 * something (acAvailable, kept only while no position is in hand), its
 * caller asked for the end (acEnd, a reason at every fold until the
 * chain ends), a rotation of its left out is presented again, or another
 * seat's rows for the position have reached it.  Every seat gives every
 * position its input: position 1 and the first offset of each signing
 * context a rotation, asked nothing; a rotation left out, presented
 * again as it was, carrying the end or not; a payload left out,
 * presented again where the caller, asked first, gives the same bytes;
 * else what the caller gives, its message or, with none, its noop.  A
 * rotation due takes the position in place of an answer that differs
 * from the payload kept.  Past acEnd nothing is asked, and every
 * rotation and noop made carries the end.  The
 * subset: once n - t inputs have reached the agreement it waits its
 * patience for the rest, then goes on with those in, the rest left out;
 * the adversary may leave out more, at most t, never below n - t
 * members.  At each seat the chain's report and each other member's
 * message come in an order of their own, a message before or after the
 * report, never one for the seat itself.  A seat cut off launches once
 * more on a reason of its own, asked then, and that input reaches nobody
 * and it learns nothing until healed; then it walks the positions it
 * missed, asked at each.  A seat quiet or freed stays silent through a
 * heal, launching nothing; quiet, it is still given the reports it
 * is owed of a position whose subset had reached it, as the chain's is of
 * one it has folded, in the acWork that says -1 or one its caller makes
 * after.  The chain ends at the first subset with
 * more than t members carrying the end; nothing launches past
 * it, and a seat past it runs its end until every seat not quiet or
 * freed has passed it, or for an abandon (A=) past that link's gate there, then is
 * quiet (acWork
 * -1); a seat behind a position the others have closed, cut or merely
 * slow, is carried through it only while T other seats still running have
 * folded it, or n - t seats still running, itself among them, have
 * launched it (the position's machines): with neither it is alone, or
 * behind them in the third window, and gets nothing.
 *
 * Where it is not the chain: there is no wire -- acInput takes nothing
 * and send is never called, so the network is the test program's hooks
 * (acfake.h), and a caller's wire is integration's to test; one
 * agreement in this process decides each subset, where the chain has
 * every seat run its own, and advances only inside the seats' acWork,
 * on one clock of its own (a caller's nowUs is its own and never
 * compared with another seat's); patience is in microseconds where the chain's is in
 * sweeps; a verdict is AC_PASS or, for a dealer v= names, AC_EXHAUSTED,
 * never which of the chain's no-message verdicts; no signatures, no key
 * walk, no rotation's successor and no promotion (zeros), every
 * agreement decided at round 3 and entered where its seat is in the
 * subset, no parts named held or bad, the reports' ticks and tries 0;
 * trace is never called, and random in acInit alone, the choices here
 * being the generator's r= seeds; every
 * position kept until every seat not quiet or freed has passed it, one
 * that never goes among them, where the chain's
 * retention lets a seat go behind the oldest record (released is never
 * called); the end run's abandon is microseconds where the chain's is
 * the exchange legs' ticks, and over at once where every seat not quiet or
 * freed has passed the last link; the counters are zero but the ticks; there being no
 * physics here, acPar's msgMax is the chain's m=, the longest message
 * the deployment's sizing (acSize) found its physics derives, taken from
 * the newest chain acFakeNew made of the seat's n, t and widths where the
 * caller leaves it 0, and a go refuses another (recMax is n of them, and
 * no retention is refused); the ticks are 50 ms, all three; what
 * only the physics or the wire's sizes refuse is taken here, an abandon
 * short for the ticks they derive, a datagram too small, an ingress table
 * under its floor, so acDerive on the chain is the judge of a
 * configuration; a launch this process's memory cannot copy a message for
 * is a noop, where the chain holds it; nothing is wiped, nothing here
 * being secret; the wire's sizes (sigLen, pfSz, unitFixed,
 * shardMax, partMax, shard) are 0, igrTable what the caller left, and
 * acParity 0 for every train; a next chain is the operator's fresh deal
 * under a new genesis (acFakeNew), its seats under the same numbers.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <pthread.h>
#include <unistd.h>
#include <time.h>
#include "ac.h"
#include "acfake.h"

#define TICK_US 250                     /* the longest a caller's acWork waits: other seats' news */

/* a time is microseconds in a double, exact for centuries: no wrap, and 0 is none */
struct pos {
  struct pos *next;
  unsigned char **in;                   /* by seat: a payload's bytes */
  unsigned int *len;
  double *arr;                          /* by seat: when its input reaches the agreement, 0 none yet */
  double *launchUs;                     /* by seat: when it launched here, 0 not yet */
  unsigned char *kind;                  /* by seat: its input */
  unsigned char *endc;                  /* by seat: its input carries its caller's end */
  unsigned char *sub;                   /* the subset, bitmap */
  unsigned char *mk;                    /* the subset's kinds, by seat */
  unsigned char *none;                  /* by seat: a payload member with no message, alike at every seat */
  unsigned char *hash;                  /* by seat, commitSz each: a member's hash */
  unsigned char *prev;                  /* the link before, then after: commitSz each */
  double rowUs;                         /* the first rows of it leave a seat */
  double readyUs;                       /* it could close: n in, or n - t past patience */
  double closeUs;
  unsigned int num;
  unsigned int members;
  int closed;
  int last;                             /* more than t members carry the end: the chain's last link */
  int left;                             /* seats yet to pass its gate, none that has stopped short of it */
};

struct oseat {
  struct ac *a;                         /* the seat joined at its go */
  struct pos *cur;                      /* launched here, its reports owed */
  double *msgAt;                        /* by member: its report due, 0 none or given */
  unsigned char *buf;                   /* the propose buffer, max bytes */
  unsigned char *kept;                  /* a payload a subset left out */
  unsigned char *cp;                    /* the reports' copies, written over after each */
  double chainAt;                       /* the chain report due, 0 given */
  double cutUs;
  double endUs;                         /* it passed the last link's gate, 0 not yet */
  unsigned long works;                  /* its caller's acWork calls */
  unsigned long lat;
  unsigned long asks, again, outLate, outAdv, rotations, longs;
  unsigned long landed;                 /* its payloads in a subset */
  unsigned int keptLen;
  unsigned int launched;
  unsigned int folded;
  unsigned int slot;                    /* the next signing offset, 0 the rotation's */
  unsigned int rnd;
  int timed;                            /* cur's reports scheduled */
  int owed;                             /* cur's reports yet to come, the chain's among them */
  int rotKept;                          /* its rotation left out: presented again */
  int rotEnd;                           /* and that rotation carries the end */
  int avail;
  int joined;
  int went;                             /* its go made: a seat freed is gone from this chain */
  int cut;
  int stopped;                          /* quiet or freed: it says nothing more and launches nothing */
  int cutAfter;                         /* cut once this many more of its payloads have landed */
  int ended;                            /* its caller's end */
  int quiet;                            /* its end run over */
};

struct acFake {
  struct acFake *nextFake;
  pthread_mutex_t mu;
  struct oseat *s;
  struct pos *head;
  struct pos *tail;
  unsigned char *genesis;
  unsigned char *link;                  /* the chain hash after the last position closed */
  unsigned char *final;                 /* the last link's, once folded */
  double lastUs;                        /* the latest clock a seat gave: the hooks' now */
  unsigned long msgs;
  unsigned long bytes;
  unsigned long hist[8];                /* message sizes: <64 <256 <1K <4K <16K <64K <256K more */
  unsigned long patienceOut;            /* positions closed past patience with a seat out */
  unsigned long patience;
  unsigned long abandonUs;              /* the end run past the last link, a seat behind among them */
  unsigned int maxLen;
  unsigned int positions;
  unsigned int commitSz;                /* a member's hash, a link, the genesis */
  unsigned int signSz;                  /* a successor key, the zeros a report carries */
  unsigned int dMin, dMax, sMin, sMax;
  unsigned int leave, t, rnd, slots, xSeat, latSeat, lat, vSeat, vPct;
  unsigned int max;                     /* the chain's longest message: every seat's msgMax */
  unsigned int lastNum;                 /* the last link, 0 while the chain runs */
  unsigned int n;
  int x;
};

struct ac {
  struct acPar par;
  struct acCb cb;
  struct acFake *o;                     /* joined at the go */
  unsigned char *dealt;                 /* by seat */
  unsigned char pub[AC_HASH_MAX];
  pthread_mutex_t bm;                   /* busy, inCb and owner */
  pthread_t owner;                      /* the thread inside acWork */
  double tickUs;                        /* the last tick, from the go */
  unsigned int ticks;
  int busy;                             /* inside acWork */
  int inCb;                             /* inside a callback */
  int quiet;
  int ended;                            /* acEnd before the go */
};

static pthread_mutex_t Reg = PTHREAD_MUTEX_INITIALIZER;
static struct acFake *Fakes;

static void
breach(
  const char *what
){
  fprintf(stderr, "acfake: the caller broke the contract: %s\n", what);
  abort();
}

/* a call into the seat: from its acWork's own thread inside a callback, or with no call in */
static void
enter(
  struct ac *a
 ,int work
 ,const char *what
){
  pthread_mutex_lock(&a->bm);
  if (a->busy && !pthread_equal(a->owner, pthread_self()))
    breach(what);                       /* another thread is inside the seat */
  if (work && a->busy)
    breach(a->inCb ? "acWork, acInput or acFree from inside a callback" : what);
  if (work) {
    a->busy = 1;
    a->owner = pthread_self();
  }
  pthread_mutex_unlock(&a->bm);
}

static void
leave(
  struct ac *a
){
  pthread_mutex_lock(&a->bm);
  a->busy = 0;
  pthread_mutex_unlock(&a->bm);
}

static void
inCb(
  struct ac *a
 ,int on
){
  pthread_mutex_lock(&a->bm);
  a->inCb = on;
  pthread_mutex_unlock(&a->bm);
}

/* the one agreement's clock: each seat's caller's is its own, never compared with another's */
static double
fakeNow(
  void
){
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (ts.tv_sec * 1e6 + ts.tv_nsec / 1e3);
}

static unsigned int
rnd(
  unsigned int *r
){
  *r ^= *r << 13;
  *r ^= *r >> 17;
  *r ^= *r << 5;
  return (*r);
}

static unsigned long
pick(
  unsigned int *r
 ,unsigned int lo
 ,unsigned int hi
){
  return (hi > lo ? lo + rnd(r) % (hi - lo + 1) : lo);
}

static void
hashOf(
  const struct acHash *h
 ,const unsigned char *b
 ,unsigned int l
 ,const unsigned char *c
 ,unsigned int cl
 ,unsigned char *out
){
  void *x;

  if (!(x = h->alloc()))
    breach("a hash suite's alloc gave none");
  h->init(x);
  if (l)
    h->update(x, b, l);
  if (cl)
    h->update(x, c, cl);
  h->final(x, out);
  free(x);
}

static void
posFree(
  struct acFake *o
 ,struct pos *p
){
  unsigned int i;

  for (i = 0; p->in && i < o->n; ++i)
    free(p->in[i]);
  free(p->in);
  free(p->len);
  free(p->arr);
  free(p->launchUs);
  free(p->kind);
  free(p->endc);
  free(p->none);
  free(p->sub);
  free(p->mk);
  free(p->hash);
  free(p->prev);
  free(p);
}

static struct pos *
posNew(
  struct acFake *o
){
  struct pos *p;
  unsigned int i;

  if (!(p = calloc(1, sizeof (*p))))
    return (0);
  if (!(p->in = calloc(o->n, sizeof (*p->in))) || !(p->len = calloc(o->n, sizeof (*p->len)))
   || !(p->arr = calloc(o->n, sizeof (*p->arr))) || !(p->launchUs = calloc(o->n, sizeof (*p->launchUs)))
   || !(p->kind = calloc(o->n, 1)) || !(p->endc = calloc(o->n, 1)) || !(p->none = calloc(o->n, 1))
   || !(p->sub = calloc((o->n + 7) / 8, 1)) || !(p->mk = calloc(o->n, 1))
   || !(p->hash = calloc(o->n, o->commitSz)) || !(p->prev = calloc(2, o->commitSz))) {
    posFree(o, p);
    return (0);
  }
  p->next = 0;
  p->num = ++o->positions;
  for (i = 0; i < o->n; ++i)
    p->left += !o->s[i].stopped;
  if (o->tail)
    o->tail->next = p;
  else
    o->head = p;
  o->tail = p;
  return (p);
}

/* under o->mu: the positions every seat still running has passed go */
static void
prune(
  struct acFake *o
){
  struct pos *p;

  while ((p = o->head) && !p->left && p->closed) {
    if (!(o->head = p->next))
      o->tail = 0;
    posFree(o, p);
  }
}

/* under o->mu: a seat at a position the others have closed is carried
 * through it only by what still runs, read from the state as it is: T
 * other seats (T above t and above 1) that have folded it, whose
 * descriptions DISCOVER it, or n - t seats that have launched it, itself
 * among them, the position's own machines; each joined, not cut, quiet
 * nor freed.  With neither it is alone, or behind every seat that still
 * answers, the third window */
static int
carried(
  struct acFake *o
 ,unsigned int me
){
  struct oseat *s;
  unsigned int num;
  unsigned int d;
  unsigned int m;
  unsigned int j;

  s = o->s + me;
  num = s->cur ? s->cur->num : s->launched + 1;
  if (!o->tail || num > o->tail->num || (num == o->tail->num && !o->tail->closed))
    return (1);                         /* at the head: the agreement's to close */
  for (d = 0, m = 1, j = 0; j < o->n; ++j) {
    s = o->s + j;
    if (j == me || !s->joined || s->cut || s->stopped || s->quiet)
      continue;
    m += s->launched >= num;
    d += s->folded >= num;
  }
  return (d >= (o->t ? o->t + 1 : 2) || m >= o->n - o->t);
}

/* the position after the one this seat passed last */
static struct pos *
nextPos(
  struct acFake *o
 ,struct oseat *s
){
  struct pos *p;

  for (p = o->head; p && p->num <= s->launched; p = p->next)
    ;
  return (p);
}

/* a member's report given, under o->mu: it passes the gate once every one has */
static void
given(
  struct acFake *o
 ,struct oseat *s
){
  struct pos *p;

  if (--s->owed)
    return;
  p = s->cur;
  s->cur = 0;
  --p->left;
  prune(o);
}

/* this seat's input at its launch of p, under o->mu, the propose asked unlocked */
static void
input(
  struct acFake *o
 ,struct oseat *s
 ,struct pos *p
 ,unsigned int me
 ,double t
){
  unsigned int l;
  unsigned char *m;
  int k;

  k = AC_ROTATION;
  m = 0;
  l = 0;
  if (s->rotKept) {
    p->endc[me] = s->rotEnd;            /* presented again, the same value: the end it was signed with */
    goto had;
  }
  if ((s->slot || s->kept) && !s->ended) {
    ++s->asks;
    pthread_mutex_unlock(&o->mu);
    inCb(s->a, 1);
    l = s->a->cb.propose(s->a->cb.ctx, s->buf, o->max);
    inCb(s->a, 0);
    pthread_mutex_lock(&o->mu);
    if (l > o->max) {
      ++s->longs;                       /* the caller's error: the noop in its place */
      l = 0;
    }
  }
  if (s->kept) {
    if (l == s->keptLen && !memcmp(s->buf, s->kept, l)) {
      ++s->again;                       /* presented again: the same value, no slot spent, no end in
                                         * it where its caller ended inside the ask */
      m = s->kept;
      s->kept = 0;
      k = AC_PAYLOAD;
      goto had;
    }
    free(s->kept);                      /* let go: the caller gave other bytes, or has ended */
    s->kept = 0;
  }
  if (s->slot) {                        /* else the rotation takes the position in place of the answer */
    if (s->ended)
      l = 0;                            /* its caller ended inside the ask: the message let go */
    if (l && (m = malloc(l))) {
      memcpy(m, s->buf, l);
      k = AC_PAYLOAD;
    } else
      k = AC_NOOP;                      /* nothing given, or this process's memory */
    if (++s->slot == 1U << o->slots)
      s->slot = 0;
  }
  if (k != AC_PAYLOAD)
    p->endc[me] = s->ended != 0;        /* made past its caller's end, it carries it */
had:
  if (k == AC_ROTATION)
    ++s->rotations;
  p->kind[me] = k;
  p->in[me] = m;
  p->len[me] = k == AC_PAYLOAD ? l : 0;
  p->launchUs[me] = t;
  p->arr[me] = s->cut || s->stopped ? 0 : p->launchUs[me] + s->lat;
  if (!p->rowUs || (p->arr[me] && p->arr[me] < p->rowUs))
    p->rowUs = p->arr[me];
}

static void
subsetSet(
  struct pos *p
 ,unsigned int j
 ,int on
){
  if (on)
    p->sub[j / 8] |= 1 << j % 8;
  else
    p->sub[j / 8] &= ~(1 << j % 8);
}

static int
subsetTst(
  const struct pos *p
 ,unsigned int j
){
  return (p->sub[j / 8] >> j % 8 & 1);
}

/*
 * The copies a report carries, in the seat's cp: subset, kind, ending,
 * promoted, round, entered by seat, then hash and successor by seat,
 * prev, next, then a message's bytes.  Written over once the callback
 * returns.
 */
static unsigned int
cpSize(
  struct acFake *o
){
  return ((o->n + 7) / 8 + 5 * o->n + (o->n + 2) * o->commitSz + o->n * o->signSz + o->max);
}

/* the chain's report to seat me, unlocked around the callback */
static void
chainReport(
  struct acFake *o
 ,struct oseat *s
 ,unsigned int me
){
  struct acChain c;
  struct pos *p;
  unsigned char *b;
  int nb;
  unsigned int j;

  p = s->cur;
  s->chainAt = 0;
  s->folded = p->num;
  if (!subsetTst(p, me)) {
    if (p->kind[me] == AC_ROTATION) {
      s->rotKept = 1;
      s->rotEnd = p->endc[me];
    } else if (p->kind[me] == AC_PAYLOAD && p->in[me] && (s->kept = malloc(p->len[me]))) {
      memcpy(s->kept, p->in[me], p->len[me]);
      s->keptLen = p->len[me];
    }
  } else if (p->kind[me] == AC_ROTATION) {
    s->rotKept = 0;
    s->slot = 1;
  }
  memset(&c, 0, sizeof (c));
  nb = (o->n + 7) / 8;
  b = s->cp;
  memcpy(b, p->sub, nb);
  c.subset = b;
  b += nb;
  memcpy(b, p->mk, o->n);
  c.kind = b;
  b += o->n;
  for (j = 0; j < o->n; ++j)
    b[j] = subsetTst(p, j) && p->endc[j];
  c.ending = b;
  b += o->n;
  memset(b, 0, o->n);
  c.promoted = b;
  b += o->n;
  for (j = 0; j < o->n; ++j)
    b[j] = 3;
  c.round = b;
  b += o->n;
  for (j = 0; j < o->n; ++j)
    b[j] = subsetTst(p, j);
  c.entered = b;
  b += o->n;
  memcpy(b, p->hash, o->n * o->commitSz);
  c.hash = b;
  b += o->n * o->commitSz;
  memset(b, 0, o->n * o->signSz);       /* no rotation installs a successor here */
  c.successor = b;
  b += o->n * o->signSz;
  memcpy(b, p->prev, 2 * o->commitSz);
  c.prev = b;
  c.next = b + o->commitSz;
  c.position = p->num;
  c.members = p->members;
  c.end = p->last;
  pthread_mutex_unlock(&o->mu);
  inCb(s->a, 1);
  s->a->cb.chain(s->a->cb.ctx, &c);
  inCb(s->a, 0);
  pthread_mutex_lock(&o->mu);
  memset(s->cp, 0xa5, cpSize(o));
  given(o, s);
}

static void
messageReport(
  struct acFake *o
 ,struct oseat *s
 ,unsigned int j
){
  struct acMessage m;
  struct pos *p;
  unsigned char *b;
  int nb;

  p = s->cur;
  s->msgAt[j] = 0;
  memset(&m, 0, sizeof (m));
  nb = (o->n + 7) / 8;
  b = s->cp;
  memset(b, 0, nb);                     /* the parts held: none named here */
  m.heldShares = m.heldShards = m.badShares = m.badShards = b;
  b += nb;
  memcpy(b, p->prev, o->commitSz);
  m.prev = b;
  b += o->commitSz;
  memcpy(b, p->hash + j * o->commitSz, o->commitSz);
  m.hash = b;
  b += o->commitSz;
  m.position = p->num;
  m.member = j;
  m.kind = p->mk[j];
  m.verdict = AC_PASS;
  if (p->mk[j] == AC_PAYLOAD && p->none[j])
    m.verdict = AC_EXHAUSTED;           /* its dealer's commitment not its encoding: no message anywhere */
  else if (p->mk[j] == AC_PAYLOAD) {
    memcpy(b, p->in[j], p->len[j]);
    m.msg = b;
    m.len = p->len[j];
  }
  pthread_mutex_unlock(&o->mu);
  inCb(s->a, 1);
  s->a->cb.message(s->a->cb.ctx, &m);
  inCb(s->a, 0);
  pthread_mutex_lock(&o->mu);
  memset(s->cp, 0xa5, cpSize(o));
  given(o, s);
}

static void cutSet(struct acFake *, int, int);

/* the agreement, under o->mu: the subset of the one position open, once it can be had; the next it waits for */
static double
agree(
  struct acFake *o
 ,double t
){
  struct acHash const *h;
  struct pos *p;
  double a[256];
  double x;
  double wake;
  unsigned char id[6];
  void *hx;
  unsigned int in;
  unsigned int i;
  unsigned int j;
  unsigned int k;

  wake = 0;
  if (!(p = o->tail) || p->closed)
    return (0);
  for (in = 0, i = 0; i < o->n; ++i)
    if (p->arr[i] && p->arr[i] <= t)
      a[in++] = p->arr[i];
    else if (p->arr[i] && (!wake || p->arr[i] < wake))
      wake = p->arr[i];
  if (!p->readyUs) {
    if (in == o->n)
      p->readyUs = t + pick(&o->rnd, o->dMin, o->dMax);
    else if (in >= o->n - o->t) {
      for (i = 0; i < in; ++i)          /* the (n - t)th arrival */
        for (j = i + 1; j < in; ++j)
          if (a[j] < a[i])
            x = a[i], a[i] = a[j], a[j] = x;
      if (a[o->n - o->t - 1] + o->patience <= t)
        p->readyUs = t + pick(&o->rnd, o->dMin, o->dMax);
      else if (!wake || a[o->n - o->t - 1] + o->patience < wake)
        wake = a[o->n - o->t - 1] + o->patience;
    }
  }
  if (!p->readyUs || p->readyUs > t)
    return (p->readyUs && (!wake || p->readyUs < wake) ? p->readyUs : wake);
  for (in = 0, i = 0; i < o->n; ++i)
    if (p->arr[i] && p->arr[i] <= t) {
      subsetSet(p, i, 1);
      ++in;
    } else if (o->s[i].launched >= p->num)
      ++o->s[i].outLate;
  if (in < o->n)
    ++o->patienceOut;
  /* the seat named first, then each at its chance, from any seat round */
  for (k = o->leave ? rnd(&o->rnd) % o->n : 0, j = !o->x; j <= o->n && in > o->n - o->t; ++j) {
    i = j ? (k + j) % o->n : o->xSeat;
    if (subsetTst(p, i) && (!j || (o->leave && rnd(&o->rnd) % 100 < o->leave))) {
      subsetSet(p, i, 0);
      ++o->s[i].outAdv;
      --in;
    }
  }
  for (h = 0, i = 0; i < o->n && !h; ++i)
    if (o->s[i].joined)
      h = o->s[i].a->par.commit;
  for (i = 0; i < o->n; ++i)
    if (subsetTst(p, i)) {
      p->mk[i] = p->kind[i];
      if (p->kind[i] == AC_PAYLOAD && o->vPct && i == o->vSeat && rnd(&o->rnd) % 100 < o->vPct)
        p->none[i] = 1;
      if (p->kind[i] == AC_PAYLOAD) {
        hashOf(h, p->in[i], p->len[i], 0, 0, p->hash + i * o->commitSz);
        ++o->msgs;
        o->bytes += p->len[i];
        if (p->len[i] > o->maxLen)
          o->maxLen = p->len[i];
        k = p->len[i];
        ++o->hist[k < 64 ? 0 : k < 256 ? 1 : k < 1024 ? 2 : k < 4096 ? 3 : k < 16384 ? 4 : k < 65536 ? 5 : k < 262144 ? 6 : 7];
      } else {
        id[0] = i;                      /* a rotation's or noop's value: its seat, position and kind */
        id[1] = p->num >> 24;
        id[2] = p->num >> 16;
        id[3] = p->num >> 8;
        id[4] = p->num;
        id[5] = p->kind[i] | p->endc[i] << 4;
        hashOf(h, id, sizeof (id), 0, 0, p->hash + i * o->commitSz);
      }
    }
  for (k = 0, i = 0; i < o->n; ++i)
    k += subsetTst(p, i) && p->endc[i];
  if (k > o->t) {
    p->last = 1;                        /* the chain's last link */
    o->lastNum = p->num;
  }
  /* the link: the commit hash of the one before, the subset bitmap and every member's hash in seat order */
  memcpy(p->prev, o->link, o->commitSz);
  if (!(hx = h->alloc()))
    breach("a hash suite's alloc gave none");
  h->init(hx);
  h->update(hx, o->link, o->commitSz);
  h->update(hx, p->sub, (o->n + 7) / 8);
  for (i = 0; i < o->n; ++i)
    if (subsetTst(p, i))
      h->update(hx, p->hash + i * o->commitSz, o->commitSz);
  h->final(hx, p->prev + o->commitSz);
  free(hx);
  memcpy(o->link, p->prev + o->commitSz, o->commitSz);
  if (p->last)
    memcpy(o->final, o->link, o->commitSz);
  p->members = in;
  p->closeUs = t;
  p->closed = 1;
  for (i = 0; i < o->n; ++i)
    if (subsetTst(p, i) && p->mk[i] == AC_PAYLOAD)
      ++o->s[i].landed;
  for (i = 0; i < o->n; ++i)
    if (o->s[i].cutAfter && subsetTst(p, i) && p->mk[i] == AC_PAYLOAD && !--o->s[i].cutAfter)
      cutSet(o, i, 1);                  /* it learns nothing of this position: the rest do */
  return (0);
}

/* one seat's pass, under o->mu: its reports due, its launch; the next it waits for */
static double
step(
  struct acFake *o
 ,unsigned int me
 ,double t
){
  struct oseat *s;
  struct pos *p;
  double base;
  double wake;
  unsigned int j;
  unsigned int e;

  s = o->s + me;
again:
  wake = 0;
  if (s->stopped && (p = s->cur) && !s->timed) {
    s->cur = 0;                         /* quiet before its subset reached it: nothing of it is reported */
    --p->left;
    prune(o);
  }
  if (s->cut || !carried(o, me)) {
    /* the launch is its own, asked and signed with nobody to hear; the rest waits for the heal */
    if (s->cur || s->stopped || (o->lastNum && s->launched >= o->lastNum)
     || (s->launched && !s->avail && !s->ended && !s->rotKept))
      return (0);
    goto launch;
  }
  if ((p = s->cur) && p->closed) {
    if (!s->timed) {
      /* the subset reaches this seat, then each report as it falls */
      base = (p->closeUs > p->launchUs[me] ? p->closeUs : p->launchUs[me]) + s->lat;
      if (base < s->cutUs)
        base = s->cutUs;
      s->chainAt = base + pick(&s->rnd, o->sMin, o->sMax);
      s->owed = 1;
      for (j = 0; j < o->n; ++j)
        if (j != me && subsetTst(p, j)) {
          s->msgAt[j] = base + pick(&s->rnd, o->sMin, o->sMax);
          ++s->owed;
        }
      s->timed = 1;
    }
    for (e = o->n, j = 0; j < o->n; ++j)
      if (s->msgAt[j] && (e == o->n || s->msgAt[j] < s->msgAt[e]))
        e = j;
    if (s->chainAt && (e == o->n || s->chainAt <= s->msgAt[e])) {
      if (s->chainAt <= t) {
        chainReport(o, s, me);
        goto again;
      }
      wake = s->chainAt;
    } else if (e < o->n) {
      if (s->msgAt[e] <= t) {
        messageReport(o, s, e);
        goto again;
      }
      wake = s->msgAt[e];
    }
  }
  if (!s->cur && !s->stopped) {
    /* the gate open: a reason to launch, position 1 every seat's at the go */
    p = nextPos(o, s);
    if (o->lastNum && s->launched >= o->lastNum)
      return (wake);                    /* nothing launches after the last link */
    if (!s->launched || s->avail || s->ended || s->rotKept || (p && p->rowUs && p->rowUs + s->lat <= t)
     || (p && p->closed)) {
launch:
      if (!(p = nextPos(o, s)) && !(p = posNew(o)))
        return (t + 1000);              /* this process's memory: the launch taken again */
      s->launched = p->num;
      s->cur = p;
      s->timed = 0;
      s->avail = 0;
      input(o, s, p, me, t);
      goto again;
    }
    if (p && p->rowUs && (!wake || p->rowUs + s->lat < wake))
      wake = p->rowUs + s->lat;
  }
  return (wake);
}

/* under o->mu */
static void
cutSet(
  struct acFake *o
 ,int seat
 ,int cut
){
  struct oseat *s;
  struct pos *p;
  double t;
  unsigned int i;

  s = o->s + seat;
  t = o->lastUs;
  if (cut && !s->cut) {
    /* what it sent that has not arrived is lost with the link */
    for (p = o->head; p; p = p->next)
      if (!p->closed && p->arr[seat] > t) {
        p->arr[seat] = 0;
        for (p->rowUs = 0, i = 0; i < o->n; ++i)
          if (p->arr[i] && (!p->rowUs || p->arr[i] < p->rowUs))
            p->rowUs = p->arr[i];       /* no reason to launch in rows that never came */
      }
  } else if (!cut && s->cut) {
    s->cutUs = t;                       /* what reached it while cut it takes from now */
    for (p = o->head; p; p = p->next)
      if (!s->stopped && !p->closed && p->launchUs[seat] && !p->arr[seat]) {
        p->arr[seat] = t + s->lat;      /* its sweep's re-send */
        if (!p->rowUs || p->arr[seat] < p->rowUs)
          p->rowUs = p->arr[seat];      /* the others' reason to launch, where it alone had */
      }
  }
  s->cut = cut != 0;
  s->cutAfter = 0;
}

/* under o->mu: the seat says nothing more, a silence to the others: what
 * it sent that has not arrived is lost, and no position past the one it
 * has in hand waits for it, nor that one once it is freed */
static void
stop(
  struct acFake *o
 ,int seat
 ,int freed
){
  struct oseat *s;
  struct pos *p;
  int cut;

  s = o->s + seat;
  cut = s->cut;
  cutSet(o, seat, 1);
  s->cut = cut;
  if (!s->stopped)
    for (p = o->head; p; p = p->next)
      if (p->num > s->launched)
        --p->left;
  s->stopped = 1;
  if (freed && s->cur) {
    --s->cur->left;
    s->cur = 0;
  }
  prune(o);
}

struct acFake *
acFakeNew(
  int seats
 ,const char *knobs
 ,const unsigned char *genesis
 ,unsigned int commitSz
 ,unsigned int signSz
){
  struct acFake *o;
  const char *k;
  unsigned int u;
  int e;
  unsigned int i;

  if (seats < 3 || seats > AC_SEATS || !genesis || commitSz < 2 || commitSz > AC_HASH_MAX
   || signSz < 2 || signSz > AC_HASH_MAX || !(o = calloc(1, sizeof (*o))))
    return (0);
  if (!(o->s = calloc(seats, sizeof (*o->s))) || !(o->genesis = malloc(3 * commitSz))) {
    free(o->s);
    free(o);
    return (0);
  }
  o->link = o->genesis + commitSz;
  o->final = o->link + commitSz;
  memcpy(o->genesis, genesis, commitSz);
  memcpy(o->link, genesis, commitSz);
  o->commitSz = commitSz;
  o->signSz = signSz;
  o->n = seats;
  o->rnd = 2463534242U;
  o->patience = 5000;
  o->abandonUs = 10000000;
  o->slots = 2;
  for (k = knobs; k && *k; ) {
    if (sscanf(k, "d=%u:%u%n", &o->dMin, &o->dMax, &e) == 2
     || sscanf(k, "s=%u:%u%n", &o->sMin, &o->sMax, &e) == 2
     || sscanf(k, "L=%u:%u%n", &o->latSeat, &o->lat, &e) == 2
     || sscanf(k, "l=%u%n", &o->leave, &e) == 1
     || sscanf(k, "t=%u%n", &o->t, &e) == 1
     || sscanf(k, "P=%lu%n", &o->patience, &e) == 1
     || sscanf(k, "A=%lu%n", &o->abandonUs, &e) == 1
     || (sscanf(k, "x=%u%n", &o->xSeat, &e) == 1 && (o->x = 1))
     || sscanf(k, "S=%u%n", &o->slots, &e) == 1
     || sscanf(k, "v=%u:%u%n", &o->vSeat, &o->vPct, &e) == 2
     || sscanf(k, "r=%u%n", &o->rnd, &e) == 1
     || sscanf(k, "m=%u%n", &o->max, &e) == 1
     || sscanf(k, "dgram=%u%n", &u, &e) == 1
     || sscanf(k, "loss=%u%n", &u, &e) == 1)
      ;
    else
      e = 0;
    if (!e || (k[e] && k[e] != ',')) {
      fprintf(stderr, "acfake: knob %s\n", k);
      goto bad;
    }
    if ((k = strchr(k, ',')))
      ++k;
  }
  if (o->t > (o->n - 1) / 3 || o->slots < 1 || o->abandonUs < 1 || o->slots > 8 || o->max < 1
   || (o->x && (!o->t || o->xSeat >= o->n)) || (o->lat && o->latSeat >= o->n)
   || (o->vPct && o->vSeat >= o->n) || o->max > UINT_MAX / o->n || o->dMin > o->dMax || o->sMin > o->sMax || o->dMax == UINT_MAX || o->sMax == UINT_MAX) {
    fprintf(stderr, "acfake: no chain of %d seats from %s\n", seats, knobs ? knobs : "");
    goto bad;
  }
  if (!o->rnd)
    o->rnd = 1;
  for (i = 0; i < o->n; ++i) {
    if (!(o->s[i].rnd = o->rnd + 7919 * (i + 1)))
      o->s[i].rnd = 1;
    o->s[i].lat = o->lat && i == o->latSeat ? o->lat : 0;
    if (!(o->s[i].msgAt = calloc(seats, sizeof (*o->s[i].msgAt))) || !(o->s[i].buf = malloc(o->max))
     || !(o->s[i].cp = malloc(cpSize(o))))
      goto bad;
  }
  pthread_mutex_init(&o->mu, 0);
  pthread_mutex_lock(&Reg);
  o->nextFake = Fakes;
  Fakes = o;
  pthread_mutex_unlock(&Reg);
  return (o);
bad:
  for (i = 0; i < o->n; ++i) {
    free(o->s[i].msgAt);
    free(o->s[i].buf);
    free(o->s[i].cp);
  }
  free(o->genesis);
  free(o->s);
  free(o);
  return (0);
}

void
acFakeFree(
  struct acFake *o
){
  struct acFake **po;
  struct pos *p;
  unsigned int i;

  if (!o)
    return;
  pthread_mutex_lock(&Reg);
  for (po = &Fakes; *po && *po != o; po = &(*po)->nextFake)
    ;
  if (*po)
    *po = o->nextFake;
  pthread_mutex_unlock(&Reg);
  for (i = 0; i < o->n; ++i)
    if (o->s[i].joined)
      breach("acFakeFree with a seat of it not freed");
  while ((p = o->head)) {
    o->head = p->next;
    posFree(o, p);
  }
  for (i = 0; i < o->n; ++i) {
    free(o->s[i].kept);
    free(o->s[i].msgAt);
    free(o->s[i].buf);
    free(o->s[i].cp);
  }
  pthread_mutex_destroy(&o->mu);
  free(o->genesis);
  free(o->s);
  free(o);
}

void
acFakeCut(
  struct acFake *o
 ,int seat
 ,int cut
){
  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeCut of no seat");
  pthread_mutex_lock(&o->mu);
  cutSet(o, seat, cut);
  pthread_mutex_unlock(&o->mu);
}

void
acFakeOut(
  struct acFake *o
 ,int seat
 ,int on
){
  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeOut of no seat");
  pthread_mutex_lock(&o->mu);
  if (o->t && on) {
    o->x = 1;
    o->xSeat = seat;
  } else if (o->xSeat == (unsigned int)seat)
    o->x = 0;
  pthread_mutex_unlock(&o->mu);
}

unsigned long
acFakeLanded(
  struct acFake *o
 ,int seat
){
  unsigned long l;

  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeLanded of no seat");
  pthread_mutex_lock(&o->mu);
  l = o->s[seat].landed;
  pthread_mutex_unlock(&o->mu);
  return (l);
}

int
acFakeCutNow(
  struct acFake *o
 ,int seat
){
  int c;

  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeCutNow of no seat");
  pthread_mutex_lock(&o->mu);
  c = o->s[seat].cut;
  pthread_mutex_unlock(&o->mu);
  return (c);
}

void
acFakeCutAfter(
  struct acFake *o
 ,int seat
 ,int k
){
  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeCutAfter of no seat");
  if (k < 0)
    breach("acFakeCutAfter of no position");
  pthread_mutex_lock(&o->mu);
  o->s[seat].cutAfter = k;
  pthread_mutex_unlock(&o->mu);
}

unsigned int
acFakeFolded(
  struct acFake *o
 ,int seat
){
  unsigned int f;

  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeFolded of no seat");
  pthread_mutex_lock(&o->mu);
  f = o->s[seat].folded;
  pthread_mutex_unlock(&o->mu);
  return (f);
}

unsigned long
acFakeWorked(
  struct acFake *o
 ,int seat
){
  unsigned long w;

  if (seat < 0 || seat >= (int)o->n)
    breach("acFakeWorked of no seat");
  pthread_mutex_lock(&o->mu);
  w = o->s[seat].works;
  pthread_mutex_unlock(&o->mu);
  return (w);
}

void
acFakeDrain(
  struct acFake *o
){
  struct oseat *s;
  unsigned int i;

  for (;;) {
    pthread_mutex_lock(&o->mu);
    for (i = 0; i < o->n; ++i) {
      s = o->s + i;
      if (s->joined && !s->cut && !s->stopped && carried(o, i)
       && (s->cur || !s->launched || ((s->avail || s->ended || s->rotKept) && !(o->lastNum && s->launched >= o->lastNum))
        || (o->tail && (o->tail->closed ? s->launched < o->tail->num : o->tail->rowUs != 0))))
        break;
    }
    pthread_mutex_unlock(&o->mu);
    if (i == o->n)
      return;
    usleep(1000);
  }
}

const unsigned char *
acFakeFinal(
  struct acFake *o
){
  const unsigned char *f;
  unsigned int n;
  unsigned int i;

  pthread_mutex_lock(&o->mu);
  for (n = 0, i = 0; i < o->n; ++i)
    n += o->lastNum && o->s[i].folded >= o->lastNum;
  f = n > o->t ? o->final : 0;
  pthread_mutex_unlock(&o->mu);
  return (f);
}

void
acFakeStats(
  struct acFake *o
 ,FILE *f
){
  struct oseat *s;
  unsigned int i;

  pthread_mutex_lock(&o->mu);
  fprintf(f, "acfake: positions %u messages %lu bytes %lu largest %u past patience %lu\n", o->positions, o->msgs, o->bytes
   ,o->maxLen, o->patienceOut);
  fprintf(f, "acfake: sizes <64 %lu <256 %lu <1K %lu <4K %lu <16K %lu <64K %lu <256K %lu more %lu\n"
   ,o->hist[0], o->hist[1], o->hist[2], o->hist[3], o->hist[4], o->hist[5], o->hist[6], o->hist[7]);
  for (i = 0; i < o->n; ++i) {
    s = o->s + i;
    fprintf(f, "acfake: seat %u: asked %lu again %lu rotations %lu left out late %lu by the adversary %lu long %lu\n", i
     ,s->asks, s->again, s->rotations, s->outLate, s->outAdv, s->longs);
  }
  pthread_mutex_unlock(&o->mu);
}

/* ac.h */

int
acDerive(
  struct acPar *p
){
  const struct acHash *h;
  struct acFake *o;

  if (!p || p->n < 3 || p->n > AC_SEATS || p->t > (p->n - 1) / 3 || p->self >= p->n || !(h = p->commit) || !p->sign
   || !p->kdf || !h->alloc || !h->tsize || !h->init || !h->update || !h->final || h->h < 1
   || h->h >= 8 * sizeof (h->size) || h->size != 1U << h->h || h->size > AC_HASH_MAX || !p->sign->alloc || !p->sign->tsize || !p->sign->init || !p->sign->update
   || !p->sign->final || p->sign->h < 1 || p->sign->h >= 8 * sizeof (p->sign->size)
   || p->sign->size != 1U << p->sign->h || p->sign->size > AC_HASH_MAX
   || !p->kdf->size || p->kdf->size > AC_HASH_MAX || !p->kdf->ktsize || !p->kdf->kinit || !p->kdf->khmac
   || !p->kdf->hkdf || !p->kdf->ktsize() || p->kdf->ktsize() > UINT_MAX / AC_SEATS || !p->bwLimit || p->lossPct >= 100
   || p->mlsS > 8)
    return (-1);
  p->patience = 2;                      /* the least, no loss or burst declared */
  p->rowPatience = p->patience + 1;
  /* past the patience, and where t allows a member gone past the launch's
   * tick, one more and the longest agreement, whose step 2 alone, two of
   * ceil(tick / base) + 1 base ticks, is past two ticks at any physics:
   * the rest of the chain's floor is its own ticks' */
  if (p->abandon <= p->patience || (p->t && p->abandon < 5))
    return (-1);
  if (!p->dgramMax)
    p->dgramMax = 1232;
  if (p->dgramMax > 508 && ULONG_MAX == 0xffffffffUL)
    return (-1);                        /* as ac.h has it, where a long is 32 bits */
  if (!p->mlsS)
    p->mlsS = 2;
  if (!p->retention)
    p->retention = 16UL << 20;
  p->commitH = h->h;
  p->commitSz = h->size;
  p->signH = p->sign->h;
  p->signSz = p->sign->size;
  p->T = p->t > 1 ? p->t + 1 : 2;
  /* the chain's m=, where the caller leaves what is derived to be derived */
  if (!p->msgMax) {
    pthread_mutex_lock(&Reg);
    for (o = Fakes; o; o = o->nextFake)
      if (o->n == p->n && o->t == p->t && o->commitSz == p->commitSz && o->signSz == p->signSz)
        break;
    if (o)
      p->msgMax = o->max;
    pthread_mutex_unlock(&Reg);
  }
  if (!p->msgMax || p->msgMax > UINT_MAX / p->n)
    return (-1);
  p->recMax = p->n * p->msgMax;
  p->tickMs = 50;
  p->legTickMs = p->tickMs;             /* at least the tick, as the chain's */
  p->baseTickMs = p->tickMs;            /* at most the tick, as the chain's */
  p->sigLen = p->pfSz = p->unitFixed = p->shardMax = p->partMax = p->shard = 0;  /* the wire's: none here */
  p->rounds = 255;
  p->kdfSz = p->kdf->size;
  p->kdfMax = 255 * p->kdf->size;
  p->hmacSz = p->kdf->size;
  p->shardDelayUs = -1;
  return (0);
}

int
acParity(
  const struct ac *a
 ,unsigned int cls
 ,unsigned int kind
 ,unsigned int k
){
  if (!a || cls > 3 || kind > 3 || k < 1 || k > 256)
    return (-1);
  return (0);                           /* no framer here: no train leaves with parity */
}

struct ac *
acInit(
  const struct acPar *par
 ,const struct acCb *cb
){
  struct ac *a;

  if (!par || !cb || !cb->chain || !cb->message || !cb->released || !cb->send || !cb->random || !cb->propose
   || !(a = calloc(1, sizeof (*a))))
    return (0);
  a->par = *par;
  a->cb = *cb;
  if (acDerive(&a->par) || !(a->dealt = calloc(a->par.n, 1))) {
    free(a);
    return (0);
  }
  pthread_mutex_init(&a->bm, 0);
  a->cb.random(a->cb.ctx, a->pub, a->par.signSz);
  return (a);
}

const unsigned char *
acPub(
  const struct ac *a
){
  return (a ? a->pub : 0);
}

int
acDeal(
  struct ac *a
 ,unsigned char seat
 ,const unsigned char *psk
 ,const unsigned char *pub
){
  if (!a || seat >= a->par.n || seat == a->par.self || a->dealt[seat] || a->o || !psk || !pub)
    return (-1);
  a->dealt[seat] = 1;
  return (0);
}

int
acGo(
  struct ac *a
 ,const unsigned char *genesis
 ,unsigned long nowUs
){
  struct acFake *o;
  struct oseat *s;
  double t;
  unsigned int j;

  if (!a || a->o || !genesis)
    return (-1);
  for (j = 0; j < a->par.n; ++j)
    if (j != a->par.self && !a->dealt[j])
      return (-1);
  pthread_mutex_lock(&Reg);
  for (o = Fakes; o && (o->commitSz != a->par.commitSz || memcmp(o->genesis, genesis, o->commitSz)); o = o->nextFake)
    ;
  pthread_mutex_unlock(&Reg);
  if (!o || o->n != a->par.n || o->t != a->par.t || o->max != a->par.msgMax || o->signSz != a->par.signSz
   || o->slots != a->par.mlsS)
    return (-1);                        /* no chain the operator made under this genesis */
  pthread_mutex_lock(&o->mu);
  s = o->s + a->par.self;
  if (s->went) {                        /* joined, or freed: no seat's identity outlives its process */
    pthread_mutex_unlock(&o->mu);
    return (-1);
  }
  s->a = a;
  s->joined = s->went = 1;
  s->ended = a->ended;
  (void)nowUs;
  if ((t = fakeNow()) > o->lastUs)
    o->lastUs = t;
  a->tickUs = t;
  a->o = o;
  if (a->quiet)
    stop(o, a->par.self, 0);
  pthread_mutex_unlock(&o->mu);
  return (0);
}

int
acAvailable(
  struct ac *a
){
  struct oseat *s;
  int r;

  if (!a)
    return (-1);
  enter(a, 0, "acAvailable beside another call into the seat");
  if (a->quiet || (a->ended && !a->o))
    return (-1);
  if (!a->o)
    return (1);
  s = a->o->s + a->par.self;
  pthread_mutex_lock(&a->o->mu);        /* a callback runs with it free */
  if (s->ended || (a->o->lastNum && s->folded >= a->o->lastNum))
    r = -1;
  else if ((r = !s->launched || s->launched != s->folded) == 0)
    s->avail = 1;                       /* position 1 is in hand from the go */
  pthread_mutex_unlock(&a->o->mu);
  return (r);
}

int
acInput(
  struct ac *a
 ,const unsigned char *dgram
 ,unsigned int len
 ,unsigned long nowUs
){
  (void)len;
  (void)nowUs;
  if (!a || !dgram || !a->o)
    return (-1);
  enter(a, 1, "acInput beside another call into the seat");
  leave(a);
  return (0);                           /* no wire: nothing a datagram carries here */
}

long
acWork(
  struct ac *a
 ,unsigned long nowUs
){
  struct acFake *o;
  struct oseat *s;
  double w1;
  double w2;
  double w;
  double t;
  unsigned int i;
  int done;

  if (!a || !(o = a->o))
    return (-1);
  enter(a, 1, "acWork beside another call into the seat");
  (void)nowUs;                          /* the caller's clock is its own: the agreement keeps one */
  pthread_mutex_lock(&o->mu);
  s = o->s + a->par.self;
  ++s->works;
  if ((t = fakeNow()) > o->lastUs)
    o->lastUs = t;
  if (t - a->tickUs >= a->par.tickMs * 1000UL && !a->quiet && !s->quiet) {
    a->tickUs = t;
    if (!++a->ticks)
      a->ticks = 1;
  }
  w1 = agree(o, t);
  w2 = step(o, a->par.self, t);
  /* past the last link, quiet once every seat has passed it, or an abandon
   * past its gate here: the end run, its record carrying a seat behind */
  if (o->lastNum && s->launched >= o->lastNum && !s->cur && !s->endUs)
    s->endUs = t;
  for (i = 0; i < o->n && (o->s[i].stopped || (o->s[i].launched >= o->lastNum && !o->s[i].cur)); ++i)
    ;
  if ((done = a->quiet || (s->endUs && (i == o->n || t - s->endUs >= o->abandonUs))))
    s->quiet = 1;
  pthread_mutex_unlock(&o->mu);
  leave(a);
  if (done)
    return (-1);
  w = !w1 ? w2 : !w2 ? w1 : w1 < w2 ? w1 : w2;
  if (!w || w > t + TICK_US)
    return (TICK_US);
  return (w > t ? w - t : 0);
}

void
acEnd(
  struct ac *a
){
  struct oseat *s;

  if (!a)
    return;
  enter(a, 0, "acEnd beside another call into the seat");
  a->ended = 1;
  if (!a->o)
    return;
  s = a->o->s + a->par.self;
  pthread_mutex_lock(&a->o->mu);
  s->ended = 1;                         /* a reason to launch until the chain ends; a payload left out
                                         * is let go at the next launch */
  pthread_mutex_unlock(&a->o->mu);
}

void
acQuiet(
  struct ac *a
){
  if (!a)
    return;
  enter(a, 0, "acQuiet beside another call into the seat");
  a->quiet = 1;
  if (!a->o)
    return;
  pthread_mutex_lock(&a->o->mu);
  stop(a->o, a->par.self, 0);
  pthread_mutex_unlock(&a->o->mu);
}

unsigned int
acTicks(
  const struct ac *a
){
  return (a ? a->ticks : 0);
}

void
acCounters(
  const struct ac *a
 ,struct acCounters *c
){
  if (!a || !c)
    return;
  memset(c, 0, sizeof (*c));
  c->ticks = a->ticks;
}

int
acSeatCounters(
  const struct ac *a
 ,unsigned char seat
 ,struct acSeatCounters *c
){
  if (!a || !c || seat >= a->par.n || seat == a->par.self)
    return (-1);
  memset(c, 0, sizeof (*c));
  return (0);
}

const struct acPar *
acPar(
  const struct ac *a
){
  return (a ? &a->par : 0);
}

void
acFree(
  struct ac *a
){
  struct oseat *s;

  if (!a)
    return;
  enter(a, 1, "acFree inside a call into the seat");
  if (a->o) {
    pthread_mutex_lock(&a->o->mu);
    s = a->o->s + a->par.self;
    s->joined = 0;
    s->a = 0;
    stop(a->o, a->par.self, 1);
    pthread_mutex_unlock(&a->o->mu);
  }
  pthread_mutex_destroy(&a->bm);
  free(a->dealt);
  free(a);
}
