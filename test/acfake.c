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
 * acfake.c - one caller of ac.h, linked two ways: with acfake.o
 * (fakeTest, ACFAKE defined) and with ac.o (fakeTestAc).  Both print
 * the same lines, or the fake shows an application what the library
 * does not.  The caller is the callbacks and what they keep, the same
 * for both; ACFAKE takes only the network and the clock: the fake's
 * hooks and the host's, or a queue of datagrams and a clock that moves
 * to the next event.
 *
 * Seven seats, t = 2, one loop, a scene at a time, each run until every
 * seat that can has what it is owed:
 *   0  each of five messages a seat, all at once
 *   1  seat 3 cut off at an idle head, then given a message: asked for
 *      it once, the link down
 *   2  seat 0's three messages without seat 3
 *   3  seat 3 healed with every other seat's link down: it learns
 *      nothing; then theirs healed: it catches up, and its message lands
 *   4  seat 2 cut off as it is asked for a message, freed, and its link
 *      healed: that message never lands, and seat 1's next one does
 *   5  seat 5's three messages, seat 4 quiet from inside a chain report
 *      with messages of its position still to come: they do
 *   6  the end, asked by the five seats left
 * What they print is what every run shows alike: what landed, in which
 * order, never a count of positions, rotations or noops, which the
 * order of arrivals moves.  Each report is checked against the one
 * before and the position's other reports -- the names, the hashes, the
 * kinds, the counts, the end, a rotation due each context -- and a
 * breach is a line of its own and an exit of 1.  It does not compare
 * cost or time, nor see whether a message left out is presented again
 * or proposed anew, the bytes being the same; nor does it try the
 * fake's other hooks and knobs (acFakeOut, acFakeCutAfter, acFakeDrain,
 * x=, l=, d=, v=), which the library has nothing to compare with.
 */

#include <sys/time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "ac.h"
#ifdef ACFAKE
#include "acfake.h"
#endif
#include "rmd128.h"
#include "sha256.h"

#define N      7
#define T      2
#define MAXPOS 64                       /* far past what the scenes fold */
#define MSG    8                        /* a message's text */

struct seat {
  struct ac *a;                         /* 0 once freed */
  int self;
  int want;                             /* messages its user has given it */
  int landed;
  int asks;
  int asksCut;                          /* of those, with its link down */
  int spent;                            /* its messages and noops landed since its last rotation */
  int early;                            /* message reports ahead of their chain report */
  unsigned int links;                   /* chain reports */
  int owed;                             /* message reports due, less those ahead of their chain report */
  int end;
  int quiet;                            /* acWork has said so */
  char mine[MSG];                       /* its last proposal */
  char got[MAXPOS][N][MSG];             /* by position and member */
  unsigned char head[SHA256_SZ];
  unsigned char prev[SHA256_SZ];        /* the last chain report's prev, hash and kind */
  unsigned char hash[N][SHA256_SZ];
  unsigned char kind[N];
  unsigned char mPrev[N][SHA256_SZ];    /* a message report's, ahead of its chain report */
  unsigned char mHash[N][SHA256_SZ];
  unsigned char mKind[N];
  int ahead[N];                         /* the position's, held in those */
  int told[MAXPOS][N];                  /* its message report has come */
};

static struct seat Seat[N];
static int Cut[N];
static int Hush;                        /* seat 4 is to be quiet, 0 once it is */
static int Bad;

#ifndef ACFAKE
struct dgram {
  struct dgram *next;
  unsigned long at;
  unsigned int len;
  unsigned char from;
  unsigned char to;
  unsigned char b[1];
};

static struct dgram *Net;
static struct dgram **NetEnd = &Net;
static unsigned long Now;
#endif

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

static void
check(
  int ok
 ,int seat
 ,const char *what
){
  if (ok)
    return;
  Bad = 1;
  printf("FAIL seat %d: %s\n", seat, what);
}

/* the caller, which knows ac.h alone */

static unsigned int
cbPropose(
  void *v
 ,unsigned char *msg
 ,unsigned int max
){
  struct seat *s;

  s = v;
  ++s->asks;
  s->asksCut += Cut[s->self];
  check(!s->owed, s->self, "a launch with a message report owed");
  check(max == acPar(s->a)->msgMax, s->self, "asked for other than msgMax");
  check(acAvailable(s->a) == 1, s->self, "acAvailable with a position in hand");
  if (s->landed == s->want)
    return (0);
  s->mine[0] = '0' + s->self;
  s->mine[1] = '.';
  s->mine[2] = '0' + s->landed;         /* under ten */
  memcpy(msg, s->mine, strlen(s->mine));
  return (strlen(s->mine));
}

static void
cbMessage(
  void *v
 ,const struct acMessage *m
){
  unsigned char h[SHA256_SZ];
  struct seat *s;
  sha256_t *x;

  s = v;
  --s->owed;
  check(m->member < N && m->member != s->self, s->self, "a message report of itself");
  if (m->position < MAXPOS && m->member < N)
    check(!s->told[m->position][m->member]++, s->self, "a member reported twice");
  if (m->msg) {
    if (!(x = sha256Alloc()))
      abort();
    sha256init(x);
    sha256update(x, m->msg, m->len);
    sha256final(x, h);
    free(x);
    check(!memcmp(h, m->hash, sizeof (h)), s->self, "a message not its hash's");
  }
  check(m->verdict == AC_PASS, s->self, "no message from a correct seat");
  check((m->kind == AC_PAYLOAD) == (m->msg != 0), s->self, "a message not a payload's");
  if (m->position == s->links) {
    check(!memcmp(m->prev, s->prev, sizeof (s->prev)), s->self, "a message under another name");
    check(!memcmp(m->hash, s->hash[m->member], sizeof (s->hash[0])), s->self, "a message under another hash");
    check(m->kind == s->kind[m->member], s->self, "a message of another kind");
  } else {
    check(m->position == s->links + 1 && !s->ahead[m->member], s->self, "a message of another position");
    memcpy(s->mPrev[m->member], m->prev, sizeof (s->mPrev[0]));
    memcpy(s->mHash[m->member], m->hash, sizeof (s->mHash[0]));
    s->mKind[m->member] = m->kind;
    s->ahead[m->member] = 1;
    ++s->early;
  }
  if (m->msg && m->len < MSG && m->position < MAXPOS && m->member < N)
    memcpy(s->got[m->position][m->member], m->msg, m->len);
}

static void
cbChain(
  void *v
 ,const struct acChain *c
){
  unsigned char h[SHA256_SZ];
  struct seat *s;
  sha256_t *x;
  unsigned int members;
  int ending;
  int i;

  s = v;
  if (!(x = sha256Alloc()))
    abort();
  check(!s->links || !memcmp(s->head, c->prev, sizeof (s->head)), s->self, "a link not on the last");
  check(c->position == ++s->links, s->self, "a position out of order");
  check(!s->end, s->self, "a link past the end");
  sha256init(x);
  sha256update(x, c->prev, sizeof (h));
  sha256update(x, c->subset, (N + 7) / 8);
  for (members = 0, ending = 0, i = 0; i < N; ++i)
    if (c->subset[i / 8] >> i % 8 & 1) {
      ++members;
      ending += c->ending[i];
      if (s->ahead[i])
        check(!memcmp(s->mPrev[i], c->prev, sizeof (h)) && !memcmp(s->mHash[i], c->hash + i * sizeof (h), sizeof (h))
         && s->mKind[i] == c->kind[i], s->self, "a chain report not as its messages");
      s->ahead[i] = 0;
      sha256update(x, c->hash + i * sizeof (h), sizeof (h));
      s->owed += i != s->self;
    } else
      check(!s->ahead[i], s->self, "a message of no member");
  check(members == c->members && members >= N - T, s->self, "another count of members");
  check((ending > T) == c->end, s->self, "an end without its count");
  memcpy(s->prev, c->prev, sizeof (s->prev));
  memcpy(s->hash, c->hash, sizeof (s->hash));
  memcpy(s->kind, c->kind, sizeof (s->kind));
  sha256final(x, h);
  check(!memcmp(h, c->next, sizeof (h)), s->self, "a link not the fold of its report");
  memcpy(s->head, c->next, sizeof (s->head));
  s->end = c->end;
  if (c->subset[s->self / 8] >> s->self % 8 & 1)
    check((s->spent = c->kind[s->self] == AC_ROTATION ? 0 : s->spent + 1) < 1 << acPar(s->a)->mlsS, s->self, "no rotation in a context");
  if (c->subset[s->self / 8] >> s->self % 8 & 1 && c->kind[s->self] == AC_PAYLOAD) {
    sha256init(x);
    sha256update(x, (unsigned char *)s->mine, strlen(s->mine));
    sha256final(x, h);
    check(!memcmp(h, c->hash + s->self * sizeof (h), sizeof (h)), s->self, "its message landed under another hash");
    if (c->position < MAXPOS)
      strcpy(s->got[c->position][s->self], s->mine);
    ++s->landed;
  }
  free(x);
  if (Hush && s->self == 4 && s->owed) {
    Hush = 0;
    acQuiet(s->a);
    check(acAvailable(s->a) == -1, s->self, "acAvailable past its acQuiet");
  }
  if (s->landed < s->want)
    acAvailable(s->a);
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

static int
cbSend(
  void *v
 ,unsigned char dest
 ,const unsigned char *b
 ,unsigned int l
){
#ifdef ACFAKE
  (void)v;
  (void)dest;
  (void)b;
  (void)l;
#else
  struct dgram *d;
  struct seat *s;

  s = v;
  if (Cut[s->self] || Cut[dest])
    return (1);
  if (!(d = malloc(sizeof (*d) + l)))
    return (0);
  d->next = 0;
  d->at = Now + 100;
  d->len = l;
  d->from = s->self;
  d->to = dest;
  memcpy(d->b, b, l);
  *NetEnd = d;
  NetEnd = &d->next;
#endif
  return (1);
}

int
main(
  void
){
  unsigned char genesis[SHA256_SZ];
  unsigned char psk[AC_PSK];
  struct acPar par;
  struct acCb cb;
  struct seat *s;
#ifdef ACFAKE
  struct acFake *fake;
  struct timeval tv;
  unsigned long Now;
#else
  struct dgram **dp;
  struct dgram *d;
#endif
  long to;
  long w;
  int scene;
  int dark;                             /* passes left with every link but seat 3's down */
  unsigned int most;
  int done;
  int i;
  int j;

  alarm(300);
  setvbuf(stdout, 0, _IOLBF, 0);
  arc4random_buf(genesis, sizeof (genesis));
  memset(&par, 0, sizeof (par));
  par.commit = par.kdf = &Sha256;
  par.sign = &Rmd128;
  par.bwLimit = 100000000;
  par.abandon = 60;
  par.dgramMax = 508;                   /* the most where a long is 32 bits */
  par.n = N;
  par.t = T;
#ifdef ACFAKE
  /* a patience no pause of this host's runs out, but where a seat is gone; seat 2's link slow, for a cut to lose what
   * it said */
  if (!(fake = acFakeNew(N, "t=2,m=4096,P=500000,A=500000,s=0:300,L=2:20000", genesis, SHA256_SZ, RMD128_SZ)))
    return (1);                         /* it has said why */
#endif
  memset(&cb, 0, sizeof (cb));
  cb.chain = cbChain;
  cb.message = cbMessage;
  cb.released = cbReleased;
  cb.send = cbSend;
  cb.random = cbRandom;
  cb.propose = cbPropose;
  for (i = 0; i < N; ++i) {
    Seat[i].self = par.self = i;
    cb.ctx = Seat + i;
    if (!(Seat[i].a = acInit(&par, &cb))) {
      printf("acInit refused seat %d\n", i);
      return (1);
    }
  }
#ifdef ACFAKE
  gettimeofday(&tv, 0);
  Now = tv.tv_sec * 1000000UL + tv.tv_usec;
#endif
  s = Seat;
  printf("before the go: acWork %ld, acAvailable %d, acGo %d\n", acWork(s->a, Now), acAvailable(s->a)
   ,acGo(s->a, genesis, Now));
  for (i = 0; i < N; ++i)
    for (j = i + 1; j < N; ++j) {
      arc4random_buf(psk, sizeof (psk));
      if (acDeal(Seat[i].a, j, psk, acPub(Seat[j].a)) || acDeal(Seat[j].a, i, psk, acPub(Seat[i].a))) {
        printf("acDeal refused %d and %d\n", i, j);
        return (1);
      }
    }
  printf("dealt: again %d, itself %d\n", acDeal(s->a, 1, psk, acPub(Seat[1].a)), acDeal(s->a, 0, psk, acPub(s->a)));
  for (i = 0; i < N; ++i)
    if (acGo(Seat[i].a, genesis, Now)) {
      printf("acGo refused seat %d\n", i);
      return (1);
    }
  printf("gone: again %d, acAvailable %d\n", acGo(s->a, genesis, Now), acAvailable(s->a));

  for (dark = 0, scene = 0; scene < 7; ++scene) {
    switch (scene) {
    case 0:
      for (i = 0; i < N; ++i)
        Seat[i].want = 5;
      break;
    case 1:
      i = 3;
      goto cut;
    case 2:
      Seat[0].want += 3;
      break;
    case 3:
      for (i = 0; i < N; ++i) {
        Cut[i] = i != 3;
#ifdef ACFAKE
        acFakeCut(fake, i, i != 3);
#endif
      }
      dark = 500;
      most = Seat[3].links;
      break;
    case 4:
      ++Seat[2].want;
      Seat[2].asks = 0;
      break;
    case 5:
      Hush = 1;
      Seat[5].want += 3;
      break;
    case 6:
      for (i = 0; i < N; ++i)
        if (Seat[i].a && i != 4) {
          acEnd(Seat[i].a);
          check(acAvailable(Seat[i].a) == -1, i, "acAvailable past its acEnd");
        }
      break;
    }
say:
    for (i = 0; i < N; ++i)
      if (Seat[i].a && Seat[i].landed < Seat[i].want)
        acAvailable(Seat[i].a);

    for (done = 0; !done; ) {
#ifdef ACFAKE
      gettimeofday(&tv, 0);
      Now = tv.tv_sec * 1000000UL + tv.tv_usec;
#else
      while ((d = Net) && d->at <= Now) {
        if (!(Net = d->next))
          NetEnd = &Net;
        if (Seat[d->to].a)
          acInput(Seat[d->to].a, d->b, d->len, Now);
        free(d);
      }
#endif
      to = 50000;
      for (i = 0; i < N; ++i)
        if (Seat[i].a) {
          if ((w = acWork(Seat[i].a, Now)) < 0)
            Seat[i].quiet = 1;
          else if (w < to)
            to = w;
          if (scene == 4 && i == 2 && Seat[2].asks)
            goto cut;                   /* before another seat's pass: what it said has not arrived */
        }
      if (scene == 1)
        done = Seat[3].asksCut;
      else if (dark) {
        if (!--dark) {
          check(Seat[3].links == most, 3, "carried by seats it cannot hear");
          for (i = 0; i < N; ++i) {
            Cut[i] = 0;
#ifdef ACFAKE
            acFakeCut(fake, i, 0);
#endif
          }
        }
      }
      else if (scene != 4 || !Seat[2].a) {
        for (most = 0, i = 0; i < N; ++i)
          if (Seat[i].links > most)
            most = Seat[i].links;
        for (done = 1, i = 0; i < N; ++i)
          if (Seat[i].a && !Cut[i] && (scene > 4 && i == 4 ? Hush || !Seat[i].quiet || Seat[i].owed
           : scene == 6 ? !Seat[i].quiet
           : Seat[i].landed < Seat[i].want || Seat[i].owed || Seat[i].links < most))
            done = 0;
      }
#ifdef ACFAKE
      usleep(to > 1000 ? 1000 : to);
#else
      if (Net && (long)(Net->at - Now) < to)
        to = Net->at - Now;
      Now += to > 0 ? to : 1;
#endif
    }
    printf("scene %d: landed", scene);
    for (i = 0; i < N; ++i)
      printf(" %d", Seat[i].landed);
    printf(", asked while cut %d\n", Seat[3].asksCut);
    continue;

cut:
    Cut[i] = 1;
#ifdef ACFAKE
    acFakeCut(fake, i, 1);
#else
    for (dp = &Net; (d = *dp); )
      if (d->from == i || d->to == i) {
        *dp = d->next;
        free(d);
      } else
        dp = &d->next;
    NetEnd = dp;
#endif
    if (scene == 1) {
      ++Seat[i].want;
      goto say;
    }
    acQuiet(Seat[i].a);
    check(acAvailable(Seat[i].a) == -1, i, "acAvailable past its acQuiet");
    acFree(Seat[i].a);
    Seat[i].a = 0;
    Cut[i] = 0;
#ifdef ACFAKE
    acFakeCut(fake, i, 0);
#endif
    ++Seat[1].want;
    goto say;
  }

  for (i = 0; i < N; ++i) {
    s = Seat + i;
    if (s->a && i != 4)
      check(s->end && !memcmp(s->head, Seat[0].head, sizeof (s->head)), i, "another final hash");
#ifdef ACFAKE
    if (s->a && i != 4)
      check(acFakeFinal(fake) && !memcmp(s->head, acFakeFinal(fake), sizeof (s->head)), i, "other than acFakeFinal");
#endif
    printf("seat %d%s:", i, !s->a ? ", freed" : i == 4 ? ", quiet, as seat 0 to there" : "");
    for (j = 0; j < MAXPOS * N; ++j)
      if (i == 4)                       /* where it was quiet is the reports' order to say */
        check(j / N > (int)s->links || !strcmp(s->got[j / N][j % N], Seat[0].got[j / N][j % N]), i, "unlike seat 0");
      else if (s->got[j / N][j % N][0])
        printf(" %s", s->got[j / N][j % N]);
    printf("\n");
    acFree(s->a);
  }
#ifdef ACFAKE
  acFakeFree(fake);
  for (i = 0; i < N; ++i)
    check(Seat[i].early, i, "no message ahead of its chain report");
#else
  while ((d = Net)) {
    Net = d->next;
    free(d);
  }
#endif
  return (Bad);
}
