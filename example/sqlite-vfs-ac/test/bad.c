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
 * bad seed dir: records no correct seat makes, from seat 3, given as the
 * chain would give them to seats 0 and 1: broken and endless parts, calls
 * of the wrong length, files not open, names out of the directory.  Seat 2
 * writes a file by calls in parts through it all.  The two seats deliver
 * alike, neither stops nor holds more than a call, and seat 2's file is
 * as it was written.  Seat 3's hash is true, false or cut short.
 *
 * Then seat 0 of 7, t 2, and a process of its, through links made by hand
 * (Links): what confirms an answer, what does not, and what stops a seat.
 */

#include <sys/resource.h>
#include <sys/stat.h>
#include "acseat.c"
#include "sha256.h"

#define MUST(x) do { if (!(x)) { fprintf(stderr, "line %d: not so: %s\n", __LINE__, #x); return (1); } } while (0)

#define LONG 4096                       /* the longest call */

static void *sha256Alloc(void) { return (malloc(sha256tsize())); }

/* what acseat.c takes of a suite */
static const struct acHash Sha256 = {
  "sha256", sha256Alloc, sha256tsize, (void (*)(void *))sha256init
, (void (*)(void *, const unsigned char *, unsigned int))sha256update
, (void (*)(void *, unsigned char *))sha256final, 0, 0, 0, 0, SHA256_SZ, 5 };

/* by seat, what it brought to the link: r a rotation, - not in it, t the
 * true hash, a one false hash, d another at each, s less than a hash; and
 * of seat 0 its own, c with its process's call, t without.  Then whether
 * its process is answered: 0 no, 1 yes, 2 the seat stops */
static const struct { char who[8]; int then; } Links[] = {
  {"trrrrrr", 0}                        /* the call came after the asking */
 ,{"crrrrrr", 0}
 ,{"rrrrrrr", 0}
 ,{"raarrrr", 0}
 ,{"rddrrrr", 0}
 ,{"rdaaddd", 0}
 ,{"rttssaa", 0}                        /* t true ones: they could all be faulty */
 ,{"raatt--", 0}
 ,{"taattdr", 1}
 ,{"ctttaar", 0}                        /* the next call; they speak of before it */
 ,{"raattdt", 1}
 ,{"ctttttt", 0}
 ,{"taadrrr", 0}
 ,{"ttaaarr", 2}
};

static unsigned int Seed;

static unsigned int
rnd(
  unsigned int n
){
  Seed = Seed * 1103515245 + 12345;
  return ((Seed >> 12) % n);
}

int
main(
  int argc
 ,char *argv[]
){
  static unsigned char room[2][SHA256_SZ + LONG];
  static unsigned char w[AC_DATA];
  static const unsigned char kind[4] = {AC_PAYLOAD, AC_PAYLOAD, AC_PAYLOAD, AC_PAYLOAD};
  static const char *const name[] = {"bad", "bad2", "../up", "", "x/y"};
  struct rlimit rl;
  struct acseat *s[2];
  struct acChain ch;
  struct acMessage ms;
  struct part *q;
  struct pollfd pf[8];
  struct sockaddr_un u;
  FILE *f;
  FILE *g;
  unsigned char *m[2];
  unsigned char prev[32];
  unsigned char kinds[7];
  unsigned char subset;
  char b[1024];
  int fd;
  unsigned long pos;
  unsigned int len[2];
  unsigned int at;                      /* seat 2's: into its write */
  unsigned int parts;
  unsigned int longest;
  unsigned int i;
  unsigned int j;
  unsigned int k;
  unsigned int n;

  if (argc != 3)
    return (2);
  alarm(100);
  rl.rlim_cur = rl.rlim_max = 64UL << 20;
  (void)setrlimit(RLIMIT_DATA, &rl);
  Seed = atoi(argv[1]) * 7919;
  mkdir(argv[2], 0700);
  for (i = 0; i < 2; ++i) {
    sprintf(b, "%s/%u", argv[2], i);
    MUST(!mkdir(b, 0700));
    sprintf(b + 512, "%s/%u.sock", argv[2], i);
    MUST((s[i] = acseatNew(b, b + 512)));
    /* what acseatAc takes from the chain */
    s[i]->n = 4;
    s[i]->self = i;
    s[i]->t = 1;
    s[i]->max = LONG;
    s[i]->csz = SHA256_SZ;
    s[i]->suite = &Sha256;
    MUST((s[i]->hash = Sha256.alloc()));
    m[i] = room[i] + SHA256_SZ;
    MUST((s[i]->parts = calloc(4, sizeof (*s[i]->parts))));
    sprintf(b, "%s/%u.log", argv[2], i);
    MUST((f = fopen(b, "w")));
    acseatLog(s[i], f);
  }
  for (n = 0; n < sizeof (w); ++n)
    w[n] = rnd(256);
  AC_PUT32(w, 0);
  AC_PUT32(w + 4, 512);
  parts = longest = 0;
  for (at = 0, pos = 0; pos < 20000; ++pos) {
    /* seat 2: an open, then the longest write there is over and over */
    AC_PUT32(m[0] + 1, 1);
    AC_PUT32(m[0] + 5, 1);
    if (!pos) {
      m[0][0] = AC_OPEN;
      AC_PUT32(m[0] + 9, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MAIN_DB);
      memcpy(m[0] + 13, "good", 4);
      len[0] = 17;
    } else {
      n = sizeof (w) - at < LONG - AC_HEAD ? sizeof (w) - at : LONG - AC_HEAD;
      memcpy(m[0] + AC_HEAD, w + at, n);
      at += n;
      m[0][0] = at < sizeof (w) ? AC_WRITE | AC_MORE : AC_WRITE;
      if (at == sizeof (w))
        at = 0;
      len[0] = AC_HEAD + n;
    }
    /* seat 3 */
    len[1] = rnd(8) ? AC_HEAD + rnd(24) : 1 + rnd(LONG);
    for (n = 0; n < len[1]; ++n)
      m[1][n] = rnd(4) ? 0 : rnd(256);
    m[1][0] = rnd(20) ? 1 + rnd(12) : rnd(128);
    if (len[1] >= AC_HEAD) {
      AC_PUT32(m[1] + 1, rnd(2));
      AC_PUT32(m[1] + 5, rnd(3));
    }
    if (rnd(4) && (m[1][0] == AC_OPEN || m[1][0] == AC_DELETE || m[1][0] == AC_ACCESS)) {
      AC_PUT32(m[1] + 9, m[1][0] == AC_OPEN ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MAIN_DB : 0);
      k = rnd(sizeof (name) / sizeof (name[0]));
      len[1] = 13 + strlen(name[k]);
      memcpy(m[1] + 13, name[k], strlen(name[k]));
    } else if (m[1][0] == AC_LOCK && len[1] >= 13)
      AC_PUT32(m[1] + 9, 1 + rnd(4));
    else if (m[1][0] == AC_READ && len[1] >= 21) {
      len[1] = 21;
      AC_PUT32(m[1] + 9, rnd(3) ? rnd(70000) : rnd(1U << 31) * 2);
    } else if (m[1][0] == AC_WRITE || m[1][0] == AC_TRUNCATE) {
      /* before the file, or near its start: not a file too long to compare */
      if (m[1][0] == AC_TRUNCATE || len[1] < 17)
        len[1] = 17;
      AC_PUT32(m[1] + 9, rnd(4) ? 0 : 0x80000000U);
      AC_PUT32(m[1] + 13, rnd(100000));
    }
    /* in stretches, parts without an end */
    if (pos % 500 < 100) {
      m[1][0] = AC_WRITE | AC_MORE;
      len[1] = LONG;
      AC_PUT32(m[1] + 1, 1);
      AC_PUT32(m[1] + 5, 1);
    } else if (!rnd(6))
      m[1][0] |= AC_MORE;

    memcpy(room[0], s[0]->sum, SHA256_SZ);
    memcpy(room[1], s[0]->sum, SHA256_SZ);
    if (rnd(2))
      room[1][rnd(SHA256_SZ)] ^= 1 + rnd(255);
    len[0] += SHA256_SZ;
    len[1] = rnd(20) ? len[1] + SHA256_SZ : 1 + rnd(SHA256_SZ);
    memset(prev, 0, sizeof (prev));
    AC_PUT32(prev, pos);
    subset = rnd(30) ? 0x0c : 0x04;
    for (i = 0; i < 2; ++i) {
      memset(&ch, 0, sizeof (ch));
      ch.prev = prev;
      ch.subset = &subset;
      ch.kind = kind;
      /* the reports in any order */
      for (k = rnd(3), j = 0; j < 3; ++j)
        if ((k + j) % 3 == 2)
          cbChain(s[i], &ch);
        else if (subset & 4 << (k + j) % 3) {
          memset(&ms, 0, sizeof (ms));
          ms.prev = prev;
          ms.member = 2 + (k + j) % 3;
          ms.verdict = AC_PASS;
          ms.kind = AC_PAYLOAD;
          ms.msg = room[(k + j) % 3];
          ms.len = len[(k + j) % 3];
          cbMessage(s[i], &ms);
        }
      MUST(!acseatStopped(s[i]) && acseatApplied(s[i]) == pos + 1);
      q = s[i]->parts + 3;
      MUST(!q->b || q->len <= AC_HEAD + AC_DATA);
      if (q->b && !i) {
        ++parts;
        if (q->len > longest)
          longest = q->len;
      }
    }
  }
  /* it was all tried */
  MUST(parts > 100 && longest > AC_DATA - LONG);
  for (i = 0; i < 2; ++i) {
    sprintf(b, "%s/%u/good", argv[2], i);
    MUST((g = fopen(b, "r")));
    MUST(!fseek(g, 512, SEEK_SET));
    for (n = 8; n < sizeof (w) && getc(g) == w[n]; ++n);
    MUST(n == sizeof (w) && getc(g) == EOF);
    fclose(g);
    fclose(s[i]->log);
    acseatFree(s[i]);
  }
  sprintf(b, "cmp '%s/0.log' '%s/1.log' && diff -r '%s/0' '%s/1' && test ! -e '%s/up'", argv[2], argv[2], argv[2], argv[2], argv[2]);
  MUST(!system(b));

  sprintf(b, "%s/2", argv[2]);
  MUST(!mkdir(b, 0700));
  memset(&u, 0, sizeof (u));
  u.sun_family = AF_UNIX;
  sprintf(u.sun_path, "%s/2.sock", argv[2]);
  MUST((s[0] = acseatNew(b, u.sun_path)));
  s[0]->n = 7;
  s[0]->t = 2;
  s[0]->max = LONG;
  s[0]->csz = SHA256_SZ;
  s[0]->suite = &Sha256;
  MUST((s[0]->hash = Sha256.alloc()) && (s[0]->parts = calloc(7, sizeof (*s[0]->parts))));
  MUST((fd = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0 && !connect(fd, (struct sockaddr *)&u, sizeof (u)));
  /* xAccess of a file that is not there */
  AC_PUT32(b, 10);
  b[4] = AC_ACCESS;
  memset(b + 5, 0, 8);
  b[13] = 'x';
  for (i = 0; i < sizeof (Links) / sizeof (Links[0]); ++i) {
    len[0] = cbPropose(s[0], room[0], sizeof (room[0]));
    MUST(len[0] == SHA256_SZ + (Links[i].who[0] == 'c' ? AC_HEAD + 5 : 0) || Links[i].who[0] == 'r');
    /* the process asks at first, and once it is answered */
    if (!i)
      goto ask;
asked:
    memset(prev, 0, sizeof (prev));
    AC_PUT32(prev, i);
    memset(&ch, 0, sizeof (ch));
    for (subset = 0, j = 0; j < 7; ++j) {
      subset |= (Links[i].who[j] != '-') << j;
      kinds[j] = Links[i].who[j] == 'r' ? AC_ROTATION : AC_PAYLOAD;
    }
    ch.prev = prev;
    ch.subset = &subset;
    ch.kind = kinds;
    /* the hash as it is before this link */
    memcpy(room[1], s[0]->sum, SHA256_SZ);
    cbChain(s[0], &ch);
    for (j = 1; j < 7; ++j) {
      if (Links[i].who[j] == '-')
        continue;
      memcpy(room[0], room[1], SHA256_SZ);
      if (Links[i].who[j] == 'a')
        memset(room[0], 0xa5, SHA256_SZ);
      else if (Links[i].who[j] == 'd')
        memset(room[0], j, SHA256_SZ);
      memset(&ms, 0, sizeof (ms));
      ms.prev = prev;
      ms.member = j;
      ms.verdict = AC_PASS;
      ms.kind = kinds[j];
      ms.msg = room[0];
      ms.len = kinds[j] == AC_ROTATION ? 0 : Links[i].who[j] == 's' ? SHA256_SZ - 1 : SHA256_SZ;
      cbMessage(s[0], &ms);
    }
    pf[0].fd = fd;
    pf[0].events = POLLIN;
    n = poll(pf, 1, 0);
    MUST(n == (Links[i].then != 0) && acseatStopped(s[0]) == (Links[i].then == 2));
    if (Links[i].then == 1) {
      MUST(read(fd, room[0], 13) == 12 && !AC_GET32(room[0] + 4) && !AC_GET32(room[0] + 8));
ask:
      MUST(write(fd, b, 14) == 14);
      while (!s[0]->qh) {
        n = acseatFds(s[0], pf, 8);
        MUST(poll(pf, n, 1000) > 0);
        acseatIo(s[0], pf, n);
      }
      if (!i)
        goto asked;
    }
  }
  MUST(read(fd, room[0], 1) <= 0);
  close(fd);
  MUST((fd = socket(AF_UNIX, SOCK_STREAM, 0)) >= 0 && connect(fd, (struct sockaddr *)&u, sizeof (u)) < 0);
  close(fd);
  acseatFree(s[0]);
  return (0);
}
