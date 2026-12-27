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
 * svacseat: one host's seat, a program that runs from the deal to the
 * chain's end.  Processes on this host reach it through acvfs.c at the
 * socket named; acseat.c is what it does for them.
 *
 * Taken from agreementChain's example/seat.c, a chat, whose head says why
 * each is as it is: the hash suites, the dealer's link and all that is
 * dealt on it, the addresses, both transports and the loop that turns
 * them.  Taken out: what was typed, said and printed.  In its place are
 * acseat.c's callbacks and its processes' descriptors in the loop's wait,
 * which is a poll, a select holding too few of them.  Added: what this
 * seat starts from, next.  The dealer is example/dealer.c, unchanged.
 *
 * All n seats start from the same files or none starts: a seat that
 * differs at the go would be one of t from the first link, and its
 * operator is there to mend it.  Each seat's ready carries a hash of its
 * directory, the names in it and what each holds, the go brings every
 * seat's, and each seat says which are alike.  The operator then either
 *   - chooses the copy to keep, brings the others to it, and deals again.
 *     Every program using the files has ended.  In the directory kept,
 *       cd dir && ./sqlite3_rsync db user@host:/its/dir/db
 *     for each database and each seat that differs, as the user that seat
 *     runs as.  It sends what differs, however large the database.  It is
 *     run in that directory since a journal can name another there, and
 *     one not found is taken for a commit that was done.  Only then is a
 *     journal left at either deleted: one that is hot is the way back
 *     from a write half done, and SQLite has to have used it.  Where that
 *     does not make them alike, the directory is copied whole; or
 *   - deals the seats that are alike alone.  Three at t = 0 are better
 *     than four at t = 1 with one gone: there no patience is run out.
 * Each seat prints its files and their hashes, to find the one that
 * differs.  A first start's database is best made from any other by
 *   sqlite3 old "VACUUM INTO '/its/dir/db'"
 * One in WAL mode does too, and is used as with any version 1 VFS, which
 * has no shared memory: PRAGMA locking_mode=EXCLUSIVE before its first
 * use, or it cannot be opened.  sqlite3_rsync leaves a copy that was in
 * WAL mode in it, so one is made alike by PRAGMA journal_mode there.
 * A copy sqlite3_rsync made differs from its origin in the database
 * header: the change counter and the version-valid-for number beside it
 * are the copy's own, and the version is of the program that wrote last.
 * So the hash leaves those out, all but whether the first two are equal,
 * which says if the header's size is the file's.  But a cache is kept
 * while the counter stands, so they are to be alike: at the go every seat
 * sets them from the hash.
 * It ends in one of three ways, and in each its socket is gone, so its
 * processes have errors, as from a disk that failed:
 *   0  the chain ended, or it left.  An interrupt asks for the end, which
 *      comes at the soonest once more than t seats have asked, and surely
 *      once all have, at the same link at all of them: they have made the
 *      same calls, and the next deal starts from their files, comparing
 *      them.  Until then the seat stays for the others and serves no
 *      process.  A second interrupt leaves, a silence, one of t; its
 *      files may then differ from the others'
 *   1  it never started, and said why
 *   2  acseat.c stopped it: its files or its disk are not what the others
 *      have.  The others go on without it
 *
 * Usage:
 *   svacseat [-l log] dealer_host:port dir socket
 *
 * The seat's key, as the dealer printed it, is the first line of its
 * standard input.  dir holds the agreed files and nothing else.  -l
 * writes each call delivered, a line each (acseatLog in acseat.h).
 *
 * Four seats tried on one host, in a Bourne shell, each svacseat in a
 * terminal of its own with a key the dealer printed, a dir and a socket:
 *   ../../acSize -W 100000000 -u 4200 4 1 > sz
 *   ../../acDealer $(sed -n 's/^declare: //p' sz)
 *   mkdir d0; ./svacseat 127.0.0.1:43000 d0 s0
 *   ./sqlite3 'file:db?vfs=acvfs&socket=s0'
 * -u is the message sized for, a page and what goes with it.  The declare:
 * line's -R keeps one record, the least; agreementChain's README, under
 * "Deploying", says how much more a seat that is to return needs.
 */

/* glibc names arc4random_buf only outside strict ISO C */
#ifdef __linux__
#define _DEFAULT_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <termios.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include "rmd128.h"
#include "sha256.h"
#include "halfsiphash.h"
#include "ac.h"
#include "acseat.h"

static void *rmd128Alloc(void) { return (malloc(rmd128tsize())); }
static void *sha256Alloc(void) { return (malloc(sha256tsize())); }

static const struct acHash Sign = {
  "rmd128", rmd128Alloc, rmd128tsize, (void (*)(void *))rmd128init
, (void (*)(void *, const unsigned char *, unsigned int))rmd128update
, (void (*)(void *, unsigned char *))rmd128final, rmd128ktsize
, (void (*)(void *, const unsigned char *, unsigned int))rmd128kinit
, (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd128khmac, rmd128hkdf, RMD128_SZ, 4 };
static const struct acHash Commit = {
  "sha256", sha256Alloc, sha256tsize, (void (*)(void *))sha256init
, (void (*)(void *, const unsigned char *, unsigned int))sha256update
, (void (*)(void *, unsigned char *))sha256final, sha256ktsize
, (void (*)(void *, const unsigned char *, unsigned int))sha256kinit
, (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha256khmac, sha256hkdf, SHA256_SZ, 5 };
static const struct acHash Kdf = {
  "sha256", sha256Alloc, sha256tsize, (void (*)(void *))sha256init
, (void (*)(void *, const unsigned char *, unsigned int))sha256update
, (void (*)(void *, unsigned char *))sha256final, sha256ktsize
, (void (*)(void *, const unsigned char *, unsigned int))sha256kinit
, (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha256khmac, sha256hkdf, SHA256_SZ, 0 };

#define USEC(ts) ((unsigned long)(ts).tv_sec * 1000000UL + (ts).tv_nsec / 1000)

/* the dealer's link: dealer.c's head */
#define LINK_MARK  0x61634334UL
#define DEAL_WORDS 15
#define LIST_MAX   65535
#define KEY_LEN    32
#define NONCE      16
#define GATE       HALFSIPHASH_HSH_SZ
#define MAC        SHA256_SZ
#define DL_HELLO   (4 + 1 + NONCE + GATE + MAC)
#define DL_GATE    (1 + 2 * NONCE)
#define DL_PROOF   (2 + 2 * NONCE)
#define DL_SESS    (2 + 2 * NONCE)
#define DL_GK      "acDealer gate"
#define DL_HK      "acDealer proof"
#define DL_MK      "acDealer mask"
#define DL_AK      "acDealer seal"
#define KS_BLOCK   (255 * SHA256_SZ)
/* an entry dealt: [id][secret][key][list length], the list after */
#define ENTRY_LEN(signSz) (1 + AC_PSK + (signSz) + 2)
#define PUT32(p, v) ((p)[0] = ((v) >> 24) & 0xff, (p)[1] = ((v) >> 16) & 0xff, \
                     (p)[2] = ((v) >> 8) & 0xff, (p)[3] = (v) & 0xff)
#define GET32(p)    (((unsigned long)(p)[0] << 24) | ((unsigned long)(p)[1] << 16) | \
                     ((unsigned long)(p)[2] << 8) | (p)[3])
#define PUT16(p, v) ((p)[0] = ((v) >> 8) & 0xff, (p)[1] = (v) & 0xff)
#define GET16(p)    (((unsigned int)(p)[0] << 8) | (p)[1])

/* the byte a seat sends the dealer in place of its key or its ready:
 * why it makes no seat, the dealer naming each */
#define KEY_LINK    1               /* its link ended */
#define KEY_LONG    2               /* the retention dealt passes what a long holds here */
#define KEY_DERIVE  3               /* the parameters dealt make no seat on this host */
#define KEY_MEMORY  4               /* this host's memory refused the seat */
#define KEY_DEAL    5               /* an entry dealt was refused */
#define KEY_ADDR    6               /* an address in its lists, or a socket at one */

/* the seats' TCP handshake, acTCP.c's: the seat that accepted sends its
 * nonce, the dialer a hello, [seat][nonce][gate], the other [gate]
 * [proof], the dialer its [proof], under keys of the pair's dealt secret */
#define G_DIAL     0
#define G_ACCEPT   1
#define GATE_TEXT  (2 + 2 * NONCE)
#define HELLO_LEN  (1 + NONCE + GATE)
#define PROOF_TEXT (3 + 2 * NONCE)
#define GK_LABEL   "acTCP gate"
#define GK_LEN     HALFSIPHASH_KEY_SZ
#define HK_LABEL   "acTCP handshake"
#define HK_LEN     SHA256_SZ
#define LOWAT_BYTES 8192
#define HS_TICKS     5UL
#define C_DIAL  0
#define C_HELLO 1
#define C_PROOF 2
#define C_BOUND 3
struct conn {
  unsigned char      *in;             /* a frame as it arrives, 2 + dgramMax */
  unsigned char      *out;            /* the frame the socket took part of, 2 + dgramMax */
  unsigned long       since;          /* when it came to its state */
  unsigned long       ticks;          /* its deadline in that state, in ticks, 0 for none */
  int                 fd;             /* -1 once closed */
  unsigned int        peer;           /* the seat at its other end, N until known */
  unsigned int        inLen;
  unsigned int        outOff;         /* out[outOff..outLen) still to go */
  unsigned int        outLen;
  unsigned char       dialed;         /* this seat dialed it */
  unsigned char       state;
  unsigned char       nonce[NONCE];   /* this seat's */
  unsigned char       peerNonce[NONCE];
};

/* an address a seat is reached at, and over UDP the socket it leaves by */
struct to {
  struct sockaddr_storage sa;
  socklen_t           len;
  int                 fd;
};

/* one seat: the library's seat and what this process owns around it */
struct seat {
  struct ac          *ac;
  struct to          *to;             /* every address dealt: seat k's at
                                       * to[at[k]] .. to[at[k + 1] - 1] */
  unsigned int       *at;             /* [seat + 1] */
  struct pollfd      *pf;             /* UDP: none (-1), the IPv4 and IPv6 sending
                                       * sockets, then each bound one; TCP: the
                                       * listening sockets, then each connection */
  struct conn        *c;              /* TCP: the connections, nc of them */
  int                *lfd;            /* TCP: the listening sockets, nl of them */
  unsigned char      *gk;             /* TCP: [seat] x GK_LEN, the hellos' gate keys */
  unsigned char      *hk;             /* TCP: [seat] x hkSz, the handshake HMACs, keyed */
  unsigned long      *dialUs;         /* TCP: [seat], when this seat last dialed it */
  unsigned int       *dialNext;       /* TCP: [seat], the address its next dial tries */
  unsigned int       *hsLate;         /* TCP: [seat], connections closed at their deadline */
  unsigned long       us;             /* the loop's clock, for the send callback */
  unsigned int        nf;
  unsigned int        nc;
  unsigned int        nl;
  unsigned int        self;
  unsigned int        n;
  unsigned int        commitSz;       /* a link, the genesis, a message hash */
  unsigned int        signSz;         /* a key */
  unsigned int        hkSz;
  unsigned int        dgramMax;
  unsigned int        tickMs;
  unsigned int        lost;           /* datagrams the network's loss here, every reason */
  int                 tcp;
  int                 blocked;        /* UDP: the sending sockets that would not take a datagram */
};

/* this process's: the send callback's context is acseat.c's */
static struct seat S;

/* a database's header (SQLite's fileformat2.html, 1.3) */
static const unsigned char DbMagic[16] = "SQLite format 3";
#define DB_HEAD 100

static volatile sig_atomic_t Stop;

/* the first interrupt asks for the chain's end, the second leaves, the
 * third exits */
static void
onSignal(
  int sig
){
  (void)sig;
  if (Stop > 1)
    _exit(1);
  Stop = Stop + 1;
}

static void
wipe(
  void *p
 ,unsigned long l
){
  volatile unsigned char *z;

  for (z = p; l--; )
    *z++ = 0;
}

/* read exactly l bytes; 0 on the end, or an interrupt */
static int
readAll(
  int fd
 ,void *b
 ,unsigned long l
){
  long n;

  while (l) {
    if ((n = read(fd, b, l)) < 0 && errno == EINTR && !Stop)
      continue;
    if (n <= 0)
      return (0);
    b = (unsigned char *)b + n;
    l -= n;
  }
  return (1);
}

/* write exactly l bytes; 0 on the end, or an interrupt */
static int
writeAll(
  int fd
 ,const void *b
 ,unsigned long l
){
  long n;

  while (l) {
    if ((n = write(fd, b, l)) < 0 && errno == EINTR && !Stop)
      continue;
    if (n <= 0)
      return (0);
    b = (const unsigned char *)b + n;
    l -= n;
  }
  return (1);
}

/* the dealer's link once both proofs are checked: each way's keystream
 * and seal keys, down (0) and up (1), and each way's count */
struct link {
  unsigned char      *ak;
  unsigned long       seq[2];
  int                 fd;
  unsigned char       mk[2][MAC];
};

/* the keystream of message number q over b, l bytes, XORed in place:
 * the HKDF of the way's mask key over [q][block], block by block */
static void
mask(
  const unsigned char *mk
 ,unsigned long q
 ,unsigned char *b
 ,unsigned long l
){
  unsigned char ks[KS_BLOCK];
  unsigned char info[8];
  unsigned long j;
  unsigned long k;
  unsigned long m;

  PUT32(info, q);
  for (j = 0; l; ++j, b += m, l -= m) {
    m = l < KS_BLOCK ? l : KS_BLOCK;
    PUT32(info + 4, j);
    Kdf.hkdf(mk, MAC, info, sizeof (info), ks, m);
    for (k = 0; k < m; ++k)
      b[k] ^= ks[k];
  }
  wipe(ks, sizeof (ks));
}

/* a message up the link, sealed; 0 on its end or this host's memory */
static int
sealUp(
  struct link *k
 ,const unsigned char *b
 ,unsigned long l
){
  unsigned char *f;
  int ok;

  if (!(f = malloc(8 + l + MAC)))
    return (0);
  PUT32(f, k->seq[1]);
  PUT32(f + 4, l);
  memcpy(f + 8, b, l);
  mask(k->mk[1], k->seq[1], f + 8, l);
  Kdf.khmac(k->ak + Kdf.ktsize(), f, 8 + l, f + 8 + l);
  ++k->seq[1];
  ok = writeAll(k->fd, f + 4, 4 + l + MAC);
  wipe(f, 8 + l + MAC);
  free(f);
  return (ok);
}

/* a message down the link, at most max bytes: its HMAC checked, then
 * unmasked, in a buffer of its own, *b, its length *l; 0 on the link's
 * end, a length past max, a seal that fails, or this host's memory,
 * which *why names: 1 the link, 2 the seal, 3 memory */
static int
sealDown(
  struct link *k
 ,unsigned long max
 ,unsigned char **b
 ,unsigned long *l
 ,int *why
){
  unsigned char mac[MAC];
  unsigned char *f;
  unsigned long fl;
  unsigned int j;
  unsigned char d;

  *b = 0;
  *why = 1;
  if (!readAll(k->fd, mac, 4))
    return (0);
  *why = 2;
  if ((fl = GET32(mac)) > max)
    return (0);
  *why = 3;
  if (!(f = malloc(8 + fl + MAC)))
    return (0);
  PUT32(f, k->seq[0]);
  PUT32(f + 4, fl);
  *why = 1;
  if (!readAll(k->fd, f + 8, fl + MAC)) {
    free(f);
    return (0);
  }
  Kdf.khmac(k->ak, f, 8 + fl, mac);
  for (d = 0, j = 0; j < MAC; ++j)
    d |= mac[j] ^ f[8 + fl + j];
  *why = 2;
  if (d) {
    free(f);
    return (0);
  }
  mask(k->mk[0], k->seq[0], f + 8, fl);
  ++k->seq[0];
  memmove(f, f + 8, fl);
  *b = f;
  *l = fl;
  return (1);
}

/* UDP, acUDP.c's: a datagram to a seat, every address dealt for it, from
 * the sending socket of each one's family; a copy the socket will not
 * take now is not taken, and where none was the loop waits for the
 * socket; every other refusal is the network's loss */
static int
sendUdp(
  void *ctx
 ,unsigned char dest
 ,const unsigned char *dgram
 ,unsigned int len
){
  struct seat *s;
  struct to *a;
  unsigned int held;
  int took;

  (void)ctx;
  s = &S;
  for (held = took = 0, a = s->to + s->at[dest]; a < s->to + s->at[dest + 1]; ++a) {
    if (sendto(a->fd, dgram, len, 0, (struct sockaddr *)&a->sa, a->len) >= 0) {
      took = 1;
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      s->blocked |= a->fd == s->pf[2].fd ? 2 : 1;
      ++held;
      continue;
    }
    took = 1;
    ++s->lost;
  }
  if (took)
    s->lost += held;                  /* a copy pushed back beside one taken */
  return (took);
}

/* TCP, acTCP.c's: a connection closed */
#define CLOSE(s, c) (close((c)->fd), (c)->fd = -1)

/* a socket as a connection is kept: no wait to coalesce frames, its
 * unsent bytes bounded, and never blocking; 0 if it cannot be */
static int
tune(
  int fd
){
  int v;

  v = 1;
  if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, sizeof (v)))
    return (0);
#ifdef TCP_NOTSENT_LOWAT
  v = LOWAT_BYTES;
  if (setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &v, sizeof (v)))
    return (0);
#endif
  return (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) >= 0);
}

/* a connection on socket fd, appended, its nonce fresh; 0 if this
 * seat's memory refused it */
static struct conn *
connNew(
  struct seat *s
 ,int fd
){
  struct conn *c;
  void *v;

  if (!(v = realloc(s->c, (s->nc + 1) * sizeof (*s->c))))
    return (0);
  s->c = v;
  c = s->c + s->nc;
  memset(c, 0, sizeof (*c));
  if (!(c->in = malloc(2 * (2 + s->dgramMax))))
    return (0);
  c->out = c->in + 2 + s->dgramMax;
  c->fd = fd;
  c->peer = s->n;
  c->since = s->us;
  arc4random_buf(c->nonce, NONCE);
  ++s->nc;
  return (c);
}

/* a frame on a connection: 1 taken, whole or its rest held to go when
 * the socket can; 0 not taken, the rest of an earlier one still held or
 * the socket not writable; -1 the connection closed by it */
static int
put(
  struct seat *s
 ,struct conn *c
 ,const unsigned char *b
 ,unsigned int l
){
  struct pollfd w;
  long f;
  long n;

  (void)s;
  w.fd = c->fd;
  w.events = POLLOUT;
  if (c->outOff < c->outLen || poll(&w, 1, 0) != 1)
    return (0);
  PUT16(c->out, l);
  memcpy(c->out + 2, b, l);
  f = 2 + l;
  if ((n = write(c->fd, c->out, f)) == f)
    return (1);
  if (n > 0) {
    c->outOff = n;
    c->outLen = f;
    return (1);
  }
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
    return (0);
  CLOSE(s, c);
  return (-1);
}

/* a datagram to a seat over TCP: a frame on the newest connection bound
 * to it, or the network's loss; with none bound and none in hand, a
 * dial, at most once a tick, each the next address dealt for it */
static int
sendTcp(
  void *ctx
 ,unsigned char dest
 ,const unsigned char *dgram
 ,unsigned int len
){
  struct seat *s;
  struct conn *c;
  struct to *a;
  unsigned int i;
  int any;
  int fd;

  (void)ctx;
  s = &S;
  for (any = 0, c = 0, i = 0; i < s->nc; ++i)
    if (s->c[i].fd >= 0 && s->c[i].peer == dest) {
      if (s->c[i].dialed || s->c[i].state == C_PROOF)
        any = 1;
      if (s->c[i].state == C_BOUND)
        c = s->c + i;
    }
  if (c) {
    if (put(s, c, dgram, len) != 1)
      ++s->lost;
    return (1);
  }
  ++s->lost;
  if (any || (s->dialUs[dest] && s->us - s->dialUs[dest] < s->tickMs * 1000UL))
    return (1);
  s->dialUs[dest] = s->us ? s->us : 1;
  a = s->to + s->at[dest] + s->dialNext[dest]++ % (s->at[dest + 1] - s->at[dest]);
  if ((fd = socket(a->sa.ss_family, SOCK_STREAM, IPPROTO_TCP)) < 0)
    return (1);
  if (fd >= FD_SETSIZE
   || !tune(fd)
   || (connect(fd, (struct sockaddr *)&a->sa, a->len) && errno != EINPROGRESS)
   || !(c = connNew(s, fd))) {
    close(fd);
    return (1);
  }
  c->peer = dest;
  c->ticks = HS_TICKS << (s->hsLate[dest] < 10 ? s->hsLate[dest] : 10);
  c->dialed = 1;
  c->state = C_DIAL;
  return (1);
}

int
main(
  int argc
 ,char **argv
){
  static const unsigned char dlGk[] = DL_GK;
  static const unsigned char dlHk[] = DL_HK;
  static const unsigned char dlMk[] = DL_MK;
  static const unsigned char dlAk[] = DL_AK;
  static const unsigned char gkLabel[] = GK_LABEL;
  static const unsigned char hkLabel[] = HK_LABEL;
  struct sigaction sa;
  struct link dl;                     /* the dealer's */
  struct acPar par;
  struct acCb cb;
  struct timespec now;
  struct timeval tv;
  struct acseat *app;                 /* the application, acseat.c's */
  struct pollfd *w;                   /* what the wait is on: the application's, then
                                       * the transport's */
  FILE *log;
  unsigned char key[KEY_LEN];
  unsigned char nonce[NONCE];         /* this seat's, on the dealer's link */
  unsigned char dNonce[NONCE];        /* the dealer's */
  unsigned char hello[DL_HELLO];
  unsigned char gt[GATE_TEXT];
  unsigned char hs[PROOF_TEXT];
  unsigned char fr[GATE + HK_LEN];
  unsigned char mac[MAC];
  unsigned char genesis[AC_HASH_MAX];
  unsigned char word[AC_HASH_MAX];    /* the hash of this seat's files */
  unsigned char rb[4096];             /* the key's line as it comes */
  unsigned char *b;                   /* a message down the dealer's link */
  unsigned char *ibuf;                /* UDP: a datagram */
  char **list;                        /* [seat]: this seat's what it binds,
                                       * every other's where it is reached */
  char *host;
  char *port;
  char *logAt;
  void *v;
  unsigned long bl;
  unsigned long us;
  long wait;
  long n;
  unsigned int rbLen;
  unsigned int na;                    /* the application's descriptors */
  unsigned int nw;                    /* the room in w */
  unsigned int nTo;
  unsigned int np;
  unsigned int i;
  unsigned int k;
  int quiet;                          /* acQuiet called, here or by acseat.c */
  int asked;                          /* acseatEnd called */
  int keyed;                          /* the dealer's link sealed: a cause goes on it */
  int why;
  int moved;
  int rc;
  unsigned char cause;
  unsigned char d;

  memset(&dl, 0, sizeof (dl));
  dl.fd = -1;
  rc = 1;
  cause = KEY_LINK;
  keyed = 0;
  list = 0;
  b = ibuf = 0;
  app = 0;
  w = 0;
  nw = 0;
  log = 0;
  logAt = 0;
  bl = 0;
  host = 0;
  if (argc > 2 && !strcmp(argv[1], "-l")) {
    logAt = argv[2];
    argc -= 2;
    argv += 2;
  }
  if (argc != 4)
    goto usage;
  signal(SIGPIPE, SIG_IGN);
  /* an interrupt ends a read in hand: no restart */
  memset(&sa, 0, sizeof (sa));
  sa.sa_handler = onSignal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGINT, &sa, 0);
  sigaction(SIGTERM, &sa, 0);

  /*
   * The key: "S-hex", the first line of standard input, its echo off at
   * a terminal.
   */
  {
    struct termios t0;
    struct termios t1;
    unsigned int j;
    int tty;
    char *kp;
    char *e;

    memset(rb, 0, sizeof (rb));
    if ((tty = isatty(0) && !tcgetattr(0, &t0))) {
      t1 = t0;
      t1.c_lflag &= ~ECHO;
      tcsetattr(0, TCSANOW, &t1);
      fprintf(stderr, "seat key: ");
    }
    for (rbLen = 0; !memchr(rb, '\n', rbLen) && rbLen < sizeof (rb); rbLen += n)
      if ((n = read(0, rb + rbLen, sizeof (rb) - rbLen)) <= 0)
        break;
    if (tty) {
      tcsetattr(0, TCSANOW, &t0);
      fprintf(stderr, "\n");
    }
    if (!(e = memchr(rb, '\n', rbLen))) {
      fprintf(stderr, "seat: no key line on standard input\n");
      goto done;
    }
    *e = 0;
    j = (unsigned char *)e - rb + 1;
    if (j > 1 && e[-1] == '\r')
      e[-1] = 0;
    /* the key alone, or the dealer's whole line, "seat N: N-hex" */
    for (e = (char *)rb; *e == ' ' || *e == '\t'; ++e)
      ;
    if (!strncmp(e, "seat ", 5) && (kp = strchr(e, ':')))
      for (e = kp + 1; *e == ' ' || *e == '\t'; ++e)
        ;
    kp = e;
    k = strtoul(kp, &e, 10);
    if (*kp < '0' || *kp > '9' || *e != '-' || k >= AC_SEATS || strlen(e + 1) != 2 * KEY_LEN)
      goto badKey;
    for (i = 0; i < KEY_LEN; ++i) {
      unsigned int hi;
      unsigned int lo;

      hi = e[1 + 2 * i];
      lo = e[2 + 2 * i];
      hi = hi >= '0' && hi <= '9' ? hi - '0' : hi >= 'a' && hi <= 'f' ? hi - 'a' + 10 : 16;
      lo = lo >= '0' && lo <= '9' ? lo - '0' : lo >= 'a' && lo <= 'f' ? lo - 'a' + 10 : 16;
      if (hi > 15 || lo > 15)
        goto badKey;
      key[i] = hi << 4 | lo;
    }
    S.self = k;
    wipe(rb, sizeof (rb));
    if (0) {
badKey:
      fprintf(stderr, "seat: the key line is not seat-hex, as the dealer printed it\n");
      wipe(rb, sizeof (rb));
      goto done;
    }
  }

  /*
   * The dealer: dialed at each address its name resolves to in turn,
   * the hello and both proofs, then the deal.
   */
  if (!(host = malloc(strlen(argv[1]) + 1)))
    goto memory;
  strcpy(host, argv[1]);
  if (!(port = strrchr(host, ':')) || !port[1]) {
    fprintf(stderr, "seat %u: %s: not host:port\n", S.self, argv[1]);
    goto done;
  }
  *port++ = 0;
  if (*host == '[' && port - 2 > host && port[-2] == ']') {
    port[-2] = 0;
    memmove(host, host + 1, port - 2 - host);
  }
  {
    struct addrinfo hint;
    struct addrinfo *ai;
    struct addrinfo *a;

    memset(&hint, 0, sizeof (hint));
    hint.ai_family = AF_UNSPEC;
    hint.ai_socktype = SOCK_STREAM;
    hint.ai_protocol = IPPROTO_TCP;
    if (getaddrinfo(host, port, &hint, &ai) || !ai) {
      fprintf(stderr, "seat %u: %s: no address\n", S.self, argv[1]);
      goto done;
    }
    for (a = ai; a; a = a->ai_next) {
      if ((dl.fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol)) < 0)
        continue;
      if (!connect(dl.fd, a->ai_addr, a->ai_addrlen))
        break;
      close(dl.fd);
      dl.fd = -1;
    }
    freeaddrinfo(ai);
    if (dl.fd < 0) {
      fprintf(stderr, "seat %u: the dealer at %s: %s\n", S.self, argv[1], strerror(errno));
      goto done;
    }
  }
  if (!readAll(dl.fd, hello, 4 + NONCE))
    goto linkLost;
  if (GET32(hello) != LINK_MARK) {
    fprintf(stderr, "seat %u: %s is no dealer of this build\n", S.self, argv[1]);
    goto done;
  }
  memcpy(dNonce, hello + 4, NONCE);
  arc4random_buf(nonce, NONCE);
  PUT32(hello, LINK_MARK);
  hello[4] = S.self;
  memcpy(hello + 5, nonce, NONCE);
  {
    unsigned char x[MAC];
    void *ks;

    /* the gate under the seat's gate key, the proof under its proof key */
    Kdf.hkdf(key, KEY_LEN, dlGk, sizeof (dlGk) - 1, x, HALFSIPHASH_KEY_SZ);
    gt[0] = S.self;
    memcpy(gt + 1, dNonce, NONCE);
    memcpy(gt + 1 + NONCE, nonce, NONCE);
    halfsiphash(gt, DL_GATE, x, hello + 5 + NONCE);
    if (!(ks = malloc(Kdf.ktsize())))
      goto memory;
    Kdf.hkdf(key, KEY_LEN, dlHk, sizeof (dlHk) - 1, x, MAC);
    Kdf.kinit(ks, x, MAC);
    hs[0] = 'S';
    hs[1] = S.self;
    memcpy(hs + 2, dNonce, NONCE);
    memcpy(hs + 2 + NONCE, nonce, NONCE);
    Kdf.khmac(ks, hs, DL_PROOF, hello + 5 + NONCE + GATE);
    hs[0] = 'D';
    Kdf.khmac(ks, hs, DL_PROOF, x);
    wipe(ks, Kdf.ktsize());
    free(ks);
    if (!writeAll(dl.fd, hello, DL_HELLO) || !readAll(dl.fd, mac, MAC)) {
      wipe(x, sizeof (x));
      if (Stop)
        goto linkLost;
      fprintf(stderr, "seat %u: the dealer closed the link at this seat's hello: the key is not seat %u's of this"
                      " deal, the rows have gone down without it, or the dealer let the hello go among strangers'"
                      " (start the seat again)\n", S.self, S.self);
      goto done;
    }
    for (d = 0, k = 0; k < MAC; ++k)
      d |= mac[k] ^ x[k];
    wipe(x, sizeof (x));
    if (d) {
      fprintf(stderr, "seat %u: the dealer at %s proved no key of this seat's\n", S.self, argv[1]);
      goto done;
    }
  }
  /* each way's keystream and seal keys */
  if (!(dl.ak = malloc(2 * Kdf.ktsize())))
    goto memory;
  for (k = 0; k < 2; ++k) {
    unsigned char st[sizeof (dlAk) - 1 + DL_SESS];
    unsigned char x[MAC];

    memcpy(st, dlAk, sizeof (dlAk) - 1);
    st[sizeof (dlAk) - 1] = k ? 'u' : 'd';
    st[sizeof (dlAk)] = S.self;
    memcpy(st + sizeof (dlAk) + 1, dNonce, NONCE);
    memcpy(st + sizeof (dlAk) + 1 + NONCE, nonce, NONCE);
    Kdf.hkdf(key, KEY_LEN, st, sizeof (st), x, MAC);
    Kdf.kinit(dl.ak + k * Kdf.ktsize(), x, MAC);
    memcpy(st, dlMk, sizeof (dlMk) - 1);
    Kdf.hkdf(key, KEY_LEN, st, sizeof (st), dl.mk[k], MAC);
    wipe(x, sizeof (x));
  }
  wipe(key, sizeof (key));
  keyed = 1;
  /* down: the deal and what this seat binds */
  if (!sealDown(&dl, 4 * DEAL_WORDS + 2 + LIST_MAX, &b, &bl, &why))
    goto sealLost;
  if (bl < 4 * DEAL_WORDS + 2 || bl != 4 * DEAL_WORDS + 2 + GET16(b + 4 * DEAL_WORDS)) {
    fprintf(stderr, "seat %u: the deal is not this build's\n", S.self);
    goto done;
  }
  memset(&par, 0, sizeof (par));
  par.commit = &Commit;
  par.sign = &Sign;
  par.kdf = &Kdf;
  par.n = GET32(b);
  par.t = GET32(b + 4);
  par.bwLimit = GET32(b + 8);
  par.lossPct = GET32(b + 12);
  par.delayMs = GET32(b + 16);
  par.hostMs = GET32(b + 20);
  par.burstMs = GET32(b + 24);
  par.dgramMax = GET32(b + 28);
  par.abandon = GET32(b + 32);
  par.mlsS = GET32(b + 36);
  par.igrTable = GET32(b + 40);
  par.retention = GET32(b + 44);
  S.tcp = GET32(b + 52) != 0;
  par.rowHostMs = GET32(b + 56);
  par.self = S.self;
  S.n = par.n;
  cause = KEY_LONG;
  if (GET32(b + 48)) {
    if (!((unsigned long)-1 >> 16 >> 16)) {
      fprintf(stderr, "seat %u: the retention dealt passes what a long holds here\n", S.self);
      goto done;
    }
    par.retention |= GET32(b + 48) << 16 << 16;
  }
  if (S.self >= S.n) {
    fprintf(stderr, "seat %u: the deal is of %u seats\n", S.self, S.n);
    goto done;
  }
  /* acInit's 0 is the parameters making no seat or an allocation
   * refused (ac.h): its own derivation, run here first, tells them apart */
  {
    struct acPar q;

    q = par;
    if (acDerive(&q)) {
      fprintf(stderr, "seat %u: the parameters dealt make no seat on this host: acDerive refuses them\n", S.self);
      cause = KEY_DERIVE;
      goto done;
    }
  }
  cause = KEY_MEMORY;
  if (!(list = calloc(S.n, sizeof (*list)))
   || !(list[S.self] = malloc(GET16(b + 4 * DEAL_WORDS) + 1)))
    goto memory;
  memcpy(list[S.self], b + 4 * DEAL_WORDS + 2, GET16(b + 4 * DEAL_WORDS));
  list[S.self][GET16(b + 4 * DEAL_WORDS)] = 0;
  free(b);
  b = 0;
  /* the cause whose text sends the operator to what is said here */
  cause = KEY_ADDR;
  if (logAt && (!(log = fopen(logAt, "w")) || setvbuf(log, 0, _IOLBF, 0))) {
    fprintf(stderr, "seat %u: %s: %s\n", S.self, logAt, strerror(errno));
    goto done;
  }
  if (!(app = acseatNew(argv[2], argv[3]))) {
    fprintf(stderr, "seat %u: %s is no directory it can use, or %s no socket it can make: %s\n", S.self, argv[2],
            argv[3], strerror(errno));
    goto done;
  }
  cause = KEY_MEMORY;
  acseatLog(app, log);
  acseatCb(app, &cb);
  cb.send = S.tcp ? sendTcp : sendUdp;
  if (!(S.ac = acInit(&par, &cb))) {
    fprintf(stderr, "seat %u: this host's memory refused the seat: acInit's allocation\n", S.self);
    goto done;
  }
  if (acseatAc(app, S.ac)) {
    fprintf(stderr, "seat %u: the parameters dealt leave no room for a call, or this host's memory refused it\n", S.self);
    goto done;
  }
  S.commitSz = acPar(S.ac)->commitSz;
  S.signSz = acPar(S.ac)->signSz;
  S.dgramMax = acPar(S.ac)->dgramMax;
  S.tickMs = acPar(S.ac)->tickMs;
  if (!(S.at = calloc(S.n + 1, sizeof (*S.at)))
   || (!S.tcp && (!(S.pf = malloc(3 * sizeof (*S.pf))) || !(ibuf = malloc(S.dgramMax + 1))))
   || (S.tcp && (!(S.gk = calloc(S.n, GK_LEN))
              || !(S.hk = calloc(S.n, S.hkSz = Kdf.ktsize()))
              || !(S.dialUs = calloc(S.n, sizeof (*S.dialUs)))
              || !(S.dialNext = calloc(S.n, sizeof (*S.dialNext)))
              || !(S.hsLate = calloc(S.n, sizeof (*S.hsLate))))))
    goto memory;
  if (!S.tcp) {
    S.nf = 3;
    S.pf[0].fd = S.pf[1].fd = S.pf[2].fd = -1;
  }
  /* up: the public key */
  {
    unsigned char pk[1 + AC_HASH_MAX];

    pk[0] = 0;
    memcpy(pk + 1, acPub(S.ac), S.signSz);
    if (!sealUp(&dl, pk, 1 + S.signSz))
      goto linkLost;
  }
  /* down: every other seat's entry and where this seat reaches it, then
   * the genesis; over TCP the pair's gate and handshake keys derived from
   * its secret on the way to the library */
  if (!sealDown(&dl, (S.n - 1) * (ENTRY_LEN(AC_HASH_MAX) + LIST_MAX) + AC_HASH_MAX, &b, &bl, &why))
    goto sealLost;
  cause = KEY_DEAL;
  {
    unsigned char *e;

    for (e = b, k = 1; k < S.n; ++k) {
      unsigned int x;
      unsigned int l;

      if (e + ENTRY_LEN(S.signSz) > b + bl
       || (x = e[0]) >= S.n || x == S.self || list[x]
       || e + ENTRY_LEN(S.signSz) + (l = GET16(e + 1 + AC_PSK + S.signSz)) > b + bl
       || acDeal(S.ac, x, e + 1, e + 1 + AC_PSK)) {
        fprintf(stderr, "seat %u: an entry dealt names no other seat, one dealt already, or one acDeal refuses\n",
                S.self);
        goto done;
      }
      if (S.tcp) {
        unsigned char x2[HK_LEN];

        Kdf.hkdf(e + 1, AC_PSK, gkLabel, sizeof (gkLabel) - 1, S.gk + x * GK_LEN, GK_LEN);
        Kdf.hkdf(e + 1, AC_PSK, hkLabel, sizeof (hkLabel) - 1, x2, HK_LEN);
        Kdf.kinit(S.hk + x * S.hkSz, x2, HK_LEN);
        wipe(x2, sizeof (x2));
      }
      if (!(list[x] = malloc(l + 1))) {
        cause = KEY_MEMORY;
        goto memory;
      }
      memcpy(list[x], e + ENTRY_LEN(S.signSz), l);
      list[x][l] = 0;
      e += ENTRY_LEN(S.signSz) + l;
    }
    if (e + S.commitSz != b + bl) {
      fprintf(stderr, "seat %u: the rows dealt are not this build's\n", S.self);
      goto done;
    }
    memcpy(genesis, e, S.commitSz);
  }
  wipe(b, bl);
  free(b);
  b = 0;

  /*
   * Every list, resolved here: this seat's own a socket at each address
   * it binds, every other seat's the addresses it is reached at, every
   * one a name resolves to; a family this host has no sockets for passed
   * over.  UDP's as acUDP.c binds them, TCP's as acTCP.c does.
   */
  cause = KEY_ADDR;
  for (nTo = 0, k = 0; k < S.n; ++k) {
    char *p0;
    char *p1;

    S.at[k] = nTo;
    for (p0 = list[k]; p0; p0 = p1) {
      struct addrinfo hint;
      struct addrinfo *ai;
      struct addrinfo *a;
      char *h;
      char *pt;

      if ((p1 = strchr(p0, ',')))
        *p1++ = 0;
      if (!(pt = strrchr(p0, ':')) || !pt[1]) {
        fprintf(stderr, "seat %u: %s: not host:port\n", S.self, p0);
        goto done;
      }
      *pt++ = 0;
      h = p0;
      if (*h == '[' && pt - 2 > h && pt[-2] == ']') {
        ++h;
        pt[-2] = 0;
      }
      memset(&hint, 0, sizeof (hint));
      hint.ai_family = AF_UNSPEC;
      hint.ai_socktype = S.tcp ? SOCK_STREAM : SOCK_DGRAM;
      hint.ai_protocol = S.tcp ? IPPROTO_TCP : IPPROTO_UDP;
      if (k == S.self)
        hint.ai_flags = AI_PASSIVE;
      if (getaddrinfo(*h ? h : 0, pt, &hint, &ai) || !ai) {
        fprintf(stderr, "seat %u: %s:%s: no address\n", S.self, h, pt);
        goto done;
      }
      for (a = ai; a; a = a->ai_next) {
        unsigned int fi;
        int fd;
        int one;

        if (a->ai_family != AF_INET && a->ai_family != AF_INET6)
          continue;
        one = 1;
        if (k == S.self && S.tcp) {
          if (!(v = realloc(S.lfd, (S.nl + 1) * sizeof (*S.lfd)))) {
            freeaddrinfo(ai);
            cause = KEY_MEMORY;
            goto memory;
          }
          S.lfd = v;
          if ((fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol)) < 0
           && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
            continue;
          if (fd >= 0)
            S.lfd[S.nl++] = fd;         /* closed at the end, bound or not */
          if (fd < 0
           || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one))
           || (a->ai_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof (one)))
           || bind(fd, a->ai_addr, a->ai_addrlen)
           || listen(fd, S.n)
           || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) {
            fprintf(stderr, "seat %u: %s:%s: %s\n", S.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          continue;
        }
        if (k == S.self) {
          socklen_t ol;
          int lo;
          int hi;
          int r;
          int g;
          int dbl;

          if (!(v = realloc(S.pf, (S.nf + 1) * sizeof (*S.pf)))) {
            freeaddrinfo(ai);
            cause = KEY_MEMORY;
            goto memory;
          }
          S.pf = v;
          if ((fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol)) < 0
           && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
            continue;
          if (fd >= 0)
            S.pf[S.nf++].fd = fd;       /* closed at the end, bound or not */
          if (fd < 0
           || (a->ai_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof (one)))
           || bind(fd, a->ai_addr, a->ai_addrlen)
           || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) {
            fprintf(stderr, "seat %u: %s:%s: %s\n", S.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          /* the largest receive buffer this process is let have, as
           * acUDP.c asks for it, whose comment says how each system
           * answers */
          r = 4096;
          ol = sizeof (g);
          dbl = !setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &r, sizeof (r))
           && !getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &g, &ol) && g == 2 * r;
          for (lo = 0, hi = INT_MAX; lo < hi; ) {
            r = lo + (hi - lo) / 2 + (hi - lo) % 2;
            ol = sizeof (g);
            if (!setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &r, sizeof (r))
             && !getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &g, &ol) && (dbl ? !(g % 2) && g / 2 == r : g == r))
              lo = r;
            else
              hi = r - 1;
          }
          if (lo && setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &lo, sizeof (lo))) {
            fprintf(stderr, "seat %u: %s:%s: %s\n", S.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          continue;
        }
        /* over UDP the sending socket of the family, made at its first
         * address */
        fi = 0;
        if (!S.tcp) {
          fi = a->ai_family == AF_INET6 ? 2 : 1;
          if (S.pf[fi].fd < 0) {
            if ((S.pf[fi].fd = socket(a->ai_family, SOCK_DGRAM, IPPROTO_UDP)) < 0
             && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
              continue;
            if (S.pf[fi].fd < 0
             || fcntl(S.pf[fi].fd, F_SETFL, fcntl(S.pf[fi].fd, F_GETFL) | O_NONBLOCK) < 0) {
              fprintf(stderr, "seat %u: a sending socket for %s:%s: %s\n", S.self, h, pt, strerror(errno));
              freeaddrinfo(ai);
              goto done;
            }
          }
        }
        if (!(v = realloc(S.to, (nTo + 1) * sizeof (*S.to)))) {
          freeaddrinfo(ai);
          cause = KEY_MEMORY;
          goto memory;
        }
        S.to = v;
        memcpy(&S.to[nTo].sa, a->ai_addr, a->ai_addrlen);
        S.to[nTo].len = a->ai_addrlen;
        S.to[nTo++].fd = S.tcp ? -1 : S.pf[fi].fd;
      }
      freeaddrinfo(ai);
    }
  }
  S.at[S.n] = nTo;
  if (S.tcp ? !S.nl : S.nf == 3) {
    fprintf(stderr, "seat %u: binds nothing this host has sockets for\n", S.self);
    goto done;
  }
  for (k = 0; k < S.n; ++k)
    if (k != S.self && S.at[k] == S.at[k + 1]) {
      fprintf(stderr, "seat %u: no address it has sockets for reaches seat %u\n", S.self, k);
      goto done;
    }
  /* this seat's files: the hash, over each name in order, of the hash of
   * the name, a 0 byte and what the file holds */
  {
    struct dirent **de;
    struct stat st;
    FILE *f;
    char *at;
    void *h;
    void *hf;
    int nd;
    int j;
    int j0;                             /* the file's first bytes */

    /* what would fail at the first write is to fail here, where none starts */
    if (access(argv[2], R_OK | W_OK | X_OK) || (nd = scandir(argv[2], &de, 0, alphasort)) < 0) {
      fprintf(stderr, "seat %u: %s: %s\n", S.self, argv[2], strerror(errno));
      goto done;
    }
    h = Commit.alloc();
    hf = Commit.alloc();
    at = malloc(strlen(argv[2]) + 1 + sizeof (de[0]->d_name));
    f = 0;
    j = 0;
    if (!h || !hf || !at)
      goto unread;
    Commit.init(h);
    for (; j < nd; ++j) {
      if (!strcmp(de[j]->d_name, ".") || !strcmp(de[j]->d_name, ".."))
        continue;
      sprintf(at, "%s/%s", argv[2], de[j]->d_name);
      if (lstat(at, &st))
        break;
      if (!S_ISREG(st.st_mode)) {
        errno = EINVAL;
        break;
      }
      if (!(f = fopen(at, "r+")))
        break;
      Commit.init(hf);
      Commit.update(hf, (const unsigned char *)de[j]->d_name, strlen(de[j]->d_name) + 1);
      for (j0 = 1; (n = fread(rb, 1, sizeof (rb), f)) > 0; j0 = 0) {
        if (j0 && n >= DB_HEAD && !memcmp(rb, DbMagic, sizeof (DbMagic))) {
          rb[24] = !memcmp(rb + 24, rb + 92, 4);
          memset(rb + 25, 0, 3);
          memset(rb + 92, 0, 8);
        }
        Commit.update(hf, rb, n);
      }
      if (ferror(f))
        break;
      fclose(f);
      f = 0;
      Commit.final(hf, word);
      Commit.update(h, word, S.commitSz);
      fprintf(stderr, "seat %u: starts from %02x%02x%02x%02x%02x%02x%02x%02x %s\n", S.self, word[0], word[1], word[2],
              word[3], word[4], word[5], word[6], word[7], de[j]->d_name);
    }
    if (j == nd)
      Commit.final(h, word);
unread:
    if (j < nd)
      fprintf(stderr, "seat %u: %s: %s: the directory is to hold the agreed files alone, each one it can read and write\n",
              S.self, at ? at : argv[2], strerror(errno));
    k = j < nd;
    if (f)
      fclose(f);
    for (j = 0; j < nd; ++j)
      free(de[j]);
    free(de);
    free(at);
    free(h);
    free(hf);
    if (k)
      goto done;
  }
  /* up: ready, with that; down: the go, with every seat's, once every
   * seat's sockets are; then the dealer's link is done */
  {
    unsigned char up[1 + AC_HASH_MAX];

    up[0] = 'r';
    memcpy(up + 1, word, S.commitSz);
    if (!sealUp(&dl, up, 1 + S.commitSz))
      goto linkLost;
  }
  if (!sealDown(&dl, 1 + S.n * (2 + (unsigned long)LIST_MAX), &b, &bl, &why))
    goto sealLost;
  for (us = 1, k = 0; k < S.n && us + 2 <= bl; ++k)
    us += 2 + ((unsigned long)b[us] << 8 | b[us + 1]);
  if (!bl || *b != 'g' || k < S.n || us != bl) {
    fprintf(stderr, "seat %u: the dealer sent no go\n", S.self);
    goto done;
  }
  /* the rule: all alike, or none starts */
  keyed = 0;
  for (k = 0, us = 1; k < S.n; ++k, us += 2 + GET16(b + us))
    if (GET16(b + us) != S.commitSz || memcmp(b + us + 2, word, S.commitSz))
      break;
  if (k < S.n) {
    unsigned char *x;
    unsigned char *y;
    unsigned int i;
    unsigned int j;

    fprintf(stderr, "seat %u: not started, nor is any seat: their files are not the same.  Alike are seats", S.self);
    for (x = b + 1, i = 0; i < S.n; ++i, x += 2 + GET16(x)) {
      for (y = b + 1, j = 0; j < i && (GET16(x) != GET16(y) || memcmp(x + 2, y + 2, GET16(x))); ++j, y += 2 + GET16(y));
      if (j < i)
        continue;                       /* said, with j */
      if (i)
        fprintf(stderr, ";");
      for (y = x; j < S.n; ++j, y += 2 + GET16(y))
        if (GET16(x) == GET16(y) && !memcmp(x + 2, y + 2, GET16(x)))
          fprintf(stderr, " %u", j);
    }
    fprintf(stderr, ".  Bring the others to the copy to keep, a database by sqlite3_rsync, or leave them out, and deal"
                    " again\n");
    goto done;
  }
  /* each database's counters, alike */
  {
    struct dirent **de;
    FILE *f;
    char *at;
    int nd;
    int j;

    if ((nd = scandir(argv[2], &de, 0, alphasort)) < 0) {
      fprintf(stderr, "seat %u: %s: %s\n", S.self, argv[2], strerror(errno));
      goto done;
    }
    if (!(at = malloc(strlen(argv[2]) + 1 + sizeof (de[0]->d_name))))
      goto memory;
    for (k = j = 0; j < nd; ++j) {
      if (!k && strcmp(de[j]->d_name, ".") && strcmp(de[j]->d_name, "..")) {
        sprintf(at, "%s/%s", argv[2], de[j]->d_name);
        if (!(f = fopen(at, "r+")))
          k = 1;
        else {
          if (fread(rb, 1, DB_HEAD, f) == DB_HEAD && !memcmp(rb, DbMagic, sizeof (DbMagic))) {
            n = !memcmp(rb + 24, rb + 92, 4);
            memcpy(rb + 24, word, 4);
            memcpy(rb + 92, word, 4);
            if (!n)
              rb[95] ^= 1;
            /* any number does, the same at every seat */
            memset(rb + 96, 0, 4);
            k = fseek(f, 0, SEEK_SET) || fwrite(rb, 1, DB_HEAD, f) != DB_HEAD;
          }
          if (fclose(f))
            k = 1;
        }
        if (k)
          fprintf(stderr, "seat %u: %s: %s\n", S.self, at, strerror(errno));
      }
      free(de[j]);
    }
    free(de);
    free(at);
    if (k)
      goto done;
  }
  free(b);
  b = 0;
  close(dl.fd);
  dl.fd = -1;
  wipe(dl.ak, 2 * Kdf.ktsize());
  wipe(dl.mk, sizeof (dl.mk));
  clock_gettime(CLOCK_MONOTONIC, &now);
  if (acGo(S.ac, genesis, USEC(now))) {
    fprintf(stderr, "seat %u: acGo refused: a seat undealt, or the framers' memory (ac.h)\n", S.self);
    goto done;
  }
  wipe(genesis, sizeof (genesis));
  fprintf(stderr, "seat %u of %u: the go, over %s; its processes' socket is %s; an interrupt asks for the end, a second leaves\n", S.self, S.n,
          S.tcp ? "TCP" : "UDP", argv[3]);

  /*
   * The loop: this host's processes, the pass, what arrived, and the
   * wait, acUDP.c's or acTCP.c's by the transport.
   */
  quiet = asked = 0;
  for (;;) {
    if (Stop && !asked) {
      asked = 1;
      if (!quiet)
        fprintf(stderr, "seat %u: interrupted: the end is asked for, and comes once enough seats have asked, %u at the"
                        " least.  Interrupt again to leave without it\n", S.self, par.t + 1);
      acseatEnd(app);
    }
    if (Stop > 1 && !quiet) {
      acQuiet(S.ac);
      quiet = 1;
      fprintf(stderr, "seat %u: interrupted again: quiet, one of t to the others, once its framer is empty\n", S.self);
    }
    /* what the processes ask, and have been answered */
    for (na = 0; !quiet && (na = acseatFds(app, w, nw)) == nw; ) {
      if (!(v = realloc(w, (nw + 64) * sizeof (*w))))
        goto memory;
      w = v;
      nw += 64;
    }
    if (na && poll(w, na, 0) > 0)
      acseatIo(app, w, na);
    clock_gettime(CLOCK_MONOTONIC, &now);
    S.us = us = USEC(now);
    S.blocked = 0;
    wait = acWork(S.ac, us);
    if (acseatStopped(app) && !quiet) {
      quiet = 1;
      na = 0;
      rc = 2;
      fprintf(stderr, "seat %u: STOPPED: what its own copy of the files answered is not what the others' did, or this"
                      " host's memory or disk failed it.  The others go on without it.  Do not use the files in %s:"
                      " for the next deal, copy them from a seat that is running\n", S.self, argv[2]);
    }
    if (wait < 0)
      break;                            /* the end run over and nothing left to send */
    if (!S.tcp) {
      int got;

      for (got = 0, k = 3; k < S.nf; ++k)
        if ((n = recvfrom(S.pf[k].fd, ibuf, S.dgramMax + 1, 0, 0, 0)) >= 0) {
          clock_gettime(CLOCK_MONOTONIC, &now);
          acInput(S.ac, ibuf, n, USEC(now));
          got = 1;
        }
      if (got)
        continue;
      np = 0;
      goto due;
    }
    /* TCP, acTCP.c's: a connection not bound by its deadline closed; the
     * poll set, the listening sockets then every open connection, the
     * closed ones let go; a connection dialing or holding a frame's rest
     * also waits to write */
    for (i = 0; i < S.nc; ++i) {
      if (S.c[i].fd < 0 || S.c[i].state == C_BOUND)
        continue;
      if (S.c[i].ticks && (S.us - S.c[i].since) / (S.tickMs * 1000UL) >= S.c[i].ticks) {
        if (S.c[i].peer < S.n)
          ++S.hsLate[S.c[i].peer];
        CLOSE(&S, S.c + i);
      }
    }
    for (i = k = 0; i < S.nc; ++i)
      if (S.c[i].fd >= 0)
        S.c[k++] = S.c[i];
      else
        free(S.c[i].in);
    S.nc = k;
    if (!(v = realloc(S.pf, (S.nl + S.nc) * sizeof (*S.pf))))
      goto memory;
    S.pf = v;
    for (i = 0; i < S.nl; ++i) {
      S.pf[i].fd = S.lfd[i];
      S.pf[i].events = POLLIN;
    }
    for (i = 0; i < S.nc; ++i) {
      S.pf[S.nl + i].fd = S.c[i].fd;
      S.pf[S.nl + i].events = POLLIN | (S.c[i].state == C_DIAL || S.c[i].outOff < S.c[i].outLen ? POLLOUT : 0);
    }
    np = S.nl + S.nc;
    if (poll(S.pf, np, 0) <= 0)
      goto due;
    moved = 0;
    for (i = 0; i < np - S.nl; ++i) {
      struct conn *c;
      int re;

      c = S.c + i;
      if (!(re = S.pf[S.nl + i].revents) || c->fd < 0)
        continue;
      if (c->state == C_DIAL) {
        socklen_t el;
        int err;

        if (!(re & (POLLOUT | POLLERR | POLLHUP)))
          continue;
        moved = 1;
        el = sizeof (err);
        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el) || err) {
          CLOSE(&S, c);
          continue;
        }
        c->state = C_HELLO;
        c->since = S.us;
      }
      if (c->outOff < c->outLen && re & POLLOUT) {
        moved = 1;
        if ((n = write(c->fd, c->out + c->outOff, c->outLen - c->outOff)) > 0) {
          if ((c->outOff += n) == c->outLen)
            c->outOff = c->outLen = 0;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
          CLOSE(&S, c);
          continue;
        }
      }
      if (!(re & (POLLIN | POLLERR | POLLHUP)))
        continue;
      moved = 1;
      if ((n = read(c->fd, c->in + c->inLen, 2 + S.dgramMax - c->inLen)) <= 0) {
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
          continue;
        CLOSE(&S, c);
        continue;
      }
      c->inLen += n;
      while (c->fd >= 0 && c->inLen >= 2) {
        unsigned int fl;

        if (!(fl = GET16(c->in)) || fl > S.dgramMax) {
          CLOSE(&S, c);
          break;
        }
        if (c->inLen < 2 + fl)
          break;
        switch (c->state) {
        case C_HELLO:
          if (c->dialed) {
            /* the other's nonce: this seat's hello, its gate over both */
            if (fl != NONCE)
              goto refuse;
            memcpy(c->peerNonce, c->in + 2, NONCE);
            gt[0] = G_DIAL;
            gt[1] = S.self;
            memcpy(gt + 2, c->nonce, NONCE);
            memcpy(gt + 2 + NONCE, c->peerNonce, NONCE);
            fr[0] = S.self;
            memcpy(fr + 1, c->nonce, NONCE);
            halfsiphash(gt, GATE_TEXT, S.gk + c->peer * GK_LEN, fr + 1 + NONCE);
            n = put(&S, c, fr, HELLO_LEN);
          } else {
            /* the dialer's hello, its gate checked under its seat's key
             * before anything else; then this seat's gate and proof */
            if (fl != HELLO_LEN || c->in[2] >= S.n || c->in[2] == S.self)
              goto refuse;
            gt[0] = G_DIAL;
            gt[1] = c->in[2];
            memcpy(gt + 2, c->in + 3, NONCE);
            memcpy(gt + 2 + NONCE, c->nonce, NONCE);
            halfsiphash(gt, GATE_TEXT, S.gk + c->in[2] * GK_LEN, mac);
            for (d = 0, k = 0; k < GATE; ++k)
              d |= mac[k] ^ c->in[3 + NONCE + k];
            if (d)
              goto refuse;
            c->peer = c->in[2];
            c->ticks = HS_TICKS << (S.hsLate[c->peer] < 10 ? S.hsLate[c->peer] : 10);
            memcpy(c->peerNonce, c->in + 3, NONCE);
            for (k = 0; k < S.nc; ++k)
              if (S.c + k != c && S.c[k].fd >= 0 && !S.c[k].dialed && S.c[k].state == C_PROOF && S.c[k].peer == c->peer)
                CLOSE(&S, S.c + k);
            gt[0] = G_ACCEPT;
            gt[1] = S.self;
            memcpy(gt + 2, c->nonce, NONCE);
            memcpy(gt + 2 + NONCE, c->peerNonce, NONCE);
            halfsiphash(gt, GATE_TEXT, S.gk + c->peer * GK_LEN, fr);
            hs[0] = S.self;
            hs[1] = c->peer;
            hs[2] = 0;
            memcpy(hs + 3, c->nonce, NONCE);
            memcpy(hs + 3 + NONCE, c->peerNonce, NONCE);
            Kdf.khmac(S.hk + c->peer * S.hkSz, hs, sizeof (hs), fr + GATE);
            n = put(&S, c, fr, GATE + HK_LEN);
          }
          if (n != 1) {
            if (c->fd >= 0)
              CLOSE(&S, c);
            break;
          }
          c->state = C_PROOF;
          c->since = S.us;
          break;
        case C_PROOF:
          /* the other's proof, the acceptor's behind its gate; checked,
           * this seat's own proof: bound.  Beside another bound to the
           * same seat, the lower-numbered keeps the one the higher dialed */
          if (fl != (c->dialed ? GATE + HK_LEN : HK_LEN))
            goto refuse;
          if (c->dialed) {
            gt[0] = G_ACCEPT;
            gt[1] = c->peer;
            memcpy(gt + 2, c->peerNonce, NONCE);
            memcpy(gt + 2 + NONCE, c->nonce, NONCE);
            halfsiphash(gt, GATE_TEXT, S.gk + c->peer * GK_LEN, mac);
            for (d = 0, k = 0; k < GATE; ++k)
              d |= mac[k] ^ c->in[2 + k];
            if (d)
              goto refuse;
          }
          hs[0] = c->peer;
          hs[1] = S.self;
          hs[2] = !c->dialed;
          memcpy(hs + 3, c->peerNonce, NONCE);
          memcpy(hs + 3 + NONCE, c->nonce, NONCE);
          Kdf.khmac(S.hk + c->peer * S.hkSz, hs, sizeof (hs), mac);
          for (d = 0, k = 0; k < HK_LEN; ++k)
            d |= mac[k] ^ c->in[2 + (c->dialed ? GATE : 0) + k];
          if (d)
            goto refuse;
          if (c->dialed) {
            hs[0] = S.self;
            hs[1] = c->peer;
            hs[2] = 1;
            memcpy(hs + 3, c->nonce, NONCE);
            memcpy(hs + 3 + NONCE, c->peerNonce, NONCE);
            Kdf.khmac(S.hk + c->peer * S.hkSz, hs, sizeof (hs), mac);
            if (put(&S, c, mac, HK_LEN) != 1) {
              if (c->fd >= 0)
                CLOSE(&S, c);
              break;
            }
          }
          c->state = C_BOUND;
          S.hsLate[c->peer] = 0;
          for (k = 0; k < S.nc; ++k)
            if (S.c + k != c && S.c[k].fd >= 0 && S.c[k].peer == c->peer && S.c[k].state == C_BOUND) {
              if (S.self > c->peer)
                break;
              if (!S.c[k].dialed && c->dialed)
                CLOSE(&S, c);
              else
                CLOSE(&S, S.c + k);
              break;
            }
          break;
        default:
          clock_gettime(CLOCK_MONOTONIC, &now);
          S.us = USEC(now);
          acInput(S.ac, c->in + 2, fl, S.us);
          c = S.c + i;                    /* the send callback may have grown the table */
          break;
        }
        if (c->fd < 0)
          break;
        memmove(c->in, c->in + 2 + fl, c->inLen - 2 - fl);
        c->inLen -= 2 + fl;
        continue;
refuse:
        CLOSE(&S, c);
        break;
      }
    }
    /* connections accepted, at most N a listening socket a pass, each
     * sent this seat's nonce at once; past N accepted and not bound, one
     * whose hello has not passed is closed, at random */
    for (i = 0; i < S.nl; ++i) {
      int fd;
      unsigned int na;

      if (!(S.pf[i].revents & POLLIN))
        continue;
      for (na = 0; na < S.n && (fd = accept(S.lfd[i], 0, 0)) >= 0; ++na) {
        struct conn *c;
        unsigned int un;
        unsigned int ug;

        moved = 1;
        if (fd >= FD_SETSIZE || !tune(fd) || !(c = connNew(&S, fd))) {
          close(fd);
          continue;
        }
        if (put(&S, c, c->nonce, NONCE) != 1) {
          if (c->fd >= 0)
            CLOSE(&S, c);
          continue;
        }
        c->state = C_HELLO;
        for (un = ug = 0, k = 0; k < S.nc; ++k)
          if (S.c[k].fd >= 0 && !S.c[k].dialed && S.c[k].state != C_BOUND) {
            if (S.c[k].state == C_HELLO)
              ++un;
            else
              ++ug;
          }
        if (un + ug <= S.n)
          continue;
        un = arc4random_uniform(un);
        for (k = 0; k < S.nc; ++k)
          if (S.c[k].fd >= 0 && !S.c[k].dialed && S.c[k].state == C_HELLO && !un--) {
            CLOSE(&S, S.c + k);
            break;
          }
      }
      if (na < S.n && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ECONNABORTED)
        S.pf[i].events = 0;
    }
    if (moved)
      continue;
    /* the wait: until a descriptor is ready or the seat's next is due, at
     * most a second, or a tick where a UDP send was refused; one
     * interrupted, the loop goes on.  A poll counts milliseconds, and the
     * framer's pace is finer: a wait of less is slept, and what arrives in
     * it is found after */
due:
    if (S.blocked)
      us = S.tickMs * 1000UL;
    else
      us = wait > 1000000L ? 1000000L : wait;
    if (us < 1000) {
      tv.tv_sec = 0;
      tv.tv_usec = us;
      select(0, 0, 0, 0, &tv);
      continue;
    }
    k = S.tcp ? np : S.nf;
    if (na + k > nw) {
      if (!(v = realloc(w, (na + k) * sizeof (*w))))
        goto memory;
      w = v;
      nw = na + k;
    }
    memcpy(w + na, S.pf, k * sizeof (*w));
    if (!S.tcp)
      for (i = 0; i < k; ++i) {
        w[na + i].events = i > 2 ? POLLIN : POLLOUT;
        if (i < 3 && !(S.blocked & i))
          w[na + i].fd = -1;
      }
    poll(w, na + k, us / 1000);
  }
  /* over TCP what the connections still hold of a frame, a tick at most
   * to go; this side closed for writing and what still comes read for a
   * tick, so no close discards what it sent, acTCP.c's end */
  if (S.tcp) {
    if (!(v = realloc(S.pf, (S.nl + S.nc + 1) * sizeof (*S.pf))))
      goto memory;
    S.pf = v;
    for (us = S.us + S.tickMs * 1000UL;;) {
      for (np = 0, i = 0; i < S.nc; ++i)
        if (S.c[i].fd >= 0 && S.c[i].outOff < S.c[i].outLen) {
          S.pf[np].fd = S.c[i].fd;
          S.pf[np++].events = POLLOUT;
        }
      clock_gettime(CLOCK_MONOTONIC, &now);
      if (!np || USEC(now) >= us || poll(S.pf, np, (us - USEC(now) + 999) / 1000) <= 0)
        break;
      for (np = 0, i = 0; i < S.nc; ++i)
        if (S.c[i].fd >= 0 && S.c[i].outOff < S.c[i].outLen && S.pf[np++].revents) {
          if ((n = write(S.c[i].fd, S.c[i].out + S.c[i].outOff, S.c[i].outLen - S.c[i].outOff)) > 0) {
            if ((S.c[i].outOff += n) == S.c[i].outLen)
              S.c[i].outOff = S.c[i].outLen = 0;
          } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            CLOSE(&S, S.c + i);
        }
    }
    for (i = 0; i < S.nc; ++i)
      if (S.c[i].fd >= 0)
        shutdown(S.c[i].fd, SHUT_WR);
    clock_gettime(CLOCK_MONOTONIC, &now);
    for (us = USEC(now) + S.tickMs * 1000UL;;) {
      for (np = 0, i = 0; i < S.nc; ++i)
        if (S.c[i].fd >= 0) {
          S.pf[np].fd = S.c[i].fd;
          S.pf[np++].events = POLLIN;
        }
      clock_gettime(CLOCK_MONOTONIC, &now);
      if (!np || USEC(now) >= us || poll(S.pf, np, (us - USEC(now) + 999) / 1000) <= 0)
        break;
      for (np = 0, i = 0; i < S.nc; ++i)
        if (S.c[i].fd >= 0 && S.pf[np++].revents
         && (n = read(S.c[i].fd, S.c[i].in, 2 + S.dgramMax)) <= 0
         && (!n || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)))
          CLOSE(&S, S.c + i);
    }
  }
  fprintf(stderr, "seat %u: %s, %lu links delivered, %u ticks, %u datagrams lost here\n", S.self,
          rc == 2 ? "stopped" : quiet ? "left" : "ended", acseatApplied(app), acTicks(S.ac), S.lost);
  if (rc == 1)
    rc = 0;
  goto done;
sealLost:
  if (why == 1)
    goto linkLost;
  if (why == 3)
    goto memory;
  fprintf(stderr, "seat %u: a message from the dealer whose seal fails, or past its length\n", S.self);
  goto done;
linkLost:
  fprintf(stderr, "seat %u: %s before the go\n", S.self, Stop ? "interrupted" : "the dealer's link ended");
  keyed = 0;
  goto done;
memory:
  fprintf(stderr, "seat %u: this host's memory refused its tables\n", S.self);
  cause = KEY_MEMORY;
done:
  /* a cause, sealed, where the dealer can still hear it */
  if (keyed && dl.fd >= 0)
    sealUp(&dl, &cause, 1);
  if (dl.fd >= 0)
    close(dl.fd);
  if (dl.ak)
    wipe(dl.ak, 2 * Kdf.ktsize());
  free(dl.ak);
  wipe(dl.mk, sizeof (dl.mk));
  wipe(key, sizeof (key));
  wipe(genesis, sizeof (genesis));
  if (b)
    wipe(b, bl);
  free(b);
  acFree(S.ac);
  if (app)
    acseatFree(app);
  if (log)
    fclose(log);
  if (S.tcp) {
    for (i = 0; i < S.nc; ++i) {
      if (S.c[i].fd >= 0)
        close(S.c[i].fd);
      free(S.c[i].in);
    }
    for (i = 0; i < S.nl; ++i)
      close(S.lfd[i]);
  } else if (S.pf)
    for (k = 1; k < S.nf; ++k)
      if (S.pf[k].fd >= 0)
        close(S.pf[k].fd);
  free(S.c);
  free(S.lfd);
  free(S.pf);
  if (S.gk)
    wipe(S.gk, S.n * GK_LEN);
  free(S.gk);
  if (S.hk)
    wipe(S.hk, S.n * S.hkSz);
  free(S.hk);
  free(S.dialUs);
  free(S.dialNext);
  free(S.hsLate);
  free(S.to);
  free(S.at);
  if (list)
    for (k = 0; k < S.n; ++k)
      free(list[k]);
  free(list);
  free(w);
  free(ibuf);
  free(host);
  return (rc);

usage:
  fprintf(stderr, "usage: svacseat [-l log] dealer_host:port dir socket, the seat's key the first line of standard input\n");
  return (1);
}
