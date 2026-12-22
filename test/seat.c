/*
 * agreementChain - one seat, started by the dealer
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
 * test/seat.c - one seat of the library (ac.h) over its own UDP sockets,
 * started by the dealer (test/dealer.c) through a command whose standard
 * input and output are the seat's link, as ssh to the seat's host is.
 * Its load is acUDP's seats': it proposes the count of messages the deal
 * gives, each the length the deal gives or the longest the seats admit,
 * of bytes nothing compresses, where the deal says so, saying it has one
 * at every fold while any are left and moving to the next only once a
 * fold's subset holds it; once its own are agreed it calls the end
 * (acEnd), then runs its end and stops on its own.  A length past what
 * the seats admit at the figures dealt (msgMax) it refuses at its
 * start.  What it reports goes up the link, so a seat writes
 * nothing to a disk and nothing to a pipe that can hold it up: with -v
 * it also writes its chain and message reports to its standard error.
 *
 * Two threads.  The seat's thread alone calls the library: its pass, its
 * input and its sends, from the send callback.  A reader thread does
 * nothing but take every datagram from the bound sockets as it arrives
 * and append it to a queue in this process's memory, waking the seat's
 * thread by a byte on a pipe; the seat's thread drains the queue into
 * acInput between its passes.  So what arrives while the seat is inside
 * a long library call waits in the queue, not in a
 * socket's receive buffer, whose size is each host's own: a run then
 * shows which side let a datagram go, the kernel (its UDP counters) or
 * the queue, which counts what it drops when full.  The queue's size is
 * the deal's, from the most the other seats can send while a run
 * of calls holds this seat, as acSize prints it.
 *
 * The seat mints its signing identity and sends the public key alone up
 * its link; every secret it holds came down the link, so none is on a
 * disk, on a command line, or on a network in the clear where the
 * link's command is a secure channel.  The link crosses systems, so
 * every number on it is a 4-byte big-endian word, unless named a byte
 * or a 2-byte length, and every address is its text, which the seat
 * resolves where it runs, never a system's own structure:
 *
 *   up    the mark, "acD8", changed with any change to what the link
 *         carries, so a seat and a dealer of different builds each name
 *         the other's
 *   down  the deal, nineteen words: n, t, bwLimit, lossPct, delayMs,
 *         hostMs, burstMs, dgramMax, abandon, mlsS, igrTable, the
 *         retention's low word and high word, the messages, each
 *         message's bytes, 0xffffffff for the longest the seats admit
 *         or 0 for short texts, the period of the
 *         counters in ms, the queue's bytes, rowHostMs, the mark; then this
 *         seat's number, a byte, and what it binds, a 2-byte length and
 *         the list's text
 *   up    a 0 byte, this process's id, the widths of its sign hash and
 *         its commit hash in bytes, a word each, and its public key, of
 *         the sign hash's width; or a cause byte, and the link's end
 *   down  every other seat's entry: its number, a byte, the pair's
 *         secret, its public key, and where this seat reaches it, a
 *         2-byte length and the list's text; then the genesis
 *   up    an r byte, every socket bound; or a cause byte
 *   down  a g byte, the go, and nothing after it: the link's end is the
 *         dealer's, and the seat stops there, quiet
 *   up    frames, a type byte, a word of length and that many bytes:
 *           C  a chain report: the link's number, its members, 1 where
 *              it is the chain's end, the tick it launched at and the
 *              tick of its subset; the chain hash before it and after
 *              it; the subset's bitmap, (n + 7) / 8 bytes
 *           K  the counters, every period and at the end: a word of
 *              their count, then the words (KW_* below), then for every
 *              other seat six words (PW_* below)
 *           E  how the seat ended: a word, 0 once its end has run over,
 *              and a word of the frames it could not queue
 *
 * A list is a comma-separated list of host:port, a host a name or an
 * address, an IPv6 one in brackets, an empty host every interface.  The
 * seat binds every address its own list names and reads them all; it
 * sends from one unbound socket per address family to every address
 * dealt for the seat it sends to, since it cannot tell which reaches
 * it, and the receiver takes a second copy as the re-send it is.  Which
 * socket a datagram arrives on, and from where, is nothing to a seat:
 * the sender is in the tag, proven by the message's authentication.
 *
 * Usage:
 *   ./testSeat [-v]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <pthread.h>
#include <netinet/in.h>
#include <netdb.h>
#include "rmd128.h"
#include "sha256.h"
#include "ac.h"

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
/* a call this long is said on the standard error under -v */
#define LONG_MS 200

#define LINK_MARK 0x61634438UL
#define DEAL_WORDS 19
#define LIST_MAX   65535
/* a seat's entry on the link: [id][secret][key][list length], the list
 * after */
#define ENTRY_LEN(signSz) (1 + AC_PSK + (signSz) + 2)
/* frames up the link: what the dealer has not yet taken is queued here,
 * up to this many bytes, past which a frame is dropped and counted */
#define QUEUE_MAX (64UL << 20)
#define PUT32(p, v) ((p)[0] = ((v) >> 24) & 0xff, (p)[1] = ((v) >> 16) & 0xff, \
                     (p)[2] = ((v) >> 8) & 0xff, (p)[3] = (v) & 0xff)
#define GET32(p)    (((unsigned long)(p)[0] << 24) | ((unsigned long)(p)[1] << 16) | \
                     ((unsigned long)(p)[2] << 8) | (p)[3])
#define PUT16(p, v) ((p)[0] = ((v) >> 8) & 0xff, (p)[1] = (v) & 0xff)
#define GET16(p)    (((unsigned int)(p)[0] << 8) | (p)[1])

/* the byte a seat sends up its link in place of its key or its ready:
 * why it makes no seat, the link's end after it; the dealer names each */
#define KEY_LINK    1               /* its link ended */
#define KEY_LONG    2               /* the retention dealt passes what a long holds there */
#define KEY_DERIVE  3               /* the parameters dealt make no seat on its host */
#define KEY_MEMORY  4               /* its host's memory refused the seat */
#define KEY_DEAL    5               /* an entry dealt it was refused */
#define KEY_ADDR    6               /* an address in its lists, or a socket at one */
#define KEY_BUILD   7               /* its deal was not of its own build */
#define KEY_GO      8               /* acGo refused */
#define KEY_READER  9               /* its reader thread or its pipes refused */
#define KEY_RING    10              /* its datagram past what the queue's lengths carry */
#define KEY_MSGLEN  11              /* the message's length dealt past what the seats admit */
/* the queue's lengths are two bytes, all ones the mark of an end skipped,
 * so a datagram, dgramMax + 1 bytes as ac.h receives it, is at most one
 * less */
#define RING_LEN_MAX 0xfffeUL

/* the counters frame's words, in this order */
#define KW_MS        0              /* ms since the go */
#define KW_FOLDED    1              /* chain reports */
#define KW_TICKS     2
#define KW_CPU       3              /* ms of CPU, this process's, user and system */
#define KW_RSS       4              /* the most resident, ru_maxrss: KB, bytes on macOS */
#define KW_GOT       5              /* other members' messages delivered */
#define KW_NONE      6              /* other members' message reports with no message */
#define KW_TICKMS    7
#define KW_LEGTICKMS 8
#define KW_PATIENCE  9
#define KW_ABANDON   10
#define KW_PASSLONG  11             /* passes past their tick */
#define KW_OVER      12             /* the most a tick started past its due, ms */
#define KW_LOSS      13
#define KW_LOSSUNIT  14
#define KW_EVICT     15
#define KW_EVICTFULL 16
#define KW_SUBMOST   17             /* the most sweeps an agreement ran to its subset */
#define KW_NOSUB     18
#define KW_LIVEMOST  19
#define KW_WORK      20             /* the longest acWork, ms */
#define KW_INPUT     21             /* the longest acInput, ms */
#define KW_LOSTBUF   22             /* sends lost here: for want of buffer, */
#define KW_LOSTDOWN  23             /* of carrier, route or host, */
#define KW_LOSTOTHER 24             /* otherwise */
#define KW_GATE      25
#define KW_AUTH      26
#define KW_DISCOVER  27
#define KW_RCVSTART  28
#define KW_HELD      29
#define KW_NOTHELD   30
#define KW_RECORD    31
#define KW_KEPTNOW   32
#define KW_REFUSED   33             /* sends the socket pushed back */
#define KW_EGRWAIT   34             /* ms */
#define KW_AGREECYC  35             /* ms */
#define KW_LEGCYC    36             /* ms */
#define KW_DGSENT    37
#define KW_DGKB      38
#define KW_SWEEP     39             /* sweep re-sends by class: ACS, DIST, LEG, RCV, */
#define KW_SWEEPKB   43             /* and their KB */
#define KW_REPLIES   47
#define KW_COPY      48
#define KW_AUTHRUN   49
#define KW_DROPPED   50             /* frames this seat could not queue up its link */
#define KW_QDROP     51             /* datagrams the reader let go, its queue full */
#define KW_QHIGH     52             /* the most bytes in the queue at once */
#define KW_QCAP      53             /* and the bytes it holds */
#define KW_QDEAD     54             /* 1 where the reader stopped before the seat's end */
#define KW_QERR      55             /* receives the reader met an error at, other than none ready: */
#define KW_QERRNO    56             /* the first's errno; the reader stops at it */
#define KW_COUNT     57
/* and for every other seat */
#define PW_SEAT      0
#define PW_RECVKB    1              /* KB its ingress framer completed from it */
#define PW_SENTKB    2
#define PW_RTTS      3
#define PW_RTTMOST   4              /* ms */
#define PW_ZEROS     5              /* its agreements this seat entered 0 in */
#define PW_COUNT     6

/* an address a datagram to a seat goes to, and the socket it leaves by */
struct to {
  struct sockaddr_storage sa;
  socklen_t           len;
  int                 fd;
};

/* one seat: the library's seat and what this process owns around it */
struct seat {
  pthread_mutex_t     mu;             /* the queue's: the reader's and the seat's thread */
  struct ac          *ac;
  struct to          *to;             /* every address dealt: seat k's at
                                       * to[at[k]] .. to[at[k + 1] - 1] */
  unsigned int       *at;             /* [seat + 1] */
  struct pollfd      *pf;             /* descriptors: none (-1), the IPv4 and
                                       * IPv6 sending sockets, then each bound one */
  unsigned char      *ring;           /* the queue: datagrams, each after its 2-byte length */
  unsigned char      *rbuf;           /* the reader's datagram */
  struct pollfd      *rpf;            /* the reader's: each bound socket, then the stop pipe */
  unsigned char      *q;              /* frames not yet taken up the link */
  unsigned long       qLen;           /* bytes in q from qOff */
  unsigned long       qOff;
  unsigned long       qCap;
  unsigned long       ringCap;        /* the ring's bytes */
  unsigned long       ringRd;         /* the oldest datagram's length */
  unsigned long       ringWr;         /* where the next goes */
  unsigned long       ringUsed;       /* bytes in use, an end the ring wrapped past among them */
  unsigned long       ringHigh;
  unsigned long       ringDrop;
  unsigned int        nf;             /* pf's count */
  unsigned int        dgMax;          /* the longest datagram the reader takes */
  unsigned int        rnf;            /* rpf's count */
  int                 wake[2];        /* the reader's byte to the seat's thread */
  int                 stop[2];        /* the seat's thread's byte to the reader at the end */
  unsigned int        self;
  unsigned int        n;
  unsigned int        commitSz;       /* a link, the genesis, a message hash */
  unsigned int        signSz;         /* a key */
  unsigned int        messages;       /* messages left to propose */
  unsigned int        msgLen;         /* each message's bytes, ~0 the longest, nothing in it
                                       * compressible; 0 a short text */
  unsigned int        sent;           /* messages agreed */
  unsigned int        folded;         /* chain reports */
  unsigned int        got;            /* other members' messages delivered */
  unsigned int        none;           /* other members' reports with no message */
  unsigned int        lostBuf;        /* sends the kernel refused for want of buffer: lost */
  unsigned int        lostDown;       /* for want of carrier, route or host: lost */
  unsigned int        lostOther;      /* for any other reason: lost */
  unsigned int        dropped;        /* frames not queued: this host's memory, or QUEUE_MAX */
  int                 verbose;
  int                 ringDead;       /* the reader stopped, its poll, its wake or a receive refused */
  int                 ringErr;        /* receives refused, as KW_QERR */
  int                 ringErrno;
  int                 blocked;        /* the sending sockets that would not take a datagram:
                                       * 1 the IPv4 one, 2 the IPv6 one */
};

static void
hex(
  const unsigned char *b
 ,unsigned int l
){
  while (l--)
    fprintf(stderr, "%02x", *b++);
}

/* a frame queued up the link: the type, the length, the bytes */
static void
frame(
  struct seat *s
 ,int type
 ,const unsigned char *b
 ,unsigned long l
){
  unsigned char *v;

  if (s->qLen + 5 + l > QUEUE_MAX) {
    ++s->dropped;
    return;
  }
  if (s->qOff + s->qLen + 5 + l > s->qCap) {
    if (s->qOff) {
      memmove(s->q, s->q + s->qOff, s->qLen);
      s->qOff = 0;
    }
    if (s->qLen + 5 + l > s->qCap) {
      if (!(v = realloc(s->q, s->qLen + 5 + l + 4096))) {
        ++s->dropped;
        return;
      }
      s->q = v;
      s->qCap = s->qLen + 5 + l + 4096;
    }
  }
  v = s->q + s->qOff + s->qLen;
  v[0] = type;
  PUT32(v + 1, l);
  memcpy(v + 5, b, l);
  s->qLen += 5 + l;
}

/* the seat's message, asked for the link launching: the next one not
 * yet agreed, the same bytes again where a subset left it out */
static unsigned int
propose(
  void *ctx
 ,unsigned char *msg
 ,unsigned int max
){
  struct seat *s;
  char text[64];
  unsigned long r;
  unsigned int len;

  s = ctx;
  if (!s->messages)
    return (0);
  if (s->msgLen) {
    /* msgLen's bytes, at most max, of a generator's, the seat and the
     * message its seed, so the same bytes again where a subset left
     * the message out */
    r = (((s->self + 1UL) * 2654435761UL ^ (s->sent + 1UL) * 40503UL)
       & 0xffffffffUL) | 1;
    if (max > s->msgLen)
      max = s->msgLen;
    for (len = 0; len < max; ++len) {
      r ^= r << 13 & 0xffffffffUL;
      r ^= r >> 17;
      r ^= r << 5 & 0xffffffffUL;
      msg[len] = r >> 24 & 0xff;
    }
    return (max);
  }
  sprintf(text, "seat %u says hello, message %u", s->self, s->sent + 1);
  if ((len = strlen(text)) > max)
    return (0);
  memcpy(msg, text, len);
  return (len);
}

static void
chain(
  void *ctx
 ,const struct acChain *c
){
  struct seat *s;
  unsigned char b[20 + 2 * AC_HASH_MAX + AC_SEATS / 8];
  unsigned int j;

  s = ctx;
  PUT32(b, c->position);
  PUT32(b + 4, c->members);
  PUT32(b + 8, c->end);
  PUT32(b + 12, c->launchTick);
  PUT32(b + 16, c->subsetTick);
  memcpy(b + 20, c->prev, s->commitSz);
  memcpy(b + 20 + s->commitSz, c->next, s->commitSz);
  memcpy(b + 20 + 2 * s->commitSz, c->subset, (s->n + 7) / 8);
  frame(s, 'C', b, 20 + 2 * s->commitSz + (s->n + 7) / 8);
  if (s->verbose) {
    fprintf(stderr, "seat %u chain %u: ", s->self, c->position);
    hex(c->prev, s->commitSz);
    for (j = 0; j < s->n; ++j) {
      if (!(c->subset[j >> 3] & (1 << (j & 7))))
        continue;
      fprintf(stderr, ":%u=%s", j, c->kind[j] == AC_ROTATION ? "rotation " : c->kind[j] == AC_NOOP ? "noop " : "");
      hex(c->hash + j * s->commitSz, s->commitSz);
    }
    fprintf(stderr, ":");
    hex(c->next, s->commitSz);
    fprintf(stderr, "%s\n", c->end ? " the end" : "");
    fflush(stderr);
  }
  ++s->folded;
  /* this seat's message, a payload member, is agreed: the next is the
   * one it says it has */
  if ((c->subset[s->self >> 3] & (1 << (s->self & 7))) && c->kind[s->self] == AC_PAYLOAD && s->messages) {
    --s->messages;
    ++s->sent;
  }
  /* its last message agreed, the seat calls the end, at whatever link
   * that is here; the chain ends at the first link more than t members
   * carry it into, the same link at every seat */
  if (!s->messages)
    acEnd(s->ac);
  else
    acAvailable(s->ac);
}

static void
message(
  void *ctx
 ,const struct acMessage *m
){
  struct seat *s;

  s = ctx;
  if (m->kind != AC_PAYLOAD)
    return;
  if (m->verdict == AC_PASS)
    ++s->got;
  else
    ++s->none;
  if (s->verbose) {
    fprintf(stderr, "seat %u message %u member %u: ", s->self, m->position, m->member);
    hex(m->prev, s->commitSz);
    fprintf(stderr, ":");
    if (m->hash)
      hex(m->hash, s->commitSz);
    fprintf(stderr, ": ");
    if (m->verdict == AC_PASS && s->msgLen)
      fprintf(stderr, "%u bytes", m->len);
    else if (m->verdict == AC_PASS)
      fwrite(m->msg, 1, m->len, stderr);
    else
      fprintf(stderr, "(no message: verdict %u)", m->verdict);
    fprintf(stderr, "\n");
    fflush(stderr);
  }
}

static void
released(
  void *ctx
 ,unsigned int link
 ,unsigned int tick
){
  (void)ctx;
  (void)link;
  (void)tick;
}

/* a datagram to a seat: every address dealt for it, from the sending
 * socket of each one's family.  A copy the socket will not take now is
 * not taken, and when no copy was the loop waits for the socket; every
 * other refusal -- no buffer, no carrier, no route, the host down -- is
 * the network's loss, counted by its kind, which the seat's sweeps
 * re-send once the network carries again */
static int
send1(
  void *ctx
 ,unsigned char dest
 ,const unsigned char *dgram
 ,unsigned int len
){
  struct seat *s;
  struct to *a;
  unsigned int held;
  int took;

  s = ctx;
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
    if (errno == ENOBUFS)
      ++s->lostBuf;
    else if (errno == ENETDOWN || errno == ENETUNREACH || errno == EHOSTDOWN || errno == EHOSTUNREACH
          || errno == EADDRNOTAVAIL)
      ++s->lostDown;
    else
      ++s->lostOther;
  }
  if (took)
    s->lostBuf += held;               /* a copy pushed back beside one taken:
                                       * the datagram is not due again */
  return (took);
}

static void
random1(
  void *ctx
 ,unsigned char *b
 ,unsigned int l
){
  (void)ctx;
  arc4random_buf(b, l);
}

/* read exactly l bytes from the link; 0 on its end */
static int
readAll(
  int fd
 ,void *b
 ,unsigned int l
){
  long n;

  while (l) {
    if ((n = read(fd, b, l)) < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return (0);
    b = (unsigned char *)b + n;
    l -= n;
  }
  return (1);
}

/* write exactly l bytes to the link, waiting where it will not take them
 * yet; 0 on its end */
static int
writeAll(
  int fd
 ,const void *b
 ,unsigned long l
){
  struct pollfd pf;
  long n;

  while (l) {
    if ((n = write(fd, b, l)) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
      pf.fd = fd;
      pf.events = POLLOUT;
      poll(&pf, 1, 1000);
      continue;
    }
    if (n <= 0)
      return (0);
    b = (const unsigned char *)b + n;
    l -= n;
  }
  return (1);
}

/* bytes of key material zeroed through a volatile pointer, a store the
 * compiler may not drop as dead */
static void
wipe(
  void *p
 ,unsigned long l
){
  volatile unsigned char *z;

  for (z = p; l--; )
    *z++ = 0;
}

/* the reader thread: every datagram from the bound sockets, as it
 * arrives, to the queue, the seat's thread woken by a byte where the
 * queue was empty; a full queue lets the datagram go and counts it.  The
 * stop pipe closed by the seat's thread ends it */
static void *
reader(
  void *v
){
  struct seat *s;
  unsigned char *p;
  unsigned int k;
  unsigned int c;
  long n;
  int wake;

  s = v;
  for (;;) {
    if (poll(s->rpf, s->rnf, -1) < 0) {
      if (errno == EINTR)
        continue;
      goto dead;
    }
    if (s->rpf[s->rnf - 1].revents)
      return (0);
    /* a few datagrams a socket a turn, so the stop pipe is polled
     * between them however fast they come */
    for (k = 0; k + 1 < s->rnf; ++k) {
      if (!s->rpf[k].revents)
        continue;
      for (c = 0; c < 64 && (n = recvfrom(s->rpf[k].fd, s->rbuf, s->dgMax, 0, 0, 0)) >= 0; ++c) {
        unsigned long need;
        unsigned long end;

        /* a datagram goes whole where the ring has room for it and its
         * length: at its write end, else from its start, the end it
         * skips marked by a length of all ones where two bytes fit */
        need = 2 + n;
        wake = 0;
        pthread_mutex_lock(&s->mu);
        if (!s->ringUsed)
          s->ringRd = s->ringWr = 0;
        /* past the oldest, room to the end; behind it, room up to it;
         * at it, none, the ring full */
        end = !s->ringUsed ? s->ringCap : s->ringWr > s->ringRd ? s->ringCap - s->ringWr
            : s->ringRd - s->ringWr;
        if (end < need && s->ringWr > s->ringRd && need <= s->ringRd) {
          if (end >= 2)
            PUT16(s->ring + s->ringWr, 0xffff);
          s->ringUsed += end;
          s->ringWr = 0;
          end = s->ringRd;
        }
        if (end < need)
          ++s->ringDrop;
        else {
          p = s->ring + s->ringWr;
          PUT16(p, n);
          memcpy(p + 2, s->rbuf, n);
          wake = !s->ringUsed;
          s->ringUsed += need;
          if ((s->ringWr += need) == s->ringCap)
            s->ringWr = 0;
          if (s->ringUsed > s->ringHigh)
            s->ringHigh = s->ringUsed;
        }
        pthread_mutex_unlock(&s->mu);
        /* a full wake pipe already wakes the seat's thread */
        if (wake && write(s->wake[1], "", 1) < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
          goto dead;
      }
      /* a receive that refused for any reason but none ready is counted,
       * and the reader stops: the seat hears nothing more, as a seat
       * whose network has gone */
      if (c < 64 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        pthread_mutex_lock(&s->mu);
        if (!s->ringErr++)
          s->ringErrno = errno;
        pthread_mutex_unlock(&s->mu);
        goto dead;
      }
    }
  }
dead:
  pthread_mutex_lock(&s->mu);
  s->ringDead = 1;
  pthread_mutex_unlock(&s->mu);
  return (0);
}

int
main(
  int argc
 ,char **argv
){
  struct seat s;
  struct acPar par;
  struct acCb cb;
  struct acCounters c;
  struct timespec now;
  struct timespec t0;                 /* the go */
  struct timeval tv;                  /* the wait's timeout */
  struct rusage ru;
  fd_set rd;                          /* the wait's sockets and the link down, */
  fd_set wr;                          /* the sending sockets blocked and the link up */
  unsigned char deal[4 * DEAL_WORDS];
  unsigned char genesis[AC_HASH_MAX];
  unsigned char e[ENTRY_LEN(AC_HASH_MAX)];
  unsigned char *ibuf;
  unsigned char *kb;                  /* the counters frame */
  char **list;                        /* [seat]: this seat's what it binds,
                                       * every other's where it is reached */
  unsigned long workMost;             /* the longest acWork and acInput calls, us */
  unsigned long inputMost;
  unsigned long look;                 /* ms since the go of the next counters */
  unsigned long lookMs;
  unsigned long qBytes;               /* the queue's, dealt */
  unsigned long ms;
  unsigned long us;
  unsigned long v;
  long wait;
  long n;
  unsigned int nTo;
  unsigned int k;
  unsigned int spins;                 /* passes that read a datagram since the last wait */
  int mx;                             /* the largest descriptor waited on */
  int last;                           /* the end run over: the last counters */
  int gone;                           /* the link down ended: the dealer's end */
  int reading;                        /* the reader thread runs */
  pthread_t rt;
  unsigned char go;
  unsigned char id;
  unsigned char rc;

  if (argc > 2 || (argc == 2 && strcmp(argv[1], "-v"))) {
    fprintf(stderr, "usage: testSeat [-v]\n");
    return (1);
  }
  /* a link that ends is read as its end, never as a signal that ends the
   * process before it can say so */
  signal(SIGPIPE, SIG_IGN);
  rc = KEY_LINK;
  ibuf = kb = 0;
  list = 0;
  memset(&s, 0, sizeof (s));
  s.wake[0] = s.wake[1] = s.stop[0] = s.stop[1] = -1;
  reading = 0;
  s.verbose = argc == 2;
  id = 0;
  /* up: the mark; down: the deal, the mark last, and this seat's number */
  PUT32(e, LINK_MARK);
  if (!writeAll(1, e, 4) || !readAll(0, deal, sizeof (deal)) || !readAll(0, &id, 1)) {
    fprintf(stderr, "a seat: its link ended before its deal\n");
    goto done;
  }
  if (GET32(deal + 72) != LINK_MARK) {
    fprintf(stderr, "a seat: its deal is not this build's: the dealer and its seats run one build\n");
    rc = KEY_BUILD;
    goto done;
  }
  memset(&par, 0, sizeof (par));
  par.commit = &Commit;
  par.sign = &Sign;
  par.kdf = &Kdf;
  par.n = GET32(deal);
  par.t = GET32(deal + 4);
  par.bwLimit = GET32(deal + 8);
  par.lossPct = GET32(deal + 12);
  par.delayMs = GET32(deal + 16);
  par.hostMs = GET32(deal + 20);
  par.burstMs = GET32(deal + 24);
  par.dgramMax = GET32(deal + 28);
  par.abandon = GET32(deal + 32);
  par.mlsS = GET32(deal + 36);
  par.igrTable = GET32(deal + 40);
  par.retention = GET32(deal + 44);
  if (GET32(deal + 48)) {
    if (!((unsigned long)-1 >> 16 >> 16)) {
      fprintf(stderr, "seat %u: the retention dealt passes what a long holds here\n", id);
      rc = KEY_LONG;
      goto done;
    }
    par.retention |= GET32(deal + 48) << 16 << 16;
  }
  s.messages = GET32(deal + 52);
  s.msgLen = GET32(deal + 56);
  lookMs = GET32(deal + 60);
  qBytes = GET32(deal + 64);
  par.rowHostMs = GET32(deal + 68);
  par.self = id;
  s.self = id;
  s.n = par.n;
  cb.ctx = &s;
  cb.chain = chain;
  cb.message = message;
  cb.released = released;
  cb.send = send1;
  cb.random = random1;
  cb.propose = propose;
  cb.trace = 0;
  /* acInit's 0 is the parameters making no seat or an allocation
   * refused (ac.h): its own derivation, run here first, tells them
   * apart */
  {
    struct acPar q;

    q = par;
    if (acDerive(&q)) {
      fprintf(stderr, "seat %u: the parameters dealt make no seat on this host: acDerive refuses them\n", id);
      rc = KEY_DERIVE;
      goto done;
    }
  }
  if (!(s.ac = acInit(&par, &cb))) {
    fprintf(stderr, "seat %u: this host's memory refused the seat: acInit's allocation, its parameters"
                    " derived\n", id);
    rc = KEY_MEMORY;
    goto done;
  }
  if (!(list = calloc(s.n, sizeof (*list)))
   || !(s.at = calloc(s.n + 1, sizeof (*s.at)))
   || !(s.pf = malloc(3 * sizeof (*s.pf))))
    goto memoryBefore;
  s.nf = 3;
  s.pf[0].fd = s.pf[1].fd = s.pf[2].fd = -1;
  if (!(kb = malloc(4 * (KW_COUNT + 1 + PW_COUNT * s.n))))
    goto memoryBefore;
  if (!(ibuf = malloc(acPar(s.ac)->dgramMax + 1)))
    goto memoryBefore;
  /* the queue, of the deal's bytes, the longest datagram and its length
   * at the least */
  if (acPar(s.ac)->dgramMax >= RING_LEN_MAX) {
    fprintf(stderr, "seat %u: a datagram of %u bytes passes the %lu its queue's lengths carry\n", s.self,
            acPar(s.ac)->dgramMax + 1, RING_LEN_MAX);
    rc = KEY_RING;
    goto done;
  }
  s.dgMax = acPar(s.ac)->dgramMax + 1;
  if ((s.ringCap = qBytes) < 2 + s.dgMax)
    s.ringCap = 2 + s.dgMax;
  if (!(s.ring = malloc(s.ringCap)) || !(s.rbuf = malloc(s.dgMax)))
    goto memoryBefore;
  s.commitSz = acPar(s.ac)->commitSz;
  s.signSz = acPar(s.ac)->signSz;
  /* the message's length dealt, within what the seats admit at the
   * figures dealt */
  if (s.msgLen != ~0U && s.msgLen > acPar(s.ac)->msgMax) {
    fprintf(stderr, "seat %u: messages of %u bytes pass the %u the seats admit at the figures dealt\n", s.self,
            s.msgLen, acPar(s.ac)->msgMax);
    rc = KEY_MSGLEN;
    goto done;
  }
  /* down: what this seat binds; up: its process and its public key */
  if (!readAll(0, e, 2))
    goto linkBefore;
  if (!(list[s.self] = malloc(GET16(e) + 1)))
    goto memoryBefore;
  if (!readAll(0, list[s.self], GET16(e)))
    goto linkBefore;
  list[s.self][GET16(e)] = 0;
  e[0] = 0;
  v = getpid();
  PUT32(e + 1, v);
  PUT32(e + 5, s.signSz);
  PUT32(e + 9, s.commitSz);
  if (!writeAll(1, e, 13) || !writeAll(1, acPub(s.ac), s.signSz)) {
    fprintf(stderr, "seat %u: its link ended at its key\n", s.self);
    goto done;
  }
  /* down: every other seat's entry and where this seat reaches it, then
   * the genesis */
  for (k = 1; k < s.n; ++k) {
    unsigned int x;
    unsigned int l;

    if (!readAll(0, e, ENTRY_LEN(s.signSz)))
      goto linkBefore;
    if ((x = e[0]) >= s.n || x == s.self || list[x] || acDeal(s.ac, x, e + 1, e + 1 + AC_PSK)) {
      fprintf(stderr, "seat %u: an entry dealt names seat %u: no other seat, one dealt already, or one acDeal"
                      " refuses\n", s.self, e[0]);
      rc = KEY_DEAL;
      goto done;
    }
    l = GET16(e + 1 + AC_PSK + s.signSz);
    if (!(list[x] = malloc(l + 1)))
      goto memoryBefore;
    if (!readAll(0, list[x], l))
      goto linkBefore;
    list[x][l] = 0;
  }
  wipe(e, sizeof (e));
  if (!readAll(0, genesis, s.commitSz))
    goto linkBefore;
  /* every list, resolved here: this seat's own bound, each address a
   * socket the loop reads; every other seat's the addresses a datagram
   * to it goes to, every one a name resolves to, from this seat's one
   * sending socket of that address's family; a family this host has no
   * sockets for passed over */
  rc = KEY_ADDR;
  for (nTo = 0, k = 0; k < s.n; ++k) {
    char *p0;
    char *p1;

    s.at[k] = nTo;
    for (p0 = list[k]; p0; p0 = p1) {
      struct addrinfo hint;
      struct addrinfo *ai;
      struct addrinfo *a;
      char *h;
      char *pt;
      void *vp;

      if ((p1 = strchr(p0, ',')))
        *p1++ = 0;
      if (!(pt = strrchr(p0, ':')) || !pt[1]) {
        fprintf(stderr, "seat %u: %s: not host:port\n", s.self, p0);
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
      hint.ai_socktype = SOCK_DGRAM;
      hint.ai_protocol = IPPROTO_UDP;
      if (k == s.self)
        hint.ai_flags = AI_PASSIVE;
      if (getaddrinfo(*h ? h : 0, pt, &hint, &ai) || !ai) {
        fprintf(stderr, "seat %u: %s:%s: no address\n", s.self, h, pt);
        goto done;
      }
      for (a = ai; a; a = a->ai_next) {
        socklen_t ol;
        unsigned int fi;
        int fd;
        int one;
        int lo;
        int hi;
        int r;
        int g;
        int dbl;

        if (a->ai_family != AF_INET && a->ai_family != AF_INET6)
          continue;
        if (k == s.self) {
          one = 1;
          if (!(vp = realloc(s.pf, (s.nf + 1) * sizeof (*s.pf)))) {
            freeaddrinfo(ai);
            goto memoryBefore;
          }
          s.pf = vp;
          if ((fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol)) < 0
           && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
            continue;
          if (fd >= 0)
            s.pf[s.nf++].fd = fd;       /* closed at the end, bound or not */
          if (fd < 0
           || (a->ai_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof (one)))
           || bind(fd, a->ai_addr, a->ai_addrlen)
           || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) {
            fprintf(stderr, "seat %u: %s:%s: %s\n", s.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          /* the largest receive buffer this process is let have, as
           * acUDP's seats take it: the largest ask taken and read back as
           * asked (Linux reads back twice what it grants, so there the
           * largest read back as twice itself) */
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
            fprintf(stderr, "seat %u: %s:%s: %s\n", s.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          continue;
        }
        /* the sending socket of the family, made at its first address */
        fi = a->ai_family == AF_INET6 ? 2 : 1;
        if (s.pf[fi].fd < 0) {
          if ((s.pf[fi].fd = socket(a->ai_family, SOCK_DGRAM, IPPROTO_UDP)) < 0
           && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
            continue;
          if (s.pf[fi].fd < 0
           || fcntl(s.pf[fi].fd, F_SETFL, fcntl(s.pf[fi].fd, F_GETFL) | O_NONBLOCK) < 0) {
            fprintf(stderr, "seat %u: a sending socket for %s:%s: %s\n", s.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
        }
        if (!(vp = realloc(s.to, (nTo + 1) * sizeof (*s.to)))) {
          freeaddrinfo(ai);
          goto memoryBefore;
        }
        s.to = vp;
        memcpy(&s.to[nTo].sa, a->ai_addr, a->ai_addrlen);
        s.to[nTo].len = a->ai_addrlen;
        s.to[nTo++].fd = s.pf[fi].fd;
      }
      freeaddrinfo(ai);
    }
  }
  s.at[s.n] = nTo;
  if (s.nf == 3) {
    fprintf(stderr, "seat %u: binds nothing this host has sockets for\n", s.self);
    goto done;
  }
  for (k = 0; k < s.n; ++k)
    if (k != s.self && s.at[k] == s.at[k + 1]) {
      fprintf(stderr, "seat %u: no address it has sockets for reaches seat %u\n", s.self, k);
      goto done;
    }
  /* the reader thread, over every bound socket, before the ready: its
   * pipes and the thread are its cause where they fail */
  rc = KEY_READER;
  if (!(s.rpf = malloc((s.nf - 3 + 1) * sizeof (*s.rpf))))
    goto done;
  for (s.rnf = 0, k = 3; k < s.nf; ++k) {
    s.rpf[s.rnf].fd = s.pf[k].fd;
    s.rpf[s.rnf++].events = POLLIN;
  }
  if (pipe(s.wake) || pipe(s.stop)
   || fcntl(s.wake[0], F_SETFL, fcntl(s.wake[0], F_GETFL) | O_NONBLOCK) < 0
   || fcntl(s.wake[1], F_SETFL, fcntl(s.wake[1], F_GETFL) | O_NONBLOCK) < 0) {
    fprintf(stderr, "seat %u: its reader's pipes: %s\n", s.self, strerror(errno));
    goto done;
  }
  s.rpf[s.rnf].fd = s.stop[0];
  s.rpf[s.rnf++].events = POLLIN;
  /* the wait is a select, whose sets hold descriptors under FD_SETSIZE:
   * the sending sockets and the reader's wake */
  for (k = 1; k < 3; ++k)
    if (s.pf[k].fd >= FD_SETSIZE || s.wake[0] >= FD_SETSIZE) {
      fprintf(stderr, "seat %u: descriptor %d at or past FD_SETSIZE (%d), which the wait's select holds\n",
              s.self, s.pf[k].fd > s.wake[0] ? s.pf[k].fd : s.wake[0], FD_SETSIZE);
      rc = KEY_ADDR;
      goto done;
    }
  if (pthread_mutex_init(&s.mu, 0)) {
    fprintf(stderr, "seat %u: its reader's mutex refused\n", s.self);
    goto done;
  }
  if (pthread_create(&rt, 0, reader, &s)) {
    fprintf(stderr, "seat %u: its reader thread refused\n", s.self);
    pthread_mutex_destroy(&s.mu);
    goto done;
  }
  reading = 1;
  /* up: ready; down: the go, once every socket is bound */
  if (!writeAll(1, "r", 1) || !readAll(0, &go, 1) || go != 'g')
    goto linkBefore;
  /* from here the link up is a queue the loop writes as the link takes
   * it, so the dealer's pace never holds the seat */
  if (fcntl(1, F_SETFL, fcntl(1, F_GETFL) | O_NONBLOCK) < 0) {
    fprintf(stderr, "seat %u: its link up: %s\n", s.self, strerror(errno));
    rc = KEY_LINK;
    goto done;
  }
  clock_gettime(CLOCK_MONOTONIC, &now);
  t0 = now;
  workMost = inputMost = 0;
  look = lookMs;
  last = gone = 0;
  spins = 0;
  if (acGo(s.ac, genesis, USEC(now))) {
    fprintf(stderr, "seat %u: acGo refused: a seat undealt, or the framers' memory (ac.h)\n", s.self);
    rc = KEY_GO;
    goto ended;
  }
  if (!s.messages)
    acEnd(s.ac);                        /* nothing to propose: the end from the go */
  for (;;) {
    int got;

    clock_gettime(CLOCK_MONOTONIC, &now);
    us = USEC(now);
    s.blocked = 0;
    wait = acWork(s.ac, us);
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (USEC(now) - us > workMost)
      workMost = USEC(now) - us;
    ms = (unsigned long)(now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000;
    if (s.verbose && USEC(now) - us > LONG_MS * 1000UL) {
      fprintf(stderr, "seat %u at %lu ms: acWork %lu ms\n", s.self, ms, (USEC(now) - us) / 1000);
      fflush(stderr);
    }
    if (wait < 0)
      last = 1;                         /* the end run over and nothing left to send */
    /* the end run over: the reader stopped first, so the last counters
     * hold all it let go */
    if (last && reading) {
      close(s.stop[1]);
      s.stop[1] = -1;
      pthread_join(rt, 0);
      pthread_mutex_destroy(&s.mu);
      reading = 0;
    }
    if (last || (lookMs && ms >= look)) {
      unsigned char *p;
      unsigned int cls;

      /* the counters, every period and at the end */
      acCounters(s.ac, &c);
      getrusage(RUSAGE_SELF, &ru);
      p = kb + 4;
      PUT32(p + 4 * KW_MS, ms);
      PUT32(p + 4 * KW_FOLDED, s.folded);
      PUT32(p + 4 * KW_TICKS, acTicks(s.ac));
      v = (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000UL + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000;
      PUT32(p + 4 * KW_CPU, v);
      v = ru.ru_maxrss;
      PUT32(p + 4 * KW_RSS, v);
      PUT32(p + 4 * KW_GOT, s.got);
      PUT32(p + 4 * KW_NONE, s.none);
      PUT32(p + 4 * KW_TICKMS, acPar(s.ac)->tickMs);
      PUT32(p + 4 * KW_LEGTICKMS, acPar(s.ac)->legTickMs);
      PUT32(p + 4 * KW_PATIENCE, acPar(s.ac)->patience);
      PUT32(p + 4 * KW_ABANDON, acPar(s.ac)->abandon);
      PUT32(p + 4 * KW_PASSLONG, c.passLong);
      PUT32(p + 4 * KW_OVER, c.overUs / 1000);
      PUT32(p + 4 * KW_LOSS, c.loss);
      PUT32(p + 4 * KW_LOSSUNIT, c.lossUnit);
      PUT32(p + 4 * KW_EVICT, c.igrEvict);
      PUT32(p + 4 * KW_EVICTFULL, c.igrEvictFull);
      PUT32(p + 4 * KW_SUBMOST, c.subsetMost);
      PUT32(p + 4 * KW_NOSUB, c.noSubset);
      PUT32(p + 4 * KW_LIVEMOST, c.liveMost);
      PUT32(p + 4 * KW_WORK, workMost / 1000);
      PUT32(p + 4 * KW_INPUT, inputMost / 1000);
      PUT32(p + 4 * KW_LOSTBUF, s.lostBuf);
      PUT32(p + 4 * KW_LOSTDOWN, s.lostDown);
      PUT32(p + 4 * KW_LOSTOTHER, s.lostOther);
      PUT32(p + 4 * KW_GATE, c.igrGate);
      PUT32(p + 4 * KW_AUTH, c.igrAuth);
      PUT32(p + 4 * KW_DISCOVER, c.recovered);
      PUT32(p + 4 * KW_RCVSTART, c.recoverStarts);
      PUT32(p + 4 * KW_HELD, c.future);
      PUT32(p + 4 * KW_NOTHELD, c.aheadFull);
      PUT32(p + 4 * KW_RECORD, c.recorded);
      PUT32(p + 4 * KW_KEPTNOW, c.keptNow);
      PUT32(p + 4 * KW_REFUSED, c.sendRefused);
      PUT32(p + 4 * KW_EGRWAIT, c.egrWaitUs / 1000);
      PUT32(p + 4 * KW_AGREECYC, c.agreeCycMost / 1000);
      PUT32(p + 4 * KW_LEGCYC, c.legCycMost / 1000);
      PUT32(p + 4 * KW_DGSENT, c.dgSent);
      PUT32(p + 4 * KW_DGKB, c.dgBytes / 1024);
      for (cls = 0; cls < 4; ++cls) {
        unsigned long cnt;
        unsigned long by;

        for (cnt = by = 0, k = 0; k < 4; ++k) {
          cnt += c.said[AC_SAID_SWEEP][cls][k];
          by += c.saidBytes[AC_SAID_SWEEP][cls][k];
        }
        PUT32(p + 4 * (KW_SWEEP + cls), cnt);
        by /= 1024;
        PUT32(p + 4 * (KW_SWEEPKB + cls), by);
      }
      PUT32(p + 4 * KW_REPLIES, c.replyEcho + c.replyReady);
      PUT32(p + 4 * KW_COPY, c.copy);
      PUT32(p + 4 * KW_AUTHRUN, c.authRun);
      PUT32(p + 4 * KW_DROPPED, s.dropped);
      if (reading)
        pthread_mutex_lock(&s.mu);
      PUT32(p + 4 * KW_QDROP, s.ringDrop);
      PUT32(p + 4 * KW_QHIGH, s.ringHigh);
      PUT32(p + 4 * KW_QDEAD, s.ringDead);
      PUT32(p + 4 * KW_QERR, s.ringErr);
      PUT32(p + 4 * KW_QERRNO, s.ringErrno);
      if (reading)
        pthread_mutex_unlock(&s.mu);
      PUT32(p + 4 * KW_QCAP, s.ringCap);
      p += 4 * KW_COUNT;
      for (k = 0; k < s.n; ++k) {
        struct acSeatCounters sc;

        if (acSeatCounters(s.ac, k, &sc))
          continue;
        PUT32(p + 4 * PW_SEAT, k);
        PUT32(p + 4 * PW_RECVKB, sc.recvBytes / 1024);
        PUT32(p + 4 * PW_SENTKB, sc.sentBytes / 1024);
        PUT32(p + 4 * PW_RTTS, sc.rtts);
        PUT32(p + 4 * PW_RTTMOST, sc.rttMost / 1000);
        PUT32(p + 4 * PW_ZEROS, sc.zeros);
        p += 4 * PW_COUNT;
      }
      PUT32(kb, KW_COUNT);
      frame(&s, 'K', kb, p - kb);
      while (lookMs && look <= ms)
        look += lookMs;
      if (last)
        break;
    }
    /* the queue the reader fills, a few datagrams between passes; its
     * wake bytes first, so one that comes after is a wait's to see */
    {
      unsigned char b[64];

      while (read(s.wake[0], b, sizeof (b)) > 0)
        ;
    }
    for (got = 0; got < 64; ++got) {
      unsigned char *sp;

      pthread_mutex_lock(&s.mu);
      if (!s.ringUsed) {
        pthread_mutex_unlock(&s.mu);
        break;
      }
      /* the end the reader skipped, marked or too short to mark */
      if (s.ringCap - s.ringRd < 2 || GET16(s.ring + s.ringRd) == 0xffff) {
        s.ringUsed -= s.ringCap - s.ringRd;
        s.ringRd = 0;
      }
      sp = s.ring + s.ringRd;
      n = GET16(sp);
      memcpy(ibuf, sp + 2, n);
      s.ringUsed -= 2 + n;
      if ((s.ringRd += 2 + n) == s.ringCap)
        s.ringRd = 0;
      pthread_mutex_unlock(&s.mu);
      {
        clock_gettime(CLOCK_MONOTONIC, &now);
        us = USEC(now);
        acInput(s.ac, ibuf, n, us);
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (USEC(now) - us > inputMost)
          inputMost = USEC(now) - us;
        if (s.verbose && USEC(now) - us > LONG_MS * 1000UL) {
          fprintf(stderr, "seat %u: acInput %lu ms\n", s.self, (USEC(now) - us) / 1000);
          fflush(stderr);
        }
      }
    }
    /* the link up takes what it will */
    n = 0;
    while (s.qLen && (n = write(1, s.q + s.qOff, s.qLen)) > 0) {
      s.qOff += n;
      s.qLen -= n;
    }
    if (!s.qLen)
      s.qOff = 0;
    else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
      gone = 1;
      break;
    }
    /* a busy queue is drained again at once, but every so often the
     * wait runs, its timeout zero, so the link down's end is seen under
     * any load */
    if (got && ++spins % 64)
      continue;
    spins = 0;
    /* the wait: a select of the reader's wake and the link down, of a
     * sending socket that refused a datagram and of the link up while
     * frames wait, until one is ready or the timeout ends: the seat's
     * next due in microseconds, at most a second, or a tick where a send
     * was refused */
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    FD_SET(0, &rd);
    FD_SET(s.wake[0], &rd);
    mx = s.wake[0];
    for (k = 1; k < 3; ++k)
      if (s.blocked & k) {
        FD_SET(s.pf[k].fd, &wr);
        if (s.pf[k].fd > mx)
          mx = s.pf[k].fd;
      }
    if (s.qLen) {
      FD_SET(1, &wr);
      if (mx < 1)
        mx = 1;
    }
    if (got)
      us = 0;
    else if (s.blocked)
      us = acPar(s.ac)->tickMs * 1000UL;
    else
      us = wait > 1000000L ? 1000000L : wait;
    tv.tv_sec = us / 1000000;
    tv.tv_usec = us % 1000000;
    if (select(mx + 1, &rd, &wr, 0, &tv) > 0 && FD_ISSET(0, &rd)) {
      unsigned char b[64];

      /* the dealer says nothing after the go: what comes is read and
       * let go, and the link's end is the dealer's */
      if ((n = read(0, b, sizeof (b))) == 0 || (n < 0 && errno != EINTR && errno != EAGAIN)) {
        gone = 1;
        break;
      }
    }
  }
  rc = 0;
ended:
  if (gone) {
    fprintf(stderr, "seat %u: its link ended after its go: the dealer's end, so the seat stops\n", s.self);
    rc = KEY_LINK;
    goto freed;
  }
  /* up: the last counters and how it ended, waited out */
  {
    unsigned char b[8];

    PUT32(b, rc);
    PUT32(b + 4, s.dropped);
    frame(&s, 'E', b, 8);
    if (s.qLen)
      writeAll(1, s.q + s.qOff, s.qLen);
    s.qLen = 0;
  }
  goto freed;
memoryBefore:
  fprintf(stderr, "seat %u: this host's memory refused the seat's tables before its go\n", s.self);
  rc = KEY_MEMORY;
  goto done;
linkBefore:
  fprintf(stderr, "seat %u: its link ended before its go\n", s.self);
  rc = KEY_LINK;
done:
  /* up: the cause, where the link still takes it */
  fflush(stderr);
  writeAll(1, &rc, 1);
freed:
  /* the reader stopped and joined before its sockets close */
  if (reading) {
    close(s.stop[1]);
    s.stop[1] = -1;
    pthread_join(rt, 0);
    pthread_mutex_destroy(&s.mu);
  }
  for (k = 0; k < 2; ++k) {
    if (s.wake[k] >= 0)
      close(s.wake[k]);
    if (s.stop[k] >= 0)
      close(s.stop[k]);
  }
  wipe(e, sizeof (e));
  acFree(s.ac);
  if (s.pf)
    for (k = 1; k < s.nf; ++k)
      if (s.pf[k].fd >= 0)
        close(s.pf[k].fd);
  free(s.pf);
  free(s.to);
  free(s.at);
  if (list)
    for (k = 0; k < s.n; ++k)
      free(list[k]);
  free(list);
  free(ibuf);
  free(kb);
  free(s.q);
  free(s.ring);
  free(s.rbuf);
  free(s.rpf);
  return (rc ? 1 : 0);
}
