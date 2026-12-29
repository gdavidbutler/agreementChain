/*
 * agreementChain - an operator and its seats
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
 * example/acUDP.c - an operator and N seats, each a process binding one
 * seat of the library (ac.h) over its own UDP sockets, and the two
 * reports as each seat gives them.
 *
 * The operator deals: one pairwise secret per unordered pair, the
 * network, and the chain's genesis.  Each seat mints its own signing
 * identity and publishes the public key alone, up its link to the
 * operator; the operator sends every seat its row -- the other seats'
 * secrets, keys and addresses -- down the link, then the go.  No secret
 * is on disk, on a command line, or on a network in the clear.  Each
 * seat proposes a few messages of its own, saying it has one at every
 * fold while any are left, giving it when asked and moving to the next
 * only once a fold's subset holds it, and once its last is agreed it
 * calls the end (acEnd), at whatever link that is at this seat: every
 * value it signs from then carries the end, and the chain ends at the
 * first link more than t members carry it into, the same link and the
 * same final hash at every seat.  Each seat then runs its end, carrying
 * a seat behind to the same end, and stops on its own; how it went goes
 * up the link, and the operator, which says nothing after the go, waits
 * for every seat's.  Its reports are lines on its standard output, or
 * its standard error where it was started by a command (-l, below), and
 * every thirty seconds and at its end lines of the counters an
 * application reads to see whether the physics it declared fits the
 * network and the hosts it has:
 *
 *   seat S chain P: previousChainHash:member=hash:...:nextChainHash[ the end]
 *   seat S message P member M: previousChainHash:hash: the message, or its length (-m)
 *   seat S at MS ms: folded P, ticks, CPU, the rows held ...
 *   seat S counters: the ticks, how late, the losses, the rows held ...
 *   seat S queue: with a reading thread (-q), the most it held ...
 *
 * One deal, every seat a process on a pipe pair, its link.  The
 * operator and its seats run one build: the link's frames are that
 * build's, marked as such by the seat's first word up the link and the
 * deal's last word down it, so a seat of another build is named as
 * one, and a seat that refuses names why, on its standard error and up
 * the link to the operator.  By default
 * the operator forks the seats on this host, each on a loopback port.
 * Across a network the network is the operator's configuration (-o):
 * with address translation everywhere, the address a seat listens on is
 * seldom the one another seat reaches it at, and two seats may reach a
 * third at different addresses from where each sits.  So the
 * configuration names what each seat binds and, for every pair, where
 * the one sends to reach the other, each a comma-separated list of
 * host:port, a host a name or an address, an IPv6 one in brackets, and
 * the command that starts each seat elsewhere, ssh to its host, say,
 * run with the pipe pair its standard input and output.  The command is
 * to make the link a secure channel, as ssh does: then the deal, every
 * pairwise secret among it, crosses no network in the clear, and the
 * seat at the other end is the one the operator started; the operator
 * reads the link as bytes and cannot tell.  A seat started so (-l)
 * reports on its standard error, which the command may keep where the
 * seat runs.  A seat with no command is forked on the operator's host.
 * The deal carries the lists as text, and each seat resolves them where
 * it runs, since a name may resolve differently there.  A seat binds
 * every address its list names and reads them all; it sends from one
 * unbound socket per address family to every address dealt for the seat
 * it sends to, every address a name resolves to among them, since it
 * cannot tell which reaches it, and the receiver takes a second copy as
 * the re-send it is; each copy is the declared bandwidth's again, so a
 * list names only the addresses that may reach its seat.  An address of
 * a family the host has no sockets for is passed over.  Which socket a
 * datagram arrives on, and from where, is nothing to a seat: the sender
 * is in the tag, proven by the message's authentication.  The
 * operator's parameters -- the membership, the bandwidth, the delay,
 * the messages -- go down the link first, so a seat is started with
 * nothing.
 *
 * The configuration, a line each, a # beginning a comment to the line's
 * end but in an exec line, whose rest is the shell's:
 *
 *   bind S host:port[,host:port...]
 *   reach S host:port[,host:port...] [from F[,F...]]
 *   exec S command
 *
 * bind is what seat S listens on, an empty host every interface.  reach
 * is where the other seats send to reach S: every other seat, or the
 * ones the from list names.  exec is the command that starts seat S,
 * the rest of the line to the shell; it runs ./acUDP -l at the seat's end.
 * A later line takes the place of an earlier one for what it names.
 * Seats are numbered from 0 to N - 1.  Every seat binds, and every seat
 * reaches every other, or the operator refuses the configuration.
 *
 * Four seats on one host, each reached its own way, seat 3 started
 * through the shell and the rest forked here, ./acUDP -o four.cfg -A 100
 * 4 1.  It shows the format, every kind of line and form of address; it
 * shows no network, every address being the host's own:
 *
 *   bind 0 127.0.0.1:43600
 *   bind 1 [::1]:43601
 *   bind 2 :43602
 *   bind 3 127.0.0.1:43603,[::1]:43613
 *   reach 0 127.0.0.1:43600
 *   reach 1 [::1]:43601
 *   reach 2 localhost:43602
 *   reach 2 127.0.0.1:43602 from 0,1
 *   reach 3 [::1]:43613 from 0
 *   reach 3 127.0.0.1:43603,[::1]:43613 from 1,2
 *   exec 3 ./acUDP -l 2> seat3.out
 *
 * The seat's loop is what any application's would be: sockets, a
 * select, the clock; what arrives goes to acInput, the seat's pass is
 * acWork, and the datagrams the seat hands its send callback go to the
 * addresses the seat number names.
 *
 * A call to the seat does all the work its datagram completes, and as an
 * exchange ends one such call follows another, so what arrives meanwhile
 * must wait somewhere: acSize prints how many bytes that is on a host.
 * The example shows the three ways an application has to hold them.  The
 * socket's receive buffer, which it asks to be the largest the host lets
 * it have, is enough where that covers the bytes.  A smaller -W has fewer
 * of them arrive.  And -q gives each seat a thread that does nothing but
 * read its sockets into a queue in the seat's own memory, for the one
 * thread that calls the seat to take from between its calls.  None of
 * them is the library's: a datagram let go for want of room is a
 * datagram lost, which a sweep says again.  No thread sends: acWork
 * hands a datagram over when its time on the wire has come, and the
 * sockets take it or refuse it at once, so there is nothing for a
 * second thread to wait on.
 *
 * Usage:
 *   ./acUDP [-W bits_per_s] [-L delay_ms] [-S host_ms[/row_ms]] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]
 *           [-s signings_exp] [-R retention_bytes] -A abandon_ticks [-I igr_entries]
 *           [-q queue_bytes] [-p baseport] [-e messages] [-m] N t
 *   ./acUDP [-W bits_per_s] [-L delay_ms] [-S host_ms[/row_ms]] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]
 *           [-s signings_exp] [-R retention_bytes] -A abandon_ticks [-I igr_entries]
 *           [-q queue_bytes] [-e messages] [-m] -o config N t
 *   ./acUDP -l
 *
 * -A is the abandon every seat is dealt, in ticks, required: how long
 * the deployment holds an instance's memory before it stops, past which
 * a seat behind is carried by recovery.  At t > 0 an agreement with a
 * member gone runs every patience out in full, and an abandon shorter
 * than that makes no seat; acSize declares twice it.  -L is the
 * one-way delay every seat is dealt, in milliseconds (default 0): the
 * longest path's alone, half the round trip the operator has for that
 * path, whatever measured it (ac.h's delayMs).  -S is the slowest
 * honest host's answer every seat is dealt, in milliseconds (default
 * 0): what it adds beyond the wire time before it answers, a host
 * answering at the end of its pass, as a host measures it with no round
 * trip (ac.h's hostMs, what acSize sizes) -- seconds where a slow host
 * is among the seats, on a LAN as on a WAN.  The tick is a value's
 * broadcast, the unit beside its INITIAL: the step's send, twice -S,
 * and -L at each of the broadcast's one-way crossings from the first
 * seat's launch, 5 (ac.c's K_VAL), so a ms of -L costs a tick 5 where
 * one of -S costs 2; an agreement's rows go at the base tick, a round's
 * send, twice the row figure of -S and the same crossings.
 * -D is the steady loss every seat is dealt, in percent under 100
 * (default 0): the parity is sized for it and the patience waits out
 * the retries it leaves.  -B is the longest burst of loss every seat
 * is dealt, in milliseconds (default 0): every sweep in it a retry, so
 * the patience waits it out.  -d is the datagram every seat is dealt,
 * in bytes (default 1232, below): the longest every path between the
 * seats carries whole, and every seat's host sends, whose own bound a
 * datagram past is lost there, counted with the sends lost otherwise
 * (9216 bytes where macOS's net.inet.udp.maxdgram is its default).
 * Among what derive refuses are a datagram too short to carry a sign
 * part, one whose longest record the retention cannot hold, which at
 * more seats comes first, and one past 508 where a long is 32 bits
 * (ac.h); 0 is refused here.  -s is the signing context every seat is
 * dealt, 1 to 8 (default 2): 2^s one-time signings a context, the first
 * its rotation (ac.h's mlsS), so at 2 a rotation and three payloads;
 * acSize sizes at its -s, 8 by default, and declares it.  0 is
 * refused here.  -R is the retention every seat is dealt, in bytes
 * (default 16 MiB): the records kept for a seat that returns, at least
 * the longest, as derive refuses less; on one host, where no seat is
 * away, the least serves.  It is an unsigned long, dealt whole: one
 * past what a long holds is refused here, and a seat whose long is 32
 * bits refuses one past 4294967295.  -I is the ingress table every seat
 * is dealt, in entries (default 0, the floor derive gives): the trains
 * of more than one shard a seat reassembles at once, one table among
 * its senders, a full one losing a train in flight.  The floor holds
 * one position's exchange and every train each other seat's egress has
 * in flight at once, so no host's pace sizes it (ac.h's igrTable).  -q
 * is the bytes of each seat's queue, filled by a thread that reads its
 * sockets (default 0: no thread, the seat's loop reads them); what
 * acSize prints can arrive while a seat is held is the size for it.  -e
 * is the messages each seat proposes (default 2).  -m makes each of
 * them the longest the seats admit, of bytes nothing compresses: the
 * load a declaration is sized for where acSize is not given its -u, so
 * the counters read what the hosts and the network do under it, and
 * each message report gives the message's length in place of its
 * text.  The harness (test/ac.c) declares -L, -S and -D as the example
 * does and also makes -L's delay and the loss, shaped into bursts where
 * there are any; its -B is their mean, and it declares twice that as
 * the longest; its -F is the -d here and its -m the -I, whose default
 * there is the floor too; its -e is the end's step, and its -n the
 * positions before the end.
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
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/wait.h>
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
/* a call this long is said when it returns; the counters are looked at
 * this often */
#define LONG_MS 200
#define LOOK_MS 30000
/* the datagram every seat is dealt by default: IPv6's least MTU, 1280
 * bytes, less its 40-byte header and UDP's 8.  Every IPv6 link carries
 * it whole and no IPv6 router fragments, and since links and tunnels
 * are built to carry IPv6, nearly every IPv4 path carries it too; DNS
 * moved its default to it for the same reasons.  IPv4 itself promises
 * a path no more than 68 bytes and a host no more than 576, so on a
 * path that cannot carry it a datagram is fragmented or dropped, and a
 * fragment lost loses its datagram */
#define DGRAM_MAX 1232

/* where a seat's reports go: standard output, or standard error where
 * standard input and output are its link (-l), each report one write */
static FILE *Out;
static char OutBuf[1 << 16];

/* the link's mark, "acU5": the first word up the link and the last of the
 * deal down it, so an operator and a seat of different builds each
 * name the other's, the frames between them being one build's; changed
 * with any change to what the link carries */
#define LINK_MARK 0x61635535UL
/* the operator's parameters down the link, eighteen 4-byte big-endian
 * words: n, t, bwLimit, lossPct, delayMs, dgramMax, abandon, mlsS,
 * messages, burstMs, longest (-m), the retention's low word, hostMs,
 * the retention's high word, igrTable, rowHostMs, the reader's queue
 * (-q), the link's mark.  An address list on the link is its text, a
 * 2-byte big-endian length and the bytes, which the seat reading it
 * resolves: never a socket structure, whose layout is each system's
 * own */
#define DEAL_WORDS 18
/* the byte a seat sends up its link after the mark, before its key: 0,
 * the key after it; else why it makes no seat, the link's end after
 * it.  A seat that fails after its key and before its go sends one of
 * the same in place of its ready.  Its own line on its standard error
 * says the same, and names what it was */
#define KEY_LINK    1               /* its link ended */
#define KEY_LONG    2               /* the retention dealt passes what a long holds there */
#define KEY_DERIVE  3               /* the parameters dealt make no seat on its host */
#define KEY_MEMORY  4               /* its host's memory refused the seat */
#define KEY_DEAL    5               /* an entry dealt it was refused */
#define KEY_ADDR    6               /* an address in its lists, or a socket at one */
#define KEY_BUILD   7               /* its deal was not of its own build */
static const char *const Cause[] = {
  "its link ended inside its key"
, "its link ended"
, "the retention dealt passes what a long holds on its host"
, "the parameters dealt make no seat on its host (acDerive refuses them there)"
, "its host's memory refused the seat (acInit, or the example's own tables)"
, "an entry dealt it names no other seat, one dealt already, or one acDeal refuses"
, "an address in its lists, or a socket at one (its own line names which)"
, "its deal is another build's: the operator and its seats run one build"
};
#define LIST_MAX   65535
/* a seat's entry on the link: [id][secret][key][list length], the list
 * after */
#define ENTRY_LEN(signSz) (1 + AC_PSK + (signSz) + 2)
#define PUT32(p, v) ((p)[0] = ((v) >> 24) & 0xff, (p)[1] = ((v) >> 16) & 0xff, \
                     (p)[2] = ((v) >> 8) & 0xff, (p)[3] = (v) & 0xff)
#define GET32(p)    (((unsigned long)(p)[0] << 24) | ((unsigned long)(p)[1] << 16) | \
                     ((unsigned long)(p)[2] << 8) | (p)[3])
#define PUT16(p, v) ((p)[0] = ((v) >> 8) & 0xff, (p)[1] = (v) & 0xff)
#define GET16(p)    (((unsigned int)(p)[0] << 8) | (p)[1])

/* an address a datagram to a seat goes to, and the socket it leaves by */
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
  unsigned char      *ring;           /* -q: the reader's queue, datagrams each after its 2-byte
                                       * length; 0, no reader */
  unsigned char      *rbuf;           /* the reader's receive, a datagram and a byte more */
  struct pollfd      *rpf;            /* the reader's: each bound socket, then the stop pipe */
  unsigned long       ringCap;        /* the ring's bytes, */
  unsigned long       ringRd;         /* the oldest datagram's length, */
  unsigned long       ringWr;         /* where the next goes, */
  unsigned long       ringUsed;       /* the bytes in use, an end wrapped past among them, */
  unsigned long       ringHigh;       /* their most, */
  unsigned long       ringDrop;       /* and the datagrams let go for want of room: lost */
  pthread_mutex_t     mu;             /* the ring's: the reader's and the seat's thread */
  struct pollfd      *pf;             /* descriptors: none (-1), the IPv4 and
                                       * IPv6 sending sockets, then each bound one */
  unsigned int        nf;             /* pf's count */
  unsigned int        rnf;            /* rpf's */
  unsigned int        rLen;           /* rbuf's bytes */
  unsigned int        self;
  unsigned int        n;
  unsigned int        commitSz;       /* a link, the genesis, a message hash */
  unsigned int        signSz;         /* a key */
  unsigned int        messages;       /* messages left to propose */
  unsigned int        longest;        /* -m: each message the longest,
                                       * nothing in it compressible */
  unsigned int        sent;           /* messages agreed */
  unsigned int        folded;         /* chain reports */
  unsigned int        lostBuf;        /* sends the kernel refused for want of buffer: lost */
  unsigned int        lostDown;       /* for want of carrier, route or host: lost */
  unsigned int        lostOther;      /* for any other reason: lost */
  int                 up;             /* the link up: ready, then how the seat ended */
  int                 wake[2];        /* the reader's byte to the seat's thread, the ring no longer empty */
  int                 stop[2];        /* closed by the seat's thread, the reader's end */
  int                 ringErr;        /* the receive, poll or wake that stopped the reader, its errno; 0 none */
  int                 blocked;        /* the sending sockets that would not take a datagram:
                                       * 1 the IPv4 one, 2 the IPv6 one */
};

static void
hex(
  const unsigned char *b
 ,unsigned int l
){
  while (l--)
    fprintf(Out, "%02x", *b++);
}

/* the seat's message, asked for the position launching: the next one
 * not yet agreed, the same bytes again where a subset left it out */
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
  if (s->longest) {
    /* max bytes of a generator's, the seat and the message its seed, so
     * the same bytes again where a subset left the message out */
    r = (((s->self + 1UL) * 2654435761UL ^ (s->sent + 1UL) * 40503UL)
       & 0xffffffffUL) | 1;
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
  unsigned int j;

  s = ctx;
  fprintf(Out, "seat %u chain %u: ", s->self, c->position);
  hex(c->prev, s->commitSz);
  for (j = 0; j < s->n; ++j) {
    if (!(c->subset[j >> 3] & (1 << (j & 7))))
      continue;
    fprintf(Out, ":%u=", j);
    if (c->kind[j] == AC_ROTATION)
      fprintf(Out, "rotation ");
    else if (c->kind[j] == AC_NOOP)
      fprintf(Out, "noop ");
    hex(c->hash + j * s->commitSz, s->commitSz);
  }
  fprintf(Out, ":");
  hex(c->next, s->commitSz);
  fprintf(Out, "%s\n", c->end ? " the end" : "");
  fflush(Out);
  ++s->folded;
  /* this seat's message, a payload member, is agreed: the next is the
   * one it says it has */
  if ((c->subset[s->self >> 3] & (1 << (s->self & 7))) && c->kind[s->self] == AC_PAYLOAD) {
    --s->messages;
    ++s->sent;
  }
  /* its last message agreed, the seat calls the end, at whatever link
   * that is here: every value it signs from now carries it, and the
   * chain ends at the first link more than t members carry it into, the
   * same link at every seat; the seat stops on its own after it */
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
  fprintf(Out, "seat %u message %u member %u: ", s->self, m->position, m->member);
  hex(m->prev, s->commitSz);
  fprintf(Out, ":");
  if (m->hash)
    hex(m->hash, s->commitSz);
  fprintf(Out, ": ");
  if (m->verdict == AC_PASS && s->longest)
    fprintf(Out, "%u bytes", m->len);
  else if (m->verdict == AC_PASS)
    fwrite(m->msg, 1, m->len, Out);
  else
    fprintf(Out, "(no message: verdict %u)", m->verdict);
  fprintf(Out, "\n");
  fflush(Out);
}

static void
released(
  void *ctx
 ,unsigned int position
 ,unsigned int tick
){
  (void)ctx;
  (void)position;
  (void)tick;
}

/* a datagram to a seat: every address dealt for it, from the sending
 * socket of each one's family.  A copy the socket will not take now is
 * not taken, and when no copy was the loop waits for the socket; every
 * other refusal -- no buffer, no carrier, no route, the host down -- is
 * the network's loss, counted by its kind: a seat cannot tell its own
 * link from one further on, a switch losing power from a cable pulled
 * between two, so it treats them alike, and its sweeps re-send what was
 * lost once the network carries again, as they do across a break
 * downstream.  An interface without carrier can answer no buffer for as
 * long as it is down, which held as back pressure would stall the seat
 * on one datagram and spin its loop */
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
    if ((n = read(fd, b, l)) <= 0)
      return (0);
    b = (unsigned char *)b + n;
    l -= n;
  }
  return (1);
}

/* write exactly l bytes to the link, waiting where a link made
 * non-blocking will not take them yet; 0 on its end */
static int
writeAll(
  int fd
 ,const void *b
 ,unsigned int l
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

/* -q's thread: every datagram from the bound sockets, as it arrives, to
 * the ring, the seat's thread woken by a byte where the ring was empty;
 * one the ring has no room for is let go and counted.  It calls nothing
 * of the library's.  The stop pipe closed ends it, as does a receive, a
 * poll or a wake the host refuses, which the seat's counters then say */
static void *
reader(
  void *v
){
  struct seat *s;
  unsigned char *p;
  unsigned long need;
  unsigned long end;
  long n;
  unsigned int k;
  unsigned int c;
  int wake;

  s = v;
  for (;;) {
    if (poll(s->rpf, s->rnf, -1) < 0) {
      if (errno == EINTR)
        continue;
      goto refused;
    }
    if (s->rpf[s->rnf - 1].revents)
      return (0);
    /* a few datagrams a socket a turn, so the stop pipe is looked at
     * between them however fast they come */
    for (k = 0; k + 1 < s->rnf; ++k) {
      if (!s->rpf[k].revents)
        continue;
      for (c = 0; c < 64 && (n = recvfrom(s->rpf[k].fd, s->rbuf, s->rLen, 0, 0, 0)) >= 0; ++c) {
        /* whole where the ring has room for it and its length: at the
         * write end, else from the ring's start, the end passed over
         * marked by a length no datagram has where two bytes fit there */
        need = 2 + n;
        wake = 0;
        pthread_mutex_lock(&s->mu);
        if (!s->ringUsed)
          s->ringRd = s->ringWr = 0;
        end = !s->ringUsed ? s->ringCap : s->ringWr > s->ringRd ? s->ringCap - s->ringWr : s->ringRd - s->ringWr;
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
        /* a full pipe wakes the seat's thread as it is */
        if (wake && write(s->wake[1], "", 1) < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
          goto refused;
      }
      /* a host short of buffers for a moment is no end of the reader */
      if (c < 64 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ENOBUFS && errno != ENOMEM)
        goto refused;
    }
  }
refused:
  k = errno;
  pthread_mutex_lock(&s->mu);
  s->ringErr = k;
  pthread_mutex_unlock(&s->mu);
  return (0);
}

/*
 * One seat, in its own process: the operator's parameters, this seat's
 * number and what it binds down the link, the identity up, the row
 * down, every list resolved here and every address bound, the go, then
 * the loop: until the seat stops on its own, its chain's end run over
 * and the framer empty, then how it went up the link.  The link is one
 * descriptor each way: a pipe pair on this host, the command's channel
 * across the network.
 */
static int
seatMain(
  int up
 ,int down
){
  struct seat s;
  struct acPar par;
  struct acCb cb;
  struct timespec now;
  struct timespec t0;                 /* the go, and the CPU this process had used by then */
  struct timeval tv;                  /* the wait's timeout */
  fd_set rd;                          /* the wait's sockets: bound, */
  fd_set wr;                          /* and sending, blocked */
  int mx;                             /* their largest descriptor */
  clock_t c0;
  clock_t c1;                         /* the process's CPU at a call's start: a
                                       * long call's against its wall, a reader's in it */
  unsigned long workMost;              /* the longest acWork and acInput calls, microseconds: */
  unsigned long inputMost;             /* this thread reads no socket inside one */
  unsigned long look;                 /* ms since the go of the next look at the counters */
  unsigned char deal[4 * DEAL_WORDS];
  unsigned char genesis[AC_HASH_MAX];
  unsigned char e[ENTRY_LEN(AC_HASH_MAX)];
  unsigned char *ibuf;
  char **list;                        /* [seat]: this seat's what it binds,
                                       * every other's where it is reached */
  unsigned long us;
  long wait;
  long n;
  pthread_t rt;
  unsigned int messages;
  unsigned int nTo;
  unsigned int k;
  int reading;                        /* the reader runs: to be stopped and joined */
  int deaf;                           /* it stopped of itself, the ring empty */
  unsigned char go;
  unsigned char id;
  unsigned char rc;

  rc = 1;
  ibuf = 0;
  list = 0;
  reading = deaf = 0;
  memset(&s, 0, sizeof (s));
  s.wake[0] = s.wake[1] = s.stop[0] = s.stop[1] = -1;
  s.up = up;
  /* up: the link's mark; down: the parameters, the mark last, and this
   * seat's number */
  PUT32(e, LINK_MARK);
  if (!writeAll(up, e, 4) || !readAll(down, deal, sizeof (deal)) || !readAll(down, &id, 1)) {
    fprintf(stderr, "a seat: its link ended before its deal\n");
    rc = KEY_LINK;
    goto done;
  }
  if (GET32(deal + 68) != LINK_MARK) {
    fprintf(stderr, "a seat: its deal is not this build's: the operator and its seats run one build\n");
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
  par.dgramMax = GET32(deal + 20);
  par.abandon = GET32(deal + 24);
  par.mlsS = GET32(deal + 28);
  messages = GET32(deal + 32);
  par.burstMs = GET32(deal + 36);
  s.longest = GET32(deal + 40);
  par.retention = GET32(deal + 44);
  par.hostMs = GET32(deal + 48);
  par.igrTable = GET32(deal + 56);
  par.rowHostMs = GET32(deal + 60);
  s.ringCap = GET32(deal + 64);
  if (GET32(deal + 52)) {
    if (!((unsigned long)-1 >> 16 >> 16)) {
      fprintf(stderr, "seat %u: the retention dealt passes what a long holds here\n", id);
      rc = KEY_LONG;
      goto done;
    }
    par.retention |= GET32(deal + 52) << 16 << 16;
  }
  par.self = id;
  s.self = id;
  s.n = par.n;
  s.messages = messages;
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
  if (!(ibuf = malloc(acPar(s.ac)->dgramMax + 1)))
    goto memoryBefore;
  s.commitSz = acPar(s.ac)->commitSz;
  s.signSz = acPar(s.ac)->signSz;
  /* down: what this seat binds; up: the public key */
  if (!readAll(down, e, 2))
    goto linkBefore;
  if (!(list[s.self] = malloc(GET16(e) + 1)))
    goto memoryBefore;
  if (!readAll(down, list[s.self], GET16(e)))
    goto linkBefore;
  list[s.self][GET16(e)] = 0;
  if (!writeAll(up, "", 1) || !writeAll(up, acPub(s.ac), s.signSz)) {
    fprintf(stderr, "seat %u: its link ended at its key\n", s.self);
    goto done;
  }
  /* down: every other seat's entry and where this seat reaches it, then
   * the genesis */
  for (k = 1; k < s.n; ++k) {
    unsigned int x;
    unsigned int l;

    if (!readAll(down, e, ENTRY_LEN(s.signSz)))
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
    if (!readAll(down, list[x], l))
      goto linkBefore;
    list[x][l] = 0;
  }
  if (!readAll(down, genesis, s.commitSz))
    goto linkBefore;
  /* every list, resolved here: this seat's own bound, each address a
   * socket the loop reads; every other seat's the addresses a datagram
   * to it goes to, every one a name resolves to, from this seat's one
   * sending socket of that address's family; a family this host has no
   * sockets for passed over */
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
      void *v;

      if ((p1 = strchr(p0, ',')))
        *p1++ = 0;
      if (!(pt = strrchr(p0, ':')) || !pt[1]) {
        fprintf(stderr, "seat %u: %s: not host:port\n", s.self, p0);
        rc = KEY_ADDR;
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
        rc = KEY_ADDR;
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
          if (!(v = realloc(s.pf, (s.nf + 1) * sizeof (*s.pf)))) {
            freeaddrinfo(ai);
            goto memoryBefore;
          }
          s.pf = v;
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
            rc = KEY_ADDR;
            goto done;
          }
          /* the largest receive buffer this process is let have: the
           * largest ask taken and read back as asked
           * (macOS reads back the ask up to kern.ipc.maxsockbuf and
           * refuses one well past it, while one just past it may be taken
           * and read back as the limit, refused only where the socket holds
           * the limit already; FreeBSD refuses past sb_max_adj, about 0.89
           * of it, and reads back the ask; Linux takes any ask, grants the
           * least of it and its limit and reads back twice that, so there,
           * as a small ask shows, the largest read back as twice itself is
           * the limit) */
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
            rc = KEY_ADDR;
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
            rc = KEY_ADDR;
            goto done;
          }
        }
        if (!(v = realloc(s.to, (nTo + 1) * sizeof (*s.to)))) {
          freeaddrinfo(ai);
          goto memoryBefore;
        }
        s.to = v;
        memcpy(&s.to[nTo].sa, a->ai_addr, a->ai_addrlen);
        s.to[nTo].len = a->ai_addrlen;
        s.to[nTo++].fd = s.pf[fi].fd;
      }
      freeaddrinfo(ai);
    }
  }
  s.at[s.n] = nTo;
  wipe(e, sizeof (e));
  if (s.nf == 3) {
    fprintf(stderr, "seat %u: binds nothing this host has sockets for\n", s.self);
    rc = KEY_ADDR;
    goto done;
  }
  /* the wait is a select, whose sets hold descriptors under FD_SETSIZE */
  for (k = 1; k < s.nf; ++k)
    if (s.pf[k].fd >= FD_SETSIZE) {
      fprintf(stderr, "seat %u: descriptor %d at or past FD_SETSIZE (%d), which the wait's select holds\n",
              s.self, s.pf[k].fd, FD_SETSIZE);
      rc = KEY_ADDR;
      goto done;
    }
  /* -q: the ring, a datagram's room at the least, and its reader, which
   * reads the bound sockets from before the go */
  if (s.ringCap) {
    s.rLen = acPar(s.ac)->dgramMax + 1;
    if (s.ringCap < 2UL + s.rLen)
      s.ringCap = 2UL + s.rLen;
    if (!(s.ring = malloc(s.ringCap)) || !(s.rbuf = malloc(s.rLen))
     || !(s.rpf = malloc((s.nf - 3 + 1) * sizeof (*s.rpf))))
      goto memoryBefore;
    if (pipe(s.wake) || pipe(s.stop)
     || fcntl(s.wake[0], F_SETFL, fcntl(s.wake[0], F_GETFL) | O_NONBLOCK) < 0
     || fcntl(s.wake[1], F_SETFL, fcntl(s.wake[1], F_GETFL) | O_NONBLOCK) < 0
     || s.wake[0] >= FD_SETSIZE) {
      fprintf(stderr, "seat %u: its reader's pipes: %s\n", s.self, s.wake[0] >= FD_SETSIZE
              ? "a descriptor past FD_SETSIZE, which the wait's select holds" : strerror(errno));
      rc = KEY_ADDR;
      goto done;
    }
    for (k = 3; k < s.nf; ++k) {
      s.rpf[s.rnf].fd = s.pf[k].fd;
      s.rpf[s.rnf++].events = POLLIN;
    }
    s.rpf[s.rnf].fd = s.stop[0];
    s.rpf[s.rnf++].events = POLLIN;
    if (pthread_mutex_init(&s.mu, 0))
      goto memoryBefore;
    if (pthread_create(&rt, 0, reader, &s)) {
      pthread_mutex_destroy(&s.mu);
      goto memoryBefore;
    }
    reading = 1;
  }
  for (k = 0; k < s.n; ++k)
    if (k != s.self && s.at[k] == s.at[k + 1]) {
      fprintf(stderr, "seat %u: no address it has sockets for reaches seat %u\n", s.self, k);
      rc = KEY_ADDR;
      goto done;
    }
  /* up: ready; down: the go, once every socket is bound */
  if (!writeAll(up, "r", 1) || !readAll(down, &go, 1))
    goto linkBefore;
  clock_gettime(CLOCK_MONOTONIC, &now);
  t0 = now;
  c0 = clock();
  workMost = inputMost = 0;
  look = LOOK_MS;
  if (acGo(s.ac, genesis, USEC(now))) {
    fprintf(stderr, "seat %u: acGo refused: a seat undealt, or the framers' memory (ac.h)\n", s.self);
    goto done;
  }
  if (!s.messages)
    acEnd(s.ac);                        /* nothing to propose: the end from the go */
  for (;;) {
    int got;

    clock_gettime(CLOCK_MONOTONIC, &now);
    us = USEC(now);
    s.blocked = 0;
    c1 = clock();
    wait = acWork(s.ac, us);
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (USEC(now) - us > workMost)
      workMost = USEC(now) - us;
    /* the instrument, as it runs: a call past LONG_MS, its CPU against
     * its wall, a stop of the process being all wall; and every LOOK_MS
     * a look at the counters, so what moved is laid against when */
    if (USEC(now) - us > LONG_MS * 1000UL) {
      fprintf(Out, "seat %u at %lu ms: acWork %lu ms, %lu ms of it CPU\n", s.self,
              (unsigned long)(now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000,
              (USEC(now) - us) / 1000, (unsigned long)(clock() - c1) * 1000 / CLOCKS_PER_SEC);
      fflush(Out);
    }
    if ((unsigned long)(now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000 >= look) {
      struct acCounters c;

      acCounters(s.ac, &c);
      fprintf(Out, "seat %u at %lu ms: folded %u, ticks %u, CPU %lu ms; held %u, not held %u, naming a record %u,"
              " recover legs started %u, own value broadcasts alone %u; DISCOVERed %u, kept now %u, parts placed %u;"
              " lost %u, passes past their tick %u\n",
              s.self, look, s.folded, acTicks(s.ac), (unsigned long)(clock() - c0) * 1000 / CLOCKS_PER_SEC,
              c.future, c.aheadFull, c.recorded, c.recoverStarts, c.repeated, c.recovered, c.keptNow, c.placed,
              c.loss, c.passLong);
      fflush(Out);
      look += LOOK_MS;
    }
    if (wait < 0)
      break;                            /* the end run over and nothing left to send */
    /* what has arrived, a datagram a bound socket, or with a reader the
     * one its ring has held longest: the ring empty, its wake bytes are
     * taken and the ring looked at once more, so a byte that comes after
     * is the wait's to see */
    for (got = 0, k = 3; k < s.nf; ++k) {
      if (!s.ring)
        n = recvfrom(s.pf[k].fd, ibuf, acPar(s.ac)->dgramMax + 1, 0, 0, 0);
      else {
        unsigned char b[64];
        int again;

        k = s.nf;                       /* one ring for every socket */
        for (n = -1, again = 0; n < 0 && again < 2; ++again) {
          if (again)
            while (read(s.wake[0], b, sizeof (b)) > 0)
              ;
          pthread_mutex_lock(&s.mu);
          if (s.ringUsed) {
            /* past the end the reader passed over, marked or too short to mark */
            if (s.ringCap - s.ringRd < 2 || GET16(s.ring + s.ringRd) == 0xffff) {
              s.ringUsed -= s.ringCap - s.ringRd;
              s.ringRd = 0;
            }
            n = GET16(s.ring + s.ringRd);
            memcpy(ibuf, s.ring + s.ringRd + 2, n);
            s.ringUsed -= 2 + n;
            if ((s.ringRd += 2 + n) == s.ringCap)
              s.ringRd = 0;
          } else if (s.ringErr)
            deaf = 1;
          pthread_mutex_unlock(&s.mu);
        }
      }
      if (n >= 0) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        us = USEC(now);
        c1 = clock();
        acInput(s.ac, ibuf, n, us);
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (USEC(now) - us > inputMost)
          inputMost = USEC(now) - us;
        if (USEC(now) - us > LONG_MS * 1000UL) {
          fprintf(Out, "seat %u at %lu ms: acInput %lu ms, %lu ms of it CPU\n", s.self,
                  (unsigned long)(now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000,
                  (USEC(now) - us) / 1000, (unsigned long)(clock() - c1) * 1000 / CLOCKS_PER_SEC);
          fflush(Out);
        }
        got = 1;
      }
    }
    if (got)
      continue;
    /* its reader stopped and all it left taken: nothing more can reach
     * this seat, so it stops, a silence to the others, one of t */
    if (deaf)
      break;
    /* the wait: a select of the bound sockets, or with a reader of its
     * wake, and of a sending socket that refused a datagram, until one
     * is ready or the timeout ends: the seat's next due in microseconds,
     * at most a second, or a tick where a send was refused.  Its sets
     * and timeout are made anew each time, since a host may change them;
     * one interrupted, the loop goes on */
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    mx = -1;
    if (s.ring) {
      FD_SET(s.wake[0], &rd);
      mx = s.wake[0];
    } else
      for (k = 3; k < s.nf; ++k) {
        FD_SET(s.pf[k].fd, &rd);
        if (s.pf[k].fd > mx)
          mx = s.pf[k].fd;
      }
    for (k = 1; k < 3; ++k)
      if (s.blocked & k) {
        FD_SET(s.pf[k].fd, &wr);
        if (s.pf[k].fd > mx)
          mx = s.pf[k].fd;
      }
    if (s.blocked)
      us = acPar(s.ac)->tickMs * 1000UL;
    else
      us = wait > 1000000L ? 1000000L : wait;
    tv.tv_sec = us / 1000000;
    tv.tv_usec = us % 1000000;
    select(mx + 1, &rd, &wr, 0, &tv);
  }
  rc = deaf;
  /* the reader stopped first, so what it let go is all counted */
  if (reading) {
    close(s.stop[1]);
    s.stop[1] = -1;
    pthread_join(rt, 0);
    pthread_mutex_destroy(&s.mu);
    reading = 0;
    fprintf(Out, "seat %u queue: at most %lu of its %lu bytes at once, %lu datagrams let go for want of room%s%s\n",
            s.self, s.ringHigh, s.ringCap, s.ringDrop, s.ringErr ? "; its reader stopped: " : "",
            s.ringErr ? strerror(s.ringErr) : "");
  }
  {
    struct acCounters c;

    /* the instrument: the tick and how late it ran, the passes past it,
     * the patience the physics derived, the abandon declared and the
     * longest agreement against it, those abandoned without a subset,
     * the most positions live at once, the losses the framer met, the
     * rows held under names not minted and not held, the records named and the machines started again from them,
     * the retention, the parts refused */
    acCounters(s.ac, &c);
    fprintf(Out, "seat %u counters: ticks %u of %u ms, late by at most %lu ms, %u passes past their tick,"
           " patience %u, abandon %u, the longest agreement %u ticks, agreements abandoned without a subset %u,"
           " at most %u positions live; lost %u, refused at the gate %u, by a message's HMAC %u, held already and"
           " refused unread %u, HMACs run %u; held %u, not held %u, naming a record %u, recover legs started %u,"
           " retained %u, let go %u;",
           s.self, acTicks(s.ac), acPar(s.ac)->tickMs, c.overUs / 1000, c.passLong,
           acPar(s.ac)->patience, acPar(s.ac)->abandon, c.subsetMost, c.noSubset, c.liveMost,
           c.loss, c.igrGate, c.igrAuth, c.copy, c.authRun,
           c.future, c.aheadFull, c.recorded, c.recoverStarts, c.retained, c.released);
    fprintf(Out, " own value broadcasts alone %u; descriptions alone %u; parts with no machine %u; DISCOVERed %u;"
           " kept past the window %u positions, %u members, %u passed, %u now, %u parts placed, at most %u ticks"
           " after their position left the window; parts refused %u; refused by this seat's memory %u; its own"
           " steps waiting on its memory %u; sends lost here for want of buffer %u, of carrier, route or host %u,"
           " otherwise %u\n",
           c.repeated, c.descAlone, c.latePast, c.recovered, c.kept, c.keptMembers, c.keptPassed, c.keptNow, c.placed,
           c.placedAfter,
           c.unitBad[AC_UNIT_LEN] + c.unitBad[AC_UNIT_SIG] + c.unitBad[AC_UNIT_SSS] + c.unitBad[AC_UNIT_RSEC],
           c.aheadMem + c.rowMem + c.qDrop + c.asmAlloc + c.unitBad[AC_UNIT_MEM], c.ownMem,
           s.lostBuf, s.lostDown, s.lostOther);
    /* the seat's process, its reader's thread in it: its CPU against the
     * wall since the go */
    clock_gettime(CLOCK_MONOTONIC, &now);
    fprintf(Out, "seat %u thread: %lu ms of CPU in %lu ms since the go; the longest acWork %lu ms, acInput %lu ms;"
            " rows held ahead replayed %u, at most %u in one call\n", s.self,
            (unsigned long)(clock() - c0) * 1000 / CLOCKS_PER_SEC,
            (unsigned long)(now.tv_sec - t0.tv_sec) * 1000 + (now.tv_nsec - t0.tv_nsec) / 1000000,
            workMost / 1000, inputMost / 1000, c.replayed, c.replayMost);
    /* the ingress's most from every seat at once, and the egress's
     * longest wait */
    fprintf(Out, "seat %u ingress: most %lu bit/s in a tick, declared %u bit/s a seat's send; egress: a message"
            " waited at most %lu ms, the tick %u ms\n",
            s.self, c.recvTickMost * 8000UL / acPar(s.ac)->tickMs, acPar(s.ac)->bwLimit,
            c.egrWaitUs / 1000, acPar(s.ac)->tickMs);
    fprintf(Out, "seat %u datagrams: %u sent carrying %u fragments, %lu bytes with IP and UDP headers, %lu ms at"
            " the declared bandwidth; launch checks the assembly held %u; ingress"
            " evicted %u, %u of them by a full table of %u entries\n",
            s.self, c.dgSent, c.dgFrg, c.dgBytes, c.dgBytes * 8000 / acPar(s.ac)->bwLimit, c.launchHeld,
            c.igrEvict, c.igrEvictFull, acPar(s.ac)->igrTable);
    /* what the framer took, by why, class and kind: messages, bytes */
    fprintf(Out, "seat %u said:", s.self);
    for (k = 0; k < 3 * 4 * 4; ++k)
      if (c.said[k >> 4][k >> 2 & 3][k & 3])
        fprintf(Out, " %s %s %s %u %lu %lu;",
                (k >> 4) == AC_SAID_SWEEP ? "sweep" : (k >> 4) == AC_SAID_REPLY ? "reply" : "first",
                (k >> 2 & 3) == AC_CLS_ACS ? "ACS" : (k >> 2 & 3) == AC_CLS_DIST ? "DIST"
                : (k >> 2 & 3) == AC_CLS_LEG ? "LEG" : "RCV",
                (k & 3) == AC_KIND_INITIAL ? "INITIAL" : (k & 3) == AC_KIND_ECHO ? "ECHO"
                : (k & 3) == AC_KIND_READY ? "READY" : "BESIDE",
                c.said[k >> 4][k >> 2 & 3][k & 3], c.saidBytes[k >> 4][k >> 2 & 3][k & 3],
                c.saidUs[k >> 4][k >> 2 & 3][k & 3] / 1000);
    fprintf(Out, " re-sends by their age in ticks, a unit's since it was last said, a leg's row since its position's"
            " launch: under 1 %u, 1-2 %u, 2-4 %u, 4 or more %u\n",
            c.sweepAge[0], c.sweepAge[1], c.sweepAge[2], c.sweepAge[3]);
    /* the links: message bytes each way and the most in one tick, as
     * bits a second at the tick, against the declared bandwidth */
    for (k = 0; k < s.n; ++k) {
      struct acSeatCounters sc;

      if (acSeatCounters(s.ac, k, &sc))
        continue;
      fprintf(Out, "seat %u link %u: sent %lu bytes, most %lu bit/s in a tick, re-sends to it %u (turns or re-sends"
              " %u), replies to it %u; received %lu bytes, most %lu bit/s in a tick, of what was held already %u;"
              " round trip least %lu ms, most %lu ms, mean %lu ms of %u; its values after n - t ones %u, at most %u"
              " sweeps, %lu ms; entered 0 %u\n",
              s.self, k, sc.sentBytes, sc.sentTickMost * 8000UL / acPar(s.ac)->tickMs, sc.swept, sc.sweptTurn,
              sc.replied,
              sc.recvBytes, sc.recvTickMost * 8000UL / acPar(s.ac)->tickMs, sc.resent,
              sc.rttLeast / 1000, sc.rttMost / 1000, sc.rtts ? sc.rttSum / sc.rtts / 1000 : 0, sc.rtts,
              sc.lates, sc.lateMost, sc.lateMostUs / 1000, sc.zeros);
    }
    fflush(Out);
  }
  goto done;
memoryBefore:
  fprintf(stderr, "seat %u: this host's memory refused the example's tables before its go\n", s.self);
  rc = KEY_MEMORY;
  goto done;
linkBefore:
  fprintf(stderr, "seat %u: its link ended before its go\n", s.self);
  rc = KEY_LINK;
done:
  /* up: the end, and how it went, this seat's own line on its standard
   * error, buffered under -l, out first */
  fflush(stderr);
  wipe(e, sizeof (e));
  writeAll(up, &rc, 1);
  /* a reader still running stopped and joined before its sockets close */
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
  free(s.rpf);
  free(s.rbuf);
  free(s.ring);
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
  return (rc);
}

int
main(
  int argc
 ,char **argv
){
  struct acPar par;
  unsigned char *mesh;                /* the deal: each unordered pair's secret at both
                                       * its places, (i, k) and (k, i), at (i * n + k) * AC_PSK */
  char **bindL;                       /* [seat]: what it binds */
  char **reachL;                      /* [from * n + to]: where seat from sends to reach seat to */
  char *cfg;                          /* -o: the configuration's text, the lists pointing into it;
                                       * on this host, the lists themselves */
  char **execL;                       /* [seat]: the command that starts it, or 0 to fork it here */
  const char *cfgName;
  char *end;
  unsigned char genesis[AC_HASH_MAX];
  unsigned char deal[4 * DEAL_WORDS];
  unsigned char *pubs;
  int *up;
  int *down;
  pid_t *pid;
  unsigned int n;
  unsigned int t;
  unsigned int port;
  unsigned int messages;
  unsigned int longest;
  unsigned long queue;                /* -q */
  unsigned int i;
  unsigned int k;
  int opt;
  int rc;
  int keyed;                          /* every key read: a link's byte after is its seat's cause */

  /* descriptors 0, 1 and 2 open, so no pipe made here is one of them */
  while ((opt = open("/dev/null", O_RDWR)) >= 0 && opt < 3)
    ;
  if (opt >= 3)
    close(opt);
  /* a link that ends is read as its end, never as a signal that ends
   * the process before it can say so */
  signal(SIGPIPE, SIG_IGN);
  memset(&par, 0, sizeof (par));
  par.commit = &Commit;
  par.sign = &Sign;
  par.kdf = &Kdf;
  par.bwLimit = 2500000;
  par.dgramMax = DGRAM_MAX;
  par.mlsS = 2;
  port = 42000;
  messages = 2;
  longest = 0;
  queue = 0;
  cfgName = 0;
  Out = stdout;
  while ((opt = getopt(argc, argv, "W:L:S:D:B:d:s:R:A:I:q:p:e:mo:l")) != -1)
    switch (opt) {
    case 'W': par.bwLimit = atoi(optarg); break;
    case 'L': par.delayMs = atoi(optarg); break;
    case 'S':
      par.hostMs = atoi(optarg);
      par.rowHostMs = strchr(optarg, '/') ? atoi(strchr(optarg, '/') + 1) : 0;
      break;
    case 'D': par.lossPct = atoi(optarg); break;
    case 'B': par.burstMs = atoi(optarg); break;
    case 'd':
      if (!(par.dgramMax = atoi(optarg)))
        goto usage;
      break;
    case 's':
      if (!(par.mlsS = atoi(optarg)))
        goto usage;
      break;
    case 'R':
      errno = 0;
      par.retention = strtoul(optarg, &end, 10);
      if (*optarg < '0' || *optarg > '9' || errno || *end) {
        fprintf(stderr, "-R %s: not a count of bytes a long holds here, %lu at the most\n", optarg,
                (unsigned long)-1);
        return (1);
      }
      break;
    case 'A': par.abandon = atoi(optarg); break;
    case 'I': par.igrTable = atoi(optarg); break;
    case 'q':
      errno = 0;
      queue = strtoul(optarg, &end, 10);
      if (*optarg < '0' || *optarg > '9' || errno || *end || queue > 0xffffffffUL) {
        fprintf(stderr, "-q %s: not a count of bytes, 4294967295 at the most\n", optarg);
        return (1);
      }
      break;
    case 'p': port = atoi(optarg); break;
    case 'e': messages = atoi(optarg); break;
    case 'm': longest = 1; break;
    case 'o': cfgName = optarg; break;
    case 'l':
      /* a seat the operator started: its link standard input and
       * output, everything comes down it */
      if (argc != 2)
        goto usage;
      Out = stderr;
      setvbuf(stderr, OutBuf, _IOFBF, sizeof (OutBuf));
      return (seatMain(1, 0));
    default:  goto usage;
    }
  setvbuf(stdout, OutBuf, _IOFBF, sizeof (OutBuf));
  if (argc - optind != 2)
    goto usage;
  n = atoi(argv[optind]);
  t = atoi(argv[optind + 1]);
  par.n = n;
  par.t = t;
  /* the bandwidth -W's, the loss -D's, the delay -L's, the host's
   * answer -S's, the burst -B's, the datagram -d's, the signings -s's,
   * what else configures it at its defaults; the
   * rest derives here for the operator and again, the same, in every
   * seat.  The abandon is -A's, the deployment's tolerance */
  if (!par.abandon) {
    fprintf(stderr, "-A is required: at t > 0 at least the ticks an agreement with one seat gone runs, and"
                    " acSize declares twice it\n");
    goto usage;
  }
  if (acDerive(&par)) {
    fprintf(stderr, "no seat from N=%u t=%u at -W %u -L %u -S %u/%u -D %u -B %u -d %u -s %u -R %lu -A %u -I %u\n",
            n, t, par.bwLimit, par.delayMs, par.hostMs, par.rowHostMs, par.lossPct, par.burstMs, par.dgramMax, par.mlsS,
            par.retention, par.abandon, par.igrTable);
    return (1);
  }
  rc = 1;
  keyed = 0;
  mesh = 0;
  bindL = reachL = execL = 0;
  cfg = 0;
  pubs = 0;
  up = down = 0;
  pid = 0;
  if (!(mesh = calloc((unsigned long)n * n, AC_PSK))
   || !(bindL = calloc(n, sizeof (*bindL)))
   || !(reachL = calloc((unsigned long)n * n, sizeof (*reachL)))
   || !(execL = calloc(n, sizeof (*execL)))
   || !(pubs = malloc(n * par.signSz))
   || !(up = malloc(2 * n * sizeof (*up)))
   || !(pid = malloc(n * sizeof (*pid)))) {
    fprintf(stderr, "allocation failed\n");
    goto done;
  }
  down = up + n;
  for (i = 0; i < n; ++i) {
    pid[i] = 0;
    up[i] = down[i] = -1;
  }
  if (!cfgName) {
    /* on this host: seat i binds the loopback at the base port plus i,
     * where every other seat reaches it */
    if (!port || port + n > 65536) {
      fprintf(stderr, "-p %u: the ports of %u seats run past 65535\n", port, n);
      goto done;
    }
    if (!(cfg = malloc(n * sizeof ("127.0.0.1:65535"))))
      goto done;
    for (i = 0; i < n; ++i) {
      bindL[i] = cfg + i * sizeof ("127.0.0.1:65535");
      sprintf(bindL[i], "127.0.0.1:%u", port + i);
      for (k = 0; k < n; ++k)
        reachL[k * n + i] = bindL[i];
    }
  } else {
    FILE *f;
    char *line;
    char *nl;
    unsigned long len;
    unsigned int ln;
    void *v;

    /* the configuration: read whole, each list a string in place */
    if (!(f = fopen(cfgName, "r"))) {
      perror(cfgName);
      goto done;
    }
    /* a short read is the end, or an error the stream then says */
    for (len = 0; (v = realloc(cfg, len + 4096 + 1));) {
      cfg = v;
      len += k = fread(cfg + len, 1, 4096, f);
      if (k < 4096)
        break;
    }
    if (ferror(f)) {
      perror(cfgName);
      fclose(f);
      goto done;
    }
    fclose(f);
    if (!v) {
      fprintf(stderr, "allocation failed\n");
      goto done;
    }
    cfg[len] = 0;
    for (ln = 1, line = cfg; line; line = nl, ++ln) {
      char *tok[6];
      char *c;
      unsigned long sx;
      unsigned int nt;

      if ((nl = strchr(line, '\n')))
        *nl++ = 0;
      for (c = line; *c == ' ' || *c == '\t'; ++c)
        ;
      if (!strncmp(c, "exec", 4) && (c[4] == ' ' || c[4] == '\t')) {
        char *z;

        /* the command, the rest of the line, to the shell as it is */
        for (c += 4; *c == ' ' || *c == '\t'; ++c)
          ;
        if (*c < '0' || *c > '9' || (sx = strtoul(c, &c, 10)) >= n || (*c != ' ' && *c != '\t'))
          goto badLine;
        while (*c == ' ' || *c == '\t')
          ++c;
        for (z = c + strlen(c); z > c && (z[-1] == ' ' || z[-1] == '\t' || z[-1] == '\r'); )
          *--z = 0;
        if (!*c)
          goto badLine;
        execL[sx] = c;
        continue;
      }
      if ((c = strchr(line, '#')))
        *c = 0;
      for (nt = 0, c = line; nt < sizeof (tok) / sizeof (tok[0]);) {
        while (*c == ' ' || *c == '\t' || *c == '\r')
          *c++ = 0;
        if (!*c)
          break;
        tok[nt++] = c;
        while (*c && *c != ' ' && *c != '\t' && *c != '\r')
          ++c;
      }
      if (!nt)
        continue;
      if (nt < 3)
        goto badLine;
      sx = strtoul(tok[1], &c, 10);
      if (*c || *tok[1] < '0' || *tok[1] > '9' || sx >= n || strlen(tok[2]) > LIST_MAX)
        goto badLine;
      if (!strcmp(tok[0], "bind") && nt == 3)
        bindL[sx] = tok[2];
      else if (!strcmp(tok[0], "reach") && nt == 3) {
        for (k = 0; k < n; ++k)
          if (k != sx)
            reachL[k * n + sx] = tok[2];
      } else if (!strcmp(tok[0], "reach") && nt == 5 && !strcmp(tok[3], "from")) {
        char *fp;
        char *fn;
        unsigned long fx;

        for (fp = tok[4]; fp; fp = fn) {
          if ((fn = strchr(fp, ',')))
            *fn++ = 0;
          fx = strtoul(fp, &c, 10);
          if (*c || *fp < '0' || *fp > '9' || fx >= n || fx == sx)
            goto badLine;
          reachL[fx * n + sx] = tok[2];
        }
      } else
        goto badLine;
      continue;
badLine:
      fprintf(stderr, "%s: line %u: not bind S list, reach S list, reach S list from F,... or exec S command\n",
              cfgName, ln);
      goto done;
    }
    for (i = 0; i < n; ++i) {
      if (!bindL[i]) {
        fprintf(stderr, "%s: seat %u binds nothing\n", cfgName, i);
        goto done;
      }
      for (k = 0; k < n; ++k)
        if (k != i && !reachL[k * n + i]) {
          fprintf(stderr, "%s: seat %u does not reach seat %u\n", cfgName, k, i);
          goto done;
        }
    }
  }
  /* the parameters every seat is dealt: the same but self */
  PUT32(deal, par.n);
  PUT32(deal + 4, par.t);
  PUT32(deal + 8, par.bwLimit);
  PUT32(deal + 12, par.lossPct);
  PUT32(deal + 16, par.delayMs);
  PUT32(deal + 20, par.dgramMax);
  PUT32(deal + 24, par.abandon);
  PUT32(deal + 28, par.mlsS);
  PUT32(deal + 32, messages);
  PUT32(deal + 36, par.burstMs);
  PUT32(deal + 40, longest);
  PUT32(deal + 44, par.retention);
  PUT32(deal + 48, par.hostMs);
  PUT32(deal + 52, par.retention >> 16 >> 16);
  PUT32(deal + 56, par.igrTable);
  PUT32(deal + 60, par.rowHostMs);
  PUT32(deal + 64, queue);
  PUT32(deal + 68, LINK_MARK);
  /* every seat a process on two pipes: forked here, or the command its
   * exec line names run with the pipes its standard input and output --
   * ssh to the seat's host, say, which keeps the deal private and the
   * seat the one the operator started */
  for (i = 0; i < n; ++i) {
    int u[2];
    int d[2];

    if (pipe(u) || pipe(d)) {
      perror("pipe");
      goto done;
    }
    if ((pid[i] = fork()) < 0) {
      perror("fork");
      goto done;
    }
    if (!pid[i]) {
      /* the seat holds its own link alone */
      close(u[0]);
      close(d[1]);
      for (k = 0; k < i; ++k) {
        close(up[k]);
        close(down[k]);
      }
      if (!execL[i])
        exit(seatMain(u[1], d[0]));
      if (dup2(d[0], 0) < 0 || dup2(u[1], 1) < 0) {
        perror("dup2");
        _exit(127);
      }
      close(u[1]);
      close(d[0]);
      signal(SIGPIPE, SIG_DFL);
      execl("/bin/sh", "sh", "-c", execL[i], (char *)0);
      perror("/bin/sh");
      _exit(127);
    }
    close(u[1]);
    close(d[0]);
    up[i] = u[0];
    down[i] = d[1];
  }
  /* the deal: one secret per unordered pair, the genesis, made once the
   * seats are, so a seat forked here holds no row but its own */
  for (i = 0; i < n; ++i)
    for (k = i + 1; k < n; ++k) {
      arc4random_buf(mesh + (i * n + k) * AC_PSK, AC_PSK);
      memcpy(mesh + (k * n + i) * AC_PSK, mesh + (i * n + k) * AC_PSK, AC_PSK);
    }
  arc4random_buf(genesis, par.commitSz);
  /* down: the parameters, the seat's number and what it binds; up:
   * every key before any row goes down */
  for (i = 0; i < n; ++i) {
    unsigned char l[2];
    unsigned char id;

    id = i;
    PUT16(l, strlen(bindL[i]));
    if (!writeAll(down[i], deal, sizeof (deal)) || !writeAll(down[i], &id, 1)
     || !writeAll(down[i], l, 2) || !writeAll(down[i], bindL[i], strlen(bindL[i])))
      goto linkLost;
  }
  for (i = 0; i < n; ++i) {
    unsigned char f[5];
    unsigned int got;
    long r;

    /* the mark as far as it came: none, the link's end; part of it, or
     * other bytes, another build's */
    for (got = 0; got < 4; got += r)
      if ((r = read(up[i], f + got, 4 - got)) <= 0)
        break;
    f[4] = KEY_LINK;
    if (got < 4 || GET32(f) != LINK_MARK || !readAll(up[i], f + 4, 1) || f[4]
     || !readAll(up[i], pubs + i * par.signSz, par.signSz)) {
      fprintf(stderr, "seat %u gave no key: %s\n", i, !got ? Cause[KEY_LINK] : got < 4 || GET32(f) != LINK_MARK
              ? "its link does not begin with this build's mark: the operator and its seats run one build"
              : f[4] < sizeof (Cause) / sizeof (Cause[0]) ? Cause[f[4]] : "a cause this operator does not name");
      goto done;
    }
  }
  keyed = 1;
  for (i = 0; i < n; ++i) {
    for (k = 0; k < n; ++k) {
      unsigned char e[ENTRY_LEN(AC_HASH_MAX)];
      const char *r;
      int bad;

      if (k == i)
        continue;
      r = reachL[i * n + k];
      e[0] = k;
      memcpy(e + 1, mesh + (i * n + k) * AC_PSK, AC_PSK);
      memcpy(e + 1 + AC_PSK, pubs + k * par.signSz, par.signSz);
      PUT16(e + 1 + AC_PSK + par.signSz, strlen(r));
      bad = !writeAll(down[i], e, ENTRY_LEN(par.signSz)) || !writeAll(down[i], r, strlen(r));
      wipe(e, sizeof (e));
      if (bad)
        goto linkLost;
    }
    if (!writeAll(down[i], genesis, par.commitSz))
      goto linkLost;
  }
  wipe(mesh, (unsigned long)n * n * AC_PSK);
  /* every socket bound before any seat sends */
  for (i = 0; i < n; ++i) {
    unsigned char r;

    r = KEY_LINK;
    if (!readAll(up[i], &r, 1) || r != 'r') {
      fprintf(stderr, "operator: seat %u failed before its go: %s\n", i,
              r < sizeof (Cause) / sizeof (Cause[0]) ? Cause[r] : "a cause this operator does not name");
      goto done;
    }
  }
  /* once one seat has the go, one whose link has ended is one of t: the rest
   * carry on, and what comes up the links says which it was */
  for (i = 0; i < n; ++i)
    writeAll(down[i], "g", 1);
  /* the operator says nothing more: each seat calls the end once its
   * messages are agreed, and stops on its own once the chain has ended
   * and its end run is over, the same final hash at every seat.  How
   * each went comes up its link, which then closes; a seat whose link
   * ends first is gone, which the operator sees and the seats do not:
   * they carry on without it, as they would without a seat that is only
   * slow */
  rc = 0;
  for (i = 0; i < n; ++i) {
    unsigned char r;

    r = 0;
    if (!readAll(up[i], &r, 1) || r) {
      fprintf(stderr, "operator: seat %u %s\n", i, r ? "failed" : "left before its end");
      rc = 1;
    }
    if (pid[i] > 0) {
      pid_t w;
      int st;

      while ((w = waitpid(pid[i], &st, 0)) < 0 && errno == EINTR)
        ;
      if (w != pid[i] || !WIFEXITED(st) || WEXITSTATUS(st))
        rc = 1;
    }
  }
  goto done;
linkLost:
  /* a write that met a closed link: what the seat sent up before it
   * closed says why, the mark and its byte before the keys, its byte
   * after them, read here as far as it came */
  {
    struct pollfd pf;
    unsigned char f[5];
    unsigned int want;
    unsigned int got;
    long r;

    want = keyed ? 1 : 5;
    for (got = 0; got < want; got += r) {
      pf.fd = up[i];
      pf.events = POLLIN;
      if (poll(&pf, 1, 1000) <= 0 || (r = read(up[i], f + got, want - got)) <= 0)
        break;
    }
    fprintf(stderr, "operator: seat %u's link failed: %s\n", i, !keyed && got && (got < 4 || GET32(f) != LINK_MARK)
            ? "its link does not begin with this build's mark: the operator and its seats run one build"
            : got < want || !f[want - 1] || f[want - 1] == 'r' ? "its link ended"
            : f[want - 1] < sizeof (Cause) / sizeof (Cause[0]) ? Cause[f[want - 1]]
            : "a cause this operator does not name");
  }
done:
  if (mesh)
    wipe(mesh, (unsigned long)n * n * AC_PSK);
  free(mesh);
  free(bindL);
  free(reachL);
  free(execL);
  free(cfg);
  free(pubs);
  if (down)                           /* set once every link is marked unopened */
    for (i = 0; i < n; ++i) {
      if (up[i] >= 0)
        close(up[i]);
      if (down[i] >= 0)
        close(down[i]);
    }
  free(up);
  free(pid);
  return (rc);

usage:
  fprintf(stderr, "usage: acUDP [-W bits_per_s] [-L delay_ms] [-S host_ms[/row_ms]] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]"
                  " [-s signings_exp] [-R retention_bytes] -A abandon_ticks [-I igr_entries]\n"
                  "             [-q queue_bytes] [-p baseport] [-e messages] [-m] N t\n");
  fprintf(stderr, "       acUDP [-W bits_per_s] [-L delay_ms] [-S host_ms[/row_ms]] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]"
                  " [-s signings_exp] [-R retention_bytes] -A abandon_ticks [-I igr_entries]\n"
                  "             [-q queue_bytes] [-e messages] [-m] -o config N t\n"
                  "       acUDP -l\n");
  return (1);
}
