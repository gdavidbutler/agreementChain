/*
 * agreementChain - one seat sized on one machine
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
 * acSize.c - what one host considered for an N, t deployment
 * adds to it, as the line of parameters that deployment declares.
 *
 * An operator knows the network from its providers: the datagram, the
 * smallest interface's bandwidth, the average loss, the longest round
 * trip between any pair.  What no provider says is how much of that
 * bandwidth this host's CPU can keep, and how long the host takes to
 * answer: a seat answers a message only once its CPU has taken what
 * came before it, and a deployment goes no faster than its slowest
 * seat.  Those two are what acSize finds, on one host at a time, as it
 * is at that moment.  It is a sizing, not a test of a deployment, and
 * it runs none: what a deployment's hosts and network do together is
 * read from its own counters (README).
 *
 * It is arithmetic over measured pieces.  What a seat does for one link
 * of the chain, every seat proposing a message, is a count that follows
 * from n and t alone: so many messages packed, dispersed, hashed and
 * enciphered, so many parts checked, proved and framed, so many rows
 * said and taken, so many datagrams.  acSize times each piece once, on
 * this host, at the sizes the declaration gives it, with the library's
 * own functions (ac.c calls the same), and multiplies.  It waits for
 * no tick and no other host, so it takes seconds, on a slow host too.
 * The pieces:
 *
 *   a message: its huffman code both ways, its repair shards and its
 *     recovery from the fewest data shards a seat can hold, its cipher,
 *     its hash, its shards' tree, its key's shares and theirs; and one
 *     part's checks at a seat that receives it.
 *   a message on the wire: its proof, and the framer's work on it both
 *     ways, its repair shards at the declared loss encoded and, where
 *     that loss takes a data shard, decoded, beside as many others in
 *     the framer's table as an exchange leaves there.
 *   a signature, its check, and a signing key, one key a 2^s links.
 *   a row, an agreement's small message: the library's whole work on
 *     one, from a short chain of three seats in this process, handing
 *     their datagrams over in memory, and beside it what the framer
 *     adds with as many rows in its table as a round of this deployment
 *     leaves there.  A row costs a seat the same however many links are
 *     live, since it goes to its own.
 *   a pass of this deployment's own seat that finds nothing to do: one
 *     seat is made, dealt and started, and its memory counted.
 *   the system calls an application's loop makes around the library, as
 *     example/acUDP.c makes them, timed on the loopback; a datagram
 *     taken from a network interface can cost the host more.
 *
 * Each is timed as CPU, the least of several batches, so that another
 * program's share of the host is not charged to the seat.  What share
 * of the CPU the seat will have is the operator's to say (-c): 90 of a
 * hundred by default, for a host with nothing else to do.
 *
 * The bandwidth (-W): a link's bits on the wire at one seat, IP and UDP
 * headers, the rows and the declared loss's repair and re-sends among
 * them, over the CPU that link costs, times -c; a seat sends as much as
 * it takes in.  Each datagram, paced, is taken to find the seat
 * waiting, so the wait and its wake are among the costs.  Where that is
 * less than the -W given it is declared in its place, rounded down.
 *
 * The latency (-S), in two parts, printed apart and added, each rounded
 * up.  The CPU's: as an exchange ends, its last parts complete every
 * other seat's message, so a host can be handed n - 1 assemblies back
 * to back, and the launch of its next link with them; what it was sent
 * meanwhile waits for all of it.  That run of calls over -c is the
 * longest a host is from answering.  And the wire's: a seat waits, a
 * tick, for what it sent to be answered, and the tick the seats derive
 * holds one value's broadcast at the declared bandwidth and twice the
 * host's answer.  A value can also wait behind what its sender had
 * already said, which the talk bounds at the tick's own send, and shares
 * the wire with its link's rows.  What of that the tick leaves out is
 * halved, since a tick counts an answer twice.  A tick short of either
 * would say again what was not lost, congestion of the seats' own
 * making; no tick is cut to gain speed.  The answer to a row
 * (rowHostMs, past -S's slash) is the CPU of one round's rows.
 *
 * Neither part is padded: each is rounded to the side that is safe.
 * The figures are for the load every seat proposes without a pause,
 * messages of the longest the seats admit, or of -u's bytes, which
 * nothing compresses.  A loss moves the repair data, and so the longest
 * message, with the ticks, so under one the sizing is gone over again
 * at its own result, up to four times, the least -W and the largest -S
 * kept.
 *
 * While the host is in that run of calls nothing reads its socket, and
 * the other seats go on sending.  acSize prints the bytes that can
 * arrive, the most at (n - 1) x -W, every other seat sending this one
 * all it sends, and what comes where each sends to all alike.  It never
 * reads a socket's buffer: the application deals with those bytes, by a
 * buffer that holds them, a lower -W, or a thread of its own that reads
 * the socket (README, The loop).
 *
 * The memory is counted at the allocator: acSize builds its own copy of
 * the library whose allocator calls are its own (the Makefile), so the
 * seat it makes says what one holds as made and what a launch adds; the
 * rest of a link's, its units, its shares and its Figure 1 machines,
 * and an assembly's working space, are reckoned by their sizes in ac.c,
 * each as the bytes the allocator gives a block that long (where the
 * system gives no such figure the memory is not measured).  The links
 * live at once are those begun within an abandon of exchange ticks.
 *
 * The abandon declared at t > 0 is twice the least the seats accept: an
 * agreement with one seat gone runs every patience out in full (ac.h
 * acPar.abandon).  At t = 0 every agreement needs every seat, and the
 * least is raised for the declared loss, as the comment there says.  The
 * retention declared is one record of the longest, the least the seats
 * accept: how long a seat can be away is what a retention buys, the
 * operator's to size by the README's reckoning.
 *
 * The operator runs acSize on every host considered with the same -W,
 * -P, -D, -B, -d, -H, -k, -s, -u, n and t, and each host's own -c, and
 * takes the least -W any printed; then again on every host with -W that
 * least, since the wire's part of an answer grows as the bandwidth
 * falls, and takes the least -W, the largest of each figure of -S and
 * the largest -A any run of either pass printed.  The memory and the
 * retention at those combined figures are the README's to reckon from
 * what the second runs print.  Besides the declare: line, which the
 * examples take, acSize prints every field of acPar a caller sets
 * (ac.h), in its own names, for an application's acInit: every seat is
 * dealt the same but self, its own number from the deal.  A host that
 * runs several seats gives each its share of the CPU with -c.
 *
 * Usage:
 *   ./acSize [-W bits_per_s] [-P round_trip_ms] [-D loss_pct]
 *            [-B burst_ms] [-d dgram_bytes] [-H sign_hash[:commit_hash]] [-k kdf_hash]
 *            [-s signings_power] [-c cpu_percent] [-u message_bytes]
 *            [-v] N t
 *
 * -W the most every host can send to every other at once, bits a
 * second, IP and UDP headers counted: the least uplink along any path
 * (a host on a 100 Mbit interface behind a WAN with a 500 Mbit downlink
 * and a 10 Mbit uplink sets 10 Mbit; default 100000000); -P the longest
 * round-trip latency between any two hosts, ms (default 0), from
 * whatever the operator has (a provider's figure, a TCP connect,
 * traceroute), a one-way figure doubled; -D the average loss, percent
 * (default 0); -B the longest burst of loss expected, ms (default 0,
 * none), which the seats wait out; -d the largest unfragmented UDP
 * payload, bytes (default 1232, at most 508 where a long is 32 bits);
 * -H the sign role's hash (rmd128, sha256, sha3256 or sha3512; default
 * rmd128) and, after a colon, the commit role's (any of those four;
 * default sha256), and -k the kdf role's (any of those or rmd160;
 * default sha256); -s the signings a key, a power of two, 1 to 8
 * (default 8: 256); -c the percent of one CPU the seat will have on
 * this host, 1 to 100 (default 90; README says how to choose); -u the
 * bytes of every message proposed, at least 1 (default the longest the
 * seats admit): shorter messages come faster and cost more CPU a byte,
 * so the declaration is for messages of that length and no other;
 * -v each piece timed, what it adds up to, and the ticks derived.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <signal.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "rmd128.h"
#include "rmd160.h"
#include "sha256.h"
#include "sha3256.h"
#include "sha3512.h"
#include "halfsiphash.h"
#include "rsecFrm.h"
#include "rsec.h"
#include "rsecMk.h"
#include "sss.h"
#include "sssMk.h"
#include "mls.h"
#include "huf.h"
#include "bracha87Fig1.h"
#include "ac.h"
/* the bytes the allocator gives a block, where the system says */
#if defined(__APPLE__)
#include <malloc/malloc.h>
#define BLOCK(b) malloc_size(b)
#elif defined(__GLIBC__)
#include <malloc.h>
/* and the size word glibc keeps beside each block, outside what it
 * says is usable: a heap block's whole header.  By glibc's source, not
 * measured, a block it maps on its own (128 KiB or more by default)
 * keeps a second word, left uncounted, 8 bytes a block */
#define BLOCK(b) (malloc_usable_size(b) + sizeof (size_t))
#elif defined(__FreeBSD__)
#include <malloc_np.h>
#define BLOCK(b) malloc_usable_size(b)
#endif

/* the allocator under the names acSize's own copy of the library calls
 * (the Makefile builds it so), and the suites' contexts it frees */
void *sizeMalloc(size_t);
void *sizeCalloc(size_t, size_t);
void *sizeRealloc(void *, size_t);
void sizeFree(void *);

static void *
rmd128Alloc(
  void
){
  return (sizeMalloc(rmd128tsize()));
}

static void *
rmd160Alloc(
  void
){
  return (sizeMalloc(rmd160tsize()));
}

static void *
sha256Alloc(
  void
){
  return (sizeMalloc(sha256tsize()));
}

static void *
sha3256Alloc(
  void
){
  return (sizeMalloc(sha3256tsize()));
}

static void *
sha3512Alloc(
  void
){
  return (sizeMalloc(sha3512tsize()));
}

/* the suites a seat may be dealt, any role (-H the sign role and the
 * commit role, -k the kdf role): the sign and commit roles' widths a
 * power of two (its last field, the power; 0 where it is none, rmd160 a
 * kdf alone) */
static const struct acHash Suites[] = {
  { "rmd128", rmd128Alloc, rmd128tsize, (void (*)(void *))rmd128init
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128update
  , (void (*)(void *, unsigned char *))rmd128final, rmd128ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))rmd128kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd128khmac, rmd128hkdf, RMD128_SZ, 4 },
  { "rmd160", rmd160Alloc, rmd160tsize, (void (*)(void *))rmd160init
  , (void (*)(void *, const unsigned char *, unsigned int))rmd160update
  , (void (*)(void *, unsigned char *))rmd160final, rmd160ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))rmd160kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))rmd160khmac, rmd160hkdf, RMD160_SZ, 0 },
  { "sha256", sha256Alloc, sha256tsize, (void (*)(void *))sha256init
  , (void (*)(void *, const unsigned char *, unsigned int))sha256update
  , (void (*)(void *, unsigned char *))sha256final, sha256ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))sha256kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha256khmac, sha256hkdf, SHA256_SZ, 5 },
  { "sha3256", sha3256Alloc, sha3256tsize, (void (*)(void *))sha3256init
  , (void (*)(void *, const unsigned char *, unsigned int))sha3256update
  , (void (*)(void *, unsigned char *))sha3256final, sha3256ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))sha3256kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha3256khmac, sha3256hkdf, SHA3256_SZ, 5 },
  { "sha3512", sha3512Alloc, sha3512tsize, (void (*)(void *))sha3512init
  , (void (*)(void *, const unsigned char *, unsigned int))sha3512update
  , (void (*)(void *, unsigned char *))sha3512final, sha3512ktsize
  , (void (*)(void *, const unsigned char *, unsigned int))sha3512kinit
  , (void (*)(const void *, const unsigned char *, unsigned int, unsigned char *))sha3512khmac, sha3512hkdf, SHA3512_SZ, 6 },
};

/* the loopback's send and receive pairs are timed in batches of
 * PAIRS, the least batch taken: another process or an interrupt only
 * adds to a batch's CPU */
#define PAIRS 500
#define BATCHES 16
/* the IPv4 and UDP headers a datagram carries on the wire, which -W
 * counts */
#define IPUDP 28
/* a woken wait is measured over 4 x WOKEN arrivals, its sender sending
 * WOKEN more */
#define WOKEN 32
/* a piece of the seat's work is timed in batches of at least this many
 * microseconds of CPU, the least of three taken */
#define BATCH_US 4000
/* the answer the wire's own times are first derived at, no floor of a
 * tick binding */
#define UNFLOORED 25
/* datagrams a batch of the framer's work is timed over, at most, and the
 * header a fragment carries past its tag (rsecFrm.c) */
#define FRMDG 2048
#define FRMHDR 5
/* a share as its leaf holds it, the seed before it (ac.c MVAL_LEN) */
#define MVAL 48
/* messages one seat's egress framer holds at once (ac.h igrTable) */
#define EGR 256
/* an agreement decides in two phases of three rounds where every seat
 * holds the same values (bkr94acs.h) */
#define ROUNDS 6
/* the replies a round draws: at most two for each ECHO taken in (1.4 at
 * nine seats on a network) */
#define REPLIES 2
/* the one-way crossings of a fault-free agreement from its launch to its
 * last ACCEPTED at t = 0: another seat's launch, the value's broadcast
 * and BA rounds 1 to 5 two each to their accept, and round 6 four to its
 * last ACCEPTED; and of an exchange leg from its making, ac.c's K_LEG */
#define K_ACS0 17
#define K_LEG0 5
/* the most retries a chain the t = 0 abandon's reckoning carries, and
 * the links over which it holds the chance of a let-go under 1 in 100 */
#define RETRYMAX 4096
#define LINKS0 5
/* the three seats whose rows are timed: the links folded where the
 * timing starts, and where it ends */
#define ROWS0 2
#define ROWS1 14

/* a datagram to one of those three */
struct dg {
  struct dg     *next;
  unsigned int   len;
  unsigned char  b[1];
};

/* a seat made here: one of those three, whose datagrams are taken by
 * the others, or the one seat of the deployment, whose go nowhere */
struct seat {
  struct ac     *ac;
  struct seat   *all;                 /* the three, or 0 */
  struct dg     *head;
  struct dg     *tail;
  unsigned int   folds;
  unsigned int   sent;
};

/* a send and a receive on the loopback, nanoseconds: half charged to a
 * datagram sent, half to one taken */
static unsigned long PairNs;
/* and acUDP's loop around its calls: a clock_gettime, a clock(), and,
 * where a pass found nothing arrived, a failed receive */
static unsigned long CgNs;
static unsigned long ClkNs;
static unsigned long FailNs;
/* the CPU of its wait for the next datagram due, at the pace of a full
 * one at -W, and of one an arrival woke */
static unsigned long WaitCpuNs;
static unsigned long WakeCpuNs;
/* and the write of each chain and message report acUDP gives, and the
 * format of one byte of a hash in it */
static unsigned long WriteNs;
static unsigned long FmtNs;
/* the gate's key, any */
static unsigned char Gate[HALFSIPHASH_KEY_SZ];
/* the seat whose parity rule the framer timed takes, none with no loss,
 * and the class and kind of the message */
static const struct ac *Rule;
static unsigned int RuleCls;
static unsigned int RuleKind;
/* a step on 32 bits, for the draws of the loss: from 0 it never moves */
static unsigned long Rng = 2463534242UL;
#define RNG() (Rng ^= Rng << 13 & 0xffffffffUL, Rng ^= Rng >> 17, Rng ^= Rng << 5 & 0xffffffffUL)

/* the bytes the seat's library holds, as the allocator gives them,
 * counted while Counted; and its ring's, asked at RingAsk, apart */
static unsigned long Mem;
static unsigned long Ring;
static size_t RingAsk;
static int Counted;
/* of them, what a launch allocates for its position, known by the second
 * of its blocks, the message's, asked at PosAsk: the one before it, it,
 * and the next five (ac.c, the launch), PosLeft of them to come, -1
 * before any */
static unsigned long PosMem;
static unsigned long PosLast;
static size_t PosAsk;
static int PosLeft;

void *
sizeMalloc(
  size_t n
){
  void *b;

  b = malloc(n);
#ifdef BLOCK
  if (b && Counted) {
    if (n == RingAsk && !Ring)
      Ring = BLOCK(b);
    if (n == PosAsk && PosLeft < 0) {
      PosMem = PosLast + BLOCK(b);
      PosLeft = 5;
    }
    Mem += BLOCK(b);
  }
#endif
  return (b);
}

void *
sizeCalloc(
  size_t n
 ,size_t sz
){
  void *b;

  b = calloc(n, sz);
#ifdef BLOCK
  if (b && Counted) {
    PosLast = BLOCK(b);
    if (PosLeft > 0) {
      PosMem += PosLast;
      --PosLeft;
    }
    Mem += PosLast;
  }
#endif
  return (b);
}

void *
sizeRealloc(
  void *o
 ,size_t n
){
  void *b;
#ifdef BLOCK
  unsigned long was;

  was = o && Counted ? BLOCK(o) : 0;
  if ((b = realloc(o, n)) && Counted)
    Mem = Mem - was + BLOCK(b);
#else
  b = realloc(o, n);
#endif
  return (b);
}

void
sizeFree(
  void *b
){
#ifdef BLOCK
  if (b && Counted)
    Mem -= BLOCK(b);
#endif
  free(b);
}

/* the process's CPU, microseconds: one thread, so a difference across
 * a call is that call's, and unsigned, so a wrap between reads is none */
static unsigned long
cpuUs(
  void
){
  struct timespec ts;

  clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
  return (ts.tv_sec * 1000000UL + ts.tv_nsec / 1000);
}

/* v the CPU microseconds of one S, the least of three batches */
#define TIME(v, S) \
  do { \
    unsigned long u_; \
    unsigned int c_; \
    unsigned int i_; \
    unsigned int b_; \
 \
    for (c_ = 1, b_ = 0; b_ < 3; ) { \
      u_ = cpuUs(); \
      for (i_ = 0; i_ < c_; ++i_) { \
        S; \
      } \
      if ((u_ = cpuUs() - u_) < BATCH_US && c_ < 1U << 28) { \
        c_ *= u_ < BATCH_US / 8 ? 8 : 2; \
        continue; \
      } \
      if (!b_ || (double)u_ / c_ < (v)) \
        (v) = (double)u_ / c_; \
      ++b_; \
    } \
  } while (0)

/* the framer's callbacks, as the library gives them */
static void *
frmRealloc(
  void *p
 ,unsigned long n
){
  return (realloc(p, n));
}

static void
gateSign(
  void *ctx
 ,const unsigned char *adr
 ,unsigned char *dst
 ,const unsigned char *src
 ,unsigned int len
){
  (void)ctx;
  (void)adr;
  halfsiphash(src, len, Gate, dst);
}

static int
gateVrfy(
  void *ctx
 ,const unsigned char *adr
 ,const unsigned char *mac
 ,const unsigned char *src
 ,unsigned int len
){
  unsigned char h[HALFSIPHASH_HSH_SZ];

  (void)ctx;
  (void)adr;
  halfsiphash(src, len, Gate, h);
  return (!memcmp(h, mac, sizeof (h)));
}

static unsigned int
rule(
  void *ctx
 ,const unsigned char *tag
 ,unsigned int k
){
  (void)ctx;
  (void)tag;
  return (Rule ? acParity(Rule, RuleCls, RuleKind, k) : 0);
}

/* a seat's callbacks: an empty turn at every ask, the next link asked
 * for at every fold */
static void
chain(
  void *ctx
 ,const struct acChain *c
){
  struct seat *s;

  (void)c;
  s = ctx;
  ++s->folds;
  acAvailable(s->ac);
}

static void
message(
  void *ctx
 ,const struct acMessage *m
){
  (void)ctx;
  (void)m;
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

static int
send1(
  void *ctx
 ,unsigned char dest
 ,const unsigned char *dgram
 ,unsigned int len
){
  struct seat *s;
  struct seat *d;
  struct dg *g;

  s = ctx;
  ++s->sent;
  if (!s->all)
    return (1);
  if (!(g = malloc(sizeof (*g) + len)))
    return (1);
  g->next = 0;
  g->len = len;
  memcpy(g->b, dgram, len);
  d = s->all + dest;
  if (d->tail)
    d->tail->next = g;
  else
    d->head = g;
  d->tail = g;
  return (1);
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

static unsigned int
propose(
  void *ctx
 ,unsigned char *msg
 ,unsigned int max
){
  (void)ctx;
  (void)msg;
  (void)max;
  return (0);
}

int
main(
  int argc
 ,char **argv
){
  static const unsigned char genesis[AC_HASH_MAX];
  struct acPar par;
  struct acPar p;
  struct acPar q;
  struct acCb cb;
  struct acCounters ctr;
  struct rsecFrmEgr egr;
  struct rsecFrmIgr igr;
  struct seat one;                    /* the seat of the deployment, */
  struct seat three[3];               /* and the three whose rows are timed */
  struct seat *s;
  struct dg *g;
  struct ac *probe;                   /* the one, at the declaration in hand */
  mlsHsh_t mh;
  mlsCtx_t mc;
  sssMkHsh_t sh;
  rsecMkHsh_t rh;
  unsigned int *uip;
  unsigned char *psk;
  unsigned char *msg;                 /* a message, */
  unsigned char *cmp;                 /* its huffman stream, */
  unsigned char *out;                 /* and back */
  unsigned char *shards;              /* its shards, rLen of sLen */
  unsigned char *w;                   /* work areas, */
  unsigned char *sssw;
  unsigned char *rsw;
  unsigned char *pf;                  /* a proof, */
  unsigned char *vf;                  /* its check's, */
  unsigned char *sig;                 /* a signature, */
  unsigned char *ew;                  /* its check's, */
  unsigned char *ks;                  /* keystream, */
  unsigned char *kmac;                /* and a pair's keyed state */
  unsigned char *key;                 /* a signing key's private data */
  unsigned char *frm;                 /* a message as the framer takes it, */
  unsigned char *dgs;                 /* and its datagrams */
  unsigned int *dgLen;
  void *h;
  char *e;
  char *digit;                        /* the digits region's number, */
  const char *famCall[2];             /* and the call that failed */
  const char *noTime;                 /* a figure that could not be timed, */
  const char *noWhy;                  /* what failed, */
  const unsigned char *cp[AC_SEATS];
  unsigned char *up[AC_SEATS];
  unsigned char *dp[AC_SEATS];
  unsigned long u;
  unsigned long c0;
  unsigned long now;
  unsigned long roundTrip;            /* -P, ms */
  unsigned long halfRt;               /* half of it, ms, rounded up */
  unsigned long keyBytes;
  unsigned long memDealt;             /* the seat as made, bytes */
  unsigned long loopNs[8];            /* the loop's system calls timed, ns */
  double tEnc;                        /* each piece of work, us of CPU: the repair shards, */
  double tDec;                        /* a message from T shards, */
  double tPack;                       /* huffman, */
  double tUnpack;                     /* and back, */
  double tKs;                         /* the cipher, */
  double tHash;                       /* a message's hash, */
  double tTree;                       /* its shards' tree and proofs, */
  double tShare;                      /* its key's shares, their tree and proofs, */
  double tLeaf;                       /* one part's checks, */
  double tVrfy;                       /* a signature's, */
  double tSign;                       /* a signature, */
  double tKey;                        /* a signing key, */
  double tRow;                        /* a row said and one taken, */
  double rowUs;                       /* and at this many seats, */
  double tPass;                       /* and a pass that finds nothing to do */
  double tMacP[3];                    /* of a data part, a signature part and a row: its proof, */
  double fPut[4];                     /* the framer's work a message out, */
  double fGet[4];                     /* and in, the last a row's at three seats, */
  double fDg[4];                      /* its datagrams, */
  double fBytes[3];                   /* its bytes on the wire at its pace, */
  double fFail[3];                    /* and the chance its train is not delivered */
  double lost[257];                   /* [j]: that j of a train's shards are lost */
  double nD;                          /* n */
  double parts;                       /* a link's parts of each kind, each way, */
  double rowsN;                       /* its rows, */
  double rowBytes;                    /* their bytes on the wire, */
  double partDg;                      /* the datagrams of the parts, */
  double dgN;                         /* and of all */
  double wire;                        /* its bits on the wire each way, */
  double wireOnce;                    /* of them, nothing lost, */
  double wireStep;                    /* and a value's distribution */
  double cpuBig;                      /* its CPU, us: messages, */
  double cpuFrm;                      /* framing and proofs of the parts, */
  double cpuRow;                      /* rows, */
  double cpuSig;                      /* signatures, */
  double cpuPass;                     /* passes, */
  double cpuSys;                      /* acUDP's system calls and reports, */
  double cpuWait;                     /* its waits for a datagram, */
  double cpu;                         /* and all */
  double keeps;                       /* bits a second this host keeps */
  double asmUs;                       /* one message's assembly, us, */
  double nextUs;                      /* a launch, */
  double holdUs;                      /* and the run of calls back to back */
  double tick0;                       /* the tick's own wire, ms */
  double lack;                        /* the wire it leaves out, ms */
  double perLive;                     /* a link's time on the wire, us, */
  double windowUs;                    /* how long one is kept, */
  double nLive;                       /* and the links live at once */
  double z;
#ifdef BLOCK
  double memCall;                     /* what an assembly holds, bytes, */
  double memPos;                      /* a link, */
  double memTrain;                    /* its parts in the framer, */
  double need;                        /* and a seat */
#endif
  unsigned int timed;                 /* the family acUDP's loop was timed on, 1 + it; 0 none */
  unsigned int aLeast;                /* the least -A the seats accept */
  unsigned int aRun;
  unsigned int n;
  unsigned int msgLen;                /* -u, 0 not given */
  unsigned int keep;                  /* -c, percent */
  unsigned int wGiven;
  unsigned int rLen;                  /* the recipients of a message, n - 1 */
  unsigned int tag;                   /* a row's tag, bytes */
  unsigned int mLen;                  /* the message, bytes, */
  unsigned int cLen;                  /* its stream, */
  unsigned int sLen;                  /* and its shard */
  unsigned int len[3];                /* of each kind: its payload, */
  unsigned int kOf[3];                /* data shards */
  unsigned int mOf[3];                /* and repair shards */
  unsigned int occ;                   /* messages in the framer timed, */
  unsigned int g3;                    /* the kind timed, the last a row's at three seats */
  unsigned int trains;                /* and those timed */
  unsigned int sDecl;                 /* the host's answer, ms: */
  unsigned int cpuMs;                 /* its CPU's, */
  unsigned int wireMs;                /* and the wire's the ticks leave out; */
  unsigned int rowMs;
  unsigned int cpuDecl;               /* the two of the answer declared */
  unsigned int wireDecl;
  unsigned int rowDecl;               /* and its answer to a row */
  unsigned int pass;
  unsigned int i;
  unsigned int j;
  unsigned int k;
  unsigned int c;
  unsigned int f;
  unsigned int x;
  int famErr[2];                      /* each family's refusal, its errno */
  int noTimeErr;                      /* the failure's errno, 0 none, */
  int noTwice;                        /* and whether on the loopback, tried twice */
  int tooLong;                        /* -d past what the loopback carries */
  int digTo;                          /* the digits region's return */
  int leastTo;                        /* the least region's */
  int again;                          /* another pass */
  int verbose;
  int dSet;
  int opt;
  int best;
  int in;
  int bin;
  unsigned char ip[AC_SEATS];
  unsigned char pts[AC_SEATS];
  unsigned char share[2 * AC_SEATS * 32];
  unsigned char leaf[AC_SEATS * MVAL];
  unsigned char mac[AC_HASH_MAX];
  unsigned char info[AC_HASH_MAX + 5];
  unsigned char buf[65536];

  /* a send refused for want of the host's network memory says so by
   * its error, as acUDP's does, not by this signal */
  signal(SIGPIPE, SIG_IGN);
  memset(&par, 0, sizeof (par));
  par.mlsS = 8;
  par.sign = Suites;
  par.commit = Suites + 2;
  par.kdf = Suites + 2;
  par.bwLimit = 100000000;
  roundTrip = halfRt = 0;
  memDealt = 0;
  tEnc = tDec = tPack = tUnpack = tKs = tHash = tTree = tShare = tLeaf = 0;
  nD = parts = 0;
  rLen = tag = mLen = sLen = 0;
  sDecl = 0;
  msgLen = 0;
  keep = 90;
  verbose = 0;
  aLeast = 0;
  n = 0;
  while ((opt = getopt(argc, argv, "W:P:D:B:d:H:k:s:c:u:v")) != -1) {
    switch (opt) {
    case 'W': uip = &par.bwLimit; break;
    case 'P': uip = 0; break;
    case 'D': uip = &par.lossPct; break;
    case 'B': uip = &par.burstMs; break;
    case 'd': uip = &par.dgramMax; break;
    case 's': uip = &par.mlsS; break;
    case 'c': uip = &keep; break;
    case 'u': uip = &msgLen; break;
    case 'v': verbose = 1; continue;
    case 'H':
    case 'k':
      /* -H sign[:commit], -k kdf */
      if (opt == 'H' && (digit = strchr(optarg, ':'))) {
        *digit++ = '\0';
        for (k = 0; k < sizeof (Suites) / sizeof (Suites[0]) && strcmp(digit, Suites[k].name); ++k)
          ;
        if (k == sizeof (Suites) / sizeof (Suites[0]))
          goto usage;
        par.commit = Suites + k;
      }
      for (k = 0; k < sizeof (Suites) / sizeof (Suites[0]) && strcmp(optarg, Suites[k].name); ++k)
        ;
      if (k == sizeof (Suites) / sizeof (Suites[0]))
        goto usage;
      if (opt == 'H')
        par.sign = Suites + k;
      else
        par.kdf = Suites + k;
      continue;
    default:  goto usage;
    }
    digit = optarg;
    digTo = 0;
    goto digits;
digitsOption:
    if (opt == 'P')
      roundTrip = u;
    else if ((*uip = u) != u || (opt == 's' && (!u || u > 8)) || (opt == 'u' && !u)
          || (opt == 'c' && (!u || u > 100)))
      goto usage;
  }
  if (argc - optind != 2)
    goto usage;
  /* half the round trip in milliseconds, the path's one-way delay,
   * within its field */
  if (roundTrip / 2 >= UINT_MAX) {
    fprintf(stderr, "acSize: -P past twice what the path's delay holds, %u ms\n", UINT_MAX);
    return (1);
  }
  halfRt = (roundTrip + 1) / 2;
  for (k = 0; k < 2; ++k) {
    digit = argv[optind + k];
    digTo = 1;
    goto digits;
digitsArg:
    if ((x = u) != u)
      goto usage;
    if (!k)
      n = par.n = x;
    else
      par.t = x;
  }
  wGiven = par.bwLimit;
  dSet = par.dgramMax != 0;
  /* whether the seats take these inputs at all, at the least -A they
   * accept at no answer and no path */
  leastTo = 0;
  goto least;
leastStart:
  par.dgramMax = p.dgramMax;
  /* the path's delay alone past the waits a seat holds */
  p = par;
  p.delayMs = halfRt;
  p.retention = ULONG_MAX;
  p.abandon = 100000;
  if (acDerive(&p) || p.tickMs == UINT_MAX || p.legTickMs == UINT_MAX) {
    printf("no declaration: the path's delay, half the -P %lu given, with the wire's own send, passes the longest"
           " wait before a re-send a seat holds, %u ms, or what a seat's clock holds\n", roundTrip, UINT_MAX);
    return (1);
  }
  /* on the loopback, IPv4 first and IPv6 where a call on IPv4 fails
   * before it is timed: a datagram's system calls, a send and a receive,
   * both in this process, so their CPU is both calls', and what acUDP's
   * loop adds; a step on the loopback that fails is tried once more,
   * then the run refuses, naming the figure and what failed, as at once
   * where /dev/null, for the reports' writes, fails.  A refused send, or
   * ENOBUFS or ENOMEM from any call, refuses without trying IPv6, as
   * does neither family timed */
  tooLong = 0;
  memset(buf, 0x5a, par.dgramMax);
  PairNs = 0;
  {
    struct sockaddr_in sa;
    struct sockaddr_in6 sa6;
    struct sockaddr *to;
    struct timeval tv;
    struct timespec ts;
    socklen_t sal;
    long dl;
    long sn;
    unsigned int f;
    unsigned int fam;
    const char *what;
    int retried;
    int refused;
    int fs;
    int fr;

    tv.tv_sec = 1;
    tv.tv_usec = 0;
    famErr[0] = famErr[1] = 0;
    famCall[0] = famCall[1] = 0;
    noTime = noWhy = 0;
    noTimeErr = noTwice = timed = 0;
    for (fam = 0; fam < 2; ++fam) {
      memset(&sa, 0, sizeof (sa));
      memset(&sa6, 0, sizeof (sa6));
      sa.sin_family = AF_INET;
      sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      sa6.sin6_family = AF_INET6;
      sa6.sin6_addr = in6addr_loopback;
      if (fam) {
        to = (struct sockaddr *)&sa6;
        sal = sizeof (sa6);
      } else {
        to = (struct sockaddr *)&sa;
        sal = sizeof (sa);
      }
      fr = -1;
      refused = 0;
      what = "socket";
      if ((fs = socket(fam ? AF_INET6 : AF_INET, SOCK_DGRAM, 0)) < 0
       || (fr = socket(fam ? AF_INET6 : AF_INET, SOCK_DGRAM, 0)) < 0)
        goto failed;
      what = "setsockopt of SO_RCVTIMEO";
      if (setsockopt(fr, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv)))
        goto failed;
      what = "bind";
      if (bind(fr, to, sal))
        goto failed;
      what = "getsockname";
      if (getsockname(fr, to, &sal))
        goto failed;
      /* the pair, the least of BATCHES batches of PAIRS; a batch a send
       * or a receive fails in, refused or past a second, tried once more,
       * each batch its own retry */
      dl = par.dgramMax;
      for (retried = 0, f = 0; f < BATCHES; ++f) {
        c0 = cpuUs();
        for (k = 0; k < PAIRS; ++k)
          if ((sn = sendto(fs, buf, par.dgramMax, 0, to, sal)) != dl) {
            if (sn < 0 && errno == EMSGSIZE) {
              tooLong = 1;
              goto closed;
            }
            if (sn < 0 && errno != EAGAIN && errno != ENOBUFS) {
              what = "sendto";
              refused = 1;
              goto failed;
            }
            noWhy = sn < 0 ? "a send was refused" : "a send went short";
            noTimeErr = sn < 0 ? errno : 0;
            break;
          } else if ((sn = recv(fr, buf, sizeof (buf), 0)) != dl) {
            noWhy = sn >= 0 ? "a receive came short" : errno == EAGAIN || errno == EWOULDBLOCK
                    ? "a receive waited past a second" : "a receive failed";
            noTimeErr = sn < 0 ? errno : 0;
            break;
          }
        if (k != PAIRS) {
          if (!retried++) {
            while (recv(fr, buf, sizeof (buf), 0) >= 0)
              ;
            --f;
            continue;
          }
          noTime = "a send and a receive";
          noTwice = 1;
          goto closed;
        }
        retried = 0;
        u = (cpuUs() - c0) * 1000 / PAIRS;
        if (!f || u < loopNs[7])
          loopNs[7] = u;
      }
      what = "fcntl";
      if (fcntl(fs, F_SETFL, fcntl(fs, F_GETFL) | O_NONBLOCK) < 0
       || fcntl(fr, F_SETFL, fcntl(fr, F_GETFL) | O_NONBLOCK) < 0)
        goto failed;
      {
        struct timespec cg;
        struct timespec c0t;
        struct timespec c1t;
        struct timeval st;
        fd_set rd;
        unsigned long wu;
        unsigned long pace;
        double cn;
        FILE *fp;
        pid_t pid;
        int waitBack;
        int ws;
        int wr;
        int fn;

        /* what acUDP's loop and reports add to a seat's calls, each the
         * least of BATCHES batches of PAIRS: a clock_gettime, a clock(),
         * a receive that fails on the empty socket, a report's write, and
         * the format of a hash's byte */
        if ((fn = open("/dev/null", O_WRONLY)) < 0 || !(fp = fopen("/dev/null", "w"))) {
          noTime = "a report's write and format";
          noWhy = fn < 0 ? "/dev/null's open failed" : "/dev/null's fopen failed";
          noTimeErr = errno;
          if (fn >= 0)
            close(fn);
          goto closed;
        }
        for (c = 0; c < 5; ++c)
          for (f = 0; f < BATCHES; ++f) {
            c0 = cpuUs();
            for (k = 0; k < PAIRS; ++k)
              if (!c)
                clock_gettime(CLOCK_MONOTONIC, &cg);
              else if (c == 1)
                clock();
              else if (c == 2)
                recv(fr, buf, sizeof (buf), 0);
              else if (c == 3) {
                if ((sn = write(fn, buf, 128)) != 128)
                  break;
              } else
                fprintf(fp, "%02x", k & 0xff);
            if (k != PAIRS) {
              noTime = "a report's write";
              noWhy = sn < 0 ? "/dev/null's write failed" : "/dev/null's write went short";
              noTimeErr = sn < 0 ? errno : 0;
              close(fn);
              fclose(fp);
              goto closed;
            }
            u = (cpuUs() - c0) * 1000 / PAIRS;
            if (!f || u < loopNs[c])
              loopNs[c] = u;
          }
        close(fn);
        fclose(fp);
        /* acUDP's wait on the bound socket, empty, at the pace of a full
         * datagram at -W, at most a tenth of a second: its CPU the mean of
         * 16, less the two clock reads in its window; a wait that returns
         * other than at its timeout is tried once more */
        if ((pace = (par.dgramMax + IPUDP) * 8000000.0 / par.bwLimit) > 100000)
          pace = 100000;
        for (retried = 0, cn = 0, k = 0; k < 16; ++k) {
          clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0t);
          wu = pace;
          waitBack = 0;
          goto waitCall;
waited0:
          clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1t);
          if (wr) {
            if (retried++) {
              noTime = "acUDP's wait";
              noWhy = wr < 0 ? "its select failed" : "it returned before its timeout";
              noTimeErr = wr < 0 ? errno : 0;
              noTwice = 1;
              goto closed;
            }
            while (recv(fr, buf, sizeof (buf), 0) >= 0)
              ;
            --k;
            continue;
          }
          retried = 0;
          cn += (c1t.tv_sec - c0t.tv_sec) * 1e9 + (c1t.tv_nsec - c0t.tv_nsec);
        }
        WaitCpuNs = cn / k > loopNs[0] ? cn / k - loopNs[0] : 0;
        /* and woken: a child sends one datagram each half ms, and the
         * wait's CPU, less the clock read in its window, is the mean of 4 x
         * WOKEN; tried once more where it misses */
        WakeCpuNs = 0;
        retried = 0;
woke:
        fflush(stdout);
        noWhy = 0;
        if (!(pid = fork())) {
          ts.tv_sec = 0;
          ts.tv_nsec = 500000;
          for (k = 0; k < 5 * WOKEN; ++k) {
            nanosleep(&ts, 0);
            if (sendto(fs, buf, 64, 0, to, sal) < 0 && errno != EAGAIN && errno != ENOBUFS)
              _exit(errno);
          }
          _exit(0);
        }
        if (pid < 0) {
          noWhy = "its sender's fork failed";
          noTimeErr = errno;
        } else {
          for (cn = 0, k = 0; k < 4 * WOKEN; ++k) {
            wu = 1000000;
            waitBack = 1;
            clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0t);
            goto waitCall;
waited1:
            clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1t);
            if (wr != 1) {
              noWhy = wr < 0 ? "its select failed" : "no datagram arrived within a second";
              noTimeErr = wr < 0 ? errno : 0;
              break;
            }
            if (recv(fr, buf, sizeof (buf), 0) < 0) {
              noWhy = "its receive failed";
              noTimeErr = errno;
              break;
            }
            cn += (c1t.tv_sec - c0t.tv_sec) * 1e9 + (c1t.tv_nsec - c0t.tv_nsec);
          }
          if (k == 4 * WOKEN)
            WakeCpuNs = cn / k > loopNs[0] ? cn / k - loopNs[0] : 0;
          kill(pid, SIGKILL);
          if (waitpid(pid, &ws, 0) == pid && WIFEXITED(ws) && WEXITSTATUS(ws)) {
            errno = WEXITSTATUS(ws);
            what = "sendto";
            refused = 1;
            goto failed;
          }
          while (recv(fr, buf, sizeof (buf), 0) >= 0)
            ;
        }
        if (noWhy) {
          if (!retried++)
            goto woke;
          noTime = "a woken wait";
          noTwice = 1;
          goto closed;
        }
        CgNs = loopNs[0];
        ClkNs = loopNs[1];
        FailNs = loopNs[2];
        WriteNs = loopNs[3];
        FmtNs = loopNs[4];
        PairNs = loopNs[7];
        timed = fam + 1;
        goto waitDone;

        /* the wait this region times: acUDP's loop's call, a select of
         * the bound socket for wu us, wr what it returns */
waitCall:
        FD_ZERO(&rd);
        FD_SET(fr, &rd);
        st.tv_sec = wu / 1000000;
        st.tv_usec = wu % 1000000;
        wr = select(fr + 1, &rd, 0, 0, &st);
        if (waitBack)
          goto waited1;
        goto waited0;
waitDone:
        ;
      }
      goto closed;
failed:
      famErr[fam] = errno;
      famCall[fam] = what;
closed:
      /* a family that fails at a call before acUDP's loop is timed
       * (socket, SO_RCVTIMEO, bind, getsockname, fcntl) leaves it to the
       * next; a refused send, as a call failing for want of memory
       * (ENOBUFS, ENOMEM), ends the loop, as does the family timed */
      if (fr >= 0)
        close(fr);
      if (fs >= 0)
        close(fs);
      if (timed || tooLong || noTime || refused || famErr[fam] == ENOBUFS || famErr[fam] == ENOMEM)
        break;
    }
  }
  if (tooLong) {
    fprintf(stderr, "acSize: a datagram of %u bytes does not cross this host's loopback (macOS bounds a UDP"
                    " datagram by net.inet.udp.maxdgram, 9216 by default): a smaller -d\n", par.dgramMax);
    return (1);
  }
  /* a figure untimed, or no family timed: no declaration from a cost
   * left uncharged */
  if (noTime) {
    fprintf(stderr, "acSize: %s could not be timed%s: %s%s%s%s\n", noTime, noTwice ? " on the loopback, tried twice"
            : "", noWhy, noTimeErr ? ": " : "", noTimeErr ? strerror(noTimeErr) : "", noTimeErr == ENOBUFS
            || noTimeErr == ENOMEM ? ": this host's network memory is taken, as by another measurement at once: run"
            " one at a time" : "");
    return (1);
  }
  if (!timed) {
    for (i = 0; i < 2; ++i)
      if (famCall[i])
        fprintf(stderr, "acSize: on the %s loopback, %s failed%s%s%s\n", i ? "IPv6" : "IPv4", famCall[i],
                famErr[i] ? ": " : "", famErr[i] ? strerror(famErr[i]) : "", famErr[i] == ENOBUFS || famErr[i]
                == ENOMEM ? ": this host's network memory is taken, as by another measurement at once: run one at"
                " a time" : "");
    fprintf(stderr, "acSize: acUDP's loop could not be timed on the loopback\n");
    return (1);
  }
  /* the timed sizes' buffers, for the longest message the seats admit
   * at these inputs with no loss, the longest at any -W, answer or path */
  p = par;
  p.lossPct = 0;
  p.retention = ULONG_MAX;
  p.abandon = 100000;
  if (acDerive(&p))
    goto refused;
  if (msgLen > p.msgMax) {
    printf("no declaration: -u %u is past the longest message the seats admit at these inputs with no loss, %u"
           " bytes\n", msgLen, p.msgMax);
    return (1);
  }
  rLen = n - 1;
  u = (p.msgMax + 1024UL) / p.T + 1;
  mh.a = par.sign->alloc, mh.i = par.sign->init, mh.u = par.sign->update, mh.f = par.sign->final, mh.d = sizeFree;
  mh.h = par.sign->h;
  sh.a = rh.a = par.commit->alloc, sh.i = rh.i = par.commit->init, sh.u = rh.u = par.commit->update;
  sh.f = rh.f = par.commit->final, sh.d = rh.d = sizeFree;
  sh.h = rh.h = par.commit->h;
  mc.h = &mh;
  mc.s = par.mlsS;
  keyBytes = mlsPrSz(&mc);
  memset(&one, 0, sizeof (one));
  memset(three, 0, sizeof (three));
  if (!(msg = malloc(p.msgMax)) || !(cmp = malloc(p.msgMax + 1024)) || !(out = malloc(p.T * u))
   || !(shards = calloc(rLen, u)) || !(w = malloc(p.T * u)) || !(rsw = malloc(RS_WORK_SIZE(p.T)))
   || !(sssw = malloc(sssMkWaSz(sh.h, rLen) + rsecMkWaSz(rh.h, rLen)))
   || !(pf = malloc(sssMkPfSz(sh.h, rLen) + rsecMkPfSz(rh.h, rLen)))
   || !(vf = malloc(sssMkVfSz(sh.h) + rsecMkVfSz(rh.h)))
   || !(ks = malloc(p.kdfMax)) || !(kmac = malloc(par.kdf->ktsize())) || !(h = par.commit->alloc())
   || !(key = malloc(keyBytes)) || !(sig = malloc(mlsSgSz(&mc))) || !(ew = malloc(mlsWaSz(&mc) + 4096UL + p.sigLen))
   || !(frm = malloc(2 + AC_HASH_MAX + 5 + 4 + 256UL * p.shard)) || !(psk = malloc((n > 9 ? n : 9) * AC_PSK))
   || !(dgs = malloc(FRMDG * (par.dgramMax + 2UL))) || !(dgLen = malloc(FRMDG * sizeof (*dgLen))))
    goto nomem;
  arc4random_buf(msg, p.msgMax);
  arc4random_buf(psk, (n > 9 ? n : 9) * AC_PSK);
  arc4random_buf(Gate, sizeof (Gate));
  arc4random_buf(key, keyBytes);
  arc4random_buf(share, sizeof (share));
  arc4random_buf(leaf, sizeof (leaf));
  arc4random_buf(info, sizeof (info));
  memset(mac, 0, sizeof (mac));
  par.kdf->kinit(kmac, psk, 32);
  memset(&cb, 0, sizeof (cb));
  cb.chain = chain;
  cb.message = message;
  cb.released = released;
  cb.send = send1;
  cb.random = random1;
  cb.propose = propose;

  /* a signature: a key, one under it and its check */
  tKey = tSign = tVrfy = 0;
  mc.r = key;
  TIME(tKey, arc4random_buf(key, keyBytes); cp[0] = mlsHash(&mc, ew));
  TIME(tSign, mlsSign(&mc, mac, sig, 1));
  TIME(tVrfy, mlsExtract(&mh, ew, mac, sig));

  /*
   * Three seats in this process, their datagrams handed over in memory,
   * on a chain of empty turns: what a row costs a seat said and taken,
   * the library's work on it, its proofs, its framing and the passes
   * among them, as the CPU of the links past the first less their
   * signatures, over the rows said, the abandon long, so none is let go.
   * The clock given is the test's, the ticks past it
   */
  p = par;
  p.n = 3;
  p.t = 0;
  p.mlsS = 4;
  p.bwLimit = 1000000000;
  p.lossPct = p.burstMs = p.delayMs = p.igrTable = 0;
  p.hostMs = 100000;
  p.rowHostMs = 10000;
  p.abandon = 100000;
  p.retention = ULONG_MAX;
  if (acDerive(&p)) {
    fprintf(stderr, "acSize: the three seats timed do not derive\n");
    return (1);
  }
  p.retention = p.recMax;
  for (i = 0; i < 3; ++i) {
    cb.ctx = three + i;
    three[i].all = three;
    p.self = i;
    if (!(three[i].ac = acInit(&p, &cb)))
      goto nomem;
  }
  for (i = 0; i < 3; ++i)
    for (k = 0; k < 3; ++k)
      if (k != i && acDeal(three[i].ac, k, psk + (i < k ? i * 3 + k : k * 3 + i) * AC_PSK, acPub(three[k].ac)))
        goto nomem;
  now = 1000000;
  for (i = 0; i < 3; ++i)
    if (acGo(three[i].ac, genesis, now))
      goto nomem;
  tPass = tRow = rowsN = 0;
  for (c0 = 0, f = 0; f < ROWS1; ) {
    for (i = 0; i < 3; ++i) {
      s = three + i;
      acWork(s->ac, now);
      if ((g = s->head)) {
        if (!(s->head = g->next))
          s->tail = 0;
        acInput(s->ac, g->b, g->len, now);
        free(g);
      }
    }
    now += 20;
    if (three[0].folds <= f || three[1].folds <= f || three[2].folds <= f)
      continue;
    ++f;
    if (f != ROWS0 && f != ROWS1)
      continue;
    tRow = cpuUs() - c0 - tRow;
    for (z = 0, i = 0; i < 3; ++i) {
      acCounters(three[i].ac, &ctr);
      for (k = 0; k < 3; ++k)
        for (c = 0; c < 4; ++c)
          for (x = 0; x < AC_KIND_BESIDE; ++x)
            z += ctr.said[k][c][x];
    }
    rowsN = z - rowsN;
    if (f == ROWS0) {
      c0 = cpuUs();
      tRow = 0;
    }
  }
  tRow = (tRow - 3 * (ROWS1 - ROWS0) * (tSign + 4 * tVrfy)) / rowsN;
  if (tRow < 0)
    tRow = 0;
  for (i = 0; i < 3; ++i) {
    acFree(three[i].ac);
    while ((g = three[i].head)) {
      three[i].head = g->next;
      free(g);
    }
  }

  /*
   * The declaration, settled in passes: -W and -S size the parity and
   * so the longest message under a loss, and those the work.  Each pass
   * times the pieces at its sizes and takes the least -W and the
   * largest -S; one whose sizes are the last's ends them
   */
  sDecl = UNFLOORED;
  rowDecl = 1;
  mLen = 0;
  memset(fDg, 0, sizeof (fDg));
  for (pass = 0; ; ++pass) {
    par.hostMs = sDecl;
    par.rowHostMs = rowDecl;
    par.delayMs = halfRt;
    p = par;
    p.retention = ULONG_MAX;
    p.abandon = 100000;
    if (acDerive(&p))
      goto settled;
    if (p.tickMs == UINT_MAX || p.legTickMs == UINT_MAX) {
      printf("no declaration: at -W %u -S %u the path's delay, half the -P %lu given, with this host's answer and the"
             " wire's own send, passes the longest wait before a re-send a seat holds, %u ms\n", par.bwLimit, sDecl,
             roundTrip, UINT_MAX);
      return (1);
    }
    if (msgLen > p.msgMax) {
      printf("no declaration: -u %u is past the longest message the seats admit at -W %u -L %u -S %u, %u bytes\n",
             msgLen, p.bwLimit, p.delayMs, p.hostMs, p.msgMax);
      return (1);
    }
    /* the one seat of the deployment, for its parity, its memory and
     * its pass: made, dealt and started, its datagrams going nowhere */
    p.retention = p.recMax;
    p.self = 0;
    cb.ctx = &one;
    memset(&one, 0, sizeof (one));
    Mem = Ring = PosMem = 0;
    PosLeft = -1;
    RingAsk = p.retention;
    PosAsk = p.msgMax;
    Counted = 1;
    if (!(probe = acInit(&p, &cb)))
      goto nomem;
    for (k = 1; k < n; ++k)
      if (acDeal(probe, k, psk, acPub(probe)))
        goto nomem;
    now = 1000000;
    if (acGo(probe, genesis, now))
      goto nomem;
    Counted = 0;
    memDealt = Mem - Ring;
    Rule = probe;

    /* each kind of message's data shards, repair shards, its bytes on
     * the wire at the pace it leaves, and the chance its train is lost */
    tag = 5 + p.commitSz;
    x = mLen;
    mLen = msgLen ? msgLen : p.msgMax;
    cLen = hufEncode(cmp, p.msgMax + 1024, msg, mLen);
    sLen = (cLen + p.T - 1) / p.T;
    again = x != mLen;
    len[0] = sLen + p.hmacSz;
    len[1] = p.unitFixed + p.hmacSz;
    len[2] = p.hmacSz;
    for (f = 0; f < 3; ++f) {
      kOf[f] = (len[f] + p.shard - 1) / p.shard;
      k = acParity(probe, f < 2 ? AC_CLS_LEG : AC_CLS_ACS, f < 2 ? AC_KIND_BESIDE : AC_KIND_READY, kOf[f]);
      if (!pass || k != mOf[f])
        again = 1;
      mOf[f] = k;
      fBytes[f] = (kOf[f] + k) * (f < 2 ? par.dgramMax - p.shard + (len[f] + kOf[f] - 1) / kOf[f] + (double)IPUDP
                                        : tag + FRMHDR + p.hmacSz + HALFSIPHASH_HSH_SZ + (double)IPUDP);
      /* P(Bin(k + m, p) > m) */
      z = par.lossPct / 100.0;
      for (lost[0] = 1, i = 1; i <= kOf[f] + k; ++i) {
        for (lost[i] = 0, j = i; j; --j)
          lost[j] = lost[j] * (1 - z) + lost[j - 1] * z;
        lost[0] *= 1 - z;
      }
      for (fFail[f] = 0, j = k + 1; j <= kOf[f] + k; ++j)
        fFail[f] += lost[j];
    }

    if (again) {
      /* the message: packed, dispersed and back, its commitments, its
       * cipher, its hash, each as ac.c runs it */
      memset(shards, 0, (unsigned long)rLen * sLen);
      memcpy(shards, cmp, cLen);
      for (i = 0; i < rLen; ++i) {
        up[i] = shards + (unsigned long)i * sLen;
        cp[i] = up[i];
      }
      tEnc = tDec = tPack = tUnpack = tKs = tHash = tTree = tShare = tLeaf = 0;
      TIME(tPack, hufEncode(cmp, p.msgMax + 1024, msg, mLen));
      TIME(tUnpack, hufDecode(out, 0, cmp, cLen); hufDecode(out, mLen, cmp, cLen));
      if (rLen > p.T)
        TIME(tEnc, rsecEncode(cp, up + p.T, sLen, p.T, rLen - p.T));
      /* from the last T shards, the fewest data shards among them */
      for (i = 0; i < p.T; ++i) {
        ip[i] = rLen - p.T + i;
        cp[i] = up[ip[i]];
        dp[i] = w + (unsigned long)i * sLen;
      }
      TIME(tDec, rsecDecode(cp, ip, dp, sLen, p.T, rLen - p.T, rsw));
      TIME(tKs, for (u = 0; u < (unsigned long)p.T * sLen; u += x) {
        x = p.T * (unsigned long)sLen - u < p.kdfMax ? p.T * (unsigned long)sLen - u : p.kdfMax;
        par.kdf->hkdf(share, 32, info, p.commitSz + 5, ks, x);
        for (j = 0; j < x; ++j)
          w[u + j] ^= ks[j];
      });
      TIME(tHash, par.commit->init(h); par.commit->update(h, msg, mLen); par.commit->final(h, mac));
      for (i = 0; i < rLen; ++i)
        cp[i] = up[i];
      TIME(tTree, rsecMkHash(&rh, cp, sLen, rLen, sssw); for (i = 0; i < rLen; ++i) rsecMkProof(&rh, rLen, i, sssw, pf));
      /* one part's check against that tree: its shard's leaf, then
       * below, with its share's, its points and its two masks */
      TIME(tLeaf, rsecMkExtract(&rh, cp[0], sLen, 0, rLen, pf, vf));
      /* the key's shares: the points need not differ to be timed */
      for (i = 0; i < n; ++i)
        pts[i] = i;
      for (i = 0; i < p.T; ++i) {
        ip[i] = 255 - i;
        up[i] = share + i * 32;
      }
      for (i = 0; i < rLen; ++i) {
        dp[i] = share + (AC_SEATS + i) * 32;
        cp[i] = leaf + i * MVAL;
      }
      TIME(tShare, par.kdf->hkdf(share, 16, info, 2, ks, p.kdfMax); sss(ip, pts + 1, up, dp, p.T, rLen, 32);
           sssMkHash(&sh, pts[0], pts + 1, cp, MVAL, rLen, sssw);
           for (i = 0; i < rLen; ++i) sssMkProof(&sh, rLen, i, sssw, pf));
      z = 0;
      TIME(z, par.kdf->hkdf(share, 16, info, 2, ks, p.kdfMax); par.kdf->hkdf(psk, 64, info, p.commitSz + 2, ks, 64);
           par.kdf->hkdf(psk, 64, info, p.commitSz + 2, ks, 64);
           sssMkExtract(&sh, pts[0], pts[1], cp[0], MVAL, 0, rLen, pf, vf));
      tLeaf += z;

      /* a message's proof, at each kind's length, and the framer's
       * work on it, its repair shards among it, with as many messages
       * in its table as an exchange leaves there while its parts take
       * turns, each not yet due but those timed; what the declared loss
       * takes never reaches the ingress.  A row meets a round's: an
       * INITIAL, an ECHO and a READY of every seat's broadcast to every
       * other seat; last, a row at the three seats its price is of */
      for (g3 = 0; g3 < 4; ++g3) {
        f = g3 < 3 ? g3 : 2;
        if (g3 < 3)
          TIME(tMacP[f], par.kdf->khmac(kmac, frm, tag + len[f] - p.hmacSz, mac));
        occ = g3 < 2 ? rLen * rLen : g3 == 2 ? 3 * n * (n - 1) : 18;
        if (occ > EGR)
          occ = EGR;
        Rule = g3 < 3 ? probe : 0;      /* the three seats' chain declares no loss */
        RuleCls = f < 2 ? AC_CLS_LEG : AC_CLS_ACS;
        RuleKind = f < 2 ? AC_KIND_BESIDE : AC_KIND_READY;
        trains = FRMDG / 2 / (kOf[f] + mOf[f]);
        if (trains > EGR / 2)
          trains = EGR / 2;
        if (f == 2 && trains > occ / 3)
          trains = occ / 3;
        if (!trains)
          trains = 1;
        memset(&egr, 0, sizeof (egr));
        memset(&igr, 0, sizeof (igr));
        egr.realloc = igr.realloc = frmRealloc;
        egr.free = igr.free = free;
        egr.dtgHashSign = gateSign;
        igr.dtgHashVrfy = gateVrfy;
        egr.parity = igr.parity = rule;
        egr.dgramMax = igr.dgramMax = par.dgramMax;
        egr.tagSize = igr.tagSize = tag;
        egr.dtgHashSize = igr.dtgHashSize = HALFSIPHASH_HSH_SZ;
        egr.tableSize = EGR;
        igr.tableSize = p.igrTable;
        igr.tagOwner = 2;
        if (!rsecFrmEgrInit(&egr) || !rsecFrmIgrInit(&igr))
          goto nomem;
        memset(frm, 0, 2 + tag + 4);
        arc4random_buf(frm + 2 + tag + 4, len[f]);
        frm[0] = 1;
        now = 1000000;
        frm[6] = 1;
        /* a wait past what is timed, its whole train within a quarter of
         * a 32-bit clock */
        frm[3 + tag] = 0x3f;
        for (i = 0; i + trains < (f < 2 ? EGR : occ) && i < occ; ++i) {
          frm[1] = frm[3] = 1 + i % (g3 < 3 ? rLen : 2);
          frm[7] = i;
          if (rsecFrmEgrPut(&egr, frm, 2 + tag + 4 + p.hmacSz, now) != 1)
            goto nomem;
        }
        frm[6] = 0;
        frm[3 + tag] = 0;
        frm[5 + tag] = 1;
        for (x = 0; x < 3; ++x) {
          double tp;
          double ti;

          frm[8] = x;
          c0 = cpuUs();
          for (i = 0; i < trains; ++i) {
            frm[1] = frm[3] = 1 + i % (g3 < 3 ? rLen : 2);
            frm[7] = i;
            if (rsecFrmEgrPut(&egr, frm, 2 + tag + 4 + len[f], now) != 1)
              goto nomem;
          }
          for (j = 0; ; ++j) {
            const unsigned char *b;
            unsigned long due;

            now += 100;
            rsecFrmEgrDue(&egr, &due);
            if (!(k = rsecFrmEgrGet(&egr, now, &b)) || j == FRMDG)
              break;
            memcpy(dgs + j * (par.dgramMax + 2UL), b, dgLen[j] = k);
            rsecFrmEgrSent(&egr, now);
          }
          tp = (double)(cpuUs() - c0) / trains;
          fDg[g3] = (double)j / trains;
          for (i = 0; i < j; ++i)
            if (par.lossPct && g3 < 3 && (RNG(), Rng % 100 < par.lossPct))
              dgLen[i] = 0;
          c0 = cpuUs();
          for (i = 0; i < j; ++i)
            if (dgLen[i]) {
              const unsigned char *b;
              unsigned char *m;

              b = dgs + i * (par.dgramMax + 2UL);
              rsecFrmIgrPut(&igr, b, b + 2, dgLen[i] - 2);
              while ((m = rsecFrmIgrGet(&igr, &k)))
                free(m);
            }
          ti = (double)(cpuUs() - c0) / trains;
          if (!x || tp < fPut[g3])
            fPut[g3] = tp;
          if (!x || ti < fGet[g3])
            fGet[g3] = ti;
        }
        rsecFrmEgrFini(&egr);
        rsecFrmIgrFini(&igr);
      }
      /* a pass of the deployment's own seat that finds nothing to do */
      TIME(tPass, acWork(probe, now));
    }

    /*
     * A link whose every seat proposes, at one seat.  Its rows: each
     * round of every agreement a broadcast of every seat, each value's
     * broadcast and each exchange's, an INITIAL from its initiator to
     * the others, an ECHO and a READY from every seat to every other,
     * and the replies those draw.  Its parts: this seat's own to every
     * other, then its share of every other's to all but that one, a
     * data part and a signature part each.  As many in as out
     */
    nD = n;
    parts = (nD - 1) * (nD - 1);
    rowsN = (ROUNDS * nD * (nD - 1) + (nD - 1) + parts)
          + (2.0 + REPLIES) * (ROUNDS * nD * nD * (nD - 1) + nD * (nD - 1) + nD * parts);
    /* those of a value's broadcast and an exchange carry the value */
    rowBytes = rowsN * fBytes[2] + p.commitSz * ((nD - 1) + parts + (2.0 + REPLIES) * (nD * (nD - 1) + nD * parts));
    wireOnce = (parts * (fBytes[0] + fBytes[1]) + rowBytes) * 8;
    wire = (parts * (fBytes[0] / (1 - fFail[0]) + fBytes[1] / (1 - fFail[1])) + rowBytes / (1 - fFail[2])) * 8;
    /* a round's rows to one seat leave together, as many as a datagram
     * holds */
    x = (par.dgramMax - HALFSIPHASH_HSH_SZ) / (tag + FRMHDR + p.hmacSz);
    if (x > n)
      x = n;
    if (!x)
      x = 1;
    partDg = parts * (fDg[0] / (1 - fFail[0]) + fDg[1] / (1 - fFail[1]));
    dgN = partDg + rowsN * (1 + mOf[2]) / x;

    asmUs = tDec + tUnpack + 2 * tKs + tHash + tPack + tEnc + tTree + tShare;
    nextUs = tHash + 2 * tPack + tKs + tEnc + tTree + tShare + tSign;
    if (nextUs < tKey + tSign)
      nextUs = tKey + tSign;
    holdUs = (nD - 1) * asmUs + nextUs;
    cpuBig = nD * (tEnc + tHash + tTree + tShare + tPack) + tPack + (nD - 1) * (tDec + tUnpack) + (2 * nD - 1) * tKs
           + parts * tLeaf;
    cpuFrm = parts * ((2 * tMacP[0] + fPut[0] + fGet[0]) / (1 - fFail[0]) + (2 * tMacP[1] + fPut[1] + fGet[1]) / (1 - fFail[1]));
    rowUs = fPut[2] + fGet[2] - fPut[3] - fGet[3];
    rowUs = tRow + (rowUs > 0 ? rowUs : 0);
    cpuRow = rowsN * rowUs / (1 - fFail[2]);
    cpuSig = tSign + parts * tVrfy + tKey / (1U << par.mlsS);
    cpuSys = (dgN * PairNs + 2 * dgN * (2 * CgNs + ClkNs) + ((nD + 2) * p.commitSz * FmtNs + WriteNs)
              + (nD - 1) * (2.0 * p.commitSz * FmtNs + WriteNs)) / 1e3;

    /* what leaves is paced and what arrives is paced by its sender, so
     * a seat within its bandwidth waits for each: the sockets found
     * empty, the wait and its wake */
    cpuWait = 2 * dgN * (2.0 * FailNs + WaitCpuNs + WakeCpuNs) / 1e3;

    /* the bandwidth: the share of the CPU given over what a link costs,
     * a pass for each datagram of the parts said and taken with the work
     * of each call.  The links live at once add nothing to it: a row goes
     * to its own */
    cpuPass = 2 * partDg * tPass;
    cpu = cpuBig + cpuFrm + cpuRow + cpuSig + cpuPass + cpuSys + cpuWait;
    keeps = wire * 1e6 / cpu * keep / 100;
    z = keeps < par.bwLimit ? keeps : par.bwLimit;
    if (z < 1) {
      printf("no declaration: this host keeps less than a bit a second\n");
      return (1);
    }

    /* the answer: the run of calls the host makes back to back, over its
     * share of the CPU; and, half, since a tick counts the answer
     * twice, the wire time a value's broadcast can take that the tick
     * does not count: the talk lets a value wait behind at most the
     * tick's own send of what was said before it, then the step itself,
     * with a link's rows among it */
    p = par;
    p.bwLimit = z;
    p.hostMs = UNFLOORED;
    p.rowHostMs = 1;
    p.delayMs = 0;
    p.retention = ULONG_MAX;
    p.abandon = 100000;
    if (acDerive(&p))
      goto settled;
    tick0 = p.tickMs - 2.0 * UNFLOORED;
    wireStep = (nD - 1) * (fBytes[0] + fBytes[1]) * 8;
    lack = parts * (fBytes[0] + fBytes[1]) * 8000 / z;
    if (lack > tick0)
      lack = tick0;
    lack += (wireStep + rowBytes * 8) * 1000 / z - tick0;
    if (lack < 0)
      lack = 0;
    /* us over a percent, as ms, rounded up; a millisecond at the least
     * to a row, 0 declaring hostMs (ac.h) */
    z = rowsN * rowUs / ROUNDS;
    if (holdUs / 10 / keep + lack / 2 + z / 10 / keep + 3 >= UINT_MAX) {
      fprintf(stderr, "acSize: this host's answer passes what a declaration holds\n");
      return (1);
    }
    cpuMs = holdUs / 10 / keep;
    cpuMs += cpuMs < holdUs / 10 / keep;
    wireMs = lack / 2;
    wireMs += wireMs < lack / 2;
    rowMs = z / 10 / keep;
    rowMs += rowMs < z / 10 / keep;
    again = p.bwLimit != par.bwLimit;
    par.bwLimit = p.bwLimit;
    if (!pass || cpuMs + wireMs > sDecl) {
      sDecl = cpuMs + wireMs;
      cpuDecl = cpuMs;
      wireDecl = wireMs;
      again = 1;
    }
    if (rowMs > rowDecl) {
      rowDecl = rowMs;
      again = 1;
    }
    if (verbose)
      printf("pass %u: -W %u -S %u/%u, messages of %u bytes, %u and %u shards a data part, %u and %u a signature's\n",
             pass + 1, par.bwLimit, sDecl, rowDecl, mLen, kOf[0], mOf[0], kOf[1], mOf[1]);
    if (!again || pass == 3)
      break;
    acFree(probe);
  }
  par.hostMs = sDecl;
  par.rowHostMs = rowDecl;
  goto declare;

settled:
  printf("no declaration: the seats refuse -W %u -S %u, this host's answer\n", par.bwLimit, sDecl);
  return (1);

  /* the least -A the seats accept at par's -W, answer and path, at a retention
   * that refuses nothing */
least:
  for (k = 1;; ++k) {
    p = par;
    p.abandon = k;
    p.retention = ULONG_MAX;
    if (!acDerive(&p))
      break;
    if (k == 100000) {
      if (leastTo)
        goto settled;
      goto refused;
    }
  }
  aLeast = k;
  if (leastTo)
    goto leastDecl;
  goto leastStart;

declare:
  /* the abandon: at t > 0 twice the least the seats accept there, one
   * agreement with a member gone running every patience out in full
   * (ac.h acPar.abandon); at t = 0, where each needs every seat, the
   * least, raised for the loss.  The retention one record of the
   * longest: what one buys, how long a seat can be away, is the
   * operator's (README) */
  leastTo = 1;
  goto least;
leastDecl:
  par.abandon = par.t ? 2 * aLeast : aLeast;
  p = par;
  p.retention = ULONG_MAX;
  if (acDerive(&p))
    goto settled;
  if (!par.t && par.lossPct) {
    /* every seat's abandon is a seat lost, which t cannot cover.  An
     * abandon counts every sweep since its machine's start, an
     * agreement's and an exchange's each at its own cadence, so a
     * machine is let go where its sweeps with no loss and its retries
     * pass the abandon: with no loss an agreement ends within the tick
     * its values take and a base tick a round, and an exchange within
     * its own.  Its retries are those of its longest chain of steps, the
     * one-way crossings of K_ACS0 or K_LEG0, and the retries of a chain
     * add, each counted a whole sweep of the abandon.  A crossing's first
     * send fails where any of the n - 1 trains it needs fails (at t = 0
     * none is spare), at the likeliest failure of a row or a part of any
     * length; a retry is a re-send its receiver must see and answer.  The
     * receiver's framer delivers a re-send of a train it delivered only
     * at a fragment at an index it holds (rsecFrm.h), so of a row (one
     * data shard, m parity) holding J of its first send's 1 + m, the
     * re-send is seen unless all J of those indices are lost again,
     * 1 - p^J, J ~ Bin(1 + m, 1 - p) given J >= 1, at the row least
     * likely to be seen, and its answer then fails as a first send does.
     * A part's re-send is taken as a fresh train's.  The least abandon is
     * raised until the chance that any agreement or exchange of LINKS0
     * links, at any seat, is let go so, a union over them, is under 1 in
     * 100 */
    double *da;
    double *dl;
    double agrs;
    double legs;
    double fr;
    double sn;
    double q0;
    double qr;
    double sa;
    double ta;
    double tl;
    double lp;
    unsigned int ba;
    unsigned int bl;
    unsigned int kn;
    unsigned int r;

    lp = par.lossPct / 100.0;
    for (fr = 0, sn = 1, c = 0; c < 4; ++c)
      for (kn = 0; kn < 3 + ((c == AC_CLS_RCV && (n + 7) / 8 + n * p.commitSz > p.shardMax
                              ? (n + 7) / 8 + n * p.commitSz : p.shardMax) + (p.hmacSz + p.shard - 1)) / p.shard; ++kn) {
        int m;

        k = kn < 3 ? 1 : kn - 2;
        if (k > 256 || (m = acParity(probe, c, kn < 3 ? kn : AC_KIND_BESIDE, k)) < 0 || k + m > 256)
          continue;
        for (lost[0] = 1, i = 1; i <= k + m; ++i) {
          for (lost[i] = 0, j = i; j; --j)
            lost[j] = lost[j] * (1 - lp) + lost[j - 1] * lp;
          lost[0] *= 1 - lp;
        }
        for (z = 0, j = m + 1; j <= k + m; ++j)
          z += lost[j];
        if (z > fr)
          fr = z;
        if (kn < 3 && lost[k + m] < 1) {
          double pj;

          for (z = 0, j = 0; j < k + m; ++j) {
            for (pj = 1, i = 0; i < k + m - j; ++i)
              pj *= lp;
            z += lost[j] * (1 - pj);
          }
          if ((z /= 1 - lost[k + m]) < sn)
            sn = z;
        }
      }
    for (q0 = 1, kn = 0; kn + 1 < n; ++kn)
      q0 *= 1 - fr;
    q0 = 1 - q0;
    qr = 1 - sn * (1 - fr);
    if (qr >= 1) {
      printf("no declaration: at t = 0 the loss given leaves no re-send a chance to be seen, at any -A\n");
      return (1);
    }
    agrs = LINKS0 * nD;
    legs = agrs * parts;
    ba = (ROUNDS * p.baseTickMs - 1) / p.tickMs + 2;
    bl = 2;
    if (!(da = malloc(2 * RETRYMAX * sizeof (*da))))
      goto nomem;
    dl = da + RETRYMAX;
    for (r = 0; r < RETRYMAX; ++r)
      da[r] = dl[r] = !r;
    for (kn = 0; kn < K_ACS0; ++kn)
      for (sa = 0, r = 0; r < RETRYMAX; ++r) {
        z = da[r];
        da[r] = (1 - q0) * z + q0 * (1 - qr) * sa;
        sa = qr * sa + z;
        if (kn < K_LEG0)
          dl[r] = da[r];
      }
    aRun = aLeast;
    for (ta = tl = 0, r = 0; r < RETRYMAX && r + ba < aRun; ++r)
      ta += da[r];
    for (r = 0; r < RETRYMAX && r + bl < aRun; ++r)
      tl += dl[r];
    for (; agrs * (1 - ta) + legs * (1 - tl) >= 0.01; ++aRun) {
      if (aRun + 1 >= ba + RETRYMAX || aRun + 1 >= bl + RETRYMAX || aRun >= 100000) {
        printf("no declaration: at t = 0 the loss given asks -A past %u before the chance that an agreement or an"
               " exchange is let go at its abandon is under 1 in 100\n", aRun);
        return (1);
      }
      if (aRun >= ba)
        ta += da[aRun - ba];
      if (aRun >= bl)
        tl += dl[aRun - bl];
    }
    free(da);
    par.abandon = aRun;
  }
  p = par;
  p.retention = ULONG_MAX;
  if (acDerive(&p))
    goto settled;
  par.retention = p.recMax;
  p = par;
  if (acDerive(&p))
    goto settled;
  /* -u at the declaration itself */
  if (msgLen > p.msgMax) {
    printf("no declaration: -u %u is past the longest message the seats admit at -W %u -L %u -S %u, %u bytes\n", msgLen,
           p.bwLimit, p.delayMs, p.hostMs, p.msgMax);
    return (1);
  }

  /* the links live at once at the declared bandwidth and abandon */
  perLive = wireOnce * 1e6 / par.bwLimit;
  windowUs = p.abandon * ((p.legTickMs + p.tickMs - 1UL) / p.tickMs * p.tickMs * 1000.0);
  if (windowUs / perLive >= ULONG_MAX / 4 + 1) {
    printf("no declaration: the links in progress at once pass what a long holds here\n");
    return (1);
  }
  nLive = (unsigned long)(windowUs / perLive) + 2;

  printf("this host, for this deployment:\n");
  printf("  bandwidth: a link of the chain, every seat proposing %u byte%s, incompressible, costs a seat %.1f ms of this"
         " host's CPU, %.1f ms a message, and %.0f bits on the wire each way, IP and UDP headers and the protocol's own"
         " traffic counted: at %u%% of the CPU (-c) it keeps %.0f bits/s\n", mLen, mLen == 1 ? "" : "s", cpu / 1e3,
         cpu / 1e3 / n, wire, keep, keeps);
  if (par.lossPct)
    printf("     under the declared loss, %u%% of datagrams lost: with nothing lost, %.0f bits\n", par.lossPct, wireOnce);
  if (verbose) {
    printf("     a link's tables, as its launch allocates them: %lu bytes\n", PosMem);
    printf("     the CPU, ms: the messages' codes, hashes, trees and ciphers %.1f; their parts' proofs and framing %.1f;"
           " %.0f rows %.1f; signatures %.1f; passes %.1f; system calls and reports %.1f; waits %.1f\n", cpuBig / 1e3,
           cpuFrm / 1e3, rowsN, cpuRow / 1e3, cpuSig / 1e3, cpuPass / 1e3, cpuSys / 1e3, cpuWait / 1e3);
    printf("     each piece, us: repair %.0f, decode %.0f, pack %.0f, unpack %.0f, cipher %.0f, hash %.0f, tree %.0f,"
           " shares %.0f, a part's checks %.1f; proofs %.2f and %.2f; framing out %.1f and %.1f, in %.1f and %.1f; a row"
           " %.2f, %.2f at three seats, the framer %.2f and %.2f of them; sign %.1f, verify %.1f, a key"
           " %.0f; a pass %.2f\n", tEnc, tDec, tPack, tUnpack, tKs,
           tHash, tTree, tShare, tLeaf, tMacP[0], tMacP[1], fPut[0], fPut[1], fGet[0], fGet[1], rowUs, tRow, fPut[2] + fGet[2],
           fPut[3] + fGet[3], tSign, tVrfy, tKey, tPass);
    printf("     each system call, ns: a send and a receive %lu, a clock read %lu and %lu, a failed receive %lu, a wait"
           " %lu, woken %lu, a report's write %lu, a hash's byte %lu; %.0f datagrams a link each way\n", PairNs, CgNs,
           ClkNs, FailNs, WaitCpuNs, WakeCpuNs, WriteNs, FmtNs, dgN);
  }
  printf("  latency: this host adds %u ms to each answer (-S): %u ms its CPU's, the %u assemblies a link's end can bring"
         " back to back and this seat's next message, at %u%% of the CPU, and %u ms the wire's, half of what a value's"
         " broadcast can wait behind and a tick does not count\n", sDecl, cpuDecl, n - 1, keep, wireDecl);
  printf("  sustains: %u bits/s (%s)\n", par.bwLimit, par.bwLimit < wGiven ? "what its CPU keeps" : "the -W given");
  printf("  adds: %u ms to the time on the wire before it answers, %u ms before it answers a row\n", sDecl, rowDecl);
  z = holdUs / 1e4 / keep * (par.bwLimit / 8.0);
  printf("  holds its loop: %.1f ms at the most, at %u%% of the CPU, in the calls a link's end can bring back to back, a"
         " datagram read between two, %.1f ms an assembly and the next message's launch; meanwhile the other %u seats"
         " can send it at most %.0f bytes at -W %u,"
         " (n - 1) x -W / 8 x that time, and %.0f where each sends to every other alike; they need a socket's buffer that"
         " holds them, or a lower -W, or a thread of the caller's that reads the socket and hands the datagrams to the"
         " thread that calls the seat\n", holdUs / 10 / keep, keep,
         (asmUs + nextUs) / 10 / keep, n - 1, (nD - 1) * z, par.bwLimit, z);
  /* the round trip's share: the waits with the path's delay in them,
   * and as they would be with none */
  if (!halfRt)
    printf("  the round trip: none given (-P): a seat waits %u ms before it sends anything again%s, %u ms in an"
           " exchange (each seat passing the others its share of a link's messages), what the wire and this"
           " host's answer make\n", p.tickMs, tick0 + 2.0 * sDecl < 50 ? " (the least the seats wait, 50 ms)" : "",
           p.legTickMs);
  else {
    /* at no delay the declared -A can be under the seats' least, a -B's
     * wait more sweeps of the shorter tick */
    q = p;
    q.delayMs = 0;
    q.abandon = 100000;
    q.retention = ULONG_MAX;
    if (!acDerive(&q))
      printf("  the round trip given: %lu ms, one way %lu ms: a seat waits %u ms before it sends anything again,"
             " %u ms in an exchange (each seat passing the others its share of a link's messages); with no distance"
             " between the hosts, %u and %u\n", roundTrip, halfRt, p.tickMs, p.legTickMs, q.tickMs, q.legTickMs);
  }
  printf("  the largest message: %u bytes, incompressible", p.msgMax);
  if (msgLen)
    printf("; every message is reckoned at %u byte%s (-u), and the declaration is for that load%s", msgLen,
           msgLen == 1 ? "" : "s", msgLen < p.msgMax ? ", not the largest" : "");
  printf("\n");
  printf("  signings per signing key: %u: one hands over to the next key, the other %u sign this seat's messages, a"
         " message or an empty turn each; a seat holds two keys, the one in use and the next, %lu bytes each\n",
         1U << p.mlsS, (1U << p.mlsS) - 1, keyBytes);
#ifdef BLOCK
  /*
   * The memory a seat needs with no seat away, its ring out: as made,
   * dealt and started, counted; what an assembly holds while it works;
   * and the links in progress, each kept an abandon of exchange sweeps
   * past its subset while the next come a link's time on the wire apart.
   * A link holds what its launch allocates, counted, then this seat's
   * own shards, every other's unit, and every other's share of every
   * other's, a Figure 1 machine each; and the parts of the one in hand
   * the framer's copy besides
   */
  if (!PosLeft) {
    memCall = memPos = memTrain = 0;
#define BLK(v, c, n) \
    do { \
      void *b_; \
 \
      if (!(b_ = malloc(n))) \
        goto nomem; \
      (v) += (double)(c) * BLOCK(b_); \
      free(b_); \
    } while (0)
    memPos = PosMem;
    BLK(memPos, 1, (unsigned long)rLen * sLen);
    BLK(memPos, 1, rLen * (MVAL + 2UL * p.pfSz));
    BLK(memPos, n, p.sigLen);
    BLK(memPos, rLen, sLen);
    BLK(memPos, rLen * (nD - 2), p.commitSz + (3 * p.commitSz > p.signSz ? 3 * p.commitSz : p.signSz) + sLen);
    BLK(memPos, rLen * nD, bracha87Fig1Sz(rLen, p.commitSz - 1, p.t + 1));
    BLK(memTrain, parts, 2 + tag + 4 + sLen + p.hmacSz);
    BLK(memTrain, parts, 2 + tag + 4 + p.unitFixed + p.hmacSz);
    BLK(memCall, 3, (unsigned long)p.T * sLen);
    BLK(memCall, 1, (rLen > p.T ? rLen - p.T : 1) * (unsigned long)sLen);
    BLK(memCall, 1, mLen);
    BLK(memCall, 1, rLen * (MVAL + 64UL));
    BLK(memCall, 1, RS_WORK_SIZE(p.T));
    BLK(memCall, 1, sssMkWaSz(sh.h, rLen));
    BLK(memCall, 1, rsecMkWaSz(rh.h, rLen));
    need = memDealt + memCall + memTrain + nLive * memPos;
    if (need >= ULONG_MAX / 2 + 1) {
      printf("no declaration: the least memory a seat of this deployment needs, %.0f bytes, passes what a long holds"
             " here\n", need);
      return (1);
    }
    printf("  memory a seat needs at least, no seat away: %.0f bytes: %lu as made (its tables and its two signing"
           " keys), %.0f working space, and what the links in progress hold, not counting the records kept for"
           " seats that return\n", need, memDealt, memCall);
    u = perLive / 1000;
    printf("     %.0f links in progress at once, one every %lu.%03lu s, each kept %.0f s after it is agreed (an"
           " abandon of exchange ticks, each its ticks whole); one holds %.0f bytes, two %.0f, each more past the"
           " first %.0f\n", nLive, u / 1000, u % 1000, windowUs / 1e6, memTrain + memPos, memTrain + 2 * memPos, memPos);
  } else
#endif
    printf("  memory a seat needs at least: not measured, this system giving acSize no size of an allocated"
           " block\n");
  /* what the operator's own sizing reads (README): the records a
   * retention holds for a seat away, each at most recMax, the others
   * agreeing a link, while it is away, no sooner than the patiences of
   * an agreement with a member gone run out, all in base ticks: six
   * rounds', and step 2's, ceil(tick / base) + 1 for each of its own,
   * the sweeps from a unit's send to the one a tick past it that says it
   * again.  The least, sweeps a base tick apart at the soonest, since a
   * link sooner is a record more; at this host's figures, which the
   * combined -W and -S move */
  if (par.t) {
    double away;

    away = (6.0 * p.rowPatience + (double)p.patience * ((p.tickMs - 1) / p.baseTickMs + 2)) * p.baseTickMs / 1e3;
    printf("  a seat away: the others keep a record a link, at most %u bytes, and agree a link every %.1f s"
           " at the least, at this host's waits: at these figures each MiB of retention holds %.1f s of a seat"
           " away\n", p.recMax, away, 1048576.0 * away / p.recMax);
  } else
    printf("  a seat away: at t = 0 nothing more is agreed until it is back: the others go on trying\n");
  printf("declare: -W %u -L %u -S %u/%u -D %u -d %u -R %lu -A %u -I %u", p.bwLimit, p.delayMs, p.hostMs, p.rowHostMs, par.lossPct,
         par.dgramMax, p.retention, p.abandon, p.igrTable);
  if (p.burstMs)
    printf(" -B %u", p.burstMs);
  printf(" -s %u %u %u\n", p.mlsS, n, par.t);
  printf("acPar: sign %s commit %s kdf %s mlsS %u n %u t %u bwLimit %u lossPct %u delayMs %u hostMs %u rowHostMs %u burstMs %u"
         " dgramMax %u retention %lu abandon %u igrTable %u\n", p.sign->name, p.commit->name, p.kdf->name, p.mlsS, p.n, p.t, p.bwLimit,
         p.lossPct, p.delayMs, p.hostMs, p.rowHostMs, p.burstMs, p.dgramMax, p.retention, p.abandon, p.igrTable);
  printf("  self: each seat's own number, 0 to n - 1, from the deal; every other field the same at every seat\n");
  printf("  suites: sign %s, commit %s, kdf %s, %u signings a key, as given (-H, -k, -s): these figures hold for"
         " these alone\n", p.sign->name, p.commit->name, p.kdf->name, 1U << p.mlsS);
  printf("  burstMs %u: %s\n", p.burstMs, p.burstMs ? "the -B given, the longest burst of loss: the seats wait it out"
         : "no burst of loss given");
  if (verbose) {
    printf("  derived from the acPar line: tickMs %u legTickMs %u baseTickMs %u patience %u rowPatience %u recMax %u\n",
           p.tickMs, p.legTickMs, p.baseTickMs, p.patience, p.rowPatience, p.recMax);
    printf("  the repair shards each train carries beside its data shards: a one-datagram message, its"
           " INITIAL, ECHO and READY, of an agreement %d, %d, %d, of a message's broadcast %d, %d, %d, of an"
           " exchange %d, %d, %d, of a recovery %d, %d, %d;", acParity(probe, AC_CLS_ACS, AC_KIND_INITIAL, 1),
           acParity(probe, AC_CLS_ACS, AC_KIND_ECHO, 1), acParity(probe, AC_CLS_ACS, AC_KIND_READY, 1),
           acParity(probe, AC_CLS_DIST, AC_KIND_INITIAL, 1), acParity(probe, AC_CLS_DIST, AC_KIND_ECHO, 1),
           acParity(probe, AC_CLS_DIST, AC_KIND_READY, 1), acParity(probe, AC_CLS_LEG, AC_KIND_INITIAL, 1),
           acParity(probe, AC_CLS_LEG, AC_KIND_ECHO, 1), acParity(probe, AC_CLS_LEG, AC_KIND_READY, 1),
           acParity(probe, AC_CLS_RCV, AC_KIND_INITIAL, 1), acParity(probe, AC_CLS_RCV, AC_KIND_ECHO, 1),
           acParity(probe, AC_CLS_RCV, AC_KIND_READY, 1));
    printf(" a message's signature part, %u data shards, %d in a broadcast, %d in an exchange and %d in a"
           " recovery; a message's data part, %u data shards, %d, %d and %d\n", kOf[1],
           acParity(probe, AC_CLS_DIST, AC_KIND_BESIDE, kOf[1]), acParity(probe, AC_CLS_LEG, AC_KIND_BESIDE, kOf[1]),
           acParity(probe, AC_CLS_RCV, AC_KIND_BESIDE, kOf[1]), kOf[0], acParity(probe, AC_CLS_DIST, AC_KIND_BESIDE, kOf[0]),
           acParity(probe, AC_CLS_LEG, AC_KIND_BESIDE, kOf[0]), acParity(probe, AC_CLS_RCV, AC_KIND_BESIDE, kOf[0]));
  }
  if (p.bwLimit < wGiven)
    printf("  -W %u: what %u%% of this host's CPU keeps, under the %u given\n", p.bwLimit, keep, wGiven);
  else
    printf("  -W %u: the -W given, the least uplink along any path\n", p.bwLimit);
  printf("  -S %u: this host's answer, its CPU's and the wire's (above)\n", sDecl);
  printf("  -S past the slash, %u: this host's answer to a row, a round's message with nothing beside it: the CPU of one"
         " round's rows\n", rowDecl);
  printf("  -L %u: %s\n", p.delayMs, halfRt ? "half the round trip given, the path's one-way delay, the same at every"
         " host" : "no round trip given (-P), so no path's delay");
  printf("  -D %u: the average loss given, as if each datagram were lost alone: it sizes the repair data each"
         " message carries, more on a longer message and where one lost would wait longer to be sent again, and"
         " the longest message, %u bytes\n", par.lossPct, p.msgMax);
  printf("  -d %u: the datagram%s\n", par.dgramMax, dSet ? " given" : ", IPv6's least MTU less its headers");
  printf("  -R %lu: one record, %u bytes, the least the seats accept: the retention for seats that return is the"
         " operator's, by the seconds of absence a MiB holds\n", p.retention, p.recMax);
  printf("  -I %u: the ingress table, entries: the least the seats accept, one link's exchange at a seat, every"
         " message each other seat can have going out at once, and a message of one shard\n", p.igrTable);
  if (par.t)
    printf("  -A %u: the ticks the others keep a link going for a seat that does not answer: twice the least the"
           " seats accept, the ticks an agreement with one seat gone runs to its subset, every patience run out in"
           " full at the longest: the launch's tick and one more, six rounds' patience of %u base ticks and a base"
           " tick each, and step 2's %u of %u base ticks each and one more, a base tick %u ms\n",
           p.abandon, p.rowPatience, p.patience, (p.tickMs - 1) / p.baseTickMs + 2, p.baseTickMs);
  else if (p.abandon > aLeast)
    printf("  -A %u: at t = 0 every agreement needs every seat, so raised from the least the seats accept, %u, until"
           " the chance that any agreement or exchange of %u links is let go at its abandon is under 1 in 100: its sweeps"
           " with no loss, and the retries its one-way crossings take at the loss given and the repair data each carries,"
           " summed\n", p.abandon, aLeast, LINKS0);
  else
    printf("  -A %u: the least the seats accept: at t = 0 every agreement needs every seat\n", p.abandon);
  printf("combine hosts:\n");
  printf("  1. run acSize on every host considered, each at its own -c, with the same -W, -P, -D, -B, -d, -H, -k, -s%s, n and t, and"
         " take the least -W (bwLimit) any host printed\n", msgLen ? ", -u" : "");
  printf("  2. run it again on every host with -W that least, since a host's answer grows as the bandwidth falls,"
         " and take the least -W (bwLimit), the largest -S (hostMs) and, past its slash (rowHostMs), each"
         " its own largest, and the largest -A (abandon) any run of either"
         " pass printed; the -L (delayMs), half the round trip, is every host's; deal -I 0 (igrTable), the floor"
         " derive finds at those figures, which the parity, and so the tick, moves\n");
  printf("  3. from the second runs, size the memory a seat needs and the retention (-R) for the longest absence a"
         " seat may return from (README); deal every seat the same acPar but self\n");
  return (0);

refused:
  fprintf(stderr, "no seat from N=%u t=%u at -W %u -P %lu -D %u", n, par.t, par.bwLimit, roundTrip, par.lossPct);
  if (dSet)
    fprintf(stderr, " -d %u", par.dgramMax);
  if (par.burstMs)
    fprintf(stderr, " -B %u", par.burstMs);
  fprintf(stderr, " -H %s:%s -k %s -s %u: the seats refuse these inputs", par.sign->name, par.commit->name,
          par.kdf->name, par.mlsS);
  /* the input to change, where one alone is past what the seats take:
   * derived again with the retention and abandon refusing nothing, at
   * the -d given (in: refused there; u: the record it needs) and at the
   * default */
  p = par;
  p.retention = ULONG_MAX;
  p.abandon = 100000;
  in = acDerive(&p);
  p.lossPct = 0;
  best = acDerive(&p);
  p.lossPct = par.lossPct;
  p.dgramMax = 0;
  bin = acDerive(&p);
  if (!par.sign->h || !par.commit->h)
    fprintf(stderr, " (-H %s:%s: a width no power of two, a kdf role alone)", par.sign->name, par.commit->name);
  else if (n < 3)
    fprintf(stderr, " (N must be at least 3)");
  else if (n > AC_SEATS)
    fprintf(stderr, " (N must be at most %u)", AC_SEATS);
  else if (par.t > (n - 1) / 3)
    fprintf(stderr, " (N must be more than 3 t)");
  else if (!wGiven)
    fprintf(stderr, " (-W must be more than 0)");
  else if (par.lossPct >= 100)
    fprintf(stderr, " (-D must be under 100)");
  else if (ULONG_MAX / (IPUDP + (par.dgramMax ? par.dgramMax : 1232)) < 8000000)
    fprintf(stderr, " (-d past 508 bytes, where a long is 32 bits)");
  else if (dSet && in && !bin)
    fprintf(stderr, " (-d %s)", par.dgramMax < 1232 ? "too short for the seats' framer, its parity and the sign"
            " part" : "past the longest datagram the seats' framer carries");
  else if (in && par.lossPct && !best)
    fprintf(stderr, " (-D too high for the parity a datagram of -d carries: a lower -D or a longer -d)");
  else if (par.burstMs) {
    p = par;
    p.retention = ULONG_MAX;
    p.abandon = 100000;
    p.burstMs = 0;
    if (!acDerive(&p))
      fprintf(stderr, " (-B too long for the seats to wait out)");
  }
  fprintf(stderr, "\n");
  return (1);


nomem:
  fprintf(stderr, "acSize: no memory for a seat of %u\n", n);
  return (1);

  /* digit, a decimal number, into u */
digits:
  if (*digit < '0' || *digit > '9')
    goto usage;
  errno = 0;
  u = strtoul(digit, &e, 10);
  if (*e || errno)
    goto usage;
  if (digTo)
    goto digitsArg;
  goto digitsOption;

usage:
  fprintf(stderr, "usage: acSize [-W bits_per_s] [-P round_trip_ms] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]"
                  " [-H sign_hash[:commit_hash]] [-k kdf_hash] [-s signings_power] [-c cpu_percent] [-u message_bytes] [-v] N t\n"
                  "  hashes: rmd128, rmd160 (kdf only), sha256, sha3256, sha3512; commit default sha256\n");
  return (1);
}
