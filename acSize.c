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
 * A sizing, not a test of a deployment: acSize measures how this host's
 * processing limits the bandwidth a seat keeps and how much latency its
 * answers add, at the inputs the operator gives, and prints what each
 * host gives the common acPar.  What it cannot know, a deployment's
 * combined figures and the absence a seat must survive, is the
 * README's to reckon from what it prints.
 *
 * An operator knows the network from its providers: the datagram, the
 * smallest interface's bandwidth, the average loss, the longest round
 * trip between any pair.  What no provider says is how long this host
 * takes to answer: a seat answers a message only once its CPU has taken
 * what came before it, and a deployment cannot go faster than its
 * slowest seat.  So a deployment declares two delays, as ac.h reads
 * them: the path's one-way delay, half the round trip given (delayMs,
 * -L), and what the slowest host's answer adds beyond the time on the
 * wire (hostMs, -S), which is measured here, one host at a time, by
 * running the deployment's load on it.  The hash suites and the
 * signings a key (-H, -k, -s) are the operator's choice too, by its own
 * reading of their strength (README): their cost is this host's, so
 * they are inputs, and the figures hold for them alone.
 *
 * N seats of the library (ac.h) run in this one process on its one
 * thread, each on its own clock, which moves only by the CPU its own
 * calls take, what acUDP's loop adds around them (a datagram's send or
 * receive, the clock reads, and before a wait the receive that finds
 * nothing) and its reports' formats and writes, all timed at the start,
 * and by waiting for what is due to it, as long as this host's wait was
 * measured to take, and to return after an arrival, the wait's own CPU
 * counted with the rest, not again on the clock: so each seat runs as
 * if it had this machine to itself, and its peers are never charged to
 * it.  A datagram leaves at the time its sender's clock reads when the
 * framer hands it over, paced at the declared bandwidth, and arrives
 * its own time on the wire at that bandwidth later: no run carries the
 * path's delay, which only lengthens the waits the seats derive, so the
 * ticks and the memory are derived at it, not run.  From its arrival
 * it waits until its receiver takes it.  Only the confirm under the
 * declared loss (below) drops what is sent, at its send, as the harness
 * does; every other run drops nothing (but a copy this process's
 * memory refuses).  A sweep re-sends what its recipient has not yet
 * answered, so in a run that loses nothing a re-send is one sent before
 * the recipient's word could come back, a tick too short, and the runs
 * are judged by the seats' own counters alone.  The system calls are
 * timed on the loopback, and a datagram taken from a network interface
 * can cost the host more.  A seat is sized at one address: a seat dealt
 * several (acUDP's configuration) takes every datagram once at each,
 * and its senders send it once to each.  Every seat proposes the same
 * count of messages (-e), each the longest the seats admit, or -u's
 * where given (in the measures, the shorter of it and what the seats
 * admit there), of bytes nothing compresses, and calls the end once
 * its own are agreed; a run goes on until every seat has folded the
 * chain's end and closed every exchange and agreement it took part in,
 * so what a sweep would send after the end is in it too.  The loss
 * declared sizes the parity and the longest message, and the confirm
 * under it drops datagrams at it.
 *
 * The runs:
 *
 *   measure: the host's answer declared so long that no seat's clock
 *     reaches a tick in the run, so no seat waits on a tick and nothing
 *     is sent again: what a seat's work keeps, its bits on the wire, IP
 *     and UDP headers counted, the larger of those it sent and those it
 *     took in, over its calls' CPU and the system calls and reports
 *     acUDP adds to each call and datagram, each timed at the start, the least of several batches
 *     (its failed receives' and waits' CPU, which only an idle seat
 *     spends, are on its clock and in the CPU it reports, but not in
 *     what it keeps); the longest a value broadcast took from its
 *     INITIAL to another seat's echo back (ac.h rttMost); the longest
 *     an agreement took from its position's launch to the last input
 *     after which no sweep of it would send anything again
 *     (agreeCycMost); and the longest an exchange took from its making
 *     to its last answer (legCycMost), each over every position.  Each
 *     less the time on the wire that the tick (the first two) or the
 *     exchange tick is derived from at no answer and no path, halved, is
 *     the answer whose tick covers it (a tick grows twice a host's
 *     answer), each cycle grown by CYCSPREAD's margin; the largest is
 *     this host's answer, ac.h's hostMs, declared as -S.  A seat that
 *     reached a tick stalled there, and the run refuses.
 *   measure again: where the measure's slowest seat keeps less than
 *     -W, at what it keeps: the bandwidth that deployment would declare.
 *   confirm: at the declared bandwidth and answer, with the tick they
 *     derive: clean with nothing sent again by a sweep and no message
 *     owed a seat let go undelivered or lost, and every seat
 *     ending and closing all it took part in.  A confirm's cycles are
 *     measured at the deployment's cadence, its passes' CPU among them:
 *     a clean one whose cycles need a larger answer, with CYCSPREAD's
 *     margin, declares that, unconfirmed, a longer tick only making
 *     sweeps later; one that sends again folds its own cycles, which its
 *     re-sends may stretch, long the safe way, and is confirmed again,
 *     up to three confirms at a -W.  Where a loss is declared, the
 *     measure's repair data is what the loss sizes at its answer, which
 *     no tick reaches: more than the declaration's tick gives a train, so
 *     its cycles, and the -S they set, are longer than the deployment's,
 *     and that -S is kept, past the edge on the safe side; where its
 *     seats propose another length than the confirms' (their own
 *     longest, or -u's cut to it), the confirms' own cycles raise -S
 *     where they need it.  -W falls at the measure, once, to what
 *     the slowest seat keeps, and at the confirm under the declared
 *     loss (below), each step printed as it is taken, and -S only grows;
 *     else, or on a loss, the declaration does not fit this host, and
 *     none is printed but the figures the run measured: never a -W that
 *     did not run clean.
 *   confirm under the declared loss (-D past 0): the declaration again,
 *     each datagram dropped at its send as the harness drops it
 *     (test/ac.c's -D and -B), from a seeded draw, whose sequence
 *     repeats, though which datagrams it meets follows the CPU measured;
 *     LOSSRUNS runs at a -W, each its own draw, the least of their keeps
 *     taken, with that run's figures.  Each train carries the parity its
 *     class and length take at the loss (ac.h acParity), and what the
 *     loss costs a message is measured, not derived: the bytes on the
 *     wire and the CPU it takes, the repair data's encoding and, where
 *     shards are lost, its decoding, re-sends among them, from which -W
 *     is declared, and the latency beside the lossless confirm's.  Its
 *     re-sends are the loss's, never read as a short tick, so the cycles
 *     of a run that re-sent, which hold the waits for them, raise no -S;
 *     a run that re-sent nothing waited on none, and its cycles, longer
 *     than the lossless confirm's by the loss's repair, raise -S as a
 *     clean confirm's do; where -W steps down, the -S the measure and the
 *     confirms find again at it.  It passes where every seat assembles
 *     every other member's message its folds carried, every seat ends
 *     and closes all it took part in, no agreement is given up with no
 *     subset, and no ingress lets a train go on a full table (derive's
 *     floor holds every train each other seat's egress has in flight,
 *     ac.h igrTable); where its slowest seat keeps less than -W, -W
 *     steps down to that once, measured again and confirmed there.
 *
 * What the operator knows goes in, and what each host gives comes out:
 * first what a message of the longest the seats admit, or of -u's bytes,
 * incompressible, costs here, distributed, received, exchanged and
 * assembled: how many the slowest seat processes a second over and over,
 * from all the CPU it took over the messages its folds carried, its own
 * and the others', in the run -W is declared from (the confirm under the
 * declared loss, its re-sends among it, where -D is given), and every
 * bit it sent and took in on the wire for them (bandwidth); and how long
 * one takes, the host's answer, and of the last trial run (under the
 * declared loss where one ran) a message's ticks from its link's launch
 * to its assembly and its longest cycles (latency); then what this host
 * sustains, in bits a second, the least of the -W given and what its
 * slowest seat's work keeps, where its lossless confirms ran clean and
 * its confirm under the declared loss delivered every message; the
 * latency it adds to every answer beyond the time on the wire; how long
 * one call to a seat held the host's loop away from its socket at the
 * most in the last confirms, what it held it for, most often an arrival
 * completing a link and the assembly of the messages waiting on it, the
 * cryptographic work, and, apart, the call that launches a rotation,
 * which makes the next signing key (here every seat's go, charged to the
 * run, so -W errs low by its share), and the most bytes the other n - 1
 * seats can send it meanwhile at -W, (n - 1) x -W / 8 x the longer; the
 * socket must hold those bytes until the loop reads it again, or the
 * caller reads the socket on its own thread and hands what arrives to
 * the thread that calls the seat (the library has no thread, and acSize
 * never reads a socket's buffer); the largest message a seat can
 * propose, of bytes nothing compresses; the signings each signing key
 * gives and that key's memory, two keys a seat; the least memory a seat
 * of this deployment needs with no seat away; and what a seat away costs
 * the others' retention at this host's figures.  The memory is each
 * seat's own: acSize builds its own copy of the library whose allocator
 * calls are its own (the Makefile), each block counted to the seat whose
 * call is in hand, at the bytes the allocator gives it (where the system
 * gives no such figure, the memory is not measured).  The least memory
 * bounds the largest seat at its peak, inside a call, under a steady
 * load of messages (the formula is at the declaration below), from what
 * the confirms measured: a seat as made, what a call holds while it
 * works, the bytes one position and two live hold and each more past one
 * adds (the first two often the rotation and a payload at its peak), and
 * the positions live at once, each kept going an abandon of exchange
 * sweeps past its subset while the next come a position's time
 * apart.  The abandon declared at t > 0 is twice the least the seats
 * accept, 1 + 7 patiences: an agreement with one seat gone runs every
 * patience out in full (ac.h acPar.abandon), so twice the longest such
 * agreement, derived, never rehearsed.  The retention declared is one
 * record of the longest, the least the seats accept: how long a seat can
 * be away is what a retention buys, the operator's to size by the
 * README's reckoning from the figures here.
 *
 * The operator runs acSize on every host considered with the same inputs
 * (n, t, -W, -P, -D, -B, -d, -H, -k, -s, -e and -u where given, the
 * messages, which set the cycles measured) and takes the least -W any
 * host printed; then again on every host with -W that least, since a
 * host's answer is measured at the bandwidth its seats run at and grows
 * as the bandwidth falls, and takes the least -W, the largest -S and the
 * largest -A any run of either pass printed, the conservative side of
 * each, since a second run's -W can step down again by its loss's share
 * and its -S scatters (the -L, half the round trip, is every host's, and
 * the -I dealt 0, derive's floor at the figures dealt, which the parity
 * moves with the tick); the memory and the retention at those combined
 * figures are the README's to reckon from what the second runs
 * print.  Besides the declare: line, which the examples take, the burst
 * (-B, where one is given) and the signings (-s, mlsS) on it with the
 * rest of what was sized, acSize prints every field of acPar a caller
 * sets (ac.h), in its own names, for an application's acInit: every seat
 * is dealt the same but self, its own number from the deal.  To size a
 * host that runs several seats of a membership at once, run as many
 * copies of acSize at once as the host has cores and take the least -W
 * and the largest -S of them, the same rule: their contention scales
 * each one's figures.  A run's virtual clock is seconds to minutes of a
 * deployment's; its own time here is the seats' CPU, summed: one core at
 * its full.
 *
 * Usage:
 *   ./acSize [-W bits_per_s] [-P round_trip_ms] [-D loss_pct]
 *            [-B burst_ms] [-d dgram_bytes] [-H sign_hash[:commit_hash]] [-k kdf_hash]
 *            [-s signings_power] [-e messages] [-u message_bytes]
 *            [-Z seed] [-v] N t
 *
 * -W the most every host can send to every other at once, bits a
 * second, IP and UDP headers counted: the least uplink along any path
 * (a host on a 100 Mbit interface behind a WAN with a 500 Mbit downlink
 * and a 10 Mbit uplink sets 10 Mbit; default 100000000); -P the longest
 * round-trip latency between any two hosts, ms (default 0), from
 * whatever the operator has (a provider's figure, a TCP connect,
 * traceroute), a one-way figure doubled; -D the average loss, percent
 * (default 0); -B the longest burst of loss expected, ms (default 0,
 * none): the seats wait it out, the confirms run at the wait it sets,
 * and the confirm under the declared loss drops the loss in bursts of
 * half it on average (under 90%, the loss inside a burst; steadily
 * past it); -d the largest unfragmented UDP payload, bytes (default
 * 1232, at most 508 where a long is 32 bits); -H the sign role's hash
 * (rmd128, sha256, sha3256 or sha3512; default rmd128) and, after a
 * colon, the commit role's (any of those four; default sha256), and -k
 * the kdf role's (any of those or rmd160; default sha256); -s the signings a
 * key, a power of two, 1 to 8 (default 8: 256); -e the messages each
 * seat proposes (default 3), the same in every run; -u the bytes of
 * every message each proposes, at least 1 (default the longest each
 * run's seats admit): past what the seats admit at these inputs with
 * no loss, at a confirm's -W and answer, or at the declaration's -W,
 * answer and path, the sizing refuses, and the measures' seats, whose
 * answer no tick reaches, propose the shorter of it and what they
 * admit; the declaration, and the figures measured for it, are for
 * -u's load, every message of -u's bytes, one position after another:
 * a longer message, up to what the seats admit, may take cycles its
 * -S, and at t = 0 under a loss its -A, do not cover, and messages
 * shorter still, coming faster, are another load (more positions live,
 * more CPU a byte), for a sizing of their own; -Z seeds the draw by
 * which the confirm under the declared loss drops datagrams (default
 * 0), so that sizings of one host at one -Z see the same draws and at
 * others other ones; -v what each run measured and a line a seat.
 * Where a long is 32 bits a seat's byte count wraps at 4 GiB, minutes
 * at a high -W.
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
#include <sys/resource.h>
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
/* acUDP's: a call past this many ms gets a line of its own, and its
 * counters are looked at this often */
#define LONG_MS 200
#define LOOK_MS 30000
/* a woken wait is measured over 4 x WOKEN arrivals, its sender sending
 * WOKEN more */
#define WOKEN 32
/* the confirm under the declared loss, as the harness applies it
 * (test/ac.c's -D, -B and -K): the loss inside a burst, percent */
#define BURSTDROP 90
/* the confirm under the declared loss is run LOSSRUNS times at a -W,
 * each its own draw, and the least of its slowest seat's keeps
 * taken, with that run's figures: what the loss re-sends is a few whole
 * parts, each large, so one run's keep scatters where the lossless
 * one's does not (lab2 at -D 1 4 1: 16.9 to 19.8 Mbit/s over six runs,
 * the lossless 20.31 to 20.36) */
#define LOSSRUNS 3
/* a derivation's host's answer, at no path, at which the tick's floor
 * of 50 ms never binds, so the tick is its wire time and twice the
 * answer; the exchange tick, floored at the tick, is then its own wire
 * time and twice the answer, its wire time the tick's or more at three
 * seats or more */
#define UNFLOORED 25
/* the host's answer: a -S set from a measure or a clean confirm,
 * or raised by a cycle past its tick, covers the cycle and a
 * CYCSPREAD-th of it more, 4%, for how far the next run's longest
 * cycle of the class that set it passes the longest the sizing's
 * measuring run and confirm took at the -W declared: the margin is from
 * a rerun of a sizing's figures measured at 4.1% (others: lab5 at -W 2013706 -S 962
 * -A 36 4 1: agreements 5601 ms, a rerun 5780, 46 ms under its tick;
 * lab6 at -P 2000 -W 1087722 -S 1544 -A 30 4 1: 9914, a rerun 10130).
 * A measure,
 * firing no tick, can run shorter than the confirm after it by more
 * (lab2 -W 100000000 3 0: exchanges 3968 to 4250 ms, 7.1%; the M2 -W
 * 2500000 4 1: 8355 to 8673, 3.8%, leaving 18 ms under a tick its -S
 * set from the measure alone, and its rerun printed a larger -S), so a
 * sizing holds the clean confirm to this margin too.  The margin is no run's growth from its measure: the confirm's
 * own cycles hold that */
#define CYCSPREAD 25
/* the one-way crossings of a fault-free agreement from its launch to its
 * last ACCEPTED at t = 0, and of an exchange leg from its making: ac.c's
 * K_ACS(0) and K_LEG, its tick's and its leg tick's terms */
#define K_ACS0 17
#define K_LEG0 5
/* the most retries a chain the t = 0 abandon's reckoning carries */
#define RETRYMAX 4096
/* clock a is before clock b: a seat's clock is microseconds in an
 * unsigned long, read across its wrap, as two within half its range;
 * derive refuses a tick past half of it */
#define BEFORE(a, b) ((a) - (b) > ULONG_MAX / 2)

/* a datagram on its way to a seat or arrived for it: when it arrives,
 * on its sender's clock */
struct dg {
  struct dg          *next;
  unsigned long       at;
  unsigned int        len;
  unsigned char       b[1];
};

/* the datagrams from one sender, in the order its clock sent them */
struct q {
  struct dg          *head;
  struct dg          *tail;
};

/* a sender's burst state toward one destination, as the harness keeps
 * it: in a burst until its end, else its clock read to, by the ms */
struct ge {
  unsigned long       end;
  unsigned long       last;
  unsigned char       bad;
};

/* a confirm's latency and re-sends, and its longest call to a seat,
 * what it was and its seats' longest go: its longest cycles, us (a value's
 * INITIAL to an echo, a link's agreement, an exchange); ticks from a
 * position's launch to each member's message assembled here (to its
 * report) and to its subset, the most and the mean; the most sweeps an
 * agreement ran to its subset and that a value came after the (n - t)th
 * decision of 1 (the patience); a sweep's re-sends, rows (INITIAL,
 * ECHO, READY) and a message's parts (BESIDE), each counted and in bytes
 * (a pass's turns aside), beside the rows said first and in reply,
 * counted, and the parts said first or in reply, counted and in bytes
 * (a part a sign part, a data part or a description: the framer's count
 * does not tell them apart);
 * and the messages the ingress let go undelivered */
struct lat {
  double              asmMean;
  double              subMean;
  double              rowBytes;
  double              partBytes;
  double              partBytesFirst;
  unsigned long       rtt;
  unsigned long       agr;
  unsigned long       leg;
  unsigned long       rows;
  unsigned long       parts;
  unsigned long       rowsFirst;
  unsigned long       rowsReply;
  unsigned long       partsFirst;
  unsigned long       agrs;           /* agreements, a seat each, */
  unsigned long       legs;           /* and exchange legs */
  unsigned long       evicted;
  unsigned long       call;           /* its longest acInput or acWork, us, */
  unsigned long       go;             /* and acGo, a rotation's launch, us */
  unsigned int        callPay;        /* the call's payloads assembled, */
  unsigned int        callFolds;      /* and links folded */
  unsigned int        asmMost;
  unsigned int        subMost;
  unsigned int        sweeps;
  unsigned int        lateMost;
  unsigned int        tickMs;
  int                 callIn;         /* the call an acInput, not an acWork */
};

/* a position at a seat: the ticks of its members' messages reported
 * before its fold, summed, their count and the latest, and 1 + its
 * launch tick once folded, 0 before */
struct pos {
  unsigned long       pendSum;
  unsigned int        pendN;
  unsigned int        pendMost;
  unsigned int        launch;
};

struct seat {
  struct ac          *ac;
  struct q           *in;             /* [sender] */
  struct ge          *ge;             /* [dest] */
  struct pos         *pos;            /* [position - 1] */
  unsigned long      *hi;             /* [live - 1]: 1 + the most it held past its go after a
                                       * call with that many positions live, 0 none */
  double              waitCpu;        /* its wait's CPU, ns, should it run to its timeout */
  unsigned long       v;              /* its clock, microseconds: its calls' CPU, system calls, waits */
  unsigned long       ringB;          /* its retention's block as the allocator gave it, the
                                       * retention where the system says no size */
  unsigned long       due;            /* its next acWork, on its clock */
  unsigned long       look;           /* its next look at its counters, as acUDP's */
  unsigned long       cpu;            /* its CPU, microseconds: its calls' with their system
                                       * calls, and between them its failed receives' and
                                       * its waits' */
  unsigned long       sys;            /* of which acUDP's, not the library's */
  unsigned long       sysNs;          /* and the calls' nanoseconds not yet a microsecond */
  unsigned long       idleNs;         /* and the receives' and waits' not yet a microsecond */
  unsigned long       idle;           /* of its CPU, the failed receives' and waits', microseconds */
  unsigned long       inCpu;          /* of its calls' CPU, acInput's with its receive, us, */
  unsigned long       workCpu;        /* and acWork's with its sends and acUDP's looks */
  unsigned long       most;           /* its longest call */
  unsigned long       goUs;           /* its go, a rotation's launch */
  unsigned long       memLost;        /* datagrams to it this process's memory refused */
  unsigned long       lossDrops;      /* datagrams of its the declared loss dropped at their send */
  unsigned long       fold;           /* its clock at its last fold */
  unsigned long       taken;          /* datagrams taken, */
  unsigned long       inBytes;        /* and their bytes, IP and UDP headers counted */
  unsigned long       legsDue;        /* the exchanges it takes part in, by the subsets folded */
  unsigned long       endCpu;         /* at the fold of the chain's end, or the stop: its CPU, */
  unsigned long       endSys;         /* acUDP's system calls, reports and waits in it, */
  unsigned long       endIdle;        /* of those, the failed receives' and waits', */
  unsigned long       endBytes;       /* the bytes it had sent, */
  unsigned long       endIn;          /* and those it had taken in */
  unsigned long       payloads;       /* the members' messages its folds carried, its own among them, */
  unsigned long       endPayloads;    /* and at the end's fold or the stop, */
  unsigned long       endPositions;   /* with the positions folded by then, */
  unsigned long       endV;           /* and its clock */
  unsigned long       mem;            /* the bytes its library holds now, as the allocator gives them, */
  unsigned long       memHi;          /* the most inside the call in hand, */
  unsigned long       memMost;        /* the most inside any call, */
  unsigned long       memGo;          /* and once made, dealt and gone */
  unsigned long       hiN;            /* hi's counts */
  unsigned long       asmSum;         /* ticks from a position's launch to each member's message
                                       * assembled here, summed, */
  unsigned long       subSum;         /* and to its subset, */
  unsigned long       ownPay;         /* and its own messages its folds carried */
  unsigned int        posN;           /* pos's room */
  unsigned int        asmN;           /* the messages assembled, */
  unsigned int        asmMost;        /* and the most ticks, */
  unsigned int        subMost;        /* and those to a subset */
  unsigned int        self;
  unsigned int        messages;       /* left to propose */
  unsigned int        got;            /* others' delivered here */
  unsigned int        foldTick;       /* its ticks at its last fold */
  unsigned int        positions;      /* positions folded here: an agreement each */
  unsigned int        mostSent;       /* its longest call: the datagrams it sent, */
  unsigned int        mostGot;        /* the message reports it gave, */
  unsigned int        mostFolds;      /* and the folds, */
  unsigned int        mostPay;        /* and the payloads assembled */
  unsigned char       quiet;          /* acWork said nothing is due */
  unsigned char       woke;           /* its next pass an arrival's wake */
  unsigned char       pass;           /* its last call a pass: a datagram arrived by its
                                       * end is taken next, as acUDP's loop */
  unsigned char       ended;          /* the chain's last link folded here */
  unsigned char       done;           /* and every exchange and agreement closed */
  unsigned char       mostIn;         /* its longest call an acInput, not an acWork */
  unsigned char       final[AC_HASH_MAX]; /* the chain's final hash, once ended */
};

static struct seat *Seats;
static unsigned int N;
/* a send and a receive on the loopback, nanoseconds: half charged to a
 * datagram sent, half to one taken */
static unsigned long PairNs;
/* and acUDP's loop around its calls: a clock_gettime, a clock(), and,
 * where a pass found nothing arrived, a failed receive */
static unsigned long CgNs;
static unsigned long ClkNs;
static unsigned long FailNs;
/* acUDP's wait as this host gives it: the wall a wait asked WaitAt us
 * took, nothing arriving, ns, and its CPU, the means of those timed, at
 * the points of WaitPoint and the pace of a full datagram at -W, Waits
 * of them, rising (the M2 took about 4 times a wait of 1 us, about 1.5
 * times one of 100 us to 10 ms, 1.33 to 1.45 times one of 20 ms, and
 * about 8-10 ms past one of 25 ms or more; lab2's Linux tens of us past
 * a short one, about 140 us past 100 ms); and, woken, the wall from an
 * arrival's send to the wait's return, less the send its sender's
 * clock already holds, and its CPU */
static const unsigned long WaitPoint[] = {0, 1, 10, 50, 100, 10000, 20000, 25000, 100000};
static unsigned long WaitAt[sizeof (WaitPoint) / sizeof (WaitPoint[0]) + 1];
static double WaitTook[sizeof (WaitAt) / sizeof (WaitAt[0])];
static double WaitCpu[sizeof (WaitAt) / sizeof (WaitAt[0])];
static unsigned int Waits;
static unsigned long WakeNs;
static unsigned long WakeCpuNs;
/* and the write of each chain and payload message report acUDP gives */
static unsigned long WriteNs;
/* and the format of one byte of a hash those reports give, and of the
 * look at its counters with its write */
static unsigned long FmtNs;
static unsigned long LookNs;
/* and of a long call's line with its write */
static unsigned long LongNs;
/* the run's bandwidth, bits/s: a datagram's own time on the wire */
static unsigned int Bps;
/* -u, the bytes of every message a seat proposes; 0 not given, each
 * the longest its seats admit */
static unsigned int MsgLen;
/* the confirm under the declared loss: whether this run is it, the
 * loss, percent, the mean burst, ms, half the -B declared, the longest
 * (0 none: the steady loss, as is a loss of BURSTDROP or more, send1's
 * test), and the draw's state, seeded at the run's start */
static int Lossy;
static unsigned long LossPct;
static unsigned long Burst;
static unsigned long Rng;
#define RNG() (Rng ^= Rng << 13 & 0xffffffffUL, Rng ^= Rng >> 17, Rng ^= Rng << 5 & 0xffffffffUL)
/* the call in hand: its seat's clock and the process CPU at its start,
 * the callbacks' own CPU, which is the caller's, and the system calls
 * charged to it, so a send inside it is stamped where that seat's clock
 * then reads */
static unsigned long CallV;
static unsigned long CallCpu;
static unsigned long CallCb;
static unsigned long CallSysNs;
/* and what the call did: datagrams sent, message reports, folds */
static unsigned int CallSent;
static unsigned int CallGot;
static unsigned int CallFolds;
static unsigned int CallPay;          /* the call's payloads assembled */

/* the seat whose library call is in hand: each block its library
 * allocates or frees is counted to it, as the allocator gives the
 * block's bytes.  It stays the last seat's between calls, where the
 * library allocates nothing, and is 0 once the seats are freed */
static struct seat *Cur;
/* the retention a run's seats are made with: a seat's first block asked
 * at these bytes is its ring, whose block is kept */
static size_t RingAsk;

void *
sizeMalloc(
  size_t n
){
  void *b;

  b = malloc(n);
#ifdef BLOCK
  if (b && Cur && n == RingAsk && !Cur->ringB)
    Cur->ringB = BLOCK(b);
  if (b && Cur && (Cur->mem += BLOCK(b)) > Cur->memHi)
    Cur->memHi = Cur->mem;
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
  if (b && Cur && (Cur->mem += BLOCK(b)) > Cur->memHi)
    Cur->memHi = Cur->mem;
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

  was = o && Cur ? BLOCK(o) : 0;
  if ((b = realloc(o, n)) && Cur && (Cur->mem = Cur->mem - was + BLOCK(b)) > Cur->memHi)
    Cur->memHi = Cur->mem;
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
  if (b && Cur)
    Cur->mem -= BLOCK(b);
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

/* a fold: its stamp, the end's figures, the exchanges its subset makes
 * at this seat (each member's with every other seat), and the next */
static void
chain(
  void *ctx
 ,const struct acChain *c
){
  struct seat *s;
  unsigned long c0;
  unsigned int j;
  unsigned int m;

  s = ctx;
  c0 = cpuUs();
  for (m = 0, j = 0; j < N; ++j)
    if (c->subset[j >> 3] & (1 << (j & 7))) {
      ++m;
      if (c->kind[j] == AC_PAYLOAD)
        ++s->payloads;
    }
  /* acUDP's report: the link's two hashes and each member's, a byte a
   * format, and its write */
  CallSysNs += (m + 2UL) * acPar(s->ac)->commitSz * FmtNs + WriteNs;
  ++CallFolds;
  s->fold = CallV + (c0 - CallCpu - CallCb + CallSysNs / 1000);
  s->foldTick = acTicks(s->ac);
  /* the position's launch tick, for its messages' reports, those come
   * before it counted from it now, and the ticks to its subset; room past
   * memory leaves the rest unfiled */
  if (c->position > s->posN) {
    struct pos *pp;
    unsigned int n;

    n = c->position + 16;
    if ((pp = realloc(s->pos, n * sizeof (*pp))))
      for (s->pos = pp; s->posN < n; ++s->posN)
        memset(pp + s->posN, 0, sizeof (*pp));
  }
  if (c->position && c->position <= s->posN) {
    struct pos *pp;

    pp = s->pos + c->position - 1;
    pp->launch = c->launchTick + 1;
    if (pp->pendN && pp->pendSum >= (unsigned long)pp->pendN * c->launchTick) {
      s->asmSum += pp->pendSum - (unsigned long)pp->pendN * c->launchTick;
      s->asmN += pp->pendN;
      if (pp->pendMost - c->launchTick > s->asmMost)
        s->asmMost = pp->pendMost - c->launchTick;
    }
    pp->pendN = 0;
  }
  if (c->subsetTick > c->launchTick) {
    s->subSum += c->subsetTick - c->launchTick;
    if (c->subsetTick - c->launchTick > s->subMost)
      s->subMost = c->subsetTick - c->launchTick;
  }
  ++s->positions;
  s->legsDue += m * (N - 1UL);
  if (c->end) {
    struct acCounters k;

    acCounters(s->ac, &k);
    s->ended = 1;
    s->endCpu = s->cpu + (c0 - CallCpu - CallCb + CallSysNs / 1000);
    s->endSys = s->sys + CallSysNs / 1000;
    s->endIdle = s->idle;
    s->endBytes = k.dgBytes;
    s->endIn = s->inBytes;
    s->endPayloads = s->payloads;
    s->endPositions = s->positions;
    s->endV = s->fold;
    memcpy(s->final, c->next, acPar(s->ac)->commitSz);
  }
  if ((c->subset[s->self >> 3] & (1 << (s->self & 7))) && c->kind[s->self] == AC_PAYLOAD) {
    --s->messages;
    ++s->ownPay;
  }
  CallCb += cpuUs() - c0;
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
  struct pos *pp;

  s = ctx;
  ++CallGot;
  if (m->kind == AC_PAYLOAD)
    CallSysNs += (m->hash ? 2UL : 1UL) * acPar(s->ac)->commitSz * FmtNs + WriteNs;
  if (m->kind == AC_PAYLOAD && m->verdict == AC_PASS) {
    ++CallPay;
    ++s->got;
    /* its ticks from its link's launch, or, reported before the fold,
     * kept for it */
    if (m->position > s->posN) {
      unsigned int n;

      n = m->position + 16;
      if ((pp = realloc(s->pos, n * sizeof (*pp))))
        for (s->pos = pp; s->posN < n; ++s->posN)
          memset(pp + s->posN, 0, sizeof (*pp));
    }
    if (m->position && m->position <= s->posN) {
      pp = s->pos + m->position - 1;
      if (!pp->launch) {
        pp->pendSum += m->tick;
        ++pp->pendN;
        if (m->tick > pp->pendMost)
          pp->pendMost = m->tick;
      } else if (m->tick >= pp->launch - 1) {
        s->asmSum += m->tick - (pp->launch - 1);
        ++s->asmN;
        if (m->tick - (pp->launch - 1) > s->asmMost)
          s->asmMost = m->tick - (pp->launch - 1);
      }
    }
  }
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

/* a send's system call charged, the datagram is on its way, to arrive
 * its own wire time after the sender's clock now, and its receiver takes
 * it from that arrival on.  A copy this process's memory refuses is gone
 * at once, and in the confirm under the declared loss one the
 * loss drops, drawn as the harness draws it: the steady loss, or with -B
 * and a loss under BURSTDROP a burst state toward each destination,
 * Gilbert-Elliott, entered at a rate that makes the steady loss its
 * average and left at a burst's end, BURSTDROP percent lost inside it.  The copy's CPU is this program's,
 * taken out of the call's charge with the callbacks' */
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
  struct q *q;
  struct ge *e;
  unsigned long now;
  unsigned long at;
  unsigned long wire;
  unsigned long c0;
  unsigned long el;
  unsigned long good;

  s = ctx;
  d = Seats + dest;
  CallSysNs += PairNs / 2;
  ++CallSent;
  wire = (len + IPUDP) * 8000000.0 / Bps;
  c0 = cpuUs();
  now = CallV + (c0 - CallCpu - CallCb + CallSysNs / 1000);
  at = now + wire;
  if (Lossy && Burst && LossPct < BURSTDROP) {
    e = s->ge + dest;
    if (e->bad && !BEFORE(now, e->end)) {
      e->bad = 0;
      e->last = now;
    }
    if (!e->bad) {
      el = (now - e->last) / 1000;
      e->last += el * 1000;
      if ((good = Burst * (BURSTDROP - LossPct) / LossPct) > 0xfffffffeUL)
        good = 0xfffffffeUL;
      if (el > good)
        el = good;
      if (good && el && RNG() % good < el) {
        e->bad = 1;
        e->end = now + 1000 * (1 + RNG() % (2 * Burst));
      }
    }
    if (e->bad && RNG() % 100 < BURSTDROP) {
      ++s->lossDrops;
      goto sent;
    }
  } else if (Lossy && RNG() % 100 < LossPct) {
    ++s->lossDrops;
    goto sent;
  }
  if (!(g = malloc(sizeof (*g) + len))) {
    ++d->memLost;
    goto sent;
  }
  g->next = 0;
  g->at = at;
  g->len = len;
  memcpy(g->b, dgram, len);
  q = d->in + s->self;
  if (q->tail)
    q->tail->next = g;
  else
    q->head = g;
  q->tail = g;
  /* the datagram's keeping here is this program's, not the call's */
sent:
  CallCb += cpuUs() - c0;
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

/* max bytes of a generator's, or -u's where it is shorter, the seat
 * and the message its seed, so the same bytes again where a subset
 * left the message out; the application's CPU, not the seat's */
static unsigned int
propose(
  void *ctx
 ,unsigned char *msg
 ,unsigned int max
){
  struct seat *s;
  unsigned long c0;
  unsigned long r;
  unsigned int len;

  s = ctx;
  if (!s->messages)
    return (0);
  c0 = cpuUs();
  if (MsgLen && MsgLen < max)
    max = MsgLen;
  r = (((s->self + 1UL) * 2654435761UL ^ (s->messages + 1UL) * 40503UL)
     & 0xffffffffUL) | 1;
  for (len = 0; len < max; ++len) {
    r ^= r << 13 & 0xffffffffUL;
    r ^= r >> 17;
    r ^= r << 5 & 0xffffffffUL;
    msg[len] = r >> 24 & 0xff;
  }
  CallCb += cpuUs() - c0;
  return (max);
}

int
main(
  int argc
 ,char **argv
){
  struct acPar par;
  struct acPar p;
  struct acCb cb;
  struct timespec w0;
  struct timespec w1;
  struct seat *s;
  struct dg *g;
  unsigned int *uip;
  unsigned char *psk;
  char *e;
  unsigned char genesis[AC_HASH_MAX];
  unsigned char buf[65536];
  unsigned long resend[4];            /* a run's re-sends the framer took, by class */
  unsigned long asked;                /* and those its sweeps made, taken or not */
  unsigned long u;
  unsigned long c0;
  unsigned long t;
  unsigned long tw;
  unsigned long bt;
  unsigned long roundTrip;            /* -P, ms */
  unsigned long halfRt;               /* half of it, ms, rounded up */
  unsigned long tick0;                /* the tick's wire time at this -W, no answer and no path, ms */
  unsigned long leg0;                 /* the exchange tick's */
  unsigned long rttMost;              /* a run's longest round trip, us, */
  unsigned long agrMost;              /* agreement, */
  unsigned long agrLeast;             /* the least of the seats' longest agreements, */
  unsigned long legMost;              /* and exchange */
  unsigned long callMost;             /* a run's longest call, us */
  unsigned long evicted;              /* a run's messages its ingress tables let go undelivered, */
  unsigned long evictFull;            /* of them on a full table */
  unsigned long lost;                 /* and loss notices, those and memory's */
  unsigned long memLost;              /* a run's datagrams this process's memory refused */
  unsigned long recovered;            /* a run's positions folded on others' descriptions */
  unsigned long cyc;                  /* a class's longest cycle, us, */
  unsigned long wire;                 /* and its tick, or its wire time, us */
  unsigned int xMargin;               /* an -S that covers the excess and CYCSPREAD's margin */
  unsigned long loopNs[8];            /* the loop's system calls timed, ns */
  unsigned int timed;                 /* the family acUDP's loop was timed on, 1 + it; 0 none */
  int famErr[2];                      /* each family's refusal, its errno, */
  const char *famCall[2];             /* and the call that failed */
  const char *noTime;                 /* a figure that could not be timed, */
  const char *noWhy;                  /* what failed, */
  int noTimeErr;                      /* its errno, 0 none, */
  int noTwice;                        /* and whether on the loopback, tried twice */
  unsigned long lo;
  unsigned long hi;
  unsigned long mid;
  unsigned int subsetMost;            /* a run's most sweeps an agreement ran to its SUBSET, */
  unsigned int noSubset;              /* and its agreements abandoned with none */
  unsigned int rounds;                /* -S raises */
  unsigned long agrGiven;             /* and its agreements, the least seat's and the most */
  unsigned long cycGiven;             /* and the longest of the class that set it */
  double keep;
  double keepSys;
  double least;                       /* a run's least kept, bits/s, CPU alone */
  double leastSys;                    /* and with acUDP's system calls and reports */
  unsigned long slowCpu;              /* a run's slowest seat, the least kept with acUDP's: its CPU less its
                                       * waits', us, */
  unsigned long slowMsgs;             /* the members' messages its folds carried, */
  unsigned long slowPos;              /* and its positions folded */
  unsigned long msgCpu;               /* of the run -W is declared from, the slowest seat's, */
  unsigned long msgCount;
  unsigned long msgPos;
  double msgWire;                     /* and the bits on the wire a second of that CPU, the larger way, */
  unsigned long msgSent;              /* of the bytes it sent */
  unsigned long msgIn;                /* and took in, IP and UDP headers counted */
  unsigned long slowSent;             /* a run's slowest seat's bytes sent, */
  unsigned long slowIn;               /* and taken in, */
  unsigned long slowV;                /* and its clock at its end */
  double cycBusy;                     /* the last confirm's slowest seat's CPU, less its waits', over its clock, */
  int busyLoss;                       /* and under the declared loss */
  double slowRe;                      /* a run's slowest seat's bytes its framer took, a sweep's share, */
  unsigned long drops;                /* and every seat's datagrams the declared loss dropped */
  unsigned long slowInCpu;            /* the slowest seat's CPU over the run in acInput calls, us, */
  unsigned long slowWorkCpu;          /* in acWork calls, */
  unsigned long slowPayAll;           /* and the members' messages its folds carried over the run */
  double msgRe;                       /* of the confirm under the declared loss: the slowest seat's
                                       * sweep share and the datagrams dropped, */
  unsigned long msgDrops;
  unsigned long nlCpu;                /* and the lossless figures at the -W in hand */
  unsigned long nlCount;
  unsigned long nlSent;
  unsigned long nlIn;
  int lossRan;                        /* the confirm under the declared loss ran at this -W, */
  unsigned int lossSteps;             /* the steps down of -W it took, one at the most, */
  unsigned int lossN;                 /* and its runs at the -W in hand, */
  double lossBest;                    /* the least keep of them, */
  int lossKeep;                       /* and whether this run's figures are kept as it */
  struct lat lat;                     /* a run's latency and re-sends, */
  struct lat nlLat;                   /* the last lossless confirm's, */
  struct lat lsLat;                   /* and the confirm under the declared loss's */
  const struct lat *hl;               /* the one of the two with the longer call */
  unsigned long hg;                   /* and the longer go */
  unsigned long asmSum;               /* a run's ticks to a message assembled, summed over seats, */
  unsigned long asmN;                 /* and the messages, */
  unsigned long subSum;               /* and to a subset, */
  unsigned long subN;
  unsigned long undelivered;          /* and the others' messages its folds carried a seat never assembled */
  unsigned long agrOpen;              /* agreements a seat took part in and never closed, */
  unsigned long legOpen;              /* and exchange legs */
  unsigned long nlAgr;                /* the longest agreement and exchange leg of the last run with no loss, us */
  unsigned long nlLeg;
  long wait;
  unsigned int aLeast;                /* the least -A the seats accept, at the answer and path in hand, */
  unsigned int aZero;                 /* and at neither */
  int leastTo;                        /* the least region's return */
  int calledTo;                       /* the called region's */
  unsigned long key;                  /* a signing key's bytes */
  unsigned long need;                 /* the least memory a seat needs, bytes; 0 unmeasured */
  unsigned long mb;                   /* a seat's bytes before the call in hand */
  unsigned long runFirst;             /* a run's most a seat held past its go with one position live, */
  unsigned long runSecond;            /* with two, */
  unsigned long runPos;               /* the least each more past one must add, at any seat, */
  unsigned long runTr;                /* the most a call held past its seat's bytes on either side, */
  unsigned long runLive;              /* the most positions live at a seat, by its folds and records, */
  unsigned long runPer;               /* the least a position took at a live seat, its folds over its clock, us, */
  unsigned long runBase;              /* the most a seat held as made, its ring out, */
  unsigned long runPeak;              /* and inside a call */
  unsigned long memBase;              /* over the confirms: a seat as made, its ring out, */
  unsigned long memTr;                /* the most a call held past its seat's bytes, */
  unsigned long memPeak;              /* the most a seat held inside a call, its ring out, */
  unsigned long firstLive;            /* and the bytes past a seat's go with one position live, all live, */
  unsigned long secondLive;           /* with two, */
  unsigned long posLive;              /* and each more past one, */
  unsigned long liveSeen;             /* the most positions live at a seat, all live, */
  unsigned long perLive;              /* a position's time, us, at the last lossless confirm or the
                                       * confirm under the declared loss, the faster, */
  unsigned long nLive;                /* the positions live at once under a steady load, all live, */
  double posD;                        /* the positions' bytes, all live, before they are held in a long */
  unsigned int liveLib;               /* the library's most positions in its live window (liveMost) */
  unsigned int aRun;                  /* the -A a run asks: the least, or at t = 0 what the loss raises it to */
  double needD;                       /* the least memory, before it is held in a long, */
  double needSum;                     /* and its parts' sum, where the peak inside a call passes it */
  int needPeak;
  double windowUs;                    /* how long a position is kept going past its subset */
  unsigned int sDecl;                 /* the host's answer a run declares (hostMs), */
  unsigned int x;
  unsigned int w;
  unsigned int wGiven;
  unsigned int cap;
  double capD;
  unsigned int tickLeast;             /* a run's fewest ticks at a seat, and most */
  unsigned int tickMost;
  unsigned int undone;
  unsigned int capped;
  unsigned int messages;
  unsigned int bwLen;                 /* the bandwidth line's message, bytes: what the
                                       * seats of the run it is read from proposed */
  unsigned int seed;                  /* -Z: the loss's draws, its confirms' each */
  unsigned int phase;                 /* 0 measure, 1 measure again, 2 confirm, 3 the confirm under the
                                       * declared loss */
  unsigned int callSeat;              /* the longest call: its seat, */
  unsigned int callSent;              /* the datagrams it sent, */
  unsigned int callGot;               /* the message reports it gave, */
  unsigned int callFolds;             /* the folds, */
  unsigned int callPay;               /* the payloads assembled, */
  unsigned int i;
  unsigned int k;
  unsigned int from;
  unsigned int bf;
  int callIn;                         /* the longest call an acInput, not an acWork */
  int back;                           /* where a shared region returns to */
  int first;                          /* the first seat read */
  int resent;                         /* a confirm sent something again */
  int lFrom;                          /* the -S declared: the measure's, a re-sending confirm's, a clean one's, a
                                       * clean lossy run's, */
  int sRan;                           /* and whether a later confirm ran clean at it, its cycles fitting it */
  int lFromNew;                       /* the lset region: the lFrom it sets, */
  int lTo;                            /* and where it returns */
  int digTo;                          /* the digits region's, */
  char *digit;                        /* of this */
  int dWhich;                         /* the cycle that set the answer: none, distribute, agree, exchange */
  int lWhich;                         /* and the one that set the -S declared, */
  int mWhich;                         /* and the one whose cycle with CYCSPREAD's margin needs the most */
  int tooLong;                        /* -d past what the loopback carries */
  int verbose;
  int dSet;
  int opt;
  int best;
  int in;
  int bin;

  /* a send refused for want of the host's network memory says so by
   * its error, as acUDP's and acTCP's do, not by this signal */
  signal(SIGPIPE, SIG_IGN);
  memset(&par, 0, sizeof (par));
  par.mlsS = 8;
  par.sign = Suites;
  par.commit = Suites + 2;
  par.kdf = Suites + 2;
  par.bwLimit = 100000000;
  messages = 3;
  seed = 0;
  roundTrip = halfRt = 0;
  verbose = 0;
  aLeast = aRun = 0;
  nlAgr = nlLeg = 0;
  while ((opt = getopt(argc, argv, "W:P:D:B:d:H:k:s:e:u:Z:v")) != -1) {
    switch (opt) {
    case 'W': uip = &par.bwLimit; break;
    case 'P': uip = 0; break;
    case 'D': uip = &par.lossPct; break;
    case 'B': uip = &par.burstMs; break;
    case 'd': uip = &par.dgramMax; break;
    case 's': uip = &par.mlsS; break;
    case 'e': uip = &messages; break;
    case 'u': uip = &MsgLen; break;
    case 'Z': uip = &seed; break;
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
    else if ((*uip = u) != u || (opt == 's' && (!u || u > 8)) || (opt == 'u' && !u))
      goto usage;
  }
  if (argc - optind != 2 || !messages)
    goto usage;
  /* half the round trip in milliseconds, the path's one-way delay,
   * within its field: never on a datagram here, only derived */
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
      N = par.n = x;
    else
      par.t = x;
  }
  w = wGiven = par.bwLimit;
  dSet = par.dgramMax != 0;
  /* the least -A the seats accept at no answer and no path, where a
   * -B's wait is the most sweeps, which the measuring runs take at any
   * answer; then the least retention, one record: no seat is away in
   * the runs, and what a retention buys is the operator's (README) */
  leastTo = 0;
  goto least;
leastStart:
  par.abandon = aZero = aLeast;
  par.retention = p.recMax;
  p = par;
  if (acDerive(&p))
    goto refused;
  par.dgramMax = p.dgramMax;
  /* the path's delay alone past the waits a seat holds refuses before
   * any run: the host's answer only lengthens them */
  p.delayMs = halfRt;
  p.retention = ULONG_MAX;
  p.abandon = 100000;
  if (acDerive(&p) || p.tickMs == UINT_MAX || p.legTickMs == UINT_MAX) {
    printf("no declaration: the path's delay, half the -P %lu given, with the wire's own send, passes the longest"
           " wait before a re-send a seat holds, %u ms, or what a seat's clock holds\n", roundTrip, UINT_MAX);
    return (1);
  }
  /* -u past the longest message the seats admit at these inputs and
   * no loss, the longest at any -W, answer or path: a loss's parity
   * shortens it by what those make of the ticks, and the runs' and the
   * declaration's checks below are at their own */
  if (MsgLen) {
    struct acPar q;

    q = par;
    q.lossPct = 0;
    q.retention = ULONG_MAX;
    q.abandon = 100000;
    if (!acDerive(&q) && MsgLen > q.msgMax) {
      printf("no declaration: -u %u is past the longest message the seats admit at these inputs with no loss, %u"
             " bytes\n", MsgLen, q.msgMax);
      return (1);
    }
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
        struct timespec w0;
        struct timespec w1;
        struct timeval st;
        fd_set rd;
        unsigned long wu;
        unsigned long pace;
        unsigned int c;
        unsigned int n;
        double ns;
        double cn;
        FILE *fp;
        pid_t pid;
        int waitBack;
        int ws;
        int wr;
        int fn;

        /* what acUDP's loop and reports add to a seat's calls, each the
         * least of BATCHES batches of PAIRS: a clock_gettime, a clock(),
         * a receive that fails on the empty socket, a report's write, the
         * format of a hash's byte, a look's line, and a long call's line */
        if ((fn = open("/dev/null", O_WRONLY)) < 0 || !(fp = fopen("/dev/null", "w"))) {
          noTime = "a report's write and format";
          noWhy = fn < 0 ? "/dev/null's open failed" : "/dev/null's fopen failed";
          noTimeErr = errno;
          if (fn >= 0)
            close(fn);
          goto closed;
        }
        for (c = 0; c < 7; ++c)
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
              } else if (c == 4)
                fprintf(fp, "%02x", k & 0xff);
              else if (c == 6) {
                fprintf(fp, "seat %u at %lu ms: acWork %lu ms, %lu ms of it CPU\n", k, k * 30000UL, k * 7UL,
                        k * 5UL);
                fflush(fp);
              } else {
                fprintf(fp, "seat %u at %lu ms: folded %u, ticks %u, CPU %lu ms; held %u, not held %u, naming a"
                        " record %u, recover legs started %u, own value broadcasts alone %u; DISCOVERed %u, kept"
                        " now %u, parts placed %u; lost %u, passes past their tick %u\n", k, k * 30000UL, k, k,
                        k * 7UL, k, k, k, k, k, k, k, k, k, k);
                fflush(fp);
              }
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
        /* acUDP's wait on the bound socket, empty: at the pace of a full
         * datagram at -W, at most a second, and at the points of
         * WaitPoint, rising, each wait timed alone, its wall and CPU the
         * means of 40 (16 past 10 ms, 8 past 25 ms), the CPU less the
         * two clock reads in its window; a wait that returns other than
         * at its timeout is tried once more */
        if ((pace = (par.dgramMax + IPUDP) * 8000000.0 / par.bwLimit) > 1000000)
          pace = 1000000;
        for (Waits = 0, i = 0; i < sizeof (WaitPoint) / sizeof (WaitPoint[0]); ++i) {
          if (pace && WaitPoint[i] > pace && (!Waits || WaitAt[Waits - 1] < pace))
            WaitAt[Waits++] = pace;
          WaitAt[Waits++] = WaitPoint[i];
        }
        if (pace && WaitAt[Waits - 1] < pace)
          WaitAt[Waits++] = pace;
        for (retried = 0, i = 0; i < Waits; ++i) {
          n = WaitAt[i] <= 10000 ? 40 : WaitAt[i] <= 25000 ? 16 : 8;
          for (cn = ns = 0, k = 0; k < n; ++k) {
            clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0t);
            clock_gettime(CLOCK_MONOTONIC, &w0);
            wu = WaitAt[i];
            waitBack = 0;
            goto waitCall;
waited0:
            clock_gettime(CLOCK_MONOTONIC, &w1);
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
            ns += (w1.tv_sec - w0.tv_sec) * 1e9 + (w1.tv_nsec - w0.tv_nsec);
            cn += (c1t.tv_sec - c0t.tv_sec) * 1e9 + (c1t.tv_nsec - c0t.tv_nsec);
          }
          WaitTook[i] = ns / n;
          WaitCpu[i] = cn / n > 2 * loopNs[0] ? cn / n - 2 * loopNs[0] : 0;
        }
        /* and woken: a child sends one datagram each half ms, its send's
         * time in it, and the wall from that to the wait's return, less
         * half a send and a receive (the send the sender's clock holds),
         * and the wait's CPU, less the clock read in its window, are the
         * means of 4 x WOKEN; tried once more where it misses */
        WakeNs = WakeCpuNs = 0;
        retried = 0;
woke:
        fflush(stdout);
        noWhy = 0;
        if (!(pid = fork())) {
          ts.tv_sec = 0;
          ts.tv_nsec = 500000;
          for (k = 0; k < 5 * WOKEN; ++k) {
            nanosleep(&ts, 0);
            clock_gettime(CLOCK_MONOTONIC, &w0);
            memcpy(buf, &w0, sizeof (w0));
            if (sendto(fs, buf, 64, 0, to, sal) < 0 && errno != EAGAIN && errno != ENOBUFS)
              _exit(errno);
          }
          _exit(0);
        }
        if (pid < 0) {
          noWhy = "its sender's fork failed";
          noTimeErr = errno;
        } else {
          for (cn = ns = 0, k = 0; k < 4 * WOKEN; ++k) {
            wu = 1000000;
            waitBack = 1;
            clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0t);
            goto waitCall;
waited1:
            clock_gettime(CLOCK_MONOTONIC, &w1);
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
            memcpy(&w0, buf, sizeof (w0));
            ns += (w1.tv_sec - w0.tv_sec) * 1e9 + (w1.tv_nsec - w0.tv_nsec);
            cn += (c1t.tv_sec - c0t.tv_sec) * 1e9 + (c1t.tv_nsec - c0t.tv_nsec);
          }
          if (k == 4 * WOKEN) {
            WakeNs = ns / k > loopNs[7] / 2 ? ns / k - loopNs[7] / 2 : 0;
            WakeCpuNs = cn / k > loopNs[0] ? cn / k - loopNs[0] : 0;
          }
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
        LookNs = loopNs[5];
        LongNs = loopNs[6];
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
  printf("acSize N=%u t=%u -W %u -P %lu -D %u -B %u -d %u -H %s:%s -k %s -s %u -e %u", N, par.t, wGiven, roundTrip,
         par.lossPct, par.burstMs, par.dgramMax, par.sign->name, par.commit->name, par.kdf->name, par.mlsS, messages);
  if (MsgLen)
    printf(" -u %u", MsgLen);
  printf(": each seat proposes %u message%s of %u byte%s", messages, messages == 1 ? "" : "s",
         MsgLen ? MsgLen : p.msgMax, MsgLen == 1 ? "" : "s");
  if (MsgLen && par.lossPct)
    printf(" (in the measures, at an answer no tick reaches, the shorter of that and what their seats admit)");
  else if (par.lossPct)
    printf(" (the longest the seats admit at the path's delay and no answer; under the loss each run's seats"
           " propose the longest they admit at its own -W and answer, and no path's delay)");
  printf("\n");
  if (timed == 2)
    printf("  timed on IPv6: on the IPv4 loopback, %s failed%s%s\n", famCall[0] ? famCall[0] : "socket",
           famErr[0] ? ": " : "", famErr[0] ? strerror(famErr[0]) : "");
  if (verbose) {
    printf("  this host, timed on %s: a send and a receive on the loopback %lu.%03lu us of CPU; acUDP's loop a"
           " clock_gettime %lu ns, a clock() %lu ns, a failed receive %lu ns, a report's write %lu ns, a hash"
           " byte's format %lu ns, a look's line %lu ns, a long call's line %lu ns; acUDP's wait, nothing"
           " arriving, asked", timed == 1 ? "IPv4" : "IPv6", PairNs / 1000, PairNs % 1000, CgNs, ClkNs, FailNs,
           WriteNs, FmtNs, LookNs, LongNs);
    for (i = 0; i < Waits; ++i)
      printf(" %lu us took %.0f us, %.1f us of CPU%s", WaitAt[i], WaitTook[i] / 1000, WaitCpu[i] / 1000,
             i + 1 < Waits ? "," : "");
    printf("; woken, it returned %lu us after the arrival's send, the send aside, %.1f us of CPU",
           (WakeNs + 500) / 1000, WakeCpuNs / 1000.0);
    printf("; retention one record of the longest at each run's -W, now %lu bytes, abandon %u sweeps\n",
           par.retention, par.abandon);
  }
  fflush(stdout);
  cb.chain = chain;
  cb.message = message;
  cb.released = released;
  cb.send = send1;
  cb.random = random1;
  cb.propose = propose;
  cb.trace = 0;
  sDecl = 0;
  least = leastSys = 0;
  rttMost = legMost = 0;
  memBase = memTr = memPeak = posLive = liveSeen = perLive = 0;
  firstLive = secondLive = 0;
  lWhich = lFrom = sRan = 0;
  phase = 0;
  msgCpu = msgCount = msgPos = bwLen = 0;
  msgWire = cycBusy = msgRe = 0;
  msgSent = msgIn = msgDrops = nlCpu = nlCount = nlSent = nlIn = 0;
  busyLoss = lossRan = 0;
  lossSteps = lossN = 0;
  c0 = 0;
  asked = agrMost = 0;
  lossBest = 0;
  memset(&nlLat, 0, sizeof (nlLat));
  memset(&lsLat, 0, sizeof (lsLat));
  memset(&lat, 0, sizeof (lat));
  agrGiven = cycGiven = 0;
  rounds = 0;

  /* a run at w: its wire times, its host's answer and path, the seats,
   * the go, the loop and what it showed */
run:
  /* every run without the path's delay: the round trip given is only
   * declared, half of it, and the ticks derived at it (ac.h delayMs).
   * The wire times, each tick less twice a host's answer that no floor
   * binds, at no path */
  par.delayMs = 0;
  par.bwLimit = w;
  par.abandon = aZero;
  /* the ticks at no answer and no path, whatever the retention: the
   * run's own is set below, at its answer */
  p = par;
  p.delayMs = 0;
  p.hostMs = UNFLOORED;
  p.retention = ULONG_MAX;
  if (acDerive(&p))
    goto runRefused;
  /* a tick or a leg tick the longest its field holds is a step that
   * does not fit it: no answer leaves the wait before a re-send room */
  if (p.tickMs == UINT_MAX || p.legTickMs == UINT_MAX) {
    printf("no declaration: at -W %u the %s's own send is past the longest wait before a re-send a seat holds,"
           " %u ms\n", w, p.tickMs == UINT_MAX ? "agreement" : "exchange", UINT_MAX);
    return (1);
  }
  tick0 = p.tickMs - 2 * UNFLOORED;
  leg0 = p.legTickMs - 2 * UNFLOORED;
  if (phase >= 2 && sDecl > (UINT_MAX - leg0) / 2) {
    printf("no declaration: the answer this host needs, %u ms, is past what a seat's wait before a re-send holds"
           " at these inputs, %lu\n", sDecl, (UINT_MAX - leg0) / 2);
    return (1);
  }
  if (phase < 2) {
    /* the longest host's answer derive takes at no path with both ticks
     * the wire's and twice the answer, neither held at what its field
     * holds: where a long is 32 bits, a tick within half the clock.  The
     * wire's share is no constant: the answer is in every class's wait
     * to send again, which sizes the parity, so the trains' parity moves
     * with it, and the longest message, a shard fewer now and then, with
     * it; the test is a tick at least the wire's at the least answer and
     * twice this one, short of what its field holds, which the search
     * takes as if it held for every answer under the one it finds */
    for (lo = UNFLOORED, hi = (UINT_MAX - leg0) / 2; lo < hi; ) {
      mid = lo + (hi - lo + 1) / 2;
      p = par;
      p.bwLimit = w;
      p.hostMs = mid;
      p.retention = ULONG_MAX;
      if (!acDerive(&p) && p.tickMs >= tick0 + 2 * mid && p.tickMs < UINT_MAX
       && p.legTickMs >= leg0 + 2 * mid && p.legTickMs < UINT_MAX)
        lo = mid;
      else
        hi = mid - 1;
    }
    par.hostMs = lo;
  } else {
    /* a confirm at the least -A the seats accept at its -W and answer
     * (at t = 0 raised for the loss, below): a clean confirm abandons
     * nothing, and the -A there changes only what it holds, which the
     * memory declared reckons at the -A declared */
    par.hostMs = sDecl;
    leastTo = 2;
    goto least;
leastRun:
    /* the declared physics' ticks, which the abandon moves neither of */
    if (p.tickMs == UINT_MAX || p.legTickMs == UINT_MAX) {
      printf("no declaration: at -W %u -S %u the host's answer, with the wire's own send, passes the longest wait"
             " before a re-send a seat holds, %u ms\n", w, p.hostMs, UINT_MAX);
      return (1);
    }
    /* at t = 0 every seat's abandon is a seat lost, which t cannot
     * cover.  An abandon counts every sweep since its machine's Init: an
     * exchange leg's from its making (bracha87Fig1.h), an agreement's
     * from its launch (bkr94acs.h), which ac.c lets go at that count once
     * its subset is had, each at its own cadence.  So a machine is let go
     * where its sweeps with no loss, its longest cycle the last run with
     * no loss took over its cadence, and its retries pass the abandon.
     * Its retries are those of its longest chain of sequential steps,
     * the one-way crossings of K_ACS at t = 0 (17) or a leg's K_LEG (5),
     * and the retries of a chain add.  A crossing's first send fails
     * where any of the n - 1 trains it needs fails (at t = 0 none is
     * spare), at the likeliest failure of a row or a part of any length;
     * a retry is a re-send its receiver must see and answer.  The
     * receiver's framer delivers a re-send of a train it delivered only
     * at a fragment at an index it holds (rsecFrm.h), so of a row (one
     * data shard, m parity) holding J of its first send's 1 + m, the
     * re-send is seen unless all J of those indices are lost again,
     * 1 - p^J, J ~ Bin(1 + m, 1 - p) given J >= 1 (it was delivered),
     * at the row least likely to be seen, and its answer then fails as
     * a first send does: a retry fails at 1 - seen (1 - f).  A part's
     * re-send is taken as a fresh train's (its bytes refill a train in
     * flight; a delivered part is not waited on twice).  The least
     * abandon is raised until the chance that any agreement or exchange
     * leg the last run made is let go so, a union over them, is under 1
     * in 100 */
    aRun = aLeast;
    if (!par.t && par.lossPct && lat.agrs) {
      struct acPar q;
      struct ac *a;
      double *da;
      double *dl;
      double fr;
      double sn;
      double f;
      double q0;
      double qr;
      double sa;
      double ta;
      double tl;
      double lp;
      unsigned long ba;
      unsigned long bl;
      unsigned int kk;
      unsigned int c;
      unsigned int kn;
      unsigned int r;

      q = p;
      q.self = 0;
      q.retention = p.recMax;
      Cur = 0;
      if (!(a = acInit(&q, &cb)))
        goto nomemRun;
      lp = par.lossPct / 100.0;
      /* each class's rows, and its parts at every length to the longest,
       * on a recovery the description's too: a bitmap of the seats and
       * a hash a seat */
      for (fr = 0, sn = 1, c = 0; c < 4; ++c)
        for (kn = 0; kn < 3 + ((c == AC_CLS_RCV && (q.n + 7) / 8 + q.n * q.commitSz > q.shardMax
                               ? (q.n + 7) / 8 + q.n * q.commitSz : q.shardMax)
                     + (q.hmacSz + q.shard - 1)) / q.shard; ++kn) {
          int m;
          unsigned int nn;
          unsigned int j;
          double dp[257];

          kk = kn < 3 ? 1 : kn - 2;
          if (kk > 256 || (m = acParity(a, c, kn < 3 ? kn : AC_KIND_BESIDE, kk)) < 0 || kk + m > 256)
            continue;
          /* P(Bin(kk + m, p) = j) lost, in doubles: a sizing's figure,
           * never a seat's; the train fails past m lost */
          for (dp[0] = 1, nn = 1; nn <= kk + m; ++nn) {
            for (dp[nn] = 0, j = nn; j; --j)
              dp[j] = dp[j] * (1 - lp) + dp[j - 1] * lp;
            dp[0] *= 1 - lp;
          }
          for (f = 0, j = m + 1; j <= kk + m; ++j)
            f += dp[j];
          if (f > fr)
            fr = f;
          /* a row: J = 1 + m - lost of its first send held, seen again
           * at 1 - p^J, given J >= 1 */
          if (kn < 3 && dp[kk + m] < 1) {
            double e;
            double pj;

            for (e = 0, j = 0; j < kk + m; ++j) {
              for (pj = 1, nn = 0; nn < kk + m - j; ++nn)
                pj *= lp;
              e += dp[j] * (1 - pj);
            }
            if ((e /= 1 - dp[kk + m]) < sn)
              sn = e;
          }
        }
      acFree(a);
      /* a crossing's first send and its retry; the sweeps with no loss;
       * then the retries' distribution summed over a chain, a crossing
       * at a time (0 at 1 - q0, else r >= 1 at q0 (1 - qr) qr^(r - 1)),
       * to as many retries as this reckons, RETRYMAX */
      for (q0 = 1, kn = 0; kn + 1 < N; ++kn)
        q0 *= 1 - fr;
      q0 = 1 - q0;
      qr = 1 - sn * (1 - fr);
      if (qr >= 1) {
        printf("no declaration: at t = 0 the loss given leaves no re-send a chance to be seen, at any -A\n");
        return (1);
      }
      ba = nlAgr / (p.tickMs * 1000UL) + 1;
      bl = nlLeg / (p.legTickMs * 1000UL) + 1;
      if (!(da = malloc(2 * RETRYMAX * sizeof (*da))))
        goto nomemRun;
      dl = da + RETRYMAX;
      for (r = 0; r < RETRYMAX; ++r)
        da[r] = dl[r] = !r;
      for (kn = 0; kn < K_ACS0; ++kn)
        for (sa = 0, r = 0; r < RETRYMAX; ++r) {
          f = da[r];
          da[r] = (1 - q0) * f + q0 * (1 - qr) * sa;
          sa = qr * sa + f;
          if (kn < K_LEG0)
            dl[r] = da[r];
        }
      /* P(R < abandon less the sweeps with no loss), the sums kept as
       * the abandon steps */
      for (ta = tl = 0, r = 0; r < RETRYMAX && r + ba < aRun; ++r)
        ta += da[r];
      for (r = 0; r < RETRYMAX && r + bl < aRun; ++r)
        tl += dl[r];
      for (;; ++aRun) {
        if (lat.agrs * (1 - ta) + lat.legs * (1 - tl) < 0.01)
          break;
        if (aRun + 1 >= ba + RETRYMAX || aRun + 1 >= bl + RETRYMAX || aRun >= 100000) {
          free(da);
          printf("no declaration: at t = 0 the loss given asks -A past %u before the chance that any agreement"
                 " or exchange leg of the last run's is let go at its abandon is under 1 in 100\n", aRun);
          return (1);
        }
        if (aRun >= ba)
          ta += da[aRun - ba];
        if (aRun >= bl)
          tl += dl[aRun - bl];
      }
      free(da);
    }
    par.abandon = aRun;
  }
  par.bwLimit = w;
  /* the retention one record of the longest at this run's -W */
  p = par;
  p.retention = ULONG_MAX;
  if (acDerive(&p))
    goto runRefused;
  par.retention = p.recMax;
  p.retention = par.retention;
  if (acDerive(&p))
    goto runRefused;
  /* a confirm proposes -u whole, so none runs where its seats admit
   * less, which under a loss moves with its answer; the measures'
   * seats, at an answer no tick reaches, propose the shorter of what
   * they admit and -u */
  if (phase >= 2 && MsgLen > p.msgMax) {
    printf("no declaration: -u %u is past the longest message the seats admit at -W %u -S %u, %u bytes\n", MsgLen, w,
           par.hostMs, p.msgMax);
    return (1);
  }
  /* a seat not done that has run this many ticks since its last fold
   * has stopped each instance it held, its exchanges' at their own
   * tick: it will not be done */
  capD = 2 * (par.abandon + 2.0) * (p.legTickMs / p.tickMs + 1);
  cap = capD < UINT_MAX ? capD : UINT_MAX;
  Lossy = phase == 3;
  LossPct = par.lossPct;
  Burst = par.burstMs / 2 ? par.burstMs / 2 : par.burstMs;
  /* a seed's confirms past every other's, LOSSRUNS of them a seed */
  if (!(Rng = (2463534242UL + 2654435761UL * (lossN + LOSSRUNS * seed)) & 0xffffffffUL))
    Rng = 1;
  Bps = w;
  runFirst = runSecond = runPos = runTr = runLive = runBase = runPeak = runPer = 0;
  liveLib = 0;
  if (!(Seats = calloc(N, sizeof (*Seats))))
    goto nomem;
  /* each seat's making, deal and go counted to it, as every call after */
  RingAsk = par.retention;
  for (i = 0; i < N; ++i) {
    s = Seats + i;
    s->self = i;
    s->messages = messages;
    cb.ctx = s;
    par.self = i;
    if (!(s->in = calloc(N, sizeof (*s->in))) || !(s->ge = calloc(N, sizeof (*s->ge))))
      goto nomem;
    Cur = s;
    mb = 0;
    if (!(s->ac = acInit(&par, &cb)))
      goto nomem;
    calledTo = 0;
    goto called;
calledInit:
    ;
  }
  /* one secret a pair, the lesser seat's row of the deal, wiped once
   * every seat has its copy or one refused it */
  if (!(psk = malloc((unsigned long)N * N * AC_PSK)))
    goto nomem;
  arc4random_buf(psk, (unsigned long)N * N * AC_PSK);
  for (in = 0, i = 0; i < N && !in; ++i)
    for (k = 0; k < N && !in; ++k) {
      if (k == i)
        continue;
      Cur = s = Seats + i;
      mb = s->memHi = s->mem;
      if (acDeal(s->ac, k, psk + ((unsigned long)(i < k ? i : k) * N + (i < k ? k : i)) * AC_PSK,
                 acPub(Seats[k].ac))) {
        fprintf(stderr, "seat %u refused seat %u's deal\n", i, k);
        in = 1;
      }
      calledTo = 1;
      goto called;
calledDeal:
      ;
    }
  {
    volatile unsigned char *z;

    for (z = psk, u = (unsigned long)N * N * AC_PSK; u; --u)
      *z++ = 0;
  }
  free(psk);
  if (in) {
    back = 1;
    goto release;
  }
  arc4random_buf(genesis, p.commitSz);
  clock_gettime(CLOCK_MONOTONIC, &w0);
  c0 = cpuUs();
  /* each seat's go, its first launch, on its own clock */
  for (i = 0; i < N; ++i) {
    s = Seats + i;
    CallV = 0;
    CallCb = 0;
    CallSysNs = 0;
    s->look = LOOK_MS * 1000UL;
    Cur = s;
    mb = s->memHi = s->mem;
    CallCpu = cpuUs();
    if (acGo(s->ac, genesis, 0))
      goto nomem;
    u = cpuUs() - CallCpu - CallCb + CallSysNs / 1000;
    s->v = s->cpu = s->goUs = u;
    s->sys = CallSysNs / 1000;
    s->sysNs = CallSysNs % 1000;
    s->memGo = s->mem;
    calledTo = 2;
    goto called;
calledGo:
    ;
  }
  /* the call that starts first on its seat's clock, each seat's loop
   * acUDP's: a pass (acWork); once it returns, a datagram that has
   * arrived by then is taken (acInput) and the next pass follows at once;
   * with none, the next pass comes as long after the pass returned as
   * acUDP's failed receive and wait were measured to take, at most a
   * second, or as long after the next arrival as a woken wait was
   * measured to return after its send (the send aside, which the
   * arrival holds), whichever is first (acUDP's wait of a tick after a
   * refused send is never taken: a send here is never refused); a seat
   * whose pass says nothing is due (-1) is gone, as acUDP's leaves its
   * loop.  The run ends once every seat is done, or no seat has a call
   * to make, or a seat not done passes the cap */
  capped = 0;
  for (;;) {
    best = -1;
    bt = 0;
    bf = from = 0;
    bin = 0;
    for (undone = 0, i = 0; i < N; ++i) {
      s = Seats + i;
      if (!s->done)
        ++undone;
      in = 0;
      t = 0;
      for (k = 0; k < N; ++k)
        if ((g = s->in[k].head) && (!in || BEFORE(g->at, t))) {
          t = g->at;
          from = k;
          in = 1;
        }
      if (s->quiet)
        continue;
      if (s->pass && in && !BEFORE(s->v, t))
        t = s->v;
      else {
        tw = s->due;
        s->woke = 0;
        if (in && BEFORE(t + (WakeNs + 500) / 1000, tw)) {
          tw = t + (WakeNs + 500) / 1000;
          s->woke = 1;
        }
        t = BEFORE(tw, s->v) ? s->v : tw;
        in = 0;
      }
      if (best < 0 || BEFORE(t, bt)) {
        best = i;
        bt = t;
        bin = in;
        bf = from;
      }
    }
    if (best < 0 || !undone)
      break;
    s = Seats + best;
    /* the datagram it takes, the first of those arrived */
    if (bin) {
      g = s->in[bf].head;
      if (!(s->in[bf].head = g->next))
        s->in[bf].tail = 0;
    }
    s->v = CallV = bt;
    CallCb = 0;
    CallSysNs = s->sysNs;
    CallSent = CallGot = CallFolds = CallPay = 0;
    /* the system calls acUDP's loop makes around the call: two reads of
     * the clock and a clock() */
    CallSysNs += 2 * CgNs + ClkNs;
    if (bin) {
      ++s->taken;
      s->inBytes += g->len + IPUDP;
      CallSysNs += PairNs / 2;
      Cur = s;
      mb = s->memHi = s->mem;
      CallCpu = cpuUs();
      acInput(s->ac, g->b, g->len, bt);
      u = cpuUs() - CallCpu - CallCb + CallSysNs / 1000;
      free(g);
      s->pass = 0;
      wait = 0;
    } else {
      /* after a pass, the receive that found nothing and the wait, its
       * CPU counted, its wall already on the clock */
      if (s->pass) {
        s->idleNs += FailNs + (s->woke ? WakeCpuNs : s->waitCpu);
        s->cpu += s->idleNs / 1000;
        s->sys += s->idleNs / 1000;
        s->idle += s->idleNs / 1000;
        s->idleNs %= 1000;
      }
      Cur = s;
      mb = s->memHi = s->mem;
      CallCpu = cpuUs();
      wait = acWork(s->ac, bt);
      u = cpuUs() - CallCpu - CallCb + CallSysNs / 1000;
      s->pass = 1;
    }
    /* acUDP's line after a call past LONG_MS: a clock(), the line's
     * format and its write */
    if (u > LONG_MS * 1000UL) {
      unsigned long us;

      us = CallSysNs / 1000;
      CallSysNs += ClkNs + LongNs;
      u += CallSysNs / 1000 - us;
    }
    /* and acUDP's look every LOOK_MS after a pass: its counters, a
     * clock() and the line's format and write */
    if (!bin && !BEFORE(bt + u, s->look)) {
      struct acCounters lc;
      unsigned long us;
      unsigned long cu;

      cu = cpuUs();
      acCounters(s->ac, &lc);
      us = CallSysNs / 1000;
      CallSysNs += ClkNs + LookNs;
      u += cpuUs() - cu + CallSysNs / 1000 - us;
      s->look += LOOK_MS * 1000UL;
    }
    /* after a pass, acUDP's failed receive and its wait, at most a
     * second, nothing arriving: what the waits measured on either side
     * of it took, in proportion, past the most the most's overrun, and
     * the CPU likewise; after an input, the next pass at once */
    if (wait < 0)
      s->quiet = 1;
    else if (bin)
      s->due = bt + u;
    else {
      unsigned long w;
      unsigned long ou;
      unsigned int r;
      double o;

      w = wait > 1000000L ? 1000000L : wait;
      for (r = 0; r + 1 < Waits && WaitAt[r + 1] <= w; ++r)
        ;
      if (r + 1 == Waits) {
        o = WaitTook[r] + (w - WaitAt[r]) * 1e3;
        s->waitCpu = WaitCpu[r];
      } else {
        o = WaitTook[r] + (WaitTook[r + 1] - WaitTook[r]) * (w - WaitAt[r]) / (WaitAt[r + 1] - WaitAt[r]);
        s->waitCpu = WaitCpu[r] + (WaitCpu[r + 1] - WaitCpu[r]) * (w - WaitAt[r]) / (WaitAt[r + 1] - WaitAt[r]);
      }
      ou = (o + FailNs) / 1000 + 0.5;
      s->due = bt + u + ou;
    }
    s->sys += CallSysNs / 1000;
    s->sysNs = CallSysNs % 1000;
    s->v += u;
    s->cpu += u;
    if (bin)
      s->inCpu += u;
    else
      s->workCpu += u;
    calledTo = 3;
    goto called;
calledLoop:
    /* at a confirm, the most bytes past its go by the
     * positions live here: folded, less those gone to the retention as
     * records, and the one in hand, where acAvailable answers so (its
     * other answers change nothing here: every fold has asked it already,
     * or ended the chain) */
    if (phase >= 2) {
      struct acCounters mc;
      unsigned long *hp;
      unsigned long lv;

      acCounters(s->ac, &mc);
      lv = mc.retained + mc.released;
      lv = s->positions > lv ? s->positions - lv : 0;
      if (acAvailable(s->ac) == 1)
        ++lv;
      if (!lv)
        lv = 1;
      /* past the end acAvailable answers -1 with a position in hand, so
       * the bytes are filed a count low there, the safe side; the most
       * live is the library's where it counts more */
      if (lv > runLive)
        runLive = lv;
      if (mc.liveMost > runLive)
        runLive = mc.liveMost;
      if (lv > s->hiN) {
        if (!(hp = realloc(s->hi, lv * sizeof (*hp))))
          goto nomemRun;
        for (s->hi = hp; s->hiN < lv; ++s->hiN)
          hp[s->hiN] = 0;
      }
      if ((s->mem > s->memGo ? s->mem - s->memGo : 0) + 1 > s->hi[lv - 1])
        s->hi[lv - 1] = (s->mem > s->memGo ? s->mem - s->memGo : 0) + 1;
    }
    if (u > s->most) {
      s->most = u;
      s->mostIn = bin;
      s->mostSent = CallSent;
      s->mostGot = CallGot;
      s->mostFolds = CallFolds;
      s->mostPay = CallPay;
    }
    /* past the end, done once every exchange of the subsets it folded
     * and every position's agreement has closed here */
    if (s->ended && !s->done) {
      struct acCounters c;

      acCounters(s->ac, &c);
      if (c.legCycs >= s->legsDue && c.agreeCycs >= s->positions)
        s->done = 1;
    }
    if (!s->done && acTicks(s->ac) - s->foldTick > cap) {
      capped = best + 1;
      break;
    }
  }
  c0 = cpuUs() - c0;
  clock_gettime(CLOCK_MONOTONIC, &w1);

  /* what the run showed: the least kept, the longest cycles, the
   * re-sends and the losses */
  least = leastSys = 0;
  slowCpu = slowMsgs = slowPos = slowSent = slowIn = slowV = drops = 0;
  slowInCpu = slowWorkCpu = slowPayAll = 0;
  memset(&lat, 0, sizeof (lat));
  asmSum = asmN = subSum = subN = undelivered = agrOpen = legOpen = 0;
  slowRe = 0;
  rttMost = agrMost = agrLeast = legMost = evicted = evictFull = lost = callMost = 0;
  memLost = recovered = 0;
  subsetMost = noSubset = 0;
  callSeat = callSent = callGot = callFolds = callPay = 0;
  first = 1;
  callIn = 0;
  for (k = 0; k < sizeof (resend) / sizeof (resend[0]); ++k)
    resend[k] = 0;
  asked = 0;
  tickLeast = UINT_MAX;
  tickMost = 0;
  for (i = 0; i < N; ++i) {
    struct acCounters c;
    struct acSeatCounters sc;
    unsigned long cls[4];
    unsigned long rtt;
    unsigned long wb;
    double sw;
    double sa;
    unsigned int turns;
    unsigned int made;
    unsigned int rc;
    unsigned int j;
    unsigned int kd;

    s = Seats + i;
    acCounters(s->ac, &c);
    agrOpen += c.agreeCycs < s->positions ? s->positions - c.agreeCycs : 0;
    legOpen += c.legCycs < s->legsDue ? s->legsDue - c.legCycs : 0;
    if (!s->ended) {
      s->endCpu = s->cpu;
      s->endSys = s->sys;
      s->endIdle = s->idle;
      s->endBytes = c.dgBytes;
      s->endIn = s->inBytes;
      s->endPayloads = s->payloads;
      s->endPositions = s->positions;
      s->endV = s->v;
    }
    for (rtt = 0, turns = 0, j = 0; j < N; ++j)
      if (!acSeatCounters(s->ac, j, &sc)) {
        turns += sc.sweptTurn;
        if (sc.rttMost > rtt)
          rtt = sc.rttMost;
        if (sc.lateMost > lat.lateMost)
          lat.lateMost = sc.lateMost;
      }
    /* the sweep's re-sends, rows and a message's parts apart, an
     * agreement's INITIAL a pass's completing step fired (a turn) not
     * among them, its bytes in proportion */
    for (sw = 0, j = 0; j < sizeof (c.said[0]) / sizeof (c.said[0][0]); ++j)
      for (kd = 0; kd < sizeof (c.said[0][0]) / sizeof (c.said[0][0][0]); ++kd) {
        rc = c.said[AC_SAID_SWEEP][j][kd];
        sa = c.saidBytes[AC_SAID_SWEEP][j][kd];
        if (j == AC_CLS_ACS && kd == AC_KIND_INITIAL && rc) {
          sa = sa * (rc > turns ? rc - turns : 0) / rc;
          rc = rc > turns ? rc - turns : 0;
        }
        sw += sa;
        if (kd == AC_KIND_BESIDE) {
          lat.parts += rc;
          lat.partBytes += sa;
          lat.partsFirst += c.said[AC_SAID_FIRST][j][kd] + c.said[AC_SAID_REPLY][j][kd];
          lat.partBytesFirst += c.saidBytes[AC_SAID_FIRST][j][kd] + c.saidBytes[AC_SAID_REPLY][j][kd];
        } else {
          lat.rows += rc;
          lat.rowBytes += sa;
          lat.rowsFirst += c.said[AC_SAID_FIRST][j][kd];
          lat.rowsReply += c.said[AC_SAID_REPLY][j][kd];
        }
      }
    asmSum += s->asmSum;
    asmN += s->asmN;
    subSum += s->subSum;
    subN += s->positions;
    if (s->asmMost > lat.asmMost)
      lat.asmMost = s->asmMost;
    if (s->subMost > lat.subMost)
      lat.subMost = s->subMost;
    if (s->payloads > s->ownPay + s->got)
      undelivered += s->payloads - s->ownPay - s->got;
    /* an agreement's INITIAL a pass's completing step fired is a turn,
     * not a re-send: the rest the framer took, by class; and every
     * re-send a sweep made, a tag still in the framer among them, which
     * the framer takes as said */
    for (k = 0; k < sizeof (cls) / sizeof (cls[0]); ++k)
      for (cls[k] = 0, j = 0; j < sizeof (c.said[0][0]) / sizeof (c.said[0][0][0]); ++j)
        if (k == AC_CLS_ACS && j == AC_KIND_INITIAL)
          cls[k] += c.said[AC_SAID_SWEEP][k][j] > turns ? c.said[AC_SAID_SWEEP][k][j] - turns : 0;
        else
          cls[k] += c.said[AC_SAID_SWEEP][k][j];
    for (k = 0; k < sizeof (cls) / sizeof (cls[0]); ++k)
      resend[k] += cls[k];
    for (made = 0, k = 0; k < sizeof (c.sweepAge) / sizeof (c.sweepAge[0]); ++k)
      made += c.sweepAge[k];
    asked += made;
    if (c.ticks < tickLeast)
      tickLeast = c.ticks;
    if (c.ticks > tickMost)
      tickMost = c.ticks;
    if (rtt > rttMost)
      rttMost = rtt;
    if (c.agreeCycMost > agrMost)
      agrMost = c.agreeCycMost;
    if (first || c.agreeCycMost < agrLeast)
      agrLeast = c.agreeCycMost;
    if (c.legCycMost > legMost)
      legMost = c.legCycMost;
    if (c.subsetMost > subsetMost)
      subsetMost = c.subsetMost;
    noSubset += c.noSubset;
    if (s->most > callMost) {
      callMost = s->most;
      callSeat = i;
      callIn = s->mostIn;
      callSent = s->mostSent;
      callGot = s->mostGot;
      callFolds = s->mostFolds;
      callPay = s->mostPay;
    }
    evicted += c.igrEvict;
    evictFull += c.igrEvictFull;
    if (c.liveMost > liveLib)
      liveLib = c.liveMost;
    lost += c.loss;
    memLost += s->memLost;
    recovered += c.recovered;
    /* what its work keeps: its bits on the wire, IP and UDP headers
     * counted, the larger of those it sent and those it took in, over
     * its calls' CPU, and with the system calls and reports each call
     * and datagram costs; never the failed receives and waits, which only
     * an idle seat makes */
    wb = s->endBytes > s->endIn ? s->endBytes : s->endIn;
    /* and of the bytes its framer took, those a sweep's re-sends made
     * (sw, above) */
    for (sa = 0, k = 0; k < sizeof (c.saidBytes) / sizeof (c.saidBytes[0]); ++k)
      for (j = 0; j < sizeof (c.saidBytes[0]) / sizeof (c.saidBytes[0][0]); ++j)
        for (kd = 0; kd < sizeof (c.saidBytes[0][0]) / sizeof (c.saidBytes[0][0][0]); ++kd)
          sa += c.saidBytes[k][j][kd];
    keep = s->endCpu > s->endSys ? wb * 8000000.0 / (s->endCpu - s->endSys) : 0;
    keepSys = s->endCpu > s->endIdle ? wb * 8000000.0 / (s->endCpu - s->endIdle) : 0;
    if (first || keep < least)
      least = keep;
    if (first || keepSys < leastSys) {
      leastSys = keepSys;
      slowCpu = s->endCpu - s->endIdle;
      slowSent = s->endBytes;
      slowIn = s->endIn;
      slowV = s->endV;
      slowMsgs = s->endPayloads;
      slowPos = s->endPositions;
      slowRe = sa > 0 ? sw / sa : 0;
      slowInCpu = s->inCpu;
      slowWorkCpu = s->workCpu;
      slowPayAll = s->payloads;
    }
    drops += s->lossDrops;
    first = 0;
    if (verbose) {
      printf("  seat %u: CPU %lu ms, %lu of it acUDP's system calls, reports and waits (%lu the waits and failed"
             " receives), to %s; sent %lu bytes in %u datagrams, took %lu bytes in %lu; its calls keep %.0f bits/s,"
             " %.0f with the system calls and reports each call and datagram costs; longest call %lu ms; an INITIAL"
             " to an echo back at most %lu ms; agreements %u, at most %lu ms;",
             i, s->endCpu / 1000, s->endSys / 1000, s->endIdle / 1000, s->ended ? "the end's fold"
             : "the stop, not ended", s->endBytes, c.dgSent, s->endIn, s->taken, keep, keepSys, s->most / 1000,
             rtt / 1000, c.agreeCycs, c.agreeCycMost / 1000);
      printf(" exchanges %u of %lu, at most %lu ms, mean %lu ms; datagrams refused by memory %lu; its ingress let go"
             " undelivered %u, %u of them on a full table, losses %u;",
             c.legCycs, s->legsDue, c.legCycMost / 1000, c.legCycs ? c.legCycSum / c.legCycs / 1000 : 0,
             s->memLost, c.igrEvict, c.igrEvictFull, c.loss);
      printf(" ticks %u; rows its sweeps re-sent %u; messages the framer took on a sweep, unit parts among them:"
             " agreements %lu, distribute %lu, exchanges %lu, recover %lu; turns %u; passes past their tick %u;"
             " subset at most %u sweeps, none %u, DISCOVERed %u; others' messages delivered %u; its last fold at"
             " %lu ms of its clock%s; dropped at its send by the declared loss %lu, of the bytes its framer took"
             " %.1f%% a sweep's re-sends\n",
             c.ticks, made, cls[AC_CLS_ACS], cls[AC_CLS_DIST], cls[AC_CLS_LEG], cls[AC_CLS_RCV], turns, c.passLong,
             c.subsetMost, c.noSubset, c.recovered, s->got, s->fold / 1000,
             s->done ? ", done" : s->ended ? ", ended" : "", s->lossDrops, sa > 0 ? 100 * sw / sa : 0.0);
    }
  }
  /* each seat's ring as the allocator gave its block, the measure of
   * every memory figure here, so a figure taken with the ring out leaves
   * none of its rounding in */
  for (i = 0; i < N; ++i)
    if (!Seats[i].ringB)
      Seats[i].ringB = par.retention;
  /* the slowest seat's messages, its CPU and its links, from the run -W
   * is declared from: the measure, until the confirm under the declared
   * loss; the lossless figures at the -W in hand beside them, the last
   * lossless confirm's, whose repair data is the declaration's (a
   * measure's is sized at an answer no tick reaches); and the last
   * confirm's CPU over its clock */
  if (phase == 2) {
    nlCpu = slowCpu;
    nlCount = slowMsgs;
    nlSent = slowSent;
    nlIn = slowIn;
  }
  lossKeep = phase == 3 && (!lossN || leastSys < lossBest);
  if (lossKeep) {
    msgRe = slowRe;
    msgDrops = drops;
  }
  if (!phase || lossKeep) {
    bwLen = MsgLen && MsgLen < p.msgMax ? MsgLen : p.msgMax;
    msgCpu = slowCpu;
    msgCount = slowMsgs;
    msgPos = slowPos;
    msgWire = leastSys;
    msgSent = slowSent;
    msgIn = slowIn;
  }
  lat.evicted = evicted;
  lat.call = callMost;
  lat.callIn = callIn;
  lat.callPay = callPay;
  lat.callFolds = callFolds;
  for (lat.go = 0, i = 0; i < N; ++i)
    if (Seats[i].goUs > lat.go)
      lat.go = Seats[i].goUs;
  for (lat.agrs = lat.legs = 0, i = 0; i < N; ++i) {
    lat.agrs += Seats[i].positions;
    lat.legs += Seats[i].legsDue;
  }
  lat.rtt = rttMost;
  lat.agr = agrMost;
  lat.leg = legMost;
  if (!Lossy) {
    nlAgr = agrMost;
    nlLeg = legMost;
  }
  lat.sweeps = subsetMost;
  lat.tickMs = p.tickMs;
  lat.asmMean = asmN ? (double)asmSum / asmN : 0;
  lat.subMean = subN ? (double)subSum / subN : 0;
  if (phase == 2)
    nlLat = lat;
  if (lossKeep)
    lsLat = lat;
  if (phase == 2 || lossKeep) {
    busyLoss = phase == 3;
    cycBusy = slowV ? (double)slowCpu / slowV : 0;
  }
  if (verbose) {
    struct rusage ru;

    getrusage(RUSAGE_SELF, &ru);
    u = (w1.tv_sec - w0.tv_sec) * 1000000UL + w1.tv_nsec / 1000;
    u -= w0.tv_nsec / 1000;
    printf("  this process from the go: %lu ms of CPU, %lu ms of wall; the most resident %ld (ru_maxrss: KB, bytes"
           " on macOS)\n", c0 / 1000, u / 1000, ru.ru_maxrss);
  }
  /* the memory, over the confirms, each seat's own:
   * a seat as made, dealt and gone, its ring out (these runs' least
   * retention, one record), the most a seat held inside a call, ring
   * out, and what the calls held past their seats' bytes; the most a
   * seat held past its
   * go with one position live and with two, the least each position past
   * one must add for every after-call figure a seat held at each count of
   * live positions past two to be at most its figure at one and that for
   * each position past one, and the most positions live at one.  At one
   * position live it is often the rotation, at two a payload at its peak,
   * costing more than a live position's steady share: charged to every
   * position (the slope to two) it overstates what many live hold, and
   * taken from two alone it is under what a long run's positions add
   * (lab2 at t = 0, three messages a seat: one to five live 0.06, 5.88,
   * 8.46, 9.20 and 8.59 MB, the short run ending; forty: 0.06, 4.51,
   * 8.14, 10.41 and 12.28; lab5 at t = 1, three: 0.10, 6.58, 11.12,
   * 15.67 and 14.63 MB; forty adding 4.55 MB a position past two, to
   * 26 live).  So the slope bounds the counts past two from one, the
   * peak at two spread over the positions that follow it, and only a run
   * that never had three live takes it to two.  And of the last of each a
   * position's time at the fastest live seat, its clock at its last fold
   * over its folds: the last confirm ran at the -W declared, and at the
   * -S declared but where a clean confirm's cycles raised it
   * unconfirmed, at the -S that confirm ran at */
  if (phase >= 2) {
    unsigned long pos1;
    int three;

    for (three = 0, pos1 = runBase = runPeak = runPer = 0, i = 0; i < N; ++i) {
      unsigned long q;
      unsigned long d;

      s = Seats + i;
      if (s->hiN && s->hi[0] && s->hi[0] - 1 > runFirst)
        runFirst = s->hi[0] - 1;
      if (s->hiN > 1 && s->hi[1] && s->hi[1] - 1 > runSecond)
        runSecond = s->hi[1] - 1;
      if (s->hiN > 2)
        three = 1;
      for (q = 1; q < s->hiN; ++q)
        if (s->hi[q] > s->hi[0]) {
          d = (s->hi[q] - s->hi[0] + q - 1) / q;
          if (q == 1 && d > pos1)
            pos1 = d;
          else if (q > 1 && d > runPos)
            runPos = d;
        }
      if (s->memGo > s->ringB && s->memGo - s->ringB > runBase)
        runBase = s->memGo - s->ringB;
      if (s->memMost > s->ringB && s->memMost - s->ringB > runPeak)
        runPeak = s->memMost - s->ringB;
      if (s->positions && (!runPer || s->fold / s->positions < runPer))
        runPer = s->fold / s->positions;
    }
    if (!three)
      runPos = pos1;
    /* under -v, at each count of live positions the most any seat held
     * past its go after a call, - where none was sampled there */
    if (verbose) {
      unsigned long q;
      unsigned long h;

      printf("  memory past a seat's go after a call, the most at each count of links in progress:");
      for (q = 0; q < runLive; ++q) {
        for (h = 0, i = 0; i < N; ++i)
          if (q < Seats[i].hiN && Seats[i].hi[q] > h)
            h = Seats[i].hi[q];
        if (h)
          printf(" %lu", h - 1);
        else
          printf(" -");
      }
      printf("\n");
    }
    if (runBase > memBase)
      memBase = runBase;
    if (runPeak > memPeak)
      memPeak = runPeak;
    if (runTr > memTr)
      memTr = runTr;
    if (runFirst > firstLive)
      firstLive = runFirst;
    if (runSecond > secondLive)
      secondLive = runSecond;
    if (runPos > posLive)
      posLive = runPos;
    if (runLive > liveSeen)
      liveSeen = runLive;
    /* the pace a confirm under the declared loss measured is slower: the
     * faster kept, more positions live in a window */
    if (phase != 3 || (runPer && (!perLive || runPer < perLive)))
      perLive = runPer;
  }
  back = 0;
  /* the seats freed: after a run, or a deal refused (back) */
release:
  for (i = 0; i < N; ++i) {
    for (k = 0; k < N; ++k)
      while ((g = Seats[i].in[k].head)) {
        Seats[i].in[k].head = g->next;
        free(g);
      }
    free(Seats[i].in);
    free(Seats[i].ge);
    free(Seats[i].pos);
    free(Seats[i].hi);
    Cur = Seats + i;
    acFree(Seats[i].ac);
    if (verbose && Cur->mem)
      printf("  seat %u: %lu bytes its library allocated not freed by acFree\n", i, Cur->mem);
  }
  Cur = 0;
  free(Seats);
  if (back)
    return (1);
  if (verbose) {
    if (phase < 2)
      printf("  %s at -W %u, at a measuring host's answer no tick of the run reaches (%u ms), %u to %u ticks a"
             " seat:", phase ? "measured again" : "measured", w, par.hostMs, tickLeast, tickMost);
    else
      printf("  %s at -W %u -S %u -A %u (tick %u ms, exchange tick %u ms, patience %u, %u to %u ticks a seat):",
             phase == 3 ? "confirmed under the declared loss" : "confirmed", w, par.hostMs, par.abandon, p.tickMs,
             p.legTickMs, p.patience, tickLeast, tickMost);
    printf(" the least any seat's calls keep %.0f bits/s, the least with the system calls and reports each call"
           " and datagram costs %.0f; an INITIAL to an echo back at most %lu ms, an agreement %lu to %lu ms (the seats'"
           " longest) against %lu on the wire, an exchange at most %lu ms against %lu;", least, leastSys,
           rttMost / 1000, agrLeast / 1000, agrMost / 1000, tick0, legMost / 1000, leg0);
    printf(" rows sweeps re-sent %lu; messages taken on a sweep, unit parts among them: agreements %lu, distribute"
           " %lu, exchanges %lu, recover %lu; datagrams refused by memory %lu, dropped by the declared loss %lu; let"
           " go undelivered %lu, losses %lu; subset at most %u sweeps, none %u, DISCOVERed %lu; the longest call"
           " seat %u's %s, %lu ms, sending %u datagrams, giving %u message reports and %u folds; ", asked,
           resend[AC_CLS_ACS], resend[AC_CLS_DIST], resend[AC_CLS_LEG], resend[AC_CLS_RCV], memLost, drops, evicted,
           lost, subsetMost, noSubset, recovered,
           callSeat, callIn ? "acInput" : "acWork", callMost / 1000, callSent, callGot, callFolds);
    if (capped)
      printf("seat %u stopped short\n", capped - 1);
    else if (undone)
      printf("%u seats not done\n", undone);
    else
      printf("every seat done\n");
    /* what the framers took, by why, and the slowest seat's call CPU a
     * message: the calls' boundaries, not directions, since an acInput
     * call also makes and frames what its arrivals owe and an acWork
     * call also does the work hand-backs leave */
    printf("  the framers took rows %lu first, %lu in reply, %lu re-sent by a sweep (its turns aside); message parts"
           " (sign parts, data parts and descriptions) %lu first or in reply, %.0f bytes, and %lu re-sent by a sweep,"
           " %.0f bytes: a re-send for %.1f%% of those first or in reply, %.1f%% of every part sent, %.1f%% of their"
           " bytes\n", lat.rowsFirst,
           lat.rowsReply, lat.rows, lat.partsFirst, lat.partBytesFirst, lat.parts, lat.partBytes, lat.partsFirst
           ? 100.0 * lat.parts / lat.partsFirst : 0.0, lat.partsFirst + lat.parts ? 100.0 * lat.parts
           / (lat.partsFirst + lat.parts) : 0.0, lat.partBytesFirst + lat.partBytes > 0 ? 100 * lat.partBytes
           / (lat.partBytesFirst + lat.partBytes) : 0.0);
    printf("  the slowest seat's calls, a message of the %lu its folds carried: %lu ms in acInput with its receives,"
           " %lu ms in acWork with its sends and acUDP's looks (the calls' boundaries, not input and output: an"
           " acInput call also makes and frames what its arrivals owe, an acWork call also does the work its"
           " hand-backs leave)\n",
           slowPayAll, slowPayAll ? slowInCpu / slowPayAll / 1000 : 0, slowPayAll ? slowWorkCpu / slowPayAll
           / 1000 : 0);
    if (phase >= 2)
      printf("  memory, each seat's own: as made at most %lu bytes, its ring out; inside a call at most %lu; a call"
             " past its seat's bytes on either side at most %lu; past a seat's go with one link in progress at most"
             " %lu, two %lu, each more past one %lu, %lu links in progress at once at most (the library's most %u);"
             " a link every %lu ms at the fastest live seat\n", runBase, runPeak, runTr, runFirst, runSecond, runPos,
             runLive, liveLib, runPer / 1000);
  }
  fflush(stdout);
  if (phase < 2) {
    /* a message let go undelivered or lost waits on a sweep, and memory
     * this process could not have stops a seat, so their causes, not the
     * stall, are named first */
    if (evicted || lost)
      goto owed;
    if (memLost)
      goto nomemRun;
    /* a measuring run whose seat reached a tick stalled there, past any
     * cycle a deployment has; where a long is 32 bits that tick is about
     * 35 minutes, a run as long as that acSize's own limit */
    if (tickMost || asked) {
      if (ULONG_MAX / 1000000 / 60 < 120)
        printf("no declaration: a seat in the trial run with no retries waited long enough to send again, which"
               " where a long is 32 bits is about 35 minutes: a stalled seat, or a run past what acSize measures"
               " there\n");
      else
        printf("no declaration: this host cannot be a seat at these inputs: a seat in the trial run with no retries"
               " stalled\n");
      return (1);
    }
    /* where the measure's slowest seat keeps less than w, a deployment
     * declares what it keeps: measured again there,
     * and confirmed, the step said as it is taken, so a refusal later
     * names the -W it reached and the operator sees it was not the given */
    if (!phase && leastSys < w) {
      if (leastSys < 1) {
        printf("no declaration: this host cannot be a seat at these inputs: a seat here sent nothing\n");
        return (1);
      }
      w = leastSys;
      printf("  -W stepped down from %u to %u: what the seats' work keeps\n", wGiven, w);
      phase = 1;
      goto run;
    }
    if (capped || undone) {
      printf("no declaration: this host cannot be a seat at these inputs: a seat did not finish the chain\n");
      return (1);
    }
    back = 0;
    goto delay;
    /* the measure's -S with CYCSPREAD's margin, as a raise takes it: one
     * set bare was printed larger by 4 of 5 clean reruns at it (lab2,
     * -S 802: 873 to 908), their cycles up to 48 ms, under a percent,
     * past its ticks */
delayed:
    if (xMargin > sDecl) {
      x = xMargin;
      dWhich = mWhich;
      lFromNew = 0;
      lTo = 0;
      goto lset;
    }
lsetMeasure:
    phase = 2;
    goto run;
  }
  if (phase == 3)
    goto lossy;
  if (memLost)
    goto nomemRun;
  if (evicted || lost)
    goto owed;
  if (capped || undone) {
    printf("no declaration: this host cannot be a seat at these inputs: at -W %u -S %u a seat did not finish the"
           " chain\n", w, sDecl);
    return (1);
  }
  /* a confirm ran at the deployment's cadence, its passes' CPU among
   * it, which the measuring run, firing no tick, never saw, and its own
   * cycles give a host's answer as the measuring run's did.  One that
   * sent nothing again and lost nothing is clean: where its cycles
   * need a larger answer, that one is declared, unconfirmed, since a
   * longer tick only makes sweeps later.  One that sent again folds its
   * own cycles, which its re-sends may stretch: the answer errs long,
   * the safe way, and that is what ends the rounds; confirmed again,
   * three confirms at the most.  Each raise takes CYCSPREAD's margin,
   * and a clean confirm's cycles are held to it as the measure's were:
   * its cycles with the margin past the answer it ran at raise that
   * answer, even where none passed its tick (the M2 at -W 2500000 4 1:
   * the measure's exchanges set -S 1192, the confirm's ran 8673 ms
   * against an exchange tick of 8691, and a rerun at -S 1192 ran 8707
   * and printed a larger -S) */
  resent = asked || resend[0] || resend[1] || resend[2] || resend[3];
  back = 1;
  goto delay;
reconfirm:
  if (!resent) {
    if (xMargin > sDecl) {
      x = xMargin;
      dWhich = mWhich;
      lFromNew = 2;
      lTo = 1;
      goto lset;
    }
    sRan = 1;
    goto confirmed;
  }
  if (++rounds < 3 && x > sDecl) {
    x = xMargin;
    dWhich = mWhich;
    lFromNew = 1;
    lTo = 2;
    goto lset;
  }
  if (x <= sDecl)
    printf("no declaration: at -W %u -S %u the seats sent again what had not yet been answered, though this"
           " run's slowest work fits -S %u: this host cannot be a seat at these inputs\n", w, sDecl, x);
  else
    printf("no declaration: at -W %u this host's answer did not settle within %u trial runs: the last, at -S %u,"
           " sent again what had not yet been answered, and its slowest work needs -S %u\n", w, rounds, sDecl,
           xMargin);
  return (1);
confirmed:
  /* the confirm under the declared loss: the declaration again, each
   * datagram dropped at its send as the harness drops it, measuring what
   * the loss costs a message on the wire, in CPU and in latency; -W is
   * declared from its figures and its re-sends are the loss's, never
   * read as a short tick */
  if (par.lossPct && !lossRan) {
    phase = 3;
    goto run;
  }
  goto declare;
  /* the confirm under the declared loss passes where every seat
   * assembles every other member's message its folds carried (a train
   * the ingress let go while the loss left it short is brought again by
   * a sweep, as any loss is), every seat ends and closes all it took
   * part in, and no agreement is given up with no subset; where its
   * slowest seat's work keeps less than w, -W steps down to it once,
   * measured again and confirmed there */
lossy:
  if (memLost)
    goto nomemRun;
  /* a train let go on a full ingress table: derive's floor holds every
   * train each other seat's egress has in flight at once (ac.h
   * igrTable), so a full table is no loss's: the run refuses */
  if (evictFull) {
    printf("no declaration: under the declared loss, %u%% of datagrams lost, at -W %u -S %u the seats' ingress let"
           " go messages on a full table of %u entries\n", par.lossPct, w, sDecl, p.igrTable);
    return (1);
  }
  if (undelivered || capped || undone || noSubset) {
    printf("no declaration: under the declared loss, %u%% of datagrams lost, at -W %u -S %u -A %u the seats %s",
           par.lossPct, w, sDecl, par.abandon, undelivered ? "leave messages undelivered" : noSubset
           ? "give up agreeing a link" : "do not finish the chain");
    if (!undelivered && !noSubset && (agrOpen || legOpen))
      printf(": of the agreements and exchange legs of the links a seat folded, %lu and %lu at the least were"
             " let go or abandoned at the abandon before their last answer, which no seat can then send", agrOpen,
             legOpen);
    printf("\n");
    return (1);
  }
  if (leastSys < 1) {
    printf("no declaration: this host cannot be a seat at these inputs: under the declared loss a seat here sent"
           " nothing\n");
    return (1);
  }
  /* a run under the declared loss that a sweep sent nothing again in
   * waited on no re-send: its cycles, a train's lost shards repaired by
   * its parity and its decode among them, are the answer the tick must
   * cover under that loss, longer than the lossless confirm's; where
   * they need a larger answer, that one is declared, unconfirmed, since a
   * longer tick only makes sweeps later.  One that sent again holds the
   * waits for its re-sends, the loss's, and sets nothing */
  if (asked || resend[0] || resend[1] || resend[2] || resend[3])
    goto lossyRaised;
  back = 2;
  goto delay;
lossyDelayed:
  if (xMargin > sDecl) {
    x = xMargin;
    dWhich = mWhich;
    lFromNew = 3;
    lTo = 3;
    goto lset;
  }
lossyRaised:
  /* LOSSRUNS runs at this -W, the least keep taken */
  if (!lossN || leastSys < lossBest)
    lossBest = leastSys;
  if (++lossN < LOSSRUNS)
    goto run;
  /* one step, as the measure's: the runs at the -W it reaches are not
   * held to their own figure, since a rerun's least of LOSSRUNS draws
   * falls under the sizing's own least as often as over */
  if (lossBest < w && !lossSteps) {
    ++lossSteps;
    lossN = 0;
    x = lossBest;
    printf("  -W stepped down from %u to %u: what the seats' work keeps under the declared loss\n", w, x);
    w = x;
    phase = 1;
    rounds = 0;
    lossRan = 0;
    goto run;
  }
  lossRan = 1;
  goto declare;

  /* a datagram's copy this program's memory refused */
nomemRun:
  printf("no declaration: this program ran out of memory\n");
  return (1);

  /* a seat owed more than it can hold at once: the library's, at these
   * seats */
owed:
  printf("no declaration: this host cannot be a seat at these inputs: a seat was owed more messages at once than"
         " it can hold; fewer seats (N) may fit\n");
  return (1);

  /* the -S a run set, and what the reasons quote of it */
lset:
  sDecl = x;
  sRan = 0;
  lWhich = dWhich;
  agrGiven = agrLeast;
  cycGiven = dWhich == 1 ? rttMost : dWhich == 3 ? legMost : agrMost;
  lFrom = lFromNew;
  if (lTo == 1)
    goto confirmed;
  if (lTo == 2)
    goto run;
  if (lTo == 3)
    goto lossyRaised;
  goto lsetMeasure;

  /* after a call of seat s's library: what the call held past the
   * seat's bytes on either side of it, and the seat's most inside a call */
called:
  if (s->mem > mb)
    mb = s->mem;
  if (s->memHi - mb > runTr)
    runTr = s->memHi - mb;
  if (s->memHi > s->memMost)
    s->memMost = s->memHi;
  if (calledTo == 1)
    goto calledDeal;
  if (calledTo == 2)
    goto calledGo;
  if (calledTo == 3)
    goto calledLoop;
  goto calledInit;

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
      if (leastTo == 2)
        goto runRefused;
      goto refused;
    }
  }
  aLeast = k;
  if (leastTo == 1)
    goto leastDecl;
  if (leastTo == 2)
    goto leastRun;
  goto leastStart;

declare:
  /* the declaration: the -W and -S the runs settled, half the round
   * trip given, and the abandon: at t > 0 twice the least the seats
   * accept there, 1 + 7 patiences, one agreement with a member gone
   * running every patience out in full (ac.h acPar.abandon), so twice
   * the longest such agreement; at t = 0 the confirms' (raised for the
   * loss, above), no seat may be away.  Its retention one record of the
   * longest: what a retention buys, how long a seat can be away, is the
   * operator's to size (README) */
  par.bwLimit = w;
  par.hostMs = sDecl;
  par.delayMs = halfRt;
  if (par.t) {
    leastTo = 1;
    goto least;
leastDecl:
    par.abandon = 2 * aLeast;
  }
  p = par;
  p.retention = ULONG_MAX;
  if (acDerive(&p)) {
    fprintf(stderr, "acSize: the declaration does not derive\n");
    return (1);
  }
  par.retention = p.recMax;
  p = par;
  if (acDerive(&p)) {
    fprintf(stderr, "acSize: the declaration does not derive\n");
    return (1);
  }
  /* the round trip given, only derived: a wait the longest its field
   * holds is a path whose crossings do not fit it */
  if (p.tickMs == UINT_MAX || p.legTickMs == UINT_MAX) {
    printf("no declaration: at -W %u -S %u the path's delay, half the -P %lu given, with this host's answer and the"
           " wire's own send, passes the longest wait before a re-send a seat holds, %u ms\n", w, sDecl, roundTrip,
           UINT_MAX);
    return (1);
  }
  /* -u at the declaration: the path's delay too, which the runs did
   * not carry, and an -S a last confirm raised unconfirmed */
  if (MsgLen > p.msgMax) {
    printf("no declaration: -u %u is past the longest message the seats admit at -W %u -L %u -S %u, %u bytes\n",
           MsgLen, p.bwLimit, p.delayMs, p.hostMs, p.msgMax);
    return (1);
  }
  /* the memory a seat needs at least, no seat away, each figure the
   * largest seat's over the confirms, its ring out:
   *   base, the seat as made, dealt and gone: its tables and its two
   *     signing keys, the one in use and the next, which it holds from
   *     its go on;
   *   call, the most a call held past the seat's bytes on either side;
   *   first, second and pos, the most bytes past a seat's go with one
   *     position live and with two, and the least each position past one
   *     must add so that first and pos for each position past one bound
   *     every after-call figure at every count past two measured;
   *   live, the positions live at once under a steady load: each is
   *     kept going an abandon of exchange sweeps past its subset, each
   *     at the first pass, a tick, an exchange tick past the last, so
   *     window = abandon x ceil(legTickMs / tickMs) x tickMs; and one
   *     comes each position's time at the fastest live seat of the last
   *     confirm, so floor(window / time) + 1 subsets fall in that window,
   *     and one more is in hand; never fewer than a run held at once;
   *   held(live) = max(second, first + (live - 1) x pos), live at least 2;
   *   need = base + call + held(live), and at least the most a seat held
   *     inside a call, its ring out.
   * Every after-call figure a run sampled is at most base + held(live),
   * and every in-call one call past that, so need bounds each seat
   * measured at its peak.  The key, from mls.c's mlsPrSz: its random
   * bytes, 2^h bytes a hash x 8 bits x 2 values x 2^h x 2^s signings, and
   * its signing tree, 2^(s+1) - 1 hashes */
  key = (1UL << (2 * p.signH + 4 + p.mlsS)) + (((2UL << p.mlsS) - 1) << p.signH);
  windowUs = p.abandon;
  windowUs *= (p.legTickMs + p.tickMs - 1UL) / p.tickMs * p.tickMs * 1000.0;
  nLive = 0;
  if (perLive && windowUs / perLive < ULONG_MAX / 2 + 1)
    nLive = windowUs / perLive;
  nLive = nLive + 2 > liveSeen ? nLive + 2 : liveSeen;
  posD = nLive - 1;
  if ((posD = posD * posLive + firstLive) < secondLive)
    posD = secondLive;
  needD = posD + memBase + memTr;
  if ((needPeak = (needSum = needD) < memPeak))
    needD = memPeak;
#ifdef BLOCK
  if (needD >= ULONG_MAX / 2 + 1 || (perLive && windowUs / perLive >= ULONG_MAX / 2 + 1)) {
    printf("no declaration: the least memory a seat of this deployment needs, %.0f bytes, passes what a long holds"
           " here\n", needD);
    return (1);
  }
  need = memBase ? needD : 0;
#else
  need = 0;
#endif
  /* for the operator, in the words of one who knows the network and not
   * the protocol (a position is a link of the chain in progress, a
   * sweep a retry round), a figure a line: what this host sustains (the
   * -W a confirm ran clean at, never past it) and adds, the largest
   * message, the signing keys, the memory with no seat away, and what
   * the operator's own sizing of a partition reads.  The reasons behind
   * a figure are -v's */
  printf("this host, for this deployment:\n");
  /* first what a message of the longest the seats admit, or of -u's
   * bytes, the length the run read here proposed, incompressible,
   * costs here: the messages the slowest seat's folds carried (its own
   * and the others', each distributed, received, exchanged and
   * assembled) over all the CPU it spent, acUDP's system
   * calls and the protocol's own traffic among it, and every bit the
   * seat sent and took in on the wire for them, each message's share of
   * both, the larger at that rate the -W it implies; then the latency,
   * the host's answer and the last confirm's longest cycles */
  if (msgCount && msgCpu)
    printf("  bandwidth: a message of %u byte%s, incompressible, distributed, received, exchanged and assembled: this"
           " host's slowest seat processes %.2f a second over and over, %.0f message bits/s (%lu messages, its own"
           " and the others', %lu ms of CPU each, over %lu links); on the wire, IP and UDP headers and the"
           " protocol's own traffic counted, %.0f bits a message sent and %.0f taken in: %.0f bits/s the larger"
           " way\n", bwLen, bwLen == 1 ? "" : "s", msgCount * 1e6 / msgCpu, msgCount * 8e6 * bwLen / msgCpu,
           msgCount, msgCpu / msgCount / 1000, msgPos, msgSent * 8.0 / msgCount, msgIn * 8.0 / msgCount, msgWire);
  if (msgCount && msgCpu && lossRan && nlCount)
    printf("     under the declared loss, %u%% of datagrams lost (%lu dropped in the run): of the bytes the slowest"
           " seat said, %.1f%% were re-sends of what the loss took; with no loss %.0f bits a message sent and %.0f"
           " taken in, %lu ms of CPU each\n", par.lossPct, msgDrops, 100 * msgRe, nlSent * 8.0 / nlCount,
           nlIn * 8.0 / nlCount, nlCpu / nlCount / 1000);
  /* the latency, the host's answer, and of the confirm under the
   * declared loss where one ran, else the last lossless one: a message's
   * ticks from its link's launch to its assembly here and to the link's
   * subset, its longest cycles and the sweeps it waited; the lossless
   * figures beside the lossy, and what each re-sent */
  lat = lossRan ? lsLat : nlLat;
  printf("  latency: this host adds %u ms to each answer (-S); in the last trial run of the declaration%s, a tick"
         " %u ms, a message was assembled %.1f ticks after its link's launch on the mean, %u at the most, its link"
         " agreed %.1f and %u; its longest cycles: distributing it %lu.%03lu s, agreeing its link %lu.%03lu s,"
         " exchanging it %lu.%03lu s; an agreement ran %u sweeps to its subset at the most, and a value came %u"
         " sweeps past the n - t'th agreement at the most (patience %u)\n", sDecl, lossRan
         ? ", under the declared loss" : "", lat.tickMs, lat.asmMean, lat.asmMost, lat.subMean, lat.subMost,
         lat.rtt / 1000000, lat.rtt / 1000 % 1000, lat.agr / 1000000, lat.agr / 1000 % 1000, lat.leg / 1000000,
         lat.leg / 1000 % 1000, lat.sweeps, lat.lateMost, p.patience);
  if (lossRan)
    printf("     with no loss, a tick %u ms: assembled %.1f ticks on the mean, %u at the most, agreed %.1f and %u;"
           " cycles %lu.%03lu, %lu.%03lu and %lu.%03lu s; %u sweeps to a subset, %u past the n - t'th; under the"
           " loss the seats re-sent %lu rows (an agreement's or a broadcast's INITIAL, ECHO or READY, a datagram"
           " each and its repair shards), %.0f bytes, and %lu parts of"
           " messages, %.0f bytes, and their ingress let go %lu messages undelivered, brought again\n",
           nlLat.tickMs, nlLat.asmMean,
           nlLat.asmMost, nlLat.subMean, nlLat.subMost, nlLat.rtt / 1000000, nlLat.rtt / 1000 % 1000,
           nlLat.agr / 1000000, nlLat.agr / 1000 % 1000, nlLat.leg / 1000000, nlLat.leg / 1000 % 1000,
           nlLat.sweeps, nlLat.lateMost, lsLat.rows, lsLat.rowBytes, lsLat.parts, lsLat.partBytes, lsLat.evicted);
  /* what the trial runs at it did: with no loss nothing re-sent or
   * lost, and under the declared loss what the loss took re-sent and
   * nothing left undelivered */
  printf("  sustains: %u bits/s (%s): a trial run at it with no loss re-sent and lost nothing%s\n", w, w < wGiven
         ? "what its seats' work keeps" : "the -W given; not tried past it", lossRan ? ", and one under the declared"
         " loss re-sent what the loss took and delivered every message" : "");
  if (cycBusy > 0)
    printf("  at it the slowest seat's CPU was busy %.1f%% of its clock in the last trial run of the declaration%s\n",
           100 * cycBusy, busyLoss ? ", under the declared loss" : "");
  printf("  adds: %u ms to the time on the wire before it answers\n", sDecl);
  /* the longest the seat held the loop in one call in the last confirms,
   * the runs the declaration rests on, the one under the declared loss
   * where it ran: an acInput or acWork, which does all the work its
   * datagram or its pass completes, and apart the go, whose launch is a
   * rotation's, making the next signing key, as a rotation's launch does
   * in either call every 2^mlsS signings in a deployment; and the most
   * the others can send meanwhile at the declared bandwidth, a bound,
   * the others often in long calls of their own at once */
  hl = lossRan && lsLat.call > nlLat.call ? &lsLat : &nlLat;
  hg = lossRan && lsLat.go > nlLat.go ? lsLat.go : nlLat.go;
  if (hl->call || hg) {
    printf("  holds its loop: %.1f ms at the most in one call to the seat in the last trial runs of the declaration,"
           " %s %s, %u message%s assembled and %u link%s folded in it; %.1f ms in its start, which launches a"
           " rotation and makes the next signing key, as every rotation's launch does;", hl->call / 1e3,
           hl->callIn ? "an arrival" : "a pass", hl->callPay || hl->callFolds ? "and the work it completed, its"
           " cryptography" : "and the work it did", hl->callPay, hl->callPay == 1 ? "" : "s", hl->callFolds,
           hl->callFolds == 1 ? "" : "s", hg / 1e3);
    printf(" meanwhile the other %u seats can send it at most %.0f bytes at -W %u, (n - 1) x -W / 8 x the longer,"
           " which its socket must hold until the loop reads it again, or the caller reads the socket on a thread of"
           " its own and hands the datagrams to the thread that calls the seat\n", N - 1,
           (N - 1) * (w / 8.0) * ((hl->call > hg ? hl->call : hg) / 1e6), w);
  }
  /* the round trip's share: the waits with the path's delay in them,
   * and as they would be with none */
  {
    struct acPar q;

    /* at no delay the declared -A can be under the seats' least (a -B's
     * wait more sweeps of the shorter tick), so the abandon and the
     * retention are taken as refusing nothing, as the least region does:
     * neither moves either tick */
    q = p;
    q.delayMs = 0;
    q.abandon = 100000;
    q.retention = ULONG_MAX;
    if (!halfRt)
      printf("  the round trip: none given (-P): a seat waits %u ms before it sends anything again%s, %u ms in an"
             " exchange (each seat passing the others its share of a link's messages), what the wire and this"
             " host's answer make\n", p.tickMs, tick0 + 2UL * sDecl < 50 ? " (the least the seats wait, 50 ms)" : "",
             p.legTickMs);
    else if (!acDerive(&q))
      printf("  the round trip given: %lu ms, one way %lu ms: a seat waits %u ms before it sends anything again,"
             " %u ms in an exchange (each seat passing the others its share of a link's messages); with no distance"
             " between the hosts, %u and %u\n", roundTrip, halfRt, p.tickMs, p.legTickMs, q.tickMs, q.legTickMs);
    if (verbose)
      printf("  an exchange: each seat passing the others its share of every message a link of the chain carries;"
             " agreeing a link crosses the path many times over, as an exchange does\n");
  }
  printf("  the largest message: %u bytes, incompressible", p.msgMax);
  if (MsgLen)
    printf("; the confirms proposed every message at %u byte%s (-u), and the declaration is for that load%s", MsgLen,
           MsgLen == 1 ? "" : "s", MsgLen < p.msgMax ? ", not the largest" : "");
  printf("\n");
  printf("  signings per signing key: %u: one hands over to the next key, the other %u sign this seat's messages, a"
         " message or an empty turn each; a seat holds two keys, the one in use and the next, %lu bytes each\n",
         1U << p.mlsS, (1U << p.mlsS) - 1, key);
  if (need && needPeak)
    printf("  memory a seat needs at least, no seat away: %lu bytes, the most a seat held at once, not counting the"
           " records kept for seats that return; past the %.0f of %lu as made (its tables and its two signing keys),"
           " %lu working space, and what the links in progress hold\n", need, needSum, memBase, memTr);
  else if (need)
    printf("  memory a seat needs at least, no seat away: %lu bytes: %lu as made (its tables and its two signing"
           " keys), %lu working space, and what the links in progress hold, not counting the records kept for"
           " seats that return\n", need, memBase, memTr);
  else
    printf("  memory a seat needs at least: not measured, this system giving acSize no size of an allocated"
           " block\n");
  if (need)
    printf("     %lu links in progress at once, one every %lu.%03lu s, each kept %.0f s after it is agreed (an"
           " abandon of exchange ticks, each its ticks whole); one holds %lu bytes, two %lu, each more past the"
           " first %lu\n", nLive, perLive / 1000000, perLive / 1000 % 1000, windowUs / 1e6, firstLive, secondLive,
           posLive);
  /* what the operator's own sizing reads (README): the records a
   * retention holds for a seat away, each at most recMax, the others
   * launching a link every abandon's floor of ticks while it is away,
   * 1 + 7 patiences, every patience of an agreement with a member gone
   * run out in full; at this host's figures, which the combined -W and
   * -S move */
  if (par.t)
    printf("  a seat away: the others keep a record a link, at most %u bytes, and agree a link every %u ticks, %.1f"
           " s at this host's tick: at these figures each MiB of retention holds %.1f s of a seat away\n", p.recMax,
           1 + 7 * p.patience, (1.0 + 7 * p.patience) * p.tickMs / 1e3, 1048576.0 * (1 + 7 * p.patience) * p.tickMs
           / 1e3 / p.recMax);
  else
    printf("  a seat away: at t = 0 no seat may be away; a seat that returns needs the operator\n");
  printf("declare: -W %u -L %u -S %u -D %u -d %u -R %lu -A %u -I %u", w, p.delayMs, p.hostMs, par.lossPct,
         par.dgramMax, p.retention, p.abandon, p.igrTable);
  if (p.burstMs)
    printf(" -B %u", p.burstMs);
  printf(" -s %u %u %u\n", p.mlsS, N, par.t);
  printf("acPar: sign %s commit %s kdf %s mlsS %u n %u t %u bwLimit %u lossPct %u delayMs %u hostMs %u burstMs %u dgramMax"
         " %u retention %lu abandon %u igrTable %u\n", p.sign->name, p.commit->name, p.kdf->name, p.mlsS, p.n, p.t, p.bwLimit,
         p.lossPct, p.delayMs, p.hostMs, p.burstMs, p.dgramMax, p.retention, p.abandon, p.igrTable);
  printf("  self: each seat's own number, 0 to n - 1, from the deal; every other field the same at every seat\n");
  printf("  suites: sign %s, commit %s, kdf %s, %u signings a key, as given (-H, -k, -s): these figures hold for"
         " these alone\n", p.sign->name, p.commit->name, p.kdf->name, 1U << p.mlsS);
  printf("  burstMs %u: %s%s\n", p.burstMs, p.burstMs ? "the -B given, the longest burst of loss: the seats wait it"
         " out, and every trial run of the declaration ran at the wait it sets" : "no burst of loss given or sized",
         p.burstMs && par.lossPct && par.lossPct < BURSTDROP ? "; the one under the declared loss dropped the loss"
         " in bursts of half it on average" : p.burstMs && par.lossPct ? "; the one under the declared loss dropped"
         " it steadily, a loss past what a burst's average holds" : "");
  if (verbose) {
    struct acPar q;
    struct ac *a;
    unsigned int ks;
    unsigned int kd;

    printf("  derived from the acPar line: tickMs %u legTickMs %u patience %u recMax %u\n", p.tickMs, p.legTickMs,
           p.patience, p.recMax);
    /* the parity a seat of the declaration gives each class of train,
     * its rows' and its parts': a seat's own, never this program's
     * reckoning of it, and outside any seat's count of memory */
    q = p;
    q.self = 0;
    q.retention = p.recMax;
    Cur = 0;
    if ((a = acInit(&q, &cb))) {
      ks = (p.unitFixed + p.hmacSz + p.shard - 1) / p.shard;
      kd = (p.shardMax + p.hmacSz + p.shard - 1) / p.shard;
      printf("  the repair shards each train carries beside its data shards: a one-datagram message, its"
             " INITIAL, ECHO and READY, of an agreement %d, %d, %d, of a message's broadcast %d, %d, %d, of an"
             " exchange %d, %d, %d, of a recovery %d, %d, %d;", acParity(a, AC_CLS_ACS, AC_KIND_INITIAL, 1),
             acParity(a, AC_CLS_ACS, AC_KIND_ECHO, 1), acParity(a, AC_CLS_ACS, AC_KIND_READY, 1),
             acParity(a, AC_CLS_DIST, AC_KIND_INITIAL, 1), acParity(a, AC_CLS_DIST, AC_KIND_ECHO, 1),
             acParity(a, AC_CLS_DIST, AC_KIND_READY, 1), acParity(a, AC_CLS_LEG, AC_KIND_INITIAL, 1),
             acParity(a, AC_CLS_LEG, AC_KIND_ECHO, 1), acParity(a, AC_CLS_LEG, AC_KIND_READY, 1),
             acParity(a, AC_CLS_RCV, AC_KIND_INITIAL, 1), acParity(a, AC_CLS_RCV, AC_KIND_ECHO, 1),
             acParity(a, AC_CLS_RCV, AC_KIND_READY, 1));
      printf(" a message's signature part, %u data shards, %d in a broadcast, %d in an exchange and %d in a"
             " recovery; the largest message's data part, %u data shards, %d, %d and %d\n", ks,
             acParity(a, AC_CLS_DIST, AC_KIND_BESIDE, ks), acParity(a, AC_CLS_LEG, AC_KIND_BESIDE, ks),
             acParity(a, AC_CLS_RCV, AC_KIND_BESIDE, ks), kd, acParity(a, AC_CLS_DIST, AC_KIND_BESIDE, kd),
             acParity(a, AC_CLS_LEG, AC_KIND_BESIDE, kd), acParity(a, AC_CLS_RCV, AC_KIND_BESIDE, kd));
      acFree(a);
    }
  }
  if (w < wGiven)
    printf("  -W %u: what the slowest seat's work keeps on this host, under the %u given\n", w, wGiven);
  else
    printf("  -W %u: the -W given, the least uplink along any path\n", w);
  /* the host's answer, then what it covers */
  printf("  -S %u: this host's answer: ", sDecl);
  if (lWhich == 2)
    printf("covers the seats' longest agreement of a link, %lu.%03lu s (%lu.%03lu s at the quickest seat)",
           cycGiven / 1000000, cycGiven / 1000 % 1000, agrGiven / 1000000, agrGiven / 1000 % 1000);
  else if (lWhich)
    printf("covers the seats' longest %s, %lu.%03lu s", lWhich == 1 ? "distribution of a value" : "exchange",
           cycGiven / 1000000, cycGiven / 1000 % 1000);
  if (lWhich)
    printf(", and %g%% more for how runs scatter\n", 100.0 / CYCSPREAD);
  else
    printf("none: this host's answers fit the time on the wire alone%s\n", MsgLen ? ", the largest message's, which the"
           " tick holds at any -u" : "");
  if (lFrom == 1)
    printf("     measured by a trial run of the declaration that sent again, whose re-sends may stretch it: long, the"
           " safe way\n");
  else if (lFrom == 3)
    printf("     measured by a trial run under the declared loss, which a sweep sent nothing again in, past the"
           " answer it ran at: declared unconfirmed\n");
  else if (lFrom == 2 && sRan)
    printf("     measured by a trial run of the declaration, which re-sent and lost nothing, past the answer it ran"
           " at, then confirmed by a later trial run at it\n");
  else if (lFrom == 2) {
    printf("     measured by a trial run of the declaration, which re-sent and lost nothing, past the answer it ran"
           " at: declared unconfirmed\n");
    if (verbose)
      printf("     a longer wait only makes retries later\n");
  }
  printf("  -L %u: %s\n", p.delayMs, halfRt ? "half the round trip given, the path's one-way delay, the same at every"
         " host; every trial run ran without it, the waits derived at it" : "no round trip given (-P), so no"
         " path's delay");
  printf("  -D %u: the average loss given, as if each datagram were lost alone: it sizes the repair data each"
         " message carries, more on a longer message and where one lost would wait longer to be sent again, and"
         " the longest message, %u bytes\n", par.lossPct, p.msgMax);
  printf("  -d %u: the datagram%s\n", par.dgramMax, dSet ? " given" : ", IPv6's least MTU less its headers");
  printf("  -R %lu: one record, %u bytes, the least the seats accept: the retention for seats that return is the"
         " operator's, by the seconds of absence a MiB holds\n", p.retention, p.recMax);
  printf("  -I %u: the ingress table, entries: the least the seats accept, one link's exchange at a seat, every"
         " message each other seat can have going out at once, and a message of one shard\n", p.igrTable);
  if (par.t)
    printf("  -A %u: the retry rounds the others keep a link going for a seat that does not answer: twice the least"
           " the seats accept, 1 + 7 x patience %u, the rounds an agreement with one seat gone runs to its subset,"
           " every patience run out in full\n", p.abandon, p.patience);
  else if (aRun > aLeast)
    printf("  -A %u: at t = 0 no seat may be away and none may stop, so raised from the least the seats accepted in"
           " the last confirm at -W %u, %u, until the chance that any agreement or exchange leg of the last run's is let go"
           " at its abandon is under 1 in 100: its sweeps with no loss, its longest cycle over its cadence, and"
           " the retries its one-way crossings take at the loss given and the repair data each carries, summed\n",
           p.abandon, w, aLeast);
  else
    printf("  -A %u: the least the seats accepted in the last confirm at -W %u: at t = 0 no seat may be away\n",
           p.abandon, w);
  printf("combine hosts:\n");
  printf("  1. run acSize on every host considered with the same -W, -P, -D, -B, -d, -H, -k, -s, -e%s, n and t, and"
         " take the least -W (bwLimit) any host printed\n", MsgLen ? ", -u" : "");
  printf("  2. run it again on every host with -W that least, since a host's answer grows as the bandwidth falls,"
         " and take the least -W (bwLimit), the largest -S (hostMs) and the largest -A (abandon) any run of either"
         " pass printed; the -L (delayMs), half the round trip, is every host's; deal -I 0 (igrTable), the floor"
         " derive finds at those figures, which the parity, and so the tick, moves\n");
  printf("  3. from the second runs, size the memory a seat needs and the retention (-R) for the longest absence a"
         " seat may return from (README); deal every seat the same acPar but self\n");
  return (0);

  /* the host's answer, from a run without the round trip: the answer
   * each cycle needs, its wire time taken out, halved, whose derived
   * tick covers it, the tick a whole agreement.  The round trip is
   * declared beside it as the path's delay, half of it, ac.h's delayMs,
   * never folded through these cycles; and the answer with CYCSPREAD's
   * margin on each cycle, the one a sizing declares, mWhich its cycle;
   * the bare answer tests whether a confirm's cycles passed its ticks */
delay:
  for (u = t = 0, mWhich = 0, k = 1; k <= 3; ++k) {
    cyc = k == 1 ? rttMost : k == 2 ? agrMost : legMost;
    wire = (k == 3 ? leg0 : tick0) * 1000;
    if (cyc > wire && (cyc - wire + 1999) / 2000 > u)
      u = (cyc - wire + 1999) / 2000;
    if (cyc + cyc / CYCSPREAD > wire && (cyc + cyc / CYCSPREAD - wire + 1999) / 2000 > t) {
      t = (cyc + cyc / CYCSPREAD - wire + 1999) / 2000;
      mWhich = k;
    }
  }
  if ((x = u) != u || (xMargin = t) != t)
    goto toolong;
  if (back == 2)
    goto lossyDelayed;
  if (back)
    goto reconfirm;
  goto delayed;

toolong:
  fprintf(stderr, "acSize: the host's answer measured passes what a declaration holds\n");
  return (1);

  /* a run's -W, lowered from the given, or its -S, grown, refused */
runRefused:
  printf("no declaration: the seats refuse");
  if (w < wGiven)
    printf(" -W %u, to which this host's runs lowered the %u given%s", w, wGiven, phase >= 2 ? ", with" : "");
  if (phase >= 2 || w == wGiven)
    printf(" -S %u, this host's answer", par.hostMs);
  printf("\n");
  return (1);

refused:
  fprintf(stderr, "no seat from N=%u t=%u at -W %u -P %lu -D %u", N, par.t, w, roundTrip, par.lossPct);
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
  else if (N < 3)
    fprintf(stderr, " (N must be at least 3)");
  else if (N > AC_SEATS)
    fprintf(stderr, " (N must be at most %u)", AC_SEATS);
  else if (N <= 3 * par.t)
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
  fprintf(stderr, "no memory for %u seats\n", N);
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
                  " [-H sign_hash[:commit_hash]] [-k kdf_hash] [-s signings_power] [-e messages] [-u message_bytes] [-Z seed] [-v]"
                  " N t\n"
                  "  hashes: rmd128, rmd160 (kdf only), sha256, sha3256, sha3512; commit default sha256\n");
  return (1);
}
