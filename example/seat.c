/*
 * agreementChain - a seat that dials its dealer: a chat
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
 * example/seat.c - one seat of the library (ac.h), started by a person
 * on the seat's host with the dealer's address (example/dealer.c), the
 * seat's key the first line of its standard input.  It dials the
 * dealer, proves the key, is dealt, and on the go is a chat: each line
 * typed here is a message this seat proposes, and every seat prints
 * every message of the chain, its own among them, in the chain's order,
 * so every seat prints the same lines:
 *
 *   seat M: the line seat M typed
 *   seat M: (no message)
 *   the end: link P, final hash H
 *
 * the second where a member's message reaches no seat, which only a
 * faulty member's can, and the last at the chain's last link.  The
 * second names no verdict: every correct seat reaches the same outcome,
 * a message in the same bytes or none, but not always the same verdict
 * for none, as the README's "Building an application" says.  The order
 * is the chain reports' and, within a position, its members' ascending
 * seat order, as the README's "Building an application" says an
 * application delivers: this seat's own message from what it proposed,
 * the others' from their message reports, which may come before or
 * after their position's chain report, so a position is printed once
 * every member of it is in hand.  What another seat said may be any
 * bytes, a faulty seat's too, so a byte that is not printable ASCII is
 * printed as \xHH, a backslash as \\.
 *
 * A chain runs at a host's pace, seconds a position on a slow one, so
 * between those lines the seat prints a character for each step a person
 * watches a position by, from the library's trace callback: > this
 * seat's line proposed into a position launching, l the position
 * launched here, a a seat's value accepted, + or - a seat's agreement
 * decided 1 or 0, S the subset, F folded.  The accepts and decisions
 * come as the rows do, interleaved: at four seats, with this seat's line
 * in it, a position reads like >laaa++a++SF, and its lines follow on
 * lines of their own.  The stream reads the trace's wording, which ac.h does not
 * promise, so a library that words a step otherwise prints nothing for
 * it.  An empty line typed is no message: it prints the counters, the
 * links folded, the tick, the datagrams, the re-sends and the losses,
 * what the seat said by class -- the agreements, the value broadcasts
 * and the exchange, with the units each carried, and the recover legs --
 * and every other seat's link, its bytes each way, its round trips and
 * how often this seat entered 0 for it.
 *
 * The seat keeps its own lines, no queue in the library: it says it has
 * one (acAvailable) while any are left, gives the oldest when asked, and
 * lets it go only once a chain report shows it a member there; left out
 * of a subset, it gives the same bytes again at its next turn.  A line
 * longer than the longest message the seats admit (msgMax, which the
 * seat prints at the go) is refused when it ends, never cut.  The end
 * of its standard input (Ctrl-D at a terminal) asks for the chain's end
 * (acEnd) once every line typed has landed, since the end lets go a
 * message a subset left out; the chain ends at the first link more
 * than t members carry the end into, the same link at every seat, so
 * one seat's asking ends nothing until more than t have asked, and each
 * seat then runs its end and stops on its own, two abandons of the
 * exchange legs' sweeps after the last link.  Standard input from a
 * file or a pipe ends with its last line, so such a seat asks for the
 * end as soon as its lines have landed.  An interrupt (Ctrl-C) is
 * leaving: the seat goes quiet (acQuiet), to the others a silence, one
 * of t, and exits once its framer is empty; a second interrupt exits at
 * once.
 *
 * The link to the dealer is dealer.c's head's: a TCP connection the
 * seat dials, its key proved both ways and every message on it sealed
 * under keys derived from the key and the connection's two fresh
 * nonces, so the deal crosses the network as ciphertext, and the seat
 * reads no deal byte before the dealer has proved the key too.  The key
 * is read from standard input, its echo off at a terminal, and never
 * goes on a command line, where any user of the host could read it;
 * the line may be the key alone or the dealer's whole line for it,
 * "seat N: N-hex".  A seat dials once: where the dealer closes its
 * hello, it says so, and the person starts it again.  Its ready carries
 * no word of its own, and the go's words, every seat's, it checks for
 * their shape alone: the chat starts from nothing, so there is nothing
 * of another seat's to judge.
 * After the go the seat closes the link and needs the dealer no more.
 *
 * Between the seats the transport is the dealer's to say, UDP or TCP,
 * and the seat's loop is acUDP.c's or acTCP.c's, whose heads say why
 * each is as it is: over UDP a socket per address it binds, every
 * datagram sent to every address dealt for its seat; over TCP one
 * connection with each other seat, bound by a handshake under a key of
 * the pair's dealt secret, each datagram a frame on it.  Every address
 * is the dealer's configuration's, resolved here, where this seat runs.
 *
 * Usage:
 *   ./acSeat [-v] dealer_host:port
 *
 * -v writes the chain reports to standard error as they come.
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
#include <termios.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include "rmd128.h"
#include "sha256.h"
#include "halfsiphash.h"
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

/* a line typed here, to propose */
struct line {
  unsigned char      *b;
  unsigned int        l;
};

/* another member's message, reported here, waiting for its turn */
struct heard {
  unsigned char      *prev;           /* its position's name */
  unsigned char      *msg;            /* at AC_PASS, else 0 */
  unsigned int        len;
  unsigned char       member;
  unsigned char       verdict;
};

/* a position folded here, waiting for its members' messages */
struct folded {
  unsigned char      *prev;           /* its name */
  unsigned char      *next;           /* the chain hash after it */
  unsigned char      *subset;         /* bitmap by seat */
  unsigned char      *kind;           /* by seat */
  unsigned char      *own;            /* this seat's own message, where it is a payload member */
  unsigned int        ownLen;
  unsigned int        position;
  unsigned char       end;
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
  struct line        *q;              /* the lines typed, not yet in a subset */
  struct heard       *hd;
  struct folded      *fo;
  unsigned long       us;             /* the loop's clock, for the send callback */
  unsigned long       goUs;           /* the go, on that clock */
  unsigned int        nf;
  unsigned int        nc;
  unsigned int        nl;
  unsigned int        nq;
  unsigned int        nhd;
  unsigned int        nfo;
  unsigned int        self;
  unsigned int        n;
  unsigned int        commitSz;       /* a link, the genesis, a message hash */
  unsigned int        signSz;         /* a key */
  unsigned int        hkSz;
  unsigned int        dgramMax;
  unsigned int        tickMs;
  unsigned int        folds;          /* chain reports */
  unsigned int        lost;           /* datagrams the network's loss here, every reason */
  int                 tcp;
  int                 verbose;
  int                 col;            /* the stream's characters on the line so far */
  int                 eof;            /* standard input ended: the end once every line landed */
  int                 ended;          /* acEnd called */
  int                 refused;        /* this host's memory refused a report: the loop stops */
  int                 blocked;        /* UDP: the sending sockets that would not take a datagram */
};

static volatile sig_atomic_t Stop;

/* the first interrupt leaves, the second exits */
static void
onSignal(
  int sig
){
  (void)sig;
  if (Stop)
    _exit(1);
  Stop = 1;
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

static void
hex(
  FILE *f
 ,const unsigned char *b
 ,unsigned int l
){
  while (l--)
    fprintf(f, "%02x", *b++);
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

/* every position in hand whose members are all in hand, printed in the
 * chain's order, members ascending; a member's bytes as printable ASCII,
 * every other byte \xHH */
static void
show(
  struct seat *s
){
  struct folded *f;
  unsigned int j;
  unsigned int h;
  unsigned int k;

  while (s->nfo) {
    f = s->fo;
    for (j = 0; j < s->n; ++j) {
      if (j == s->self || !(f->subset[j >> 3] & (1 << (j & 7))) || f->kind[j] != AC_PAYLOAD)
        continue;
      for (h = 0; h < s->nhd; ++h)
        if (s->hd[h].member == j && !memcmp(s->hd[h].prev, f->prev, s->commitSz))
          break;
      if (h == s->nhd)
        return;
    }
    for (j = 0; j < s->n; ++j) {
      const unsigned char *b;
      unsigned int l;

      if (!(f->subset[j >> 3] & (1 << (j & 7))) || f->kind[j] != AC_PAYLOAD)
        continue;
      h = s->nhd;
      if (j == s->self) {
        b = f->own;
        l = f->ownLen;
      } else {
        for (h = 0; h < s->nhd; ++h)
          if (s->hd[h].member == j && !memcmp(s->hd[h].prev, f->prev, s->commitSz))
            break;
        b = s->hd[h].msg;
        l = s->hd[h].len;
      }
      if (s->col) {
        putchar('\n');
        s->col = 0;
      }
      printf("seat %u: ", j);
      if (!b) {
        if (j != s->self)
          printf("(no message)");
      } else
        for (k = 0; k < l; ++k)
          if (b[k] == '\\')
            printf("\\\\");
          else if (b[k] >= 0x20 && b[k] < 0x7f)
            putchar(b[k]);
          else
            printf("\\x%02x", b[k]);
      printf("\n");
      if (h < s->nhd) {
        free(s->hd[h].prev);
        free(s->hd[h].msg);
        s->hd[h] = s->hd[--s->nhd];
      }
    }
    if (f->end) {
      if (s->col) {
        putchar('\n');
        s->col = 0;
      }
      printf("the end: link %u, final hash ", f->position);
      hex(stdout, f->next, s->commitSz);
      printf("\n");
    }
    free(f->prev);
    free(f->next);
    free(f->subset);
    free(f->kind);
    free(f->own);
    memmove(s->fo, s->fo + 1, --s->nfo * sizeof (*s->fo));
  }
  fflush(stdout);
}

/* the seat's message, asked for the position launching: the oldest line
 * not yet in a subset, the same bytes again where a subset left it out */
static unsigned int
propose(
  void *ctx
 ,unsigned char *msg
 ,unsigned int max
){
  struct seat *s;

  s = ctx;
  if (!s->nq || s->q[0].l > max)
    return (0);
  memcpy(msg, s->q[0].b, s->q[0].l);
  putchar('>');
  ++s->col;
  fflush(stdout);
  return (s->q[0].l);
}

/* the stream: a character on standard output for each of the library's
 * transitions a person watches a position by, from its trace, "t=T p=P
 * i=I " and the transition: l launched, a a seat's value accepted, + or
 * - a seat's agreement decided 1 or 0, S the subset, F folded */
static void
trace(
  void *ctx
 ,const char *line
){
  struct seat *s;
  const char *p;
  const char *q;
  unsigned int k;
  int ch;

  s = ctx;
  for (p = line, k = 0; k < 3 && (p = strchr(p, ' ')); ++k)
    ++p;
  if (!p)
    return;
  if (!strcmp(p, "launched"))
    ch = 'l';
  else if (!strncmp(p, "accepted ", 9))
    ch = 'a';
  else if (!strncmp(p, "BA[", 3)) {
    if (!(q = strstr(p, " decided ")))
      return;
    ch = q[9] == '1' ? '+' : '-';
  } else if (!strncmp(p, "SUBSET", 6) || !strncmp(p, "DISCOVER: SUBSET", 16))
    ch = 'S';
  else if (!strncmp(p, "folded:", 7))
    ch = 'F';
  else
    return;
  putchar(ch);
  ++s->col;
  fflush(stdout);
}

/* a position folded: kept until its members' messages are in hand; this
 * seat's own line, a payload member there, let go to it */
static void
chain(
  void *ctx
 ,const struct acChain *c
){
  struct seat *s;
  struct folded *f;
  unsigned int j;
  void *v;

  s = ctx;
  ++s->folds;
  if (s->verbose) {
    fprintf(stderr, "seat %u chain %u: ", s->self, c->position);
    hex(stderr, c->prev, s->commitSz);
    for (j = 0; j < s->n; ++j) {
      if (!(c->subset[j >> 3] & (1 << (j & 7))))
        continue;
      fprintf(stderr, ":%u=%s", j, c->kind[j] == AC_ROTATION ? "rotation " : c->kind[j] == AC_NOOP ? "noop " : "");
      hex(stderr, c->hash + j * s->commitSz, s->commitSz);
    }
    fprintf(stderr, ":");
    hex(stderr, c->next, s->commitSz);
    fprintf(stderr, "%s\n", c->end ? " the end" : "");
  }
  if (!(v = realloc(s->fo, (s->nfo + 1) * sizeof (*s->fo)))) {
    s->refused = 1;
    return;
  }
  s->fo = v;
  f = s->fo + s->nfo;
  memset(f, 0, sizeof (*f));
  if (!(f->prev = malloc(s->commitSz))
   || !(f->next = malloc(s->commitSz))
   || !(f->subset = malloc((s->n + 7) / 8))
   || !(f->kind = malloc(s->n))) {
    free(f->prev);
    free(f->next);
    free(f->subset);
    s->refused = 1;
    return;
  }
  memcpy(f->prev, c->prev, s->commitSz);
  memcpy(f->next, c->next, s->commitSz);
  memcpy(f->subset, c->subset, (s->n + 7) / 8);
  memcpy(f->kind, c->kind, s->n);
  f->position = c->position;
  f->end = c->end;
  if ((c->subset[s->self >> 3] & (1 << (s->self & 7))) && c->kind[s->self] == AC_PAYLOAD && s->nq) {
    f->own = s->q[0].b;
    f->ownLen = s->q[0].l;
    memmove(s->q, s->q + 1, --s->nq * sizeof (*s->q));
  }
  ++s->nfo;
  show(s);
  /* a line left: it is had again; none, and the input ended: the end */
  if (s->nq)
    acAvailable(s->ac);
  else if (s->eof && !s->ended) {
    acEnd(s->ac);
    s->ended = 1;
  }
}

/* another member's message: kept until its position prints */
static void
message(
  void *ctx
 ,const struct acMessage *m
){
  struct seat *s;
  struct heard *h;
  void *v;

  s = ctx;
  if (m->kind != AC_PAYLOAD)
    return;
  if (!(v = realloc(s->hd, (s->nhd + 1) * sizeof (*s->hd)))) {
    s->refused = 1;
    return;
  }
  s->hd = v;
  h = s->hd + s->nhd;
  h->member = m->member;
  h->verdict = m->verdict;
  h->len = 0;
  h->msg = 0;
  if (!(h->prev = malloc(s->commitSz))
   || (m->verdict == AC_PASS && !(h->msg = malloc(m->len ? m->len : 1)))) {
    free(h->prev);
    s->refused = 1;
    return;
  }
  memcpy(h->prev, m->prev, s->commitSz);
  if (m->verdict == AC_PASS) {
    memcpy(h->msg, m->msg, m->len);
    h->len = m->len;
  }
  ++s->nhd;
  show(s);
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

static void
random1(
  void *ctx
 ,unsigned char *b
 ,unsigned int l
){
  (void)ctx;
  arc4random_buf(b, l);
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

  s = ctx;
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
  struct seat s;
  struct link dl;                     /* the dealer's */
  struct acPar par;
  struct acCb cb;
  struct timespec now;
  struct timeval tv;
  fd_set rd;
  fd_set wr;
  unsigned char key[KEY_LEN];
  unsigned char nonce[NONCE];         /* this seat's, on the dealer's link */
  unsigned char dNonce[NONCE];        /* the dealer's */
  unsigned char hello[DL_HELLO];
  unsigned char gt[GATE_TEXT];
  unsigned char hs[PROOF_TEXT];
  unsigned char fr[GATE + HK_LEN];
  unsigned char mac[MAC];
  unsigned char genesis[AC_HASH_MAX];
  unsigned char rb[4096];             /* standard input as it comes */
  unsigned char *ib;                  /* the line being typed: msgMax bytes, and one
                                       * more, a CRLF ending's CR or the byte that
                                       * shows a line past msgMax */
  unsigned char *b;                   /* a message down the dealer's link */
  unsigned char *ibuf;                /* UDP: a datagram */
  char **list;                        /* [seat]: this seat's what it binds,
                                       * every other's where it is reached */
  char *host;
  char *port;
  void *v;
  unsigned long bl;
  unsigned long us;
  unsigned long ibLen;
  unsigned long msgMax;
  long wait;
  long n;
  unsigned int rbLen;
  unsigned int nTo;
  unsigned int np;
  unsigned int i;
  unsigned int k;
  int skip;                           /* the line being typed is past msgMax */
  int inOpen;                         /* standard input still open */
  int quiet;                          /* acQuiet called */
  int keyed;                          /* the dealer's link sealed: a cause goes on it */
  int why;
  int mx;
  int moved;
  int rc;
  unsigned char cause;
  unsigned char d;

  memset(&s, 0, sizeof (s));
  memset(&dl, 0, sizeof (dl));
  dl.fd = -1;
  rc = 1;
  cause = KEY_LINK;
  keyed = 0;
  list = 0;
  ib = b = ibuf = 0;
  bl = 0;
  host = 0;
  if (argc > 1 && !strcmp(argv[1], "-v")) {
    s.verbose = 1;
    --argc;
    ++argv;
  }
  if (argc != 2)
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
   * a terminal.  What follows it in the same read is the first of what
   * is typed.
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
    s.self = k;
    wipe(rb, j);
    memmove(rb, rb + j, rbLen - j);
    rbLen -= j;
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
    fprintf(stderr, "seat %u: %s: not host:port\n", s.self, argv[1]);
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
      fprintf(stderr, "seat %u: %s: no address\n", s.self, argv[1]);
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
      fprintf(stderr, "seat %u: the dealer at %s: %s\n", s.self, argv[1], strerror(errno));
      goto done;
    }
  }
  if (!readAll(dl.fd, hello, 4 + NONCE))
    goto linkLost;
  if (GET32(hello) != LINK_MARK) {
    fprintf(stderr, "seat %u: %s is no dealer of this build\n", s.self, argv[1]);
    goto done;
  }
  memcpy(dNonce, hello + 4, NONCE);
  arc4random_buf(nonce, NONCE);
  PUT32(hello, LINK_MARK);
  hello[4] = s.self;
  memcpy(hello + 5, nonce, NONCE);
  {
    unsigned char x[MAC];
    void *ks;

    /* the gate under the seat's gate key, the proof under its proof key */
    Kdf.hkdf(key, KEY_LEN, dlGk, sizeof (dlGk) - 1, x, HALFSIPHASH_KEY_SZ);
    gt[0] = s.self;
    memcpy(gt + 1, dNonce, NONCE);
    memcpy(gt + 1 + NONCE, nonce, NONCE);
    halfsiphash(gt, DL_GATE, x, hello + 5 + NONCE);
    if (!(ks = malloc(Kdf.ktsize())))
      goto memory;
    Kdf.hkdf(key, KEY_LEN, dlHk, sizeof (dlHk) - 1, x, MAC);
    Kdf.kinit(ks, x, MAC);
    hs[0] = 'S';
    hs[1] = s.self;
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
                      " (start the seat again)\n", s.self, s.self);
      goto done;
    }
    for (d = 0, k = 0; k < MAC; ++k)
      d |= mac[k] ^ x[k];
    wipe(x, sizeof (x));
    if (d) {
      fprintf(stderr, "seat %u: the dealer at %s proved no key of this seat's\n", s.self, argv[1]);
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
    st[sizeof (dlAk)] = s.self;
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
    fprintf(stderr, "seat %u: the deal is not this build's\n", s.self);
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
  s.tcp = GET32(b + 52) != 0;
  par.rowHostMs = GET32(b + 56);
  par.self = s.self;
  s.n = par.n;
  cause = KEY_LONG;
  if (GET32(b + 48)) {
    if (!((unsigned long)-1 >> 16 >> 16)) {
      fprintf(stderr, "seat %u: the retention dealt passes what a long holds here\n", s.self);
      goto done;
    }
    par.retention |= GET32(b + 48) << 16 << 16;
  }
  if (s.self >= s.n) {
    fprintf(stderr, "seat %u: the deal is of %u seats\n", s.self, s.n);
    goto done;
  }
  cb.ctx = &s;
  cb.chain = chain;
  cb.message = message;
  cb.released = released;
  cb.send = s.tcp ? sendTcp : sendUdp;
  cb.random = random1;
  cb.propose = propose;
  cb.trace = trace;
  /* acInit's 0 is the parameters making no seat or an allocation
   * refused (ac.h): its own derivation, run here first, tells them apart */
  {
    struct acPar q;

    q = par;
    if (acDerive(&q)) {
      fprintf(stderr, "seat %u: the parameters dealt make no seat on this host: acDerive refuses them\n", s.self);
      cause = KEY_DERIVE;
      goto done;
    }
  }
  cause = KEY_MEMORY;
  if (!(list = calloc(s.n, sizeof (*list)))
   || !(list[s.self] = malloc(GET16(b + 4 * DEAL_WORDS) + 1)))
    goto memory;
  memcpy(list[s.self], b + 4 * DEAL_WORDS + 2, GET16(b + 4 * DEAL_WORDS));
  list[s.self][GET16(b + 4 * DEAL_WORDS)] = 0;
  free(b);
  b = 0;
  if (!(s.ac = acInit(&par, &cb))) {
    fprintf(stderr, "seat %u: this host's memory refused the seat: acInit's allocation\n", s.self);
    goto done;
  }
  s.commitSz = acPar(s.ac)->commitSz;
  s.signSz = acPar(s.ac)->signSz;
  s.dgramMax = acPar(s.ac)->dgramMax;
  s.tickMs = acPar(s.ac)->tickMs;
  msgMax = acPar(s.ac)->msgMax;
  if (!(s.at = calloc(s.n + 1, sizeof (*s.at)))
   || !(ib = malloc(msgMax + 1))
   || (!s.tcp && (!(s.pf = malloc(3 * sizeof (*s.pf))) || !(ibuf = malloc(s.dgramMax + 1))))
   || (s.tcp && (!(s.gk = calloc(s.n, GK_LEN))
              || !(s.hk = calloc(s.n, s.hkSz = Kdf.ktsize()))
              || !(s.dialUs = calloc(s.n, sizeof (*s.dialUs)))
              || !(s.dialNext = calloc(s.n, sizeof (*s.dialNext)))
              || !(s.hsLate = calloc(s.n, sizeof (*s.hsLate))))))
    goto memory;
  if (!s.tcp) {
    s.nf = 3;
    s.pf[0].fd = s.pf[1].fd = s.pf[2].fd = -1;
  }
  /* up: the public key */
  {
    unsigned char pk[1 + AC_HASH_MAX];

    pk[0] = 0;
    memcpy(pk + 1, acPub(s.ac), s.signSz);
    if (!sealUp(&dl, pk, 1 + s.signSz))
      goto linkLost;
  }
  /* down: every other seat's entry and where this seat reaches it, then
   * the genesis; over TCP the pair's gate and handshake keys derived from
   * its secret on the way to the library */
  if (!sealDown(&dl, (s.n - 1) * (ENTRY_LEN(AC_HASH_MAX) + LIST_MAX) + AC_HASH_MAX, &b, &bl, &why))
    goto sealLost;
  cause = KEY_DEAL;
  {
    unsigned char *e;

    for (e = b, k = 1; k < s.n; ++k) {
      unsigned int x;
      unsigned int l;

      if (e + ENTRY_LEN(s.signSz) > b + bl
       || (x = e[0]) >= s.n || x == s.self || list[x]
       || e + ENTRY_LEN(s.signSz) + (l = GET16(e + 1 + AC_PSK + s.signSz)) > b + bl
       || acDeal(s.ac, x, e + 1, e + 1 + AC_PSK)) {
        fprintf(stderr, "seat %u: an entry dealt names no other seat, one dealt already, or one acDeal refuses\n",
                s.self);
        goto done;
      }
      if (s.tcp) {
        unsigned char x2[HK_LEN];

        Kdf.hkdf(e + 1, AC_PSK, gkLabel, sizeof (gkLabel) - 1, s.gk + x * GK_LEN, GK_LEN);
        Kdf.hkdf(e + 1, AC_PSK, hkLabel, sizeof (hkLabel) - 1, x2, HK_LEN);
        Kdf.kinit(s.hk + x * s.hkSz, x2, HK_LEN);
        wipe(x2, sizeof (x2));
      }
      if (!(list[x] = malloc(l + 1))) {
        cause = KEY_MEMORY;
        goto memory;
      }
      memcpy(list[x], e + ENTRY_LEN(s.signSz), l);
      list[x][l] = 0;
      e += ENTRY_LEN(s.signSz) + l;
    }
    if (e + s.commitSz != b + bl) {
      fprintf(stderr, "seat %u: the rows dealt are not this build's\n", s.self);
      goto done;
    }
    memcpy(genesis, e, s.commitSz);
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
      hint.ai_socktype = s.tcp ? SOCK_STREAM : SOCK_DGRAM;
      hint.ai_protocol = s.tcp ? IPPROTO_TCP : IPPROTO_UDP;
      if (k == s.self)
        hint.ai_flags = AI_PASSIVE;
      if (getaddrinfo(*h ? h : 0, pt, &hint, &ai) || !ai) {
        fprintf(stderr, "seat %u: %s:%s: no address\n", s.self, h, pt);
        goto done;
      }
      for (a = ai; a; a = a->ai_next) {
        unsigned int fi;
        int fd;
        int one;

        if (a->ai_family != AF_INET && a->ai_family != AF_INET6)
          continue;
        one = 1;
        if (k == s.self && s.tcp) {
          if (!(v = realloc(s.lfd, (s.nl + 1) * sizeof (*s.lfd)))) {
            freeaddrinfo(ai);
            cause = KEY_MEMORY;
            goto memory;
          }
          s.lfd = v;
          if ((fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol)) < 0
           && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
            continue;
          if (fd >= 0)
            s.lfd[s.nl++] = fd;         /* closed at the end, bound or not */
          if (fd < 0
           || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one))
           || (a->ai_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof (one)))
           || bind(fd, a->ai_addr, a->ai_addrlen)
           || listen(fd, s.n)
           || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0) {
            fprintf(stderr, "seat %u: %s:%s: %s\n", s.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          continue;
        }
        if (k == s.self) {
          socklen_t ol;
          int lo;
          int hi;
          int r;
          int g;
          int dbl;

          if (!(v = realloc(s.pf, (s.nf + 1) * sizeof (*s.pf)))) {
            freeaddrinfo(ai);
            cause = KEY_MEMORY;
            goto memory;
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
            fprintf(stderr, "seat %u: %s:%s: %s\n", s.self, h, pt, strerror(errno));
            freeaddrinfo(ai);
            goto done;
          }
          continue;
        }
        /* over UDP the sending socket of the family, made at its first
         * address */
        fi = 0;
        if (!s.tcp) {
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
        }
        if (!(v = realloc(s.to, (nTo + 1) * sizeof (*s.to)))) {
          freeaddrinfo(ai);
          cause = KEY_MEMORY;
          goto memory;
        }
        s.to = v;
        memcpy(&s.to[nTo].sa, a->ai_addr, a->ai_addrlen);
        s.to[nTo].len = a->ai_addrlen;
        s.to[nTo++].fd = s.tcp ? -1 : s.pf[fi].fd;
      }
      freeaddrinfo(ai);
    }
  }
  s.at[s.n] = nTo;
  if (s.tcp ? !s.nl : s.nf == 3) {
    fprintf(stderr, "seat %u: binds nothing this host has sockets for\n", s.self);
    goto done;
  }
  /* the wait is a select, whose sets hold descriptors under FD_SETSIZE */
  for (k = 0; k < (s.tcp ? s.nl : s.nf); ++k)
    if ((s.tcp ? s.lfd[k] : s.pf[k].fd) >= FD_SETSIZE) {
      fprintf(stderr, "seat %u: descriptor %d at or past FD_SETSIZE (%d), which the wait's select holds\n",
              s.self, s.tcp ? s.lfd[k] : s.pf[k].fd, FD_SETSIZE);
      goto done;
    }
  for (k = 0; k < s.n; ++k)
    if (k != s.self && s.at[k] == s.at[k + 1]) {
      fprintf(stderr, "seat %u: no address it has sockets for reaches seat %u\n", s.self, k);
      goto done;
    }
  /* up: ready; down: the go, once every seat's sockets are; then the
   * dealer's link is done */
  if (!sealUp(&dl, (const unsigned char *)"r", 1))
    goto linkLost;
  if (!sealDown(&dl, 1 + s.n * (2 + (unsigned long)LIST_MAX), &b, &bl, &why))
    goto sealLost;
  for (us = 1, k = 0; k < s.n && us + 2 <= bl; ++k)
    us += 2 + ((unsigned long)b[us] << 8 | b[us + 1]);
  if (!bl || *b != 'g' || k < s.n || us != bl) {
    fprintf(stderr, "seat %u: the dealer sent no go\n", s.self);
    goto done;
  }
  free(b);
  b = 0;
  close(dl.fd);
  dl.fd = -1;
  keyed = 0;
  wipe(dl.ak, 2 * Kdf.ktsize());
  wipe(dl.mk, sizeof (dl.mk));
  clock_gettime(CLOCK_MONOTONIC, &now);
  s.goUs = USEC(now);
  if (acGo(s.ac, genesis, USEC(now))) {
    fprintf(stderr, "seat %u: acGo refused: a seat undealt, or the framers' memory (ac.h)\n", s.self);
    goto done;
  }
  wipe(genesis, sizeof (genesis));
  fprintf(stderr, "seat %u of %u: the go, over %s; a line typed is proposed (at most %lu bytes), an empty line shows"
                  " the counters, end of input asks for the chain's end (it ends once more than %u seats ask), an"
                  " interrupt leaves\n", s.self, s.n, s.tcp ? "TCP" : "UDP", msgMax, acPar(s.ac)->t);

  /*
   * The loop: what was typed, the pass, what arrived, and the wait,
   * acUDP.c's or acTCP.c's by the transport, standard input among what
   * it waits on.
   */
  inOpen = 1;
  quiet = 0;
  skip = 0;
  ibLen = 0;
  for (;;) {
    if (Stop && !quiet) {
      acQuiet(s.ac);
      quiet = 1;
      fprintf(stderr, "seat %u: interrupted: quiet, one of t to the others, once its framer is empty\n", s.self);
    }
    if (s.refused) {
      fprintf(stderr, "seat %u: this host's memory refused a report: what it prints would be short\n", s.self);
      goto done;
    }
    /* what was typed: each line a message, held until a subset takes
     * it; the input's end asks for the end once every line has landed */
    if (inOpen && !quiet) {
      struct pollfd p;

      p.fd = 0;
      p.events = POLLIN;
      if (!rbLen && poll(&p, 1, 0) == 1) {
        if ((n = read(0, rb, sizeof (rb))) > 0)
          rbLen = n;
        else if (!n || (errno != EINTR && errno != EAGAIN)) {
          inOpen = 0;
          /* a last line with no LF ends at the end */
          if (ibLen || skip) {
            rb[0] = '\n';
            rbLen = 1;
          }
        }
      }
      for (i = 0; i < rbLen; ++i) {
        if (rb[i] != '\n') {
          if (ibLen <= msgMax)
            ib[ibLen++] = rb[i];
          else
            skip = 1;
          continue;
        }
        if (ibLen && ib[ibLen - 1] == '\r')
          --ibLen;
        if (skip || ibLen > msgMax)
          fprintf(stderr, "seat %u: a line past the longest message, %lu bytes: not sent\n", s.self, msgMax);
        else if (!ibLen) {
          struct acCounters c;
          unsigned long cl[4];          /* bytes said by class, every why */
          unsigned long un[4];          /* of them, units: BESIDE */
          unsigned long swB;
          unsigned int re;
          unsigned int sn;
          unsigned int j;

          /* an empty line: the counters, what a person watching reads of
           * how the declaration fits, acUDP.c's cut short */
          acCounters(s.ac, &c);
          for (j = 0; j < 4; ++j)
            cl[j] = un[j] = 0;
          for (j = 0; j < 3 * 4 * 4; ++j) {
            cl[j >> 2 & 3] += c.saidBytes[j >> 4][j >> 2 & 3][j & 3];
            if ((j & 3) == AC_KIND_BESIDE)
              un[j >> 2 & 3] += c.saidBytes[j >> 4][j >> 2 & 3][j & 3];
          }
          for (swB = 0, re = sn = 0, j = 0; j < 4 * 4; ++j) {
            sn += c.said[AC_SAID_SWEEP][j >> 2][j & 3];
            swB += c.saidBytes[AC_SAID_SWEEP][j >> 2][j & 3];
            re += c.said[AC_SAID_REPLY][j >> 2][j & 3];
          }
          clock_gettime(CLOCK_MONOTONIC, &now);
          if (s.col) {
            putchar('\n');
            s.col = 0;
          }
          printf("seat %u at %lu s: %u links folded, at most %u positions live; %u ticks of %u ms, the exchange's"
                 " %u ms, patience %u, abandon %u\n", s.self, (USEC(now) - s.goUs) / 1000000, s.folds, c.liveMost,
                 c.ticks, acPar(s.ac)->tickMs, acPar(s.ac)->legTickMs, acPar(s.ac)->patience, acPar(s.ac)->abandon);
          printf("  datagrams sent %u, %lu KB; re-sent by the sweeps %u messages, %lu KB; replies %u; lost here %u,"
                 " at the ingress %u; passes past their tick %u\n", c.dgSent, c.dgBytes / 1024, sn, swB / 1024, re,
                 s.lost, c.loss, c.passLong);
          printf("  said, KB: the agreements %lu; the value broadcasts %lu, their units %lu of it; the exchange"
                 " %lu, its units %lu of it; recover legs %lu\n", cl[AC_CLS_ACS] / 1024, cl[AC_CLS_DIST] / 1024,
                 un[AC_CLS_DIST] / 1024, cl[AC_CLS_LEG] / 1024, un[AC_CLS_LEG] / 1024, cl[AC_CLS_RCV] / 1024);
          printf("  the longest agreement %u ticks, its cycle at most %lu ms; refused at the gate %u, by an HMAC %u;"
                 " DISCOVERed %u\n", c.subsetMost, c.agreeCycMost / 1000, c.igrGate, c.igrAuth, c.recovered);
          for (j = 0; j < s.n; ++j) {
            struct acSeatCounters sc;

            if (acSeatCounters(s.ac, j, &sc))
              continue;
            printf("  seat %u: sent %lu KB, received %lu KB; round trip %lu, %lu, %lu ms least, mean, most of %u;"
                   " entered 0 %u\n", j, sc.sentBytes / 1024, sc.recvBytes / 1024, sc.rttLeast / 1000,
                   sc.rtts ? sc.rttSum / sc.rtts / 1000 : 0, sc.rttMost / 1000, sc.rtts, sc.zeros);
          }
          fflush(stdout);
        } else {
          if ((v = realloc(s.q, (s.nq + 1) * sizeof (*s.q))))
            s.q = v;
          if (!v || !(s.q[s.nq].b = malloc(ibLen)))
            fprintf(stderr, "seat %u: this host's memory refused a line: not sent\n", s.self);
          else {
            memcpy(s.q[s.nq].b, ib, ibLen);
            s.q[s.nq++].l = ibLen;
            if (s.nq == 1)
              acAvailable(s.ac);
          }
        }
        ibLen = 0;
        skip = 0;
      }
      rbLen = 0;
      if (!inOpen && !s.nq && !s.ended) {
        acEnd(s.ac);
        s.ended = 1;
      }
      s.eof = !inOpen;
    }
    clock_gettime(CLOCK_MONOTONIC, &now);
    s.us = us = USEC(now);
    s.blocked = 0;
    wait = acWork(s.ac, us);
    if (wait < 0)
      break;                            /* the end run over and nothing left to send */
    if (!s.tcp) {
      int got;

      for (got = 0, k = 3; k < s.nf; ++k)
        if ((n = recvfrom(s.pf[k].fd, ibuf, s.dgramMax + 1, 0, 0, 0)) >= 0) {
          clock_gettime(CLOCK_MONOTONIC, &now);
          acInput(s.ac, ibuf, n, USEC(now));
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
    for (i = 0; i < s.nc; ++i) {
      if (s.c[i].fd < 0 || s.c[i].state == C_BOUND)
        continue;
      if (s.c[i].ticks && (s.us - s.c[i].since) / (s.tickMs * 1000UL) >= s.c[i].ticks) {
        if (s.c[i].peer < s.n)
          ++s.hsLate[s.c[i].peer];
        CLOSE(&s, s.c + i);
      }
    }
    for (i = k = 0; i < s.nc; ++i)
      if (s.c[i].fd >= 0)
        s.c[k++] = s.c[i];
      else
        free(s.c[i].in);
    s.nc = k;
    if (!(v = realloc(s.pf, (s.nl + s.nc) * sizeof (*s.pf))))
      goto memory;
    s.pf = v;
    for (i = 0; i < s.nl; ++i) {
      s.pf[i].fd = s.lfd[i];
      s.pf[i].events = POLLIN;
    }
    for (i = 0; i < s.nc; ++i) {
      s.pf[s.nl + i].fd = s.c[i].fd;
      s.pf[s.nl + i].events = POLLIN | (s.c[i].state == C_DIAL || s.c[i].outOff < s.c[i].outLen ? POLLOUT : 0);
    }
    np = s.nl + s.nc;
    if (poll(s.pf, np, 0) <= 0)
      goto due;
    moved = 0;
    for (i = 0; i < np - s.nl; ++i) {
      struct conn *c;
      int re;

      c = s.c + i;
      if (!(re = s.pf[s.nl + i].revents) || c->fd < 0)
        continue;
      if (c->state == C_DIAL) {
        socklen_t el;
        int err;

        if (!(re & (POLLOUT | POLLERR | POLLHUP)))
          continue;
        moved = 1;
        el = sizeof (err);
        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el) || err) {
          CLOSE(&s, c);
          continue;
        }
        c->state = C_HELLO;
        c->since = s.us;
      }
      if (c->outOff < c->outLen && re & POLLOUT) {
        moved = 1;
        if ((n = write(c->fd, c->out + c->outOff, c->outLen - c->outOff)) > 0) {
          if ((c->outOff += n) == c->outLen)
            c->outOff = c->outLen = 0;
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
          CLOSE(&s, c);
          continue;
        }
      }
      if (!(re & (POLLIN | POLLERR | POLLHUP)))
        continue;
      moved = 1;
      if ((n = read(c->fd, c->in + c->inLen, 2 + s.dgramMax - c->inLen)) <= 0) {
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
          continue;
        CLOSE(&s, c);
        continue;
      }
      c->inLen += n;
      while (c->fd >= 0 && c->inLen >= 2) {
        unsigned int fl;

        if (!(fl = GET16(c->in)) || fl > s.dgramMax) {
          CLOSE(&s, c);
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
            gt[1] = s.self;
            memcpy(gt + 2, c->nonce, NONCE);
            memcpy(gt + 2 + NONCE, c->peerNonce, NONCE);
            fr[0] = s.self;
            memcpy(fr + 1, c->nonce, NONCE);
            halfsiphash(gt, GATE_TEXT, s.gk + c->peer * GK_LEN, fr + 1 + NONCE);
            n = put(&s, c, fr, HELLO_LEN);
          } else {
            /* the dialer's hello, its gate checked under its seat's key
             * before anything else; then this seat's gate and proof */
            if (fl != HELLO_LEN || c->in[2] >= s.n || c->in[2] == s.self)
              goto refuse;
            gt[0] = G_DIAL;
            gt[1] = c->in[2];
            memcpy(gt + 2, c->in + 3, NONCE);
            memcpy(gt + 2 + NONCE, c->nonce, NONCE);
            halfsiphash(gt, GATE_TEXT, s.gk + c->in[2] * GK_LEN, mac);
            for (d = 0, k = 0; k < GATE; ++k)
              d |= mac[k] ^ c->in[3 + NONCE + k];
            if (d)
              goto refuse;
            c->peer = c->in[2];
            c->ticks = HS_TICKS << (s.hsLate[c->peer] < 10 ? s.hsLate[c->peer] : 10);
            memcpy(c->peerNonce, c->in + 3, NONCE);
            for (k = 0; k < s.nc; ++k)
              if (s.c + k != c && s.c[k].fd >= 0 && !s.c[k].dialed && s.c[k].state == C_PROOF && s.c[k].peer == c->peer)
                CLOSE(&s, s.c + k);
            gt[0] = G_ACCEPT;
            gt[1] = s.self;
            memcpy(gt + 2, c->nonce, NONCE);
            memcpy(gt + 2 + NONCE, c->peerNonce, NONCE);
            halfsiphash(gt, GATE_TEXT, s.gk + c->peer * GK_LEN, fr);
            hs[0] = s.self;
            hs[1] = c->peer;
            hs[2] = 0;
            memcpy(hs + 3, c->nonce, NONCE);
            memcpy(hs + 3 + NONCE, c->peerNonce, NONCE);
            Kdf.khmac(s.hk + c->peer * s.hkSz, hs, sizeof (hs), fr + GATE);
            n = put(&s, c, fr, GATE + HK_LEN);
          }
          if (n != 1) {
            if (c->fd >= 0)
              CLOSE(&s, c);
            break;
          }
          c->state = C_PROOF;
          c->since = s.us;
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
            halfsiphash(gt, GATE_TEXT, s.gk + c->peer * GK_LEN, mac);
            for (d = 0, k = 0; k < GATE; ++k)
              d |= mac[k] ^ c->in[2 + k];
            if (d)
              goto refuse;
          }
          hs[0] = c->peer;
          hs[1] = s.self;
          hs[2] = !c->dialed;
          memcpy(hs + 3, c->peerNonce, NONCE);
          memcpy(hs + 3 + NONCE, c->nonce, NONCE);
          Kdf.khmac(s.hk + c->peer * s.hkSz, hs, sizeof (hs), mac);
          for (d = 0, k = 0; k < HK_LEN; ++k)
            d |= mac[k] ^ c->in[2 + (c->dialed ? GATE : 0) + k];
          if (d)
            goto refuse;
          if (c->dialed) {
            hs[0] = s.self;
            hs[1] = c->peer;
            hs[2] = 1;
            memcpy(hs + 3, c->nonce, NONCE);
            memcpy(hs + 3 + NONCE, c->peerNonce, NONCE);
            Kdf.khmac(s.hk + c->peer * s.hkSz, hs, sizeof (hs), mac);
            if (put(&s, c, mac, HK_LEN) != 1) {
              if (c->fd >= 0)
                CLOSE(&s, c);
              break;
            }
          }
          c->state = C_BOUND;
          s.hsLate[c->peer] = 0;
          for (k = 0; k < s.nc; ++k)
            if (s.c + k != c && s.c[k].fd >= 0 && s.c[k].peer == c->peer && s.c[k].state == C_BOUND) {
              if (s.self > c->peer)
                break;
              if (!s.c[k].dialed && c->dialed)
                CLOSE(&s, c);
              else
                CLOSE(&s, s.c + k);
              break;
            }
          break;
        default:
          clock_gettime(CLOCK_MONOTONIC, &now);
          s.us = USEC(now);
          acInput(s.ac, c->in + 2, fl, s.us);
          c = s.c + i;                    /* the send callback may have grown the table */
          break;
        }
        if (c->fd < 0)
          break;
        memmove(c->in, c->in + 2 + fl, c->inLen - 2 - fl);
        c->inLen -= 2 + fl;
        continue;
refuse:
        CLOSE(&s, c);
        break;
      }
    }
    /* connections accepted, at most N a listening socket a pass, each
     * sent this seat's nonce at once; past N accepted and not bound, one
     * whose hello has not passed is closed, at random */
    for (i = 0; i < s.nl; ++i) {
      int fd;
      unsigned int na;

      if (!(s.pf[i].revents & POLLIN))
        continue;
      for (na = 0; na < s.n && (fd = accept(s.lfd[i], 0, 0)) >= 0; ++na) {
        struct conn *c;
        unsigned int un;
        unsigned int ug;

        moved = 1;
        if (fd >= FD_SETSIZE || !tune(fd) || !(c = connNew(&s, fd))) {
          close(fd);
          continue;
        }
        if (put(&s, c, c->nonce, NONCE) != 1) {
          if (c->fd >= 0)
            CLOSE(&s, c);
          continue;
        }
        c->state = C_HELLO;
        for (un = ug = 0, k = 0; k < s.nc; ++k)
          if (s.c[k].fd >= 0 && !s.c[k].dialed && s.c[k].state != C_BOUND) {
            if (s.c[k].state == C_HELLO)
              ++un;
            else
              ++ug;
          }
        if (un + ug <= s.n)
          continue;
        un = arc4random_uniform(un);
        for (k = 0; k < s.nc; ++k)
          if (s.c[k].fd >= 0 && !s.c[k].dialed && s.c[k].state == C_HELLO && !un--) {
            CLOSE(&s, s.c + k);
            break;
          }
      }
      if (na < s.n && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ECONNABORTED)
        s.pf[i].events = 0;
    }
    if (moved)
      continue;
    /* the wait: a select of the sockets and standard input, until one is
     * ready or the timeout ends: the seat's next due, at most a second,
     * or a tick where a UDP send was refused; one interrupted, the loop
     * goes on */
due:
    FD_ZERO(&rd);
    FD_ZERO(&wr);
    mx = -1;
    if (!s.tcp) {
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
    } else
      for (i = 0; i < np; ++i) {
        if (s.pf[i].events & POLLIN)
          FD_SET(s.pf[i].fd, &rd);
        if (s.pf[i].events & POLLOUT)
          FD_SET(s.pf[i].fd, &wr);
        if ((s.pf[i].events & (POLLIN | POLLOUT)) && s.pf[i].fd > mx)
          mx = s.pf[i].fd;
      }
    if (inOpen && !quiet) {
      FD_SET(0, &rd);
      if (mx < 0)
        mx = 0;
    }
    if (s.blocked)
      us = s.tickMs * 1000UL;
    else
      us = wait > 1000000L ? 1000000L : wait;
    tv.tv_sec = us / 1000000;
    tv.tv_usec = us % 1000000;
    select(mx + 1, &rd, &wr, 0, &tv);
  }
  /* over TCP what the connections still hold of a frame, a tick at most
   * to go; this side closed for writing and what still comes read for a
   * tick, so no close discards what it sent, acTCP.c's end */
  if (s.tcp) {
    if (!(v = realloc(s.pf, (s.nl + s.nc + 1) * sizeof (*s.pf))))
      goto memory;
    s.pf = v;
    for (us = s.us + s.tickMs * 1000UL;;) {
      for (np = 0, i = 0; i < s.nc; ++i)
        if (s.c[i].fd >= 0 && s.c[i].outOff < s.c[i].outLen) {
          s.pf[np].fd = s.c[i].fd;
          s.pf[np++].events = POLLOUT;
        }
      clock_gettime(CLOCK_MONOTONIC, &now);
      if (!np || USEC(now) >= us || poll(s.pf, np, (us - USEC(now) + 999) / 1000) <= 0)
        break;
      for (np = 0, i = 0; i < s.nc; ++i)
        if (s.c[i].fd >= 0 && s.c[i].outOff < s.c[i].outLen && s.pf[np++].revents) {
          if ((n = write(s.c[i].fd, s.c[i].out + s.c[i].outOff, s.c[i].outLen - s.c[i].outOff)) > 0) {
            if ((s.c[i].outOff += n) == s.c[i].outLen)
              s.c[i].outOff = s.c[i].outLen = 0;
          } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            CLOSE(&s, s.c + i);
        }
    }
    for (i = 0; i < s.nc; ++i)
      if (s.c[i].fd >= 0)
        shutdown(s.c[i].fd, SHUT_WR);
    clock_gettime(CLOCK_MONOTONIC, &now);
    for (us = USEC(now) + s.tickMs * 1000UL;;) {
      for (np = 0, i = 0; i < s.nc; ++i)
        if (s.c[i].fd >= 0) {
          s.pf[np].fd = s.c[i].fd;
          s.pf[np++].events = POLLIN;
        }
      clock_gettime(CLOCK_MONOTONIC, &now);
      if (!np || USEC(now) >= us || poll(s.pf, np, (us - USEC(now) + 999) / 1000) <= 0)
        break;
      for (np = 0, i = 0; i < s.nc; ++i)
        if (s.c[i].fd >= 0 && s.pf[np++].revents
         && (n = read(s.c[i].fd, s.c[i].in, 2 + s.dgramMax)) <= 0
         && (!n || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)))
          CLOSE(&s, s.c + i);
    }
  }
  show(&s);
  fprintf(stderr, "seat %u: %s, %u links folded, %u ticks, %u datagrams lost here\n", s.self,
          quiet ? "left" : "ended", s.folds, acTicks(s.ac), s.lost);
  rc = quiet;
  goto done;
sealLost:
  if (why == 1)
    goto linkLost;
  if (why == 3)
    goto memory;
  fprintf(stderr, "seat %u: a message from the dealer whose seal fails, or past its length\n", s.self);
  goto done;
linkLost:
  fprintf(stderr, "seat %u: %s before the go\n", s.self, Stop ? "interrupted" : "the dealer's link ended");
  keyed = 0;
  goto done;
memory:
  fprintf(stderr, "seat %u: this host's memory refused the example's tables\n", s.self);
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
  acFree(s.ac);
  if (s.tcp) {
    for (i = 0; i < s.nc; ++i) {
      if (s.c[i].fd >= 0)
        close(s.c[i].fd);
      free(s.c[i].in);
    }
    for (i = 0; i < s.nl; ++i)
      close(s.lfd[i]);
  } else if (s.pf)
    for (k = 1; k < s.nf; ++k)
      if (s.pf[k].fd >= 0)
        close(s.pf[k].fd);
  free(s.c);
  free(s.lfd);
  free(s.pf);
  if (s.gk)
    wipe(s.gk, s.n * GK_LEN);
  free(s.gk);
  if (s.hk)
    wipe(s.hk, s.n * s.hkSz);
  free(s.hk);
  free(s.dialUs);
  free(s.dialNext);
  free(s.hsLate);
  free(s.to);
  free(s.at);
  for (i = 0; i < s.nq; ++i)
    free(s.q[i].b);
  free(s.q);
  for (i = 0; i < s.nhd; ++i) {
    free(s.hd[i].prev);
    free(s.hd[i].msg);
  }
  free(s.hd);
  for (i = 0; i < s.nfo; ++i) {
    free(s.fo[i].prev);
    free(s.fo[i].next);
    free(s.fo[i].subset);
    free(s.fo[i].kind);
    free(s.fo[i].own);
  }
  free(s.fo);
  if (list)
    for (k = 0; k < s.n; ++k)
      free(list[k]);
  free(list);
  free(ib);
  free(ibuf);
  free(host);
  return (rc);

usage:
  fprintf(stderr, "usage: acSeat [-v] dealer_host:port, the seat's key the first line of standard input\n");
  return (1);
}
