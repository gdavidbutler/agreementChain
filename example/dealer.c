/*
 * agreementChain - a dealer: n keys out, n seats in, one deal, the go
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
 * example/dealer.c - the operator of a chain whose seats arrive on their
 * own: it prints one key per seat, listens, and deals the seats that
 * dial in and prove a key, then gives the go and is done.  Its seat is
 * example/seat.c, a chat: what a person types at one seat every seat
 * prints, the same lines in the same order.
 *
 * The operator runs the dealer from a terminal, ssh to the dealer's
 * host say, and copies each key it prints to the person at that seat,
 * who starts the seat on the seat's host with the dealer's address and
 * gives it the key on its standard input.  So the dealer starts no seat
 * and reaches no seat's host: a seat is its own application's process,
 * started where and by whom that application says, and the dealer meets
 * it only on the connection the seat dials.  The keys are the only
 * thing that crosses outside that connection, and they cross as the
 * operator chooses: the operator's terminal to a person's, never a
 * file or a command line.
 *
 * A script can stand in for the people, reading the dealer's output and
 * handing each key to the seat it starts.  Over ssh, with the seats'
 * hosts in a file, a line each in seat order, the declaration elided:
 *
 *   ./acDealer -o net.cfg ... 4 1 |
 *   while read -r a i k; do
 *     case $a in
 *     seat) i=${i%:}
 *           { echo "$k"; echo "hello from seat $i"; } |
 *           ssh "$(sed -n "$((i + 1))p" hosts)" \
 *             'cd agreementChain && ./acSeat dealer:43000' > "seat.$i" 2>&1 & ;;
 *     *)    echo "$a $i $k" ;;
 *     esac
 *   done
 *
 * A key then goes from pipe to pipe, echo being the shell's own, and is
 * on no terminal, in no file and on no command line.  The hello is the
 * chat's alone: each seat proposes it and, its input at an end, asks for
 * the chain's.  A seat that reads no more than its key is given no more.
 *
 * The dealer is the application at its transitions and nothing else:
 * it admits, deals and gives the go, and is on no path a message takes.
 * What an application must check across its seats before any runs, the
 * state each starts from, rides the go: each seat's ready carries a word
 * of its application's, any bytes, the chat's none, and the go carries
 * every seat's word in seat order, the same bytes to every seat.  The
 * dealer reads none of them, so every seat judges the same words by its
 * application's own rule, and a judgment every seat makes alike, to run
 * or not, is made before any runs.
 * It waits on counts alone, every seat's proved key and then every
 * seat's ready, never a clock: a seat that never dials holds the deal,
 * as n fixed for a chain says it must, and the operator's interrupt is
 * the answer.  Before the rows go down, a later dial that proves a
 * seat's key takes the place of its earlier one, a seat started again
 * being a new signer with a new public key; once the rows are down,
 * every seat holds every other's key, so a link lost then ends the deal,
 * and every seat with it, and the operator deals again.  The rows down,
 * the dealer listens no more, so a seat that dials then is refused at
 * once.  The go goes seat by seat: a link that takes no go is a seat
 * gone, one of t to the seats that went, as a seat that stops just after
 * its go is, and the dealer names it.
 *
 * The connection a seat dials carries the deal, every pairwise secret of
 * that seat among it, so it is a secure channel of its own, made from
 * the seat's key alone.  The dealer sends a mark and a fresh nonce; the
 * seat answers with the mark, its number, its own fresh nonce, a gate
 * and its proof; the dealer, the gate and the proof checked, answers
 * with its proof, and the seat reads nothing more until it has checked
 * that.  A gate is the halfsiphash, under a key of the seat's, of
 * [seat][dealer's nonce][seat's nonce], checked before the proof, since
 * a listening port is open to anyone and an HMAC costs many times a
 * gate: a stranger, or anyone replaying what it saw, costs the dealer a
 * gate.  A proof is the HMAC, under a second key, of [role][seat]
 * [dealer's nonce][seat's nonce], the role 'S' the seat's and 'D' the
 * dealer's, so no proof verifies back at the side that made it, and a
 * proof replayed answers another connection's nonces.  From then each
 * message each way is sealed: its length, then its bytes masked by a
 * keystream, then the HMAC of [count][length][masked bytes], the count
 * the messages before it that way, checked before anything is unmasked.
 * The keystream and the seal's key are each way's own, the HKDF of the
 * seat's key over a label, the way, the seat and both nonces, so two
 * dials under one key share no keystream; the keystream is the HKDF of
 * the mask key over [count][block], block by block, cryptoMule's mask
 * recipe.  Every key the dealer and the seat derive is sha256's, the
 * kdf role the seats are dealt.
 *
 * A printed key stays a secret after the go.  The link's keys come from
 * it and two nonces sent in the clear, so whoever recorded a seat's dial
 * and finds its key later unseals its row; and since every mask key is
 * walked from a row's secrets over links that are public, that one row
 * reads every message of the chain in the traffic recorded with it.  The
 * dealer and the seat wipe their copies.  The terminals the key crossed,
 * their scrollback and any log of them are the operator's to clear once
 * the go is given; the script above leaves none to clear.
 *
 * The messages, each a 4-byte big-endian word unless named a byte or a
 * 2-byte length, every address its text, which the seat resolves where
 * it runs:
 *
 *   down  the deal, fifteen words: n, t, bwLimit, lossPct, delayMs,
 *         hostMs, burstMs, dgramMax, abandon, mlsS, igrTable, the
 *         retention's low word and high word, and the transport, 0 UDP,
 *         1 TCP, and rowHostMs; then what this seat binds, a 2-byte
 *         length and the text
 *   up    a 0 byte and the seat's public key; or a cause byte
 *   down  every other seat's entry: its number, a byte, the pair's
 *         secret, its public key, and where this seat reaches it, a
 *         2-byte length and the text; then the genesis
 *   up    an r byte and the seat's word, the rest of the message, at
 *         most 65535 bytes, every socket bound; or a cause byte
 *   down  a g byte and every seat's word in seat order, each a 2-byte
 *         length and its bytes: the go
 *
 * Then the dealer closes its side, reads each link to its end, and
 * exits; the seats go on without it.  The transport between the seats
 * is the dealer's to say, dealt like the datagram, since every seat
 * must speak the same one and a seat is started with nothing.
 *
 * The configuration (-o), a line each, a # beginning a comment to the
 * line's end, is acUDP.c's but for its exec lines, the seats starting
 * themselves:
 *
 *   bind S host:port[,host:port...]
 *   reach S host:port[,host:port...] [from F[,F...]]
 *
 * bind is what seat S listens on, an empty host every interface; reach
 * is where the other seats send to, or dial, seat S: every other seat,
 * or the ones the from list names.  A later line takes the place of an
 * earlier one for what it names.  Seats are numbered from 0 to N - 1;
 * every seat binds and is reached by every other, or the dealer refuses
 * the configuration.  With no -o every seat is on this host, seat i at
 * 127.0.0.1 and the base port (-p, default 43001) plus i.  Three hosts
 * on a LAN, four seats, two on the first:
 *
 *   bind 0 :43001
 *   bind 1 :43002
 *   bind 2 :43001
 *   bind 3 :43001
 *   reach 0 192.168.1.10:43001
 *   reach 1 192.168.1.10:43002
 *   reach 2 192.168.1.11:43001
 *   reach 3 192.168.1.12:43001
 *
 * Usage:
 *   ./acDealer [-T] [-g genesis_hex] [-a [host]:port] [-o config | -p baseport]
 *              [-W bits_per_s] [-L delay_ms] [-S host_ms[/row_ms]] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]
 *              [-R retention_bytes] -A abandon_ticks [-I igr_entries] [-s signings_exp] N t
 *
 * -T deals TCP between the seats, else UDP.  -g is the genesis, the
 * commit role's width in hex, for a next chain: the final hash more than
 * t of the last chain's seats printed alike (else a fresh one).  -a is
 * what the dealer listens on (default :43000, every interface), the
 * address a seat dials.  -p is the loopback's base port, read only with
 * no -o.  The rest are a sizing's declare: line, acSize's letters, as
 * acUDP takes them, each dealt to every seat alike, so the line pasted
 * after the dealer's own options deals what the sizing printed: a
 * declaration combined from every host's acSize, as the README's
 * "Deploying" says, or one host's for a try on one host; the chat is
 * sized at a typed line's length, acSize's -u 256 (the README says
 * why).  The seats' suites are built in, acUDP's, rmd128 the sign role
 * and sha256 the commit and kdf roles, acSize's defaults, so the sizing
 * is run without -H or -k.  With no declaration the defaults are acUDP's:
 * -W 2500000, -d 1232, or acTCP's 4096 under -T, -s 2, the rest 0 or
 * derived, -A required.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include "rmd128.h"
#include "sha256.h"
#include "halfsiphash.h"
#include "ac.h"

static void *rmd128Alloc(void) { return (malloc(rmd128tsize())); }
static void *sha256Alloc(void) { return (malloc(sha256tsize())); }

/* the seats' suites, the dealer's only to derive the declaration and
 * the width of the genesis */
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

/* the datagram dealt by default, acUDP.c's and acTCP.c's, whose heads
 * say why */
#define DGRAM_UDP  1232
#define DGRAM_TCP  4096

/* the link's mark, "acC4": the first word each way, so a dealer and a
 * seat of different builds each name the other's; changed with any
 * change to what the link carries */
#define LINK_MARK  0x61634334UL
#define DEAL_WORDS 15
#define LIST_MAX   65535
/* a seat's key, the bytes the dealer prints for it */
#define KEY_LEN    32
#define NONCE      16
#define GATE       HALFSIPHASH_HSH_SZ
#define MAC        SHA256_SZ
#define HELLO_LEN  (4 + 1 + NONCE + GATE + MAC)
#define GATE_TEXT  (1 + 2 * NONCE)
#define PROOF_TEXT (2 + 2 * NONCE)
#define SESS_TEXT  (2 + 2 * NONCE)
#define GK_LABEL   "acDealer gate"
#define HK_LABEL   "acDealer proof"
#define MK_LABEL   "acDealer mask"
#define AK_LABEL   "acDealer seal"
/* the keystream's block, the most one HKDF gives */
#define KS_BLOCK   (255 * SHA256_SZ)
/* an entry dealt: [id][secret][key][list length], the list after */
#define ENTRY_LEN(signSz) (1 + AC_PSK + (signSz) + 2)
#define PUT32(p, v) ((p)[0] = ((v) >> 24) & 0xff, (p)[1] = ((v) >> 16) & 0xff, \
                     (p)[2] = ((v) >> 8) & 0xff, (p)[3] = (v) & 0xff)
#define GET32(p)    (((unsigned long)(p)[0] << 24) | ((unsigned long)(p)[1] << 16) | \
                     ((unsigned long)(p)[2] << 8) | (p)[3])
#define PUT16(p, v) ((p)[0] = ((v) >> 8) & 0xff, (p)[1] = (v) & 0xff)

/* the byte a seat sends in place of its key or its ready: why it makes
 * no seat; seat.c's head names each */
static const char *const Cause[] = {
  "its key"
, "its link ended"
, "the retention dealt passes what a long holds on its host"
, "the parameters dealt make no seat on its host (acDerive refuses them there)"
, "its host's memory refused the seat (acInit, or the example's own tables)"
, "an entry dealt it names no other seat, one dealt already, or one acDeal refuses"
, "an address in its lists, or a socket at one (its own standard error names which)"
};

/* a connection: the nonce sent, a hello awaited; the deal sent, the key
 * awaited; keyed; the rows sent, the ready awaited; ready; the go sent,
 * its end awaited */
#define C_HELLO 0
#define C_KEY   1
#define C_KEYED 2
#define C_READY 3
#define C_GO    4
#define C_GONE  5
struct conn {
  unsigned char      *in;             /* bytes read, not yet taken */
  unsigned char      *ak;             /* the seal's keyed HMAC, down then up */
  unsigned long       inLen;
  unsigned long       inCap;
  unsigned long       seq[2];         /* messages sealed down, and up */
  int                 fd;             /* -1 once closed */
  unsigned int        seat;           /* the seat its hello proved, n until then */
  unsigned char       state;
  unsigned char       nonce[NONCE];   /* the dealer's */
  unsigned char       peerNonce[NONCE];
  unsigned char       mk[2][MAC];     /* the keystream's keys, down then up */
  char                from[64];       /* the address it came from, as text */
};

static volatile sig_atomic_t Stop;

static void
onSignal(
  int sig
){
  (void)sig;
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

/* write exactly l bytes to a connection, waiting where it will not take
 * them yet; 0 on its end, or the operator's interrupt */
static int
writeAll(
  int fd
 ,const void *b
 ,unsigned long l
){
  struct pollfd pf;
  long n;

  while (l) {
    if (Stop)
      return (0);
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

/* the keystream of way w's message number q over b, l bytes, XORed in
 * place: the HKDF of the way's mask key over [q][block], block by block */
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

/* a message down a connection, sealed: [length][masked bytes][HMAC of
 * count, length and masked bytes]; 0 on its end or this host's memory */
static int
seal(
  struct conn *c
 ,const unsigned char *b
 ,unsigned long l
){
  unsigned char *f;
  int ok;

  if (!(f = malloc(8 + l + MAC)))
    return (0);
  PUT32(f, c->seq[0]);
  PUT32(f + 4, l);
  memcpy(f + 8, b, l);
  mask(c->mk[0], c->seq[0], f + 8, l);
  Kdf.khmac(c->ak, f, 8 + l, f + 8 + l);
  ++c->seq[0];
  ok = writeAll(c->fd, f + 4, 4 + l + MAC);
  wipe(f, 8 + l + MAC);
  free(f);
  return (ok);
}

/* a sealed message up a connection, whole in its input at p, l bytes
 * after its length: its HMAC checked, then unmasked in place; 0 if the
 * HMAC fails */
static int
unseal(
  struct conn *c
 ,unsigned char *p
 ,unsigned long l
){
  unsigned char mac[MAC];
  unsigned char *f;
  unsigned int k;
  unsigned char d;

  /* the HMAC of [count][length][masked bytes], the count this way's */
  if (!(f = malloc(8 + l)))
    return (0);
  PUT32(f, c->seq[1]);
  PUT32(f + 4, l);
  memcpy(f + 8, p, l);
  Kdf.khmac(c->ak + Kdf.ktsize(), f, 8 + l, mac);
  free(f);
  for (d = 0, k = 0; k < MAC; ++k)
    d |= mac[k] ^ p[l + k];
  if (d)
    return (0);
  mask(c->mk[1], c->seq[1], p, l);
  ++c->seq[1];
  return (1);
}

int
main(
  int argc
 ,char **argv
){
  static const unsigned char gkLabel[] = GK_LABEL;
  static const unsigned char hkLabel[] = HK_LABEL;
  static const unsigned char mkLabel[] = MK_LABEL;
  static const unsigned char akLabel[] = AK_LABEL;
  struct acPar par;
  struct conn *cs;                    /* the connections, nc of them */
  struct pollfd *pf;
  unsigned char *keys;                /* [seat] x KEY_LEN: what the dealer prints */
  unsigned char *gk;                  /* [seat] x HALFSIPHASH_KEY_SZ: the hellos' gate keys */
  unsigned char *hk;                  /* [seat] x ktsize: the proofs' keyed HMACs */
  unsigned char *mesh;                /* each unordered pair's secret at (i * n + k) * AC_PSK and (k * n + i) */
  unsigned char *pubs;                /* [seat] x signSz */
  unsigned char *words;               /* g, then [length][word] as each ready came; the go in seat order */
  unsigned long wordsLen;             /* its bytes, the words in so far */
  unsigned long *wordAt;              /* [seat]: where its word starts in words */
  unsigned int *at;                   /* [seat]: its connection, or nc for none */
  char **bindL;                       /* [seat]: what it binds */
  char **reachL;                      /* [from * n + to]: where seat from reaches seat to */
  char *cfg;                          /* the configuration's text, or the loopback lists */
  const char *cfgName;
  const char *listenAt;
  char *end;
  int *lfd;                           /* the listening sockets, nl of them */
  unsigned char genesis[AC_HASH_MAX];
  unsigned char deal[4 * DEAL_WORDS];
  unsigned char gt[GATE_TEXT];
  unsigned char pt[PROOF_TEXT];
  unsigned char mac[MAC];
  unsigned int hkSz;
  unsigned int nc;
  unsigned int nl;
  unsigned int n;
  unsigned int t;
  unsigned int port;
  unsigned int tcp;
  unsigned int keyed;                 /* seats whose key came */
  unsigned int ready;                 /* seats ready */
  unsigned int gone;                  /* links ended after the go */
  unsigned int i;
  unsigned int k;
  const char *genesisAt;              /* -g: the genesis, hex */
  unsigned int missed;                /* seats whose link took no go */
  int dealt;                          /* the rows went down */
  int went;                           /* the go given */
  int opt;
  int rc;

  signal(SIGPIPE, SIG_IGN);
  memset(&par, 0, sizeof (par));
  par.commit = &Commit;
  par.sign = &Sign;
  par.kdf = &Kdf;
  par.bwLimit = 2500000;
  par.mlsS = 2;
  port = 43001;
  tcp = 0;
  cfgName = 0;
  listenAt = ":43000";
  genesisAt = 0;
  while ((opt = getopt(argc, argv, "Tg:a:o:p:W:L:S:D:B:d:R:A:I:s:")) != -1)
    switch (opt) {
    case 'T': tcp = 1; break;
    case 'g': genesisAt = optarg; break;
    case 'a': listenAt = optarg; break;
    case 'o': cfgName = optarg; break;
    case 'p': port = atoi(optarg); break;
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
    case 's':
      if (!(par.mlsS = atoi(optarg)))
        goto usage;
      break;
    default:  goto usage;
    }
  if (argc - optind != 2)
    goto usage;
  n = atoi(argv[optind]);
  t = atoi(argv[optind + 1]);
  par.n = n;
  par.t = t;
  if (!par.dgramMax)
    par.dgramMax = tcp ? DGRAM_TCP : DGRAM_UDP;
  if (!par.abandon) {
    fprintf(stderr, "-A is required: at t > 0 at least the ticks an agreement with one seat gone runs, and"
                    " acSize declares twice it\n");
    goto usage;
  }
  /* the declaration, derived here as every seat will derive it */
  if (acDerive(&par)) {
    fprintf(stderr, "no seat from N=%u t=%u at -W %u -L %u -S %u/%u -D %u -B %u -d %u -s %u -R %lu -A %u -I %u\n",
            n, t, par.bwLimit, par.delayMs, par.hostMs, par.rowHostMs, par.lossPct, par.burstMs, par.dgramMax, par.mlsS,
            par.retention, par.abandon, par.igrTable);
    return (1);
  }
  /* the genesis given: the commit role's width in hex, a last chain's
   * final hash as its seats printed it */
  if (genesisAt) {
    if (strlen(genesisAt) != 2 * par.commitSz) {
      fprintf(stderr, "-g %s: not %u hex digits, the commit role's hash\n", genesisAt, 2 * par.commitSz);
      return (1);
    }
    for (i = 0; i < par.commitSz; ++i) {
      unsigned int hi;
      unsigned int lo;

      hi = genesisAt[2 * i];
      lo = genesisAt[2 * i + 1];
      hi = hi >= '0' && hi <= '9' ? hi - '0' : hi >= 'a' && hi <= 'f' ? hi - 'a' + 10 : 16;
      lo = lo >= '0' && lo <= '9' ? lo - '0' : lo >= 'a' && lo <= 'f' ? lo - 'a' + 10 : 16;
      if (hi > 15 || lo > 15) {
        fprintf(stderr, "-g %s: not %u hex digits, the commit role's hash\n", genesisAt, 2 * par.commitSz);
        return (1);
      }
      genesis[i] = hi << 4 | lo;
    }
  }
  rc = 1;
  dealt = went = 0;
  missed = 0;
  cs = 0;
  pf = 0;
  keys = gk = hk = mesh = pubs = words = 0;
  wordAt = 0;
  wordsLen = 0;
  at = 0;
  bindL = reachL = 0;
  cfg = 0;
  lfd = 0;
  nc = nl = 0;
  hkSz = Kdf.ktsize();
  if (!(keys = malloc(n * KEY_LEN))
   || !(gk = malloc(n * HALFSIPHASH_KEY_SZ))
   || !(hk = malloc(n * hkSz))
   || !(mesh = calloc((unsigned long)n * n, AC_PSK))
   || !(pubs = malloc(n * par.signSz))
   || !(wordAt = calloc(n, sizeof (*wordAt)))
   || !(at = malloc(n * sizeof (*at)))
   || !(bindL = calloc(n, sizeof (*bindL)))
   || !(reachL = calloc((unsigned long)n * n, sizeof (*reachL)))) {
    fprintf(stderr, "allocation failed\n");
    goto done;
  }
  if (!cfgName) {
    /* on this host: seat i binds the loopback at the base port plus i,
     * where every other seat reaches it */
    if (!port || port + n > 65536) {
      fprintf(stderr, "-p %u: the ports of %u seats run past 65535\n", port, n);
      goto done;
    }
    if (!(cfg = malloc(n * sizeof ("127.0.0.1:65535")))) {
      fprintf(stderr, "allocation failed\n");
      goto done;
    }
    for (i = 0; i < n; ++i) {
      bindL[i] = cfg + i * sizeof ("127.0.0.1:65535");
      sprintf(bindL[i], "127.0.0.1:%u", port + i);
      for (k = 0; k < n; ++k)
        reachL[k * n + i] = bindL[i];
    }
  } else {
    FILE *f;
    char *line;
    char *nx;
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
    for (ln = 1, line = cfg; line; line = nx, ++ln) {
      char *tok[6];
      char *c;
      unsigned long sx;
      unsigned int nt;

      if ((nx = strchr(line, '\n')))
        *nx++ = 0;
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
      fprintf(stderr, "%s: line %u: not bind S list, reach S list or reach S list from F,...\n", cfgName, ln);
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
  /* what the dealer listens on: every address the list resolves to */
  {
    struct addrinfo hint;
    struct addrinfo *ai;
    struct addrinfo *a;
    char *h;
    char *p;
    void *v;
    int one;
    int fd;

    if (!(h = malloc(strlen(listenAt) + 1))) {
      fprintf(stderr, "allocation failed\n");
      goto done;
    }
    strcpy(h, listenAt);
    if (!(p = strrchr(h, ':')) || !p[1]) {
      fprintf(stderr, "-a %s: not [host]:port\n", listenAt);
      free(h);
      goto done;
    }
    *p++ = 0;
    memset(&hint, 0, sizeof (hint));
    hint.ai_family = AF_UNSPEC;
    hint.ai_socktype = SOCK_STREAM;
    hint.ai_protocol = IPPROTO_TCP;
    hint.ai_flags = AI_PASSIVE;
    /* an IPv6 address in brackets */
    if (*h == '[' && p - 2 > h && p[-2] == ']') {
      p[-2] = 0;
      memmove(h, h + 1, p - 2 - h);
    }
    if (getaddrinfo(*h ? h : 0, p, &hint, &ai) || !ai) {
      fprintf(stderr, "-a %s: no address\n", listenAt);
      free(h);
      goto done;
    }
    free(h);
    for (a = ai; a; a = a->ai_next) {
      if (a->ai_family != AF_INET && a->ai_family != AF_INET6)
        continue;
      if ((fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol)) < 0
       && (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT))
        continue;
      one = 1;
      if (fd < 0
       || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof (one))
       || (a->ai_family == AF_INET6 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof (one)))
       || bind(fd, a->ai_addr, a->ai_addrlen)
       || listen(fd, n)
       || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0
       || !(v = realloc(lfd, (nl + 1) * sizeof (*lfd)))) {
        fprintf(stderr, "-a %s: %s\n", listenAt, strerror(errno));
        if (fd >= 0)
          close(fd);
        freeaddrinfo(ai);
        goto done;
      }
      lfd = v;
      lfd[nl++] = fd;
    }
    freeaddrinfo(ai);
    if (!nl) {
      fprintf(stderr, "-a %s: nothing this host has sockets for\n", listenAt);
      goto done;
    }
  }
  /* the keys, each seat's gate and proof keys from its own */
  arc4random_buf(keys, n * KEY_LEN);
  for (i = 0; i < n; ++i) {
    unsigned char x[MAC];

    Kdf.hkdf(keys + i * KEY_LEN, KEY_LEN, gkLabel, sizeof (gkLabel) - 1, gk + i * HALFSIPHASH_KEY_SZ,
             HALFSIPHASH_KEY_SZ);
    Kdf.hkdf(keys + i * KEY_LEN, KEY_LEN, hkLabel, sizeof (hkLabel) - 1, x, MAC);
    Kdf.kinit(hk + i * hkSz, x, MAC);
    wipe(x, sizeof (x));
    at[i] = ~0U;
  }
  /* the deal every seat is dealt: the same but what it binds */
  PUT32(deal, par.n);
  PUT32(deal + 4, par.t);
  PUT32(deal + 8, par.bwLimit);
  PUT32(deal + 12, par.lossPct);
  PUT32(deal + 16, par.delayMs);
  PUT32(deal + 20, par.hostMs);
  PUT32(deal + 24, par.burstMs);
  PUT32(deal + 28, par.dgramMax);
  PUT32(deal + 32, par.abandon);
  PUT32(deal + 36, par.mlsS);
  PUT32(deal + 40, par.igrTable);
  PUT32(deal + 44, par.retention);
  PUT32(deal + 48, par.retention >> 16 >> 16);
  PUT32(deal + 52, tcp);
  PUT32(deal + 56, par.rowHostMs);
  printf("dealer: %u seats, t %u, over %s: -W %u -L %u -S %u/%u -D %u -B %u -d %u -R %lu -A %u -I %u -s %u;"
         " listening at %s\n", n, t, tcp ? "TCP" : "UDP", par.bwLimit, par.delayMs, par.hostMs, par.rowHostMs, par.lossPct,
         par.burstMs, par.dgramMax, par.retention, par.abandon, par.igrTable, par.mlsS, listenAt);
  printf("give each seat its key, the first line of its standard input:\n");
  for (i = 0; i < n; ++i) {
    printf("  seat %u: %u-", i, i);
    for (k = 0; k < KEY_LEN; ++k)
      printf("%02x", keys[i * KEY_LEN + k]);
    printf("\n");
  }
  fflush(stdout);
  signal(SIGINT, onSignal);
  signal(SIGTERM, onSignal);

  /*
   * The loop: every listening socket and connection polled, a connection
   * taken frame by frame.  No deadline anywhere: a connection waits as
   * long as its other end does, and the operator's interrupt ends it.
   */
  keyed = ready = gone = 0;
  for (;;) {
    void *v;
    unsigned int np;

    if (Stop) {
      printf("dealer: interrupted%s\n", went ? " after the go: the seats that took it run on"
             : dealt ? " after the rows went down: no go" : ": no deal");
      goto done;
    }
    /* the closed connections let go, the seats' places renumbered */
    for (i = k = 0; i < nc; ++i)
      if (cs[i].fd >= 0) {
        if (cs[i].seat < n && at[cs[i].seat] == i)
          at[cs[i].seat] = k;
        cs[k++] = cs[i];
      } else {
        if (cs[i].seat < n && at[cs[i].seat] == i)
          at[cs[i].seat] = ~0U;
        free(cs[i].in);
        if (cs[i].ak)
          wipe(cs[i].ak, 2 * hkSz);
        free(cs[i].ak);
        wipe(cs[i].mk, sizeof (cs[i].mk));
      }
    nc = k;
    if (gone == n) {
      if (missed)
        printf("dealer: the go given to %u of %u seats; the dealer's part is done\n", n - missed, n);
      else
        printf("dealer: the go given to every seat; the dealer's part is done\n");
      rc = missed != 0;
      goto done;
    }
    if (!(v = realloc(pf, (nl + nc) * sizeof (*pf)))) {
      fprintf(stderr, "allocation failed\n");
      goto done;
    }
    pf = v;
    for (i = 0; i < nl; ++i) {
      pf[i].fd = lfd[i];
      pf[i].events = dealt ? 0 : POLLIN;
    }
    for (i = 0; i < nc; ++i) {
      pf[nl + i].fd = cs[i].fd;
      pf[nl + i].events = POLLIN;
    }
    np = nl + nc;
    if (poll(pf, np, -1) < 0) {
      if (errno == EINTR)
        continue;
      perror("poll");
      goto done;
    }
    /* each connection: what came, read, and taken message by message */
    for (i = 0; i < nc; ++i) {
      struct conn *c;
      long r;

      c = cs + i;
      if (!(pf[nl + i].revents & (POLLIN | POLLHUP | POLLERR)))
        continue;
      if (c->inLen + 4096 > c->inCap) {
        if (!(v = realloc(c->in, c->inLen + 4096))) {
          fprintf(stderr, "allocation failed\n");
          goto done;
        }
        c->in = v;
        c->inCap = c->inLen + 4096;
      }
      if ((r = read(c->fd, c->in + c->inLen, c->inCap - c->inLen)) < 0
       && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        continue;
      if (r <= 0)
        goto ended;
      c->inLen += r;
      for (;;) {
        unsigned char *p;
        unsigned long fl;
        unsigned char d;

        if (c->state == C_HELLO) {
          /* the hello: the mark, a seat, its nonce, its gate over the
           * dealer's nonce checked under that seat's key before its proof */
          if (c->inLen < HELLO_LEN)
            break;
          p = c->in;
          if (GET32(p) != LINK_MARK) {
            printf("dealer: a dialer from %s is not of this build (or not a seat): closed\n", c->from);
            goto close;
          }
          if (p[4] >= n)
            goto stranger;
          gt[0] = p[4];
          memcpy(gt + 1, c->nonce, NONCE);
          memcpy(gt + 1 + NONCE, p + 5, NONCE);
          halfsiphash(gt, GATE_TEXT, gk + p[4] * HALFSIPHASH_KEY_SZ, mac);
          for (d = 0, k = 0; k < GATE; ++k)
            d |= mac[k] ^ p[5 + NONCE + k];
          if (d)
            goto stranger;
          pt[0] = 'S';
          pt[1] = p[4];
          memcpy(pt + 2, c->nonce, NONCE);
          memcpy(pt + 2 + NONCE, p + 5, NONCE);
          Kdf.khmac(hk + p[4] * hkSz, pt, PROOF_TEXT, mac);
          for (d = 0, k = 0; k < MAC; ++k)
            d |= mac[k] ^ p[5 + NONCE + GATE + k];
          if (d)
            goto stranger;
          if (dealt) {
            printf("dealer: seat %u dialed again from %s after the rows went down: closed\n", p[4], c->from);
            goto close;
          }
          c->seat = p[4];
          memcpy(c->peerNonce, p + 5, NONCE);
          /* a later dial of a seat takes its earlier one's place: the
           * seat started again, a new signer */
          if (at[c->seat] < nc && cs[at[c->seat]].fd >= 0) {
            printf("dealer: seat %u dialed again, from %s: its earlier link closed\n", c->seat, c->from);
            if (cs[at[c->seat]].state == C_KEYED)
              --keyed;
            close(cs[at[c->seat]].fd);
            cs[at[c->seat]].fd = -1;
          }
          at[c->seat] = i;
          /* each way's keystream and seal keys, from the seat's key
           * over the way, the seat and both nonces */
          if (!(c->ak = malloc(2 * hkSz))) {
            fprintf(stderr, "allocation failed\n");
            goto done;
          }
          for (k = 0; k < 2; ++k) {
            unsigned char st[sizeof (akLabel) - 1 + SESS_TEXT];
            unsigned char x[MAC];

            st[sizeof (akLabel) - 1] = k ? 'u' : 'd';
            st[sizeof (akLabel)] = c->seat;
            memcpy(st + sizeof (akLabel) + 1, c->nonce, NONCE);
            memcpy(st + sizeof (akLabel) + 1 + NONCE, c->peerNonce, NONCE);
            memcpy(st, akLabel, sizeof (akLabel) - 1);
            Kdf.hkdf(keys + c->seat * KEY_LEN, KEY_LEN, st, sizeof (st), x, MAC);
            Kdf.kinit(c->ak + k * hkSz, x, MAC);
            memcpy(st, mkLabel, sizeof (mkLabel) - 1);
            Kdf.hkdf(keys + c->seat * KEY_LEN, KEY_LEN, st, sizeof (st), c->mk[k], MAC);
            wipe(x, sizeof (x));
          }
          /* the dealer's proof, then the deal, sealed */
          pt[0] = 'D';
          Kdf.khmac(hk + c->seat * hkSz, pt, PROOF_TEXT, mac);
          {
            unsigned char *b;
            unsigned long bl;
            int ok;

            bl = strlen(bindL[c->seat]);
            if (!(b = malloc(sizeof (deal) + 2 + bl))) {
              fprintf(stderr, "allocation failed\n");
              goto done;
            }
            memcpy(b, deal, sizeof (deal));
            PUT16(b + sizeof (deal), bl);
            memcpy(b + sizeof (deal) + 2, bindL[c->seat], bl);
            ok = writeAll(c->fd, mac, MAC) && seal(c, b, sizeof (deal) + 2 + bl);
            free(b);
            if (!ok)
              goto ended;
          }
          printf("dealer: seat %u dialed in from %s\n", c->seat, c->from);
          fflush(stdout);
          c->state = C_KEY;
          memmove(c->in, c->in + HELLO_LEN, c->inLen - HELLO_LEN);
          c->inLen -= HELLO_LEN;
          continue;
        }
        /* a sealed message: its length, its bytes, its HMAC */
        if (c->inLen < 4)
          break;
        fl = GET32(c->in);
        if (fl < 1 || fl > 1 + (c->state == C_READY ? LIST_MAX : AC_HASH_MAX)) {
          printf("dealer: seat %u sent a message no seat sends: closed\n", c->seat);
          goto close;
        }
        if (c->inLen < 4 + fl + MAC)
          break;
        p = c->in + 4;
        if (!unseal(c, p, fl)) {
          printf("dealer: seat %u sent a message whose seal fails: closed\n", c->seat);
          goto close;
        }
        switch (c->state) {
        case C_KEY:
          if (*p) {
            printf("dealer: seat %u makes no seat: %s\n", c->seat,
                   *p < sizeof (Cause) / sizeof (Cause[0]) ? Cause[*p] : "a cause this dealer does not name");
            goto close;
          }
          if (fl != 1 + par.signSz) {
            printf("dealer: seat %u sent a key of %lu bytes, not %u: closed\n", c->seat, fl - 1, par.signSz);
            goto close;
          }
          memcpy(pubs + c->seat * par.signSz, p + 1, par.signSz);
          c->state = C_KEYED;
          ++keyed;
          printf("dealer: seat %u keyed, %u of %u\n", c->seat, keyed, n);
          fflush(stdout);
          break;
        case C_READY:
          if (*p != 'r') {
            printf("dealer: seat %u failed before its go: %s; the deal ends\n", c->seat,
                   *p < sizeof (Cause) / sizeof (Cause[0]) ? Cause[*p] : "a cause this dealer does not name");
            goto done;
          }
          /* its word, kept for the go: g, then each seat's in seat order */
          if (!(v = realloc(words, (wordsLen ? wordsLen : 1) + 2 + (fl - 1)))) {
            fprintf(stderr, "allocation failed\n");
            goto done;
          }
          words = v;
          if (!wordsLen)
            words[wordsLen++] = 'g';
          wordAt[c->seat] = wordsLen;
          PUT16(words + wordsLen, fl - 1);
          memcpy(words + wordsLen + 2, p + 1, fl - 1);
          wordsLen += 2 + (fl - 1);
          c->state = C_GO;
          ++ready;
          break;
        default:
          printf("dealer: seat %u sent a message out of its turn: closed\n", c->seat);
          goto close;
        }
        memmove(c->in, c->in + 4 + fl + MAC, c->inLen - 4 - fl - MAC);
        c->inLen -= 4 + fl + MAC;
        continue;
stranger:
        /* the gate or the proof failed: no seat's, or a seat's under
         * another's number, which says nothing of which */
        printf("dealer: a dialer from %s proved no seat's key: closed\n", c->from);
close:
        close(c->fd);
        c->fd = -1;
        goto lost;
      }
      continue;
ended:
      /* the other end's close: before the rows, the seat's place free to
       * dial again; after them, the deal's end; after the go, its own.
       * A connection that holds no seat's place goes alone */
      close(c->fd);
      c->fd = -1;
      if (c->seat < n && at[c->seat] == i && c->state != C_GONE && !dealt)
        printf("dealer: seat %u's link ended before the deal; it may dial again\n", c->seat);
lost:
      if (c->seat >= n || at[c->seat] != i)
        continue;
      if (c->state == C_GONE) {
        ++gone;
        continue;
      }
      if (dealt) {
        printf("dealer: seat %u's link ended after the rows went down: the deal ends\n", c->seat);
        goto done;
      }
      if (c->state == C_KEYED)
        --keyed;
      at[c->seat] = ~0U;
    }
    /* every key in: the secrets, the genesis and the rows */
    if (!dealt && keyed == n) {
      if (!genesisAt)
        arc4random_buf(genesis, par.commitSz);
      for (i = 0; i < n; ++i)
        for (k = i + 1; k < n; ++k) {
          arc4random_buf(mesh + (i * n + k) * AC_PSK, AC_PSK);
          memcpy(mesh + (k * n + i) * AC_PSK, mesh + (i * n + k) * AC_PSK, AC_PSK);
        }
      for (i = 0; i < n; ++i) {
        unsigned char *b;
        unsigned char *e;
        unsigned long bl;
        int ok;

        for (bl = par.commitSz, k = 0; k < n; ++k)
          if (k != i)
            bl += ENTRY_LEN(par.signSz) + strlen(reachL[i * n + k]);
        if (!(b = malloc(bl))) {
          fprintf(stderr, "allocation failed\n");
          goto done;
        }
        for (e = b, k = 0; k < n; ++k) {
          const char *r;

          if (k == i)
            continue;
          r = reachL[i * n + k];
          e[0] = k;
          memcpy(e + 1, mesh + (i * n + k) * AC_PSK, AC_PSK);
          memcpy(e + 1 + AC_PSK, pubs + k * par.signSz, par.signSz);
          PUT16(e + 1 + AC_PSK + par.signSz, strlen(r));
          memcpy(e + ENTRY_LEN(par.signSz), r, strlen(r));
          e += ENTRY_LEN(par.signSz) + strlen(r);
        }
        memcpy(e, genesis, par.commitSz);
        ok = seal(cs + at[i], b, bl);
        wipe(b, bl);
        free(b);
        if (!ok) {
          printf("dealer: seat %u's link ended as its rows went down: the deal ends\n", i);
          goto done;
        }
        cs[at[i]].state = C_READY;
      }
      wipe(mesh, (unsigned long)n * n * AC_PSK);
      dealt = 1;
      /* no seat dials past here: a late one's connect is refused, never
       * held in a queue the dealer no longer reads */
      for (i = 0; i < nl; ++i)
        close(lfd[i]);
      nl = 0;
      printf("dealer: every seat keyed: the rows went down\n");
      fflush(stdout);
    }
    /* every seat ready: the go, this side closed, each link read to its
     * end so no close finds unread bytes and discards the go */
    if (dealt && ready == n) {
      unsigned char *g;
      unsigned long gl;

      /* the words in seat order, whatever order the readies came in */
      if (!(g = malloc(wordsLen))) {
        fprintf(stderr, "allocation failed\n");
        goto done;
      }
      for (g[0] = 'g', gl = 1, i = 0; i < n; ++i) {
        k = 2 + ((unsigned long)words[wordAt[i]] << 8 | words[wordAt[i] + 1]);
        memcpy(g + gl, words + wordAt[i], k);
        gl += k;
      }
      went = 1;
      for (i = 0; i < n; ++i) {
        if (Stop)
          break;
        if (!seal(cs + at[i], g, gl)) {
          printf("dealer: seat %u's link ended at its go: to the seats that go it is one of t\n", i);
          ++missed;
        } else
          shutdown(cs[at[i]].fd, SHUT_WR);
        cs[at[i]].state = C_GONE;
      }
      free(g);
      ready = 0;
      printf("dealer: the go\n");
      fflush(stdout);
    }
    /* connections accepted, each sent the mark and the dealer's nonce.
     * Past n not yet proved, one of them is closed, at random */
    for (i = 0; i < nl; ++i) {
      struct sockaddr_storage sa;
      socklen_t sl;
      unsigned int na;
      int fd;

      if (!(pf[i].revents & POLLIN))
        continue;
      for (na = 0; na < n && (sl = sizeof (sa), fd = accept(lfd[i], (struct sockaddr *)&sa, &sl)) >= 0; ++na) {
        struct conn *c;
        unsigned char m[4 + NONCE];
        unsigned int un;

        if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) < 0
         || !(v = realloc(cs, (nc + 1) * sizeof (*cs)))) {
          close(fd);
          continue;
        }
        cs = v;
        c = cs + nc;
        memset(c, 0, sizeof (*c));
        c->fd = fd;
        c->seat = n;
        c->state = C_HELLO;
        if (getnameinfo((struct sockaddr *)&sa, sl, c->from, sizeof (c->from), 0, 0, NI_NUMERICHOST))
          strcpy(c->from, "an address it does not say");
        arc4random_buf(c->nonce, NONCE);
        PUT32(m, LINK_MARK);
        memcpy(m + 4, c->nonce, NONCE);
        if (!writeAll(fd, m, sizeof (m))) {
          close(fd);
          continue;
        }
        ++nc;
        for (un = 0, k = 0; k < nc; ++k)
          if (cs[k].fd >= 0 && cs[k].state == C_HELLO)
            ++un;
        if (un <= n)
          continue;
        un = arc4random_uniform(un);
        for (k = 0; k < nc; ++k)
          if (cs[k].fd >= 0 && cs[k].state == C_HELLO && !un--) {
            close(cs[k].fd);
            cs[k].fd = -1;
            break;
          }
      }
    }
  }
done:
  for (i = 0; i < nc; ++i) {
    if (cs[i].fd >= 0)
      close(cs[i].fd);
    free(cs[i].in);
    if (cs[i].ak)
      wipe(cs[i].ak, 2 * hkSz);
    free(cs[i].ak);
    wipe(cs[i].mk, sizeof (cs[i].mk));
  }
  free(cs);
  free(pf);
  for (i = 0; i < nl; ++i)
    close(lfd[i]);
  free(lfd);
  if (keys)
    wipe(keys, n * KEY_LEN);
  free(keys);
  if (gk)
    wipe(gk, n * HALFSIPHASH_KEY_SZ);
  free(gk);
  if (hk)
    wipe(hk, n * hkSz);
  free(hk);
  if (mesh)
    wipe(mesh, (unsigned long)n * n * AC_PSK);
  free(mesh);
  wipe(genesis, sizeof (genesis));
  free(pubs);
  free(words);
  free(wordAt);
  free(at);
  free(bindL);
  free(reachL);
  free(cfg);
  return (rc);

usage:
  fprintf(stderr, "usage: acDealer [-T] [-g genesis_hex] [-a [host]:port] [-o config | -p baseport]\n"
                  "                [-W bits_per_s] [-L delay_ms] [-S host_ms[/row_ms]] [-D loss_pct] [-B burst_ms]"
                  " [-d dgram_bytes]\n"
                  "                [-R retention_bytes] -A abandon_ticks [-I igr_entries] [-s signings_exp] N t\n");
  return (1);
}
