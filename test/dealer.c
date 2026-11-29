/*
 * agreementChain - the dealer: sizes the hosts, deals the seats, gathers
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
 * test/dealer.c - the operator of a chain across hosts: it sizes every
 * host with acSize, combines what they print into one declaration,
 * starts the seats (test/seat.c) through each host's command, deals
 * them, and gathers what they report into a summary.
 *
 * The operator's inputs are acSize's: the memory a host gives its seat
 * (-M), the datagram (-d), the least uplink along any path (-W), the
 * loss (-D), the longest burst of loss (-B), the longest round trip
 * (-P), the messages each seat proposes (-e), n and t.  The dealer runs
 * acSize on every host a seat runs on, at once, through that host's
 * command, with those inputs, and combines the declarations as acSize's
 * "combine hosts" steps say: the least -W, the largest -S, -A and -I,
 * the -L every host prints alike.  Then it runs acSize again on every
 * host at the combined -W, -S and -A (no -A where no host named one),
 * and again while a rerun prints a larger -S or -A, or a smaller -W,
 * than it was given, or refuses and names the figure it needs ("rerun
 * with", "needs -S", "accept -A"), taking that figure, ROUNDS rounds at
 * the most.  The last round, which every host declares, gives the
 * largest -I, the least -R, and the -L, -D, -d, -B and -s, which every
 * host must print alike.  A host that refuses and names no figure, or
 * prints no declaration, stops the dealer with that host's own reason.
 * What it prints, in the operator's words, is each host's figures from
 * its first round, what it sustains and the latency it adds, beside the
 * declaration, and which host set each figure.  The seats' queue, where
 * a seat's reader holds what arrives while one call holds the seat, is
 * -Q bytes, else twice the most any host's acSize says the other seats
 * can send a seat in one call ("holds its loop"), else two seconds of
 * every other seat at -W.  With -k the dealer sizes nothing and
 * declares what it is given.
 *
 * Each seat is then started through its host's command, its standard
 * input and output the seat's link: the command is to be a secure
 * channel, as ssh is, since the deal crosses it.  Each seat mints its
 * own signing identity and sends only its public key up; the dealer
 * makes one secret per unordered pair and the genesis, and deals each
 * seat the declaration, its number, the addresses and every other
 * seat's secret and key, then the go.  No secret is on disk, on a
 * command line, or on a network in the clear.  The link's frames are
 * seat.c's head's.  After the go the dealer says nothing: each seat
 * calls the end once its own messages are agreed, runs its end and
 * stops on its own, and its reports come up its link, its chain reports
 * as they fold, its counters every period (-l) and at its end, and how
 * it ended.  A link closed by the dealer is its end, and its seat stops
 * there: an interrupt ends every link, and the dealer reports what came.
 * An interrupt while sizing ends each acSize still running on its host,
 * by the process its host's shell said (below), where that process is
 * still an acSize, then the commands here; one whose shell had not yet
 * said its process runs to its own end there.
 *
 * The configuration, a line each, a # beginning a comment to the line's
 * end but in a host or seat line, whose rest is the shell's:
 *
 *   host H command
 *   seat S H [arguments]
 *   bind S host:port[,host:port...]
 *   reach S host:port[,host:port...] [from F[,F...]]
 *
 * host names a host and the command that reaches it: the dealer runs,
 * by /bin/sh, the command with "exec ./testSeat" and the seat line's
 * arguments after it, or with 'echo testDealer-pid $$ 1>&2 && exec'
 * ./acSize and its options, so that the host's shell says the process
 * that becomes acSize, the one an interrupt ends there.  So the command
 * hands what follows it to a shell on the host, quoted as this host's
 * shell leaves it, and ends where a command may begin, in the directory
 * the programs were built in: ssh lab2 'cd dsBI/agreementChain &&'
 * does, and a command on this host ends in eval.  seat says
 * which host seat S runs on; its arguments go to the shell after the
 * program, -v there the seat's reports on its standard error.  bind is
 * what seat S listens on, an empty host every interface.  reach is
 * where the other seats send to reach S: every other seat, or the ones
 * the from list names.  A later line takes the place of an earlier one
 * for what it names.  Seats are numbered from 0 to N - 1; every seat
 * runs on a host, binds, and is reached by every other, or the dealer
 * refuses the configuration.  Several seats may run on one host, each
 * its own process and its own ports.  Two hosts on a LAN, two seats on
 * the first:
 *
 *   host a ssh -T a 'cd dsBI/agreementChain &&'
 *   host b ssh -T b 'cd dsBI/agreementChain &&'
 *   seat 0 a
 *   seat 1 a
 *   seat 2 b
 *   seat 3 b '-v 2> /tmp/seat3.err'
 *   bind 0 :47100
 *   bind 1 :47101
 *   bind 2 :47100
 *   bind 3 :47101
 *   reach 0 192.168.1.10:47100
 *   reach 1 192.168.1.10:47101
 *   reach 2 192.168.1.11:47100
 *   reach 3 192.168.1.11:47101
 *
 * The summary gives, for every seat, its host, its process, how it
 * ended, the link the chain ended at and its final hash, the messages
 * it delivered, and its counters at its end; then what each seat
 * received from every other, which shows which paths carried.  The
 * dealer exits 0 only where every seat ended its run, its report of the
 * end and all its frames here, and every two seats agree on every link
 * both folded, the end among them.
 *
 * Usage:
 *   ./testDealer [-W bits_per_s] [-P round_trip_ms] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]
 *              [-M memory_bytes] [-e messages] [-S host_ms] [-A abandon] [-Q queue_bytes] [-m] [-l ms]
 *              [-v] -o config N t
 *   ./testDealer -k -W bits_per_s -A abandon [-P round_trip_ms] [-S host_ms] [-D loss_pct]
 *              [-B burst_ms] [-d dgram_bytes] [-R retention_bytes] [-I igr_entries]
 *              [-Q queue_bytes] [-e messages] [-m] [-l ms] [-v] -o config N t
 *
 * -S and -A go to acSize as given, which confirms them; with -k they,
 * -I and -R are the declaration, -L half of -P, rounded up as acSize
 * rounds it, and the signings 8.  -m
 * makes each message a seat proposes the longest the seats admit, of
 * bytes nothing compresses, the load acSize sizes for; else each is a
 * short text.  -l is the seats' period of counters (default 30000 ms,
 * 0 for none but the last).  -v prints every acSize run's output.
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
#include <sys/wait.h>
#include "ac.h"

/* the link's mark, the deal's words and the frames: seat.c's head */
#define LINK_MARK  0x61634435UL
#define DEAL_WORDS 18
#define ENTRY_LEN(hashSz) (1 + AC_PSK + (hashSz) + 2)
#define FRAME_MAX  (1UL << 20)
#define KW_MS        0
#define KW_FOLDED    1
#define KW_TICKS     2
#define KW_CPU       3
#define KW_RSS       4
#define KW_GOT       5
#define KW_NONE      6
#define KW_TICKMS    7
#define KW_LEGTICKMS 8
#define KW_PATIENCE  9
#define KW_ABANDON   10
#define KW_PASSLONG  11
#define KW_OVER      12
#define KW_LOSS      13
#define KW_LOSSUNIT  14
#define KW_EVICT     15
#define KW_EVICTFULL 16
#define KW_SUBMOST   17
#define KW_NOSUB     18
#define KW_LIVEMOST  19
#define KW_WORK      20
#define KW_INPUT     21
#define KW_LOSTBUF   22
#define KW_LOSTDOWN  23
#define KW_LOSTOTHER 24
#define KW_GATE      25
#define KW_AUTH      26
#define KW_DISCOVER  27
#define KW_RCVSTART  28
#define KW_HELD      29
#define KW_NOTHELD   30
#define KW_RECORD    31
#define KW_KEPTNOW   32
#define KW_REFUSED   33
#define KW_EGRWAIT   34
#define KW_AGREECYC  35
#define KW_LEGCYC    36
#define KW_DGSENT    37
#define KW_DGKB      38
#define KW_SWEEP     39
#define KW_SWEEPKB   43
#define KW_REPLIES   47
#define KW_COPY      48
#define KW_AUTHRUN   49
#define KW_DROPPED   50
#define KW_QDROP     51
#define KW_QHIGH     52
#define KW_QCAP      53
#define KW_QDEAD     54
#define KW_QERR      55
#define KW_QERRNO    56
#define KW_COUNT     57
#define PW_SEAT      0
#define PW_RECVKB    1
#define PW_SENTKB    2
#define PW_RTTS      3
#define PW_RTTMOST   4
#define PW_ZEROS     5
#define PW_COUNT     6
/* what follows a host's command to start acSize: the host's shell says
 * its own process, which exec makes acSize's, on its standard error, the
 * quotes keeping the operators from this host's shell for the host's */
#define PID_SAY    "'echo testDealer-pid $$ 1>&2 && exec'"
/* the seats' queue at the most, bytes, a figure a 32-bit host allocates */
#define QUEUE_MAX  (256UL << 20)
/* the rounds of acSize at the most: each moves a figure one way only */
#define ROUNDS     6
/* the most of a host's acSize output kept */
#define OUT_MAX    (4UL << 20)

#define PUT32(p, v) ((p)[0] = ((v) >> 24) & 0xff, (p)[1] = ((v) >> 16) & 0xff, \
                     (p)[2] = ((v) >> 8) & 0xff, (p)[3] = (v) & 0xff)
#define GET32(p)    (((unsigned long)(p)[0] << 24) | ((unsigned long)(p)[1] << 16) | \
                     ((unsigned long)(p)[2] << 8) | (p)[3])
#define PUT16(p, v) ((p)[0] = ((v) >> 8) & 0xff, (p)[1] = (v) & 0xff)
#define KWORD(s, i) ((s)->kwLen >= 4 * ((i) + 2) ? GET32((s)->kw + 4 + 4 * (i)) : 0)

static const char *const Cause[] = {
  "its link ended inside its key"
, "its link ended"
, "the retention dealt passes what a long holds on its host"
, "the parameters dealt make no seat on its host (acDerive refuses them there)"
, "its host's memory refused the seat (acInit, or the seat's own tables)"
, "an entry dealt it names no other seat, one dealt already, or one acDeal refuses"
, "an address in its lists, or a socket at one (its own line on its standard error names which)"
, "its deal is another build's: the dealer and its seats run one build"
, "acGo refused it: a seat undealt, or the framers' memory"
, "its reader thread, its pipes or its mutex refused"
, "the datagram dealt passes what its queue's 2-byte lengths carry"
};

/* a host: its command, and what its acSize printed */
struct host {
  char               *name;
  char               *cmd;
  char               *out;            /* this round's output */
  const char         *why;            /* its own reason, where it declared nothing */
  unsigned long       outLen;
  unsigned long       R;              /* this round's -R */
  unsigned long       fR;             /* the first round's */
  unsigned long       sus;            /* the first round's sustains, bits/s */
  unsigned long       hold;           /* the last round's bytes the others can send it in one call */
  char               *err;            /* this round's standard error, as it comes */
  unsigned long       errLen;
  unsigned long       rpid;           /* its acSize's process on the host, as its shell said it */
  pid_t               pid;
  int                 fd;
  int                 efd;            /* its standard error */
  int                 st;
  int                 declared;       /* this round printed a declare: line */
  int                 named;          /* its refusal named the figures r* */
  int                 used;           /* a seat runs on it */
  unsigned int        W;              /* this round's declare: line, by acSize's letters */
  unsigned int        L;
  unsigned int        S;
  unsigned int        D;
  unsigned int        d;
  unsigned int        A;
  unsigned int        I;
  unsigned int        B;
  unsigned int        s;
  unsigned int        fW;             /* the first round's */
  unsigned int        fS;
  unsigned int        fA;
  unsigned int        fI;
  unsigned int        adds;
  unsigned int        rW;             /* those a refusal names */
  unsigned int        rS;
  unsigned int        rA;
};

/* a seat, as the dealer sees it through its link */
struct seat {
  char               *rest;           /* the seat line's arguments */
  unsigned char      *in;             /* bytes up the link not yet taken */
  unsigned char      *link;           /* the chain hash after each link, by its number */
  unsigned char      *kw;             /* the last counters frame */
  unsigned long       inLen;
  unsigned long       inCap;
  unsigned long       kwLen;
  unsigned long       proc;           /* its process id on its host */
  unsigned long       endMs;          /* the dealer's ms since the go at its end */
  pid_t               child;          /* the command's here */
  int                 up;
  int                 down;
  int                 open;           /* the link up still open */
  int                 ended;          /* its E frame came */
  int                 rc;             /* the E frame's word, or the cause byte */
  int                 bad;            /* a frame out of shape, or a chain report out of order */
  unsigned int        dropped;        /* frames the seat could not queue, as its E frame counts them */
  unsigned int        host;
  unsigned int        folded;         /* chain reports in order */
  unsigned int        endAt;          /* the link that carried the end, 0 for none */
  unsigned int        cap;            /* links room */
};

static volatile sig_atomic_t Stop;

static void
onSignal(
  int sig
){
  (void)sig;
  Stop = 1;
}

/* read exactly l bytes from a link; 0 on its end, or on an interrupt */
static int
readAll(
  int fd
 ,void *b
 ,unsigned int l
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

/* write exactly l bytes to a link; 0 on its end, or on an interrupt */
static int
writeAll(
  int fd
 ,const void *b
 ,unsigned int l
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
  const unsigned char *b
 ,unsigned int l
){
  while (l--)
    printf("%02x", *b++);
}

/* a command run by /bin/sh, its standard input the null device or the
 * pipe down, its standard output the pipe up, and for acSize its
 * standard error a pipe of its own, so no line of it lands inside one
 * of the output's; the dealer's own descriptors closed in it */
static pid_t
spawn(
  const char *cmd
 ,int *upFd
 ,int *downFd
 ,int *errFd
){
  int u[2];
  int d[2];
  int e[2];
  pid_t p;
  int fd;

  d[0] = d[1] = e[0] = e[1] = -1;
  if (pipe(u))
    return (-1);
  if ((downFd && pipe(d)) || (errFd && pipe(e)) || (p = fork()) < 0) {
    close(u[0]);
    close(u[1]);
    for (fd = 0; fd < 2; ++fd) {
      if (d[fd] >= 0)
        close(d[fd]);
      if (e[fd] >= 0)
        close(e[fd]);
    }
    return (-1);
  }
  if (!p) {
    if (downFd)
      fd = d[0];
    else if ((fd = open("/dev/null", O_RDONLY)) < 0)
      _exit(127);
    if (dup2(fd, 0) < 0 || dup2(u[1], 1) < 0 || (errFd && dup2(e[1], 2) < 0))
      _exit(127);
    for (fd = 3; fd < 1024; ++fd)
      close(fd);
    signal(SIGPIPE, SIG_DFL);
    signal(SIGINT, SIG_IGN);
    execl("/bin/sh", "sh", "-c", cmd, (char *)0);
    _exit(127);
  }
  close(u[1]);
  *upFd = u[0];
  if (downFd) {
    close(d[0]);
    *downFd = d[1];
  }
  if (errFd) {
    close(e[1]);
    *errFd = e[0];
  }
  return (p);
}

/* the other hosts a seat runs on whose figure, of the first round or for
 * -I and -R the last, is v, the one the declaration took from host h */
static unsigned int
alike(
  const struct host *hs
 ,unsigned int nh
 ,unsigned int h
 ,int which
 ,unsigned long v
){
  unsigned long x;
  unsigned int i;
  unsigned int c;

  for (c = i = 0; i < nh; ++i) {
    x = which == 'W' ? hs[i].fW : which == 'S' ? hs[i].fS : which == 'A' ? hs[i].fA : which == 'I' ? hs[i].I
      : hs[i].R;
    if (i != h && hs[i].used && x == v)
      ++c;
  }
  return (c);
}

/* those others in words, for the one printf that takes them */
static const char *
more(
  unsigned int c
){
  static char b[48];

  if (!c)
    return ("");
  sprintf(b, ", and %u more host%s alike", c, c == 1 ? "" : "s");
  return (b);
}

/* a count from the command line: digits alone, within an unsigned int */
static int
count(
  const char *a
 ,unsigned int *v
){
  char *e;
  unsigned long l;

  errno = 0;
  if (*a < '0' || *a > '9' || (l = strtoul(a, &e, 10)) > UINT_MAX || *e || errno)
    return (0);
  *v = l;
  return (1);
}

int
main(
  int argc
 ,char **argv
){
  struct timespec t0;
  struct timespec now;
  struct host *hs;
  struct seat *ss;
  struct pollfd *pf;
  unsigned char *mesh;                /* each unordered pair's secret at (i, k) and (k, i), (i * n + k) * AC_PSK */
  unsigned char *pubs;
  char **bindL;
  char **reachL;                      /* [from * n + to] */
  char *cfg;
  char *cmd;
  const char *cfgName;
  char inputs[256];                   /* the operator's inputs, as acSize's options */
  char given[64];                     /* -W, -S and -A given */
  unsigned char genesis[AC_HASH_MAX];
  unsigned char deal[4 * DEAL_WORDS];
  unsigned long retention;
  unsigned long ms;
  unsigned long sizeMs;
  unsigned int n;
  unsigned int t;
  unsigned int nh;
  unsigned int i;
  unsigned int k;
  unsigned int j;
  unsigned int bw;                    /* the declaration: -W, */
  unsigned int hostMs;                /* -S, */
  unsigned int abandon;               /* -A, */
  unsigned int igr;                   /* -I, */
  unsigned int delay;                 /* -L, */
  unsigned int burst;                 /* -B, */
  unsigned int loss;                  /* -D, */
  unsigned int dg;                    /* -d */
  unsigned int sg;                    /* and -s */
  unsigned int wHost;                 /* the host that set each */
  unsigned int sHost;
  unsigned int aHost;
  unsigned int iHost;
  unsigned int rHost;
  unsigned int oW;                    /* the options given */
  unsigned int oP;
  unsigned int oD;
  unsigned int oB;
  unsigned int od;
  unsigned int oS;
  unsigned int oA;
  unsigned int oI;
  unsigned int oe;
  unsigned int ol;
  unsigned long qBytes;               /* the seats' queue: -Q, else from acSize's figure */
  unsigned int round;
  unsigned int hashSz;
  int opt;
  int rc;
  int keep;
  int longest;
  int verbose;
  int setW;
  int setP;
  int setD;
  int setB;
  int setd;
  int setS;
  int setA;
  int setI;
  int setR;
  int sete;
  int keyed;

  /* descriptors 0, 1 and 2 open, so no pipe made here is one of them */
  while ((opt = open("/dev/null", O_RDWR)) >= 0 && opt < 3)
    ;
  if (opt >= 3)
    close(opt);
  signal(SIGPIPE, SIG_IGN);
  /* an interrupt ends a wait on a link, not only the loops' polls, so a
   * seat that never answers cannot hold the dealer */
  {
    struct sigaction sa;

    memset(&sa, 0, sizeof (sa));
    sa.sa_handler = onSignal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, 0);
    sigaction(SIGTERM, &sa, 0);
  }
  setvbuf(stdout, 0, _IOLBF, 0);
  keep = longest = verbose = 0;
  setW = setP = setD = setB = setd = setS = setA = setI = setR = sete = 0;
  oW = oP = oD = oB = od = oS = oA = oI = oe = 0;
  ol = 30000;
  retention = 0;
  qBytes = 0;
  cfgName = 0;
  inputs[0] = 0;
  while ((opt = getopt(argc, argv, "W:P:D:B:d:M:e:S:A:I:R:Q:kml:vo:")) != -1)
    switch (opt) {
    case 'W': if (!count(optarg, &oW) || !oW) goto usage; setW = 1; break;
    case 'P': if (!count(optarg, &oP)) goto usage; setP = 1; break;
    case 'D': if (!count(optarg, &oD)) goto usage; setD = 1; break;
    case 'B': if (!count(optarg, &oB)) goto usage; setB = 1; break;
    case 'd': if (!count(optarg, &od) || !od) goto usage; setd = 1; break;
    case 'e': if (!count(optarg, &oe)) goto usage; sete = 1; break;
    case 'S': if (!count(optarg, &oS)) goto usage; setS = 1; break;
    case 'A': if (!count(optarg, &oA) || !oA) goto usage; setA = 1; break;
    case 'I': if (!count(optarg, &oI)) goto usage; setI = 1; break;
    case 'l': if (!count(optarg, &ol)) goto usage; break;
    case 'Q':
      {
        unsigned int x;

        if (!count(optarg, &x) || !x)
          goto usage;
        qBytes = x;
      }
      break;
    case 'M':
    case 'R':
      {
        unsigned long x;
        char *e;

        errno = 0;
        if (*optarg < '0' || *optarg > '9' || (x = strtoul(optarg, &e, 10), *e) || errno)
          goto usage;
        if (opt == 'R') {
          retention = x;
          setR = 1;
        } else if (strstr(inputs, "-M"))
          goto usage;
        else
          sprintf(inputs + strlen(inputs), " -M %lu", x);
      }
      break;
    case 'k': keep = 1; break;
    case 'm': longest = 1; break;
    case 'v': verbose = 1; break;
    case 'o': cfgName = optarg; break;
    default:  goto usage;
    }
  if (argc - optind != 2 || !cfgName || !count(argv[optind], &n) || !count(argv[optind + 1], &t)
   || n < 3 || n > AC_SEATS)
    goto usage;
  if (keep && (!setW || !setA || strstr(inputs, "-M"))) {
    fprintf(stderr, "-k declares what it is given: -W and -A are required, -M is acSize's\n");
    goto usage;
  }
  if (!keep && (setI || setR)) {
    fprintf(stderr, "-I and -R are acSize's to find; only -k declares them as given\n");
    goto usage;
  }
  if (setP)
    sprintf(inputs + strlen(inputs), " -P %u", oP);
  if (setD)
    sprintf(inputs + strlen(inputs), " -D %u", oD);
  if (setB)
    sprintf(inputs + strlen(inputs), " -B %u", oB);
  if (setd)
    sprintf(inputs + strlen(inputs), " -d %u", od);
  if (sete)
    sprintf(inputs + strlen(inputs), " -e %u", oe);
  given[0] = 0;
  if (setW)
    sprintf(given + strlen(given), " -W %u", oW);
  if (setS)
    sprintf(given + strlen(given), " -S %u", oS);
  if (setA)
    sprintf(given + strlen(given), " -A %u", oA);
  rc = 1;
  keyed = 0;
  hs = 0;
  ss = 0;
  pf = 0;
  mesh = pubs = 0;
  bindL = reachL = 0;
  cfg = cmd = 0;
  nh = 0;
  if (!(ss = calloc(n, sizeof (*ss)))
   || !(bindL = calloc(n, sizeof (*bindL)))
   || !(reachL = calloc((unsigned long)n * n, sizeof (*reachL)))
   || !(mesh = calloc((unsigned long)n * n, AC_PSK))
   || !(pf = malloc(n * sizeof (*pf)))) {
    fprintf(stderr, "allocation failed\n");
    goto done;
  }
  for (i = 0; i < n; ++i) {
    ss[i].up = ss[i].down = -1;
    ss[i].host = ~0U;
  }

  /*
   * The configuration: read whole, each name, command and list a string
   * in place.
   */
  {
    FILE *f;
    char *line;
    char *nl;
    unsigned long len;
    unsigned int ln;
    void *v;

    if (!(f = fopen(cfgName, "r"))) {
      perror(cfgName);
      goto done;
    }
    for (len = 0; (v = realloc(cfg, len + 4096 + 1));) {
      cfg = v;
      len += k = fread(cfg + len, 1, 4096, f);
      if (k < 4096)
        break;
    }
    if (ferror(f) || !v) {
      fprintf(stderr, "%s: %s\n", cfgName, v ? strerror(errno) : "allocation failed");
      fclose(f);
      goto done;
    }
    fclose(f);
    cfg[len] = 0;
    for (ln = 1, line = cfg; line; line = nl, ++ln) {
      char *tok[6];
      char *c;
      char *z;
      unsigned long sx;
      unsigned int nt;

      if ((nl = strchr(line, '\n')))
        *nl++ = 0;
      for (c = line; *c == ' ' || *c == '\t'; ++c)
        ;
      for (z = c + strlen(c); z > c && (z[-1] == ' ' || z[-1] == '\t' || z[-1] == '\r'); )
        *--z = 0;
      if (!strncmp(c, "host", 4) && (c[4] == ' ' || c[4] == '\t')) {
        char *nm;

        /* a name, then the command, the rest of the line, to the shell */
        for (c += 4; *c == ' ' || *c == '\t'; ++c)
          ;
        for (nm = c; *c && *c != ' ' && *c != '\t'; ++c)
          ;
        if (!*c || nm == c)
          goto badLine;
        *c++ = 0;
        while (*c == ' ' || *c == '\t')
          ++c;
        for (k = 0; k < nh && strcmp(hs[k].name, nm); ++k)
          ;
        if (k == nh) {
          if (!(v = realloc(hs, (nh + 1) * sizeof (*hs)))) {
            fprintf(stderr, "allocation failed\n");
            goto done;
          }
          hs = v;
          memset(hs + nh, 0, sizeof (*hs));
          hs[nh].fd = hs[nh].efd = -1;
          hs[nh++].name = nm;
        }
        hs[k].cmd = c;
        continue;
      }
      if (!strncmp(c, "seat", 4) && (c[4] == ' ' || c[4] == '\t')) {
        char *nm;

        /* a seat, its host's name, and the rest of the line to the shell */
        for (c += 4; *c == ' ' || *c == '\t'; ++c)
          ;
        if (*c < '0' || *c > '9' || (sx = strtoul(c, &c, 10)) >= n || (*c != ' ' && *c != '\t'))
          goto badLine;
        while (*c == ' ' || *c == '\t')
          ++c;
        for (nm = c; *c && *c != ' ' && *c != '\t'; ++c)
          ;
        if (nm == c)
          goto badLine;
        if (*c)
          *c++ = 0;
        while (*c == ' ' || *c == '\t')
          ++c;
        for (k = 0; k < nh && strcmp(hs[k].name, nm); ++k)
          ;
        if (k == nh) {
          fprintf(stderr, "%s: line %u: host %s not named by an earlier host line\n", cfgName, ln, nm);
          goto done;
        }
        ss[sx].host = k;
        ss[sx].rest = *c ? c : 0;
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
      if (*c || *tok[1] < '0' || *tok[1] > '9' || sx >= n || strlen(tok[2]) > 65535)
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
      fprintf(stderr, "%s: line %u: not host H command, seat S H [arguments], bind S list, reach S list or"
                      " reach S list from F,...\n", cfgName, ln);
      goto done;
    }
    for (i = 0; i < n; ++i) {
      if (ss[i].host == ~0U) {
        fprintf(stderr, "%s: seat %u runs on no host\n", cfgName, i);
        goto done;
      }
      hs[ss[i].host].used = 1;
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
    for (k = 0, i = 0; i < nh; ++i)
      if (hs[i].used && strlen(hs[i].cmd) + 64 + strlen(inputs) + strlen(given) + 64 > k)
        k = strlen(hs[i].cmd) + 64 + strlen(inputs) + strlen(given) + 64;
    for (i = 0; i < n; ++i)
      if (ss[i].rest && strlen(hs[ss[i].host].cmd) + strlen(ss[i].rest) + 64 > k)
        k = strlen(hs[ss[i].host].cmd) + strlen(ss[i].rest) + 64;
    /* the polls: every seat's link, or every host's output and error */
    if (2 * nh > n) {
      void *v;

      if (!(v = realloc(pf, 2 * nh * sizeof (*pf)))) {
        fprintf(stderr, "allocation failed\n");
        goto done;
      }
      pf = v;
    }
    if (!(cmd = malloc(k))) {
      fprintf(stderr, "allocation failed\n");
      goto done;
    }
  }
  clock_gettime(CLOCK_MONOTONIC, &t0);
  if (keep) {
    bw = oW;
    hostMs = oS;
    abandon = oA;
    igr = oI;
    delay = (oP + 1) / 2;
    burst = oB;
    loss = oD;
    dg = setd ? od : 1232;
    sg = 8;
    printf("the declaration given (-k), no host sized: -W %u -L %u -S %u -D %u -d %u -R %lu -A %u -I %u -B %u -s %u"
           " %u %u\n", bw, delay, hostMs, loss, dg, retention, abandon, igr, burst, sg, n, t);
    sizeMs = 0;
    goto deal;
  }

  /*
   * The sizing: acSize on every host a seat runs on, at once, then the
   * combine, then the reruns, as the combine's steps say.
   */
  bw = hostMs = abandon = igr = delay = burst = loss = dg = sg = 0;
  wHost = sHost = aHost = iHost = rHost = 0;
  round = 0;
sizeRound:
  if (Stop) {
    fprintf(stderr, "dealer: interrupted while sizing\n");
    goto done;
  }
  ++round;
  for (i = 0; i < nh; ++i) {
    if (!hs[i].used)
      continue;
    /* the host's shell says its process, which exec makes acSize's, on
     * acSize's standard error, so an interrupt can end it there */
    if (round == 1)
      sprintf(cmd, "%s " PID_SAY " ./acSize%s%s %u %u", hs[i].cmd, given, inputs, n, t);
    else if (abandon)
      sprintf(cmd, "%s " PID_SAY " ./acSize -W %u -S %u -A %u%s %u %u", hs[i].cmd, bw, hostMs, abandon, inputs,
              n, t);
    else
      /* no host has yet named an -A: the rerun finds its own */
      sprintf(cmd, "%s " PID_SAY " ./acSize -W %u -S %u%s %u %u", hs[i].cmd, bw, hostMs, inputs, n, t);
    printf("size round %u, %s: %s\n", round, hs[i].name, strstr(cmd, "./acSize"));
    hs[i].outLen = hs[i].errLen = 0;
    hs[i].rpid = 0;
    hs[i].declared = hs[i].named = 0;
    hs[i].rW = hs[i].rS = hs[i].rA = 0;
    hs[i].hold = 0;
    hs[i].why = 0;
    if ((hs[i].pid = spawn(cmd, &hs[i].fd, 0, &hs[i].efd)) < 0) {
      perror("fork");
      goto done;
    }
  }
  /* every host's output and error, read as they come */
  for (;;) {
    unsigned int np;

    for (np = 0, i = 0; i < nh; ++i) {
      if (!hs[i].used)
        continue;
      if (hs[i].fd >= 0) {
        pf[np].fd = hs[i].fd;
        pf[np++].events = POLLIN;
      }
      if (hs[i].efd >= 0) {
        pf[np].fd = hs[i].efd;
        pf[np++].events = POLLIN;
      }
    }
    if (!np)
      break;
    if (Stop)
      goto sizeStop;
    if (poll(pf, np, 1000) < 0) {
      if (errno == EINTR)
        continue;
      perror("poll");
      goto done;
    }
    for (np = 0, i = 0; i < nh; ++i) {
      int *fd;
      char **b;
      char *c;
      unsigned long *l;
      long r;
      void *v;

      if (!hs[i].used)
        continue;
      for (k = 0; k < 2; ++k) {
        fd = k ? &hs[i].efd : &hs[i].fd;
        b = k ? &hs[i].err : &hs[i].out;
        l = k ? &hs[i].errLen : &hs[i].outLen;
        if (*fd < 0 || !(pf[np++].revents & (POLLIN | POLLHUP | POLLERR)))
          continue;
        if (!(v = realloc(*b, *l + 4096 + 1))) {
          fprintf(stderr, "allocation failed\n");
          goto done;
        }
        *b = v;
        if ((r = read(*fd, *b + *l, 4096)) > 0 && *l + r < OUT_MAX)
          *l += r;
        else if (r == 0 || (r < 0 && errno != EINTR)) {
          close(*fd);
          *fd = -1;
        }
        (*b)[*l] = 0;
        /* the process, its digits whole to the line's end; a line of
         * the words alone, a shell echoing its input, passed over */
        for (c = *b; k && !hs[i].rpid && (c = strstr(c, "testDealer-pid ")); c += 13) {
          char *e;
          unsigned long x;

          x = strtoul(c + 13, &e, 10);
          if (e > c + 13 && *e == '\n')
            hs[i].rpid = x;
        }
      }
    }
  }
  for (i = 0; i < nh; ++i) {
    char *p;
    char *q;
    unsigned int ranW;                /* the -W a refusal says it ran at */

    if (!hs[i].used)
      continue;
    while (waitpid(hs[i].pid, &hs[i].st, 0) < 0 && errno == EINTR)
      ;
    hs[i].pid = 0;
    /* its standard error, read as it came, after its output, so a line
     * of one never lands inside a line of the other */
    if (hs[i].errLen) {
      void *v;

      if (!(v = realloc(hs[i].out, hs[i].outLen + 1 + hs[i].errLen + 1))) {
        fprintf(stderr, "allocation failed\n");
        goto done;
      }
      hs[i].out = v;
      if (hs[i].outLen && hs[i].out[hs[i].outLen - 1] != '\n')
        hs[i].out[hs[i].outLen++] = '\n';
      memcpy(hs[i].out + hs[i].outLen, hs[i].err, hs[i].errLen);
      hs[i].outLen += hs[i].errLen;
      hs[i].out[hs[i].outLen] = 0;
    }
    if (verbose) {
      printf("--- %s, round %u:\n%s", hs[i].name, round, hs[i].out ? hs[i].out : "");
      printf("---\n");
    }
    /* the last declare: line, by option letter; what it sustains and
     * adds; else its own reason, and any figure that reason names */
    for (ranW = 0, p = hs[i].out; p && *p; p = q) {
      if ((q = strchr(p, '\n')))
        *q++ = 0;
      if (!strncmp(p, "declare:", 8)) {
        char *c;
        char *e;
        unsigned long x;

        hs[i].declared = 1;
        hs[i].B = 0;
        for (c = p + 8; *c; ) {
          while (*c == ' ')
            ++c;
          if (c[0] != '-' || !c[1] || c[2] != ' ')
            break;
          errno = 0;
          x = strtoul(c + 3, &e, 10);
          if (errno || (c[1] != 'R' && x > UINT_MAX)) {
            printf("%s declares %c%c %.20s, past what this dealer holds\n", hs[i].name, c[0], c[1], c + 3);
            goto done;
          }
          switch (c[1]) {
          case 'W': hs[i].W = x; break;
          case 'L': hs[i].L = x; break;
          case 'S': hs[i].S = x; break;
          case 'D': hs[i].D = x; break;
          case 'd': hs[i].d = x; break;
          case 'R': hs[i].R = x; break;
          case 'A': hs[i].A = x; break;
          case 'I': hs[i].I = x; break;
          case 'B': hs[i].B = x; break;
          case 's': hs[i].s = x; break;
          default: break;
          }
          c = e;
        }
      } else if (!strncmp(p, "  holds its loop:", 17) && strstr(p, "can send it at most "))
        hs[i].hold = strtoul(strstr(p, "can send it at most ") + 20, 0, 10);
      else if (!strncmp(p, "  sustains: ", 12) && round == 1)
        hs[i].sus = strtoul(p + 12, 0, 10);
      else if (!strncmp(p, "  adds: ", 8) && round == 1)
        hs[i].adds = strtoul(p + 8 + strcspn(p + 8, "0123456789"), 0, 10);
      else if (!hs[i].why && (!strncmp(p, "no declaration:", 15) || !strncmp(p, "no seat from", 12)
                           || !strncmp(p, "usage:", 6) || !strncmp(p, "acSize:", 7)))
        hs[i].why = p;
      /* a refusal naming the figures to run again at, or the -S or the
       * -A the host needs, the rest those it ran at */
      {
        char *c;

        if (!strncmp(p, "no declaration:", 15) && (c = strstr(p, " at -W ")))
          sscanf(c + 7, "%u", &ranW);
        if ((c = strstr(p, "rerun with -W "))
         && sscanf(c, "rerun with -W %u -S %u -A %u", &hs[i].rW, &hs[i].rS, &hs[i].rA) == 3)
          hs[i].named = 1;
        else if (((c = strstr(p, "slowest work needs -S ")) && sscanf(c + 22, "%u", &hs[i].rS) == 1)
              || ((c = strstr(p, "the seats accept -A ")) && sscanf(c + 20, "%u", &hs[i].rA) == 1)) {
          if (!hs[i].rW)
            hs[i].rW = ranW ? ranW : round > 1 ? bw : setW ? oW : 0;
          if (!hs[i].rS)
            hs[i].rS = round > 1 ? hostMs : oS;
          if (!hs[i].rA)
            hs[i].rA = round > 1 ? abandon : oA;
          hs[i].named = 1;
        }
      }
      if (q)
        q[-1] = '\n';
    }
    if (hs[i].why && (q = strchr(hs[i].why, '\n')))
      *q = 0;
    if (!hs[i].why)
      hs[i].why = "";
    if (round == 1 && hs[i].declared) {
      hs[i].fW = hs[i].W;
      hs[i].fS = hs[i].S;
      hs[i].fA = hs[i].A;
      hs[i].fI = hs[i].I;
      hs[i].fR = hs[i].R;
    } else if (round == 1 && hs[i].named) {
      hs[i].fI = 0;
      hs[i].fR = 0;
      hs[i].fW = hs[i].rW;
      hs[i].fS = hs[i].rS;
      hs[i].fA = hs[i].rA;
    }
  }
  /* a host that declared nothing and named no figure stops the dealer
   * with its own reason */
  for (k = 0, i = 0; i < nh; ++i) {
    if (!hs[i].used || hs[i].declared || hs[i].named)
      continue;
    if (*hs[i].why)
      printf("%s declares nothing: %s\n", hs[i].name, hs[i].why);
    else
      printf("%s declares nothing, and gives no reason: its acSize %s %d; its last words:\n%s\n", hs[i].name,
             WIFEXITED(hs[i].st) ? "exited" : "ended by signal",
             WIFEXITED(hs[i].st) ? WEXITSTATUS(hs[i].st) : WIFSIGNALED(hs[i].st) ? WTERMSIG(hs[i].st) : 0,
             hs[i].out ? hs[i].out + (hs[i].outLen > 600 ? hs[i].outLen - 600 : 0) : "(no output)");
    k = 1;
  }
  if (k)
    goto done;
  if (round == 1) {
    /* the combine: the least -W, the largest -S, -A and -I, a host that
     * refused naming its figures counted at them; the -L every host's
     * alike, and the -D, -d, -B and -s too, its inputs' */
    j = 0;
    bw = setW ? oW : UINT_MAX;
    hostMs = oS;
    abandon = oA;
    for (k = 1, i = 0; i < nh; ++i) {
      if (!hs[i].used)
        continue;
      if (hs[i].fW && hs[i].fW <= bw) {
        bw = hs[i].fW;
        wHost = i;
      }
      if (hs[i].fS >= hostMs) {
        hostMs = hs[i].fS;
        sHost = i;
      }
      if (hs[i].fA >= abandon) {
        abandon = hs[i].fA;
        aHost = i;
      }
      if (!hs[i].declared)
        continue;
      if (hs[i].I >= igr) {
        igr = hs[i].I;
        iHost = i;
      }
      if (k) {
        delay = hs[i].L;
        loss = hs[i].D;
        dg = hs[i].d;
        burst = hs[i].B;
        sg = hs[i].s;
        k = 0;
        j = i;
        continue;
      }
      if (hs[i].L != delay || hs[i].D != loss || hs[i].d != dg || hs[i].B != burst || hs[i].s != sg) {
        printf("%s declares -L %u -D %u -d %u -B %u -s %u where %s declares -L %u -D %u -d %u -B %u -s %u: the"
               " hosts were not given the same inputs\n", hs[i].name, hs[i].L, hs[i].D, hs[i].d, hs[i].B, hs[i].s,
               hs[j].name, delay, loss, dg, burst, sg);
        goto done;
      }
    }
    /* every host refused, naming its figures, and none a -W: the -L
     * and the rest come with the settled round's declarations */
    if (bw == UINT_MAX) {
      printf("no host named a -W, and none was given\n");
      goto done;
    }
    printf("each host alone, its first round:\n");
    for (i = 0; i < nh; ++i)
      if (hs[i].used && hs[i].declared)
        printf("  %s sustains %lu bits/s, adds %u ms to each answer; declares -W %u -S %u -A %u -I %u -R %lu\n",
               hs[i].name, hs[i].sus, hs[i].adds, hs[i].fW, hs[i].fS, hs[i].fA, hs[i].fI, hs[i].fR);
      else if (hs[i].used)
        printf("  %s declares nothing, naming -W %u -S %u -A %u to run again at: %s\n", hs[i].name, hs[i].fW,
               hs[i].fS, hs[i].fA, hs[i].why);
    printf("combined: -W %u (%s's), -S %u (%s's), -A %u (%s's), -I %u (%s's), -L %u\n", bw, hs[wHost].name, hostMs,
           hs[sHost].name, abandon, hs[aHost].name, igr, hs[iHost].name, delay);
    goto sizeRound;
  }
  /* a rerun: a larger -S or -A, or a smaller -W, printed or named, is
   * taken, and every host runs again */
  {
    unsigned int nW;
    unsigned int nS;
    unsigned int nA;

    nW = bw;
    nS = hostMs;
    nA = abandon;
    for (i = 0; i < nh; ++i) {
      unsigned int x;
      unsigned int y;
      unsigned int z;

      if (!hs[i].used)
        continue;
      x = hs[i].declared ? hs[i].W : hs[i].rW;
      y = hs[i].declared ? hs[i].S : hs[i].rS;
      z = hs[i].declared ? hs[i].A : hs[i].rA;
      if (x && x < nW) {
        nW = x;
        wHost = i;
      }
      if (y > nS) {
        nS = y;
        sHost = i;
      }
      if (z > nA) {
        nA = z;
        aHost = i;
      }
    }
    for (k = 0, i = 0; i < nh; ++i)
      if (hs[i].used && !hs[i].declared)
        k = 1;
    if (k && nW == bw && nS == hostMs && nA == abandon) {
      for (i = 0; i < nh; ++i)
        if (hs[i].used && !hs[i].declared)
          printf("%s declares nothing at the figures its refusal names: %s\n", hs[i].name, hs[i].why);
      goto done;
    }
    if (nW != bw || nS != hostMs || nA != abandon) {
      printf("round %u moved the declaration: -W %u -S %u -A %u to -W %u -S %u -A %u\n", round, bw, hostMs, abandon, nW, nS,
             nA);
      bw = nW;
      hostMs = nS;
      abandon = nA;
      if (round >= ROUNDS) {
        printf("the declaration did not settle within %u rounds of acSize\n", ROUNDS);
        goto done;
      }
      goto sizeRound;
    }
  }
  /* settled: the largest -I and the least -R of the last round, whose
   * -L, -D, -d, -B and -s every host prints alike */
  igr = 0;
  for (k = 1, i = 0; i < nh; ++i) {
    if (!hs[i].used)
      continue;
    if (k) {
      delay = hs[i].L;
      loss = hs[i].D;
      dg = hs[i].d;
      burst = hs[i].B;
      sg = hs[i].s;
      j = i;
    } else if (hs[i].L != delay || hs[i].D != loss || hs[i].d != dg || hs[i].B != burst || hs[i].s != sg) {
      printf("%s declares -L %u -D %u -d %u -B %u -s %u where %s declares -L %u -D %u -d %u -B %u -s %u: the"
             " hosts were not given the same inputs\n", hs[i].name, hs[i].L, hs[i].D, hs[i].d, hs[i].B, hs[i].s,
             hs[j].name, delay, loss, dg, burst, sg);
      goto done;
    }
    if (hs[i].I > igr) {
      igr = hs[i].I;
      iHost = i;
    }
    if (k || hs[i].R < retention) {
      retention = hs[i].R;
      rHost = i;
    }
    k = 0;
  }
  clock_gettime(CLOCK_MONOTONIC, &now);
  sizeMs = (now.tv_sec - t0.tv_sec) * 1000UL + (now.tv_nsec - t0.tv_nsec) / 1000000;
  printf("the declaration, settled in %u rounds of acSize, %lu s:\n", round, sizeMs / 1000);
  for (i = 0; i < nh; ++i)
    if (hs[i].used)
      printf("  %s, its last round: -W %u -S %u -A %u -I %u -R %lu\n", hs[i].name, hs[i].W, hs[i].S, hs[i].A,
             hs[i].I, hs[i].R);
  printf("  -W %u bits/s: %s's%s, %s\n", bw, hs[wHost].name, more(alike(hs, nh, wHost, 'W', bw)),
         setW && bw == oW ? "the least uplink given" : "what its slowest seat's work sustains, the least of any host");
  printf("  -S %u ms: %s's%s, the latency the slowest host adds to each answer\n", hostMs, hs[sHost].name,
         more(alike(hs, nh, sHost, 'S', hostMs)));
  printf("  -A %u sweeps: %s's%s, the longest agreement with a seat stopped, doubled with its"
         " margin\n", abandon, hs[aHost].name, more(alike(hs, nh, aHost, 'A', abandon)));
  printf("  -I %u entries: %s's%s, the largest ingress table a host needed\n", igr, hs[iHost].name,
         more(alike(hs, nh, iHost, 'I', igr)));
  printf("  -R %lu bytes: %s's%s, the least retention a host's memory leaves\n", retention,
         hs[rHost].name, more(alike(hs, nh, rHost, 'R', retention)));
  printf("  -L %u ms, half the round trip given; -D %u; -d %u; -B %u; -s %u\n", delay, loss, dg, burst, sg);

  /*
   * The deal.  Every seat a process on two pipes, the command its host
   * line names; the declaration, its number and what it binds down, its
   * mark, process and key up; every other seat's entry down, its ready
   * up; then the go.
   */
deal:
  /* the seats' queue: what the other seats can send one while a call
   * holds it, the most any host's acSize printed, twice over; else, with
   * no such figure, two seconds of every other seat at -W */
  if (!qBytes) {
    unsigned long x;

    for (x = 0, i = 0; i < nh; ++i)
      if (hs[i].used && hs[i].hold > x)
        x = hs[i].hold;
    /* held to QUEUE_MAX */
    if (x)
      qBytes = x > QUEUE_MAX / 2 ? QUEUE_MAX : 2 * x;
    else
      qBytes = bw / 8UL && n - 1 > QUEUE_MAX / 2 / (bw / 8UL) ? QUEUE_MAX : 2 * (n - 1) * (bw / 8UL);
    printf("the seats' queue: %lu bytes, %s\n", qBytes, x ? "twice the most a host's acSize says the others can"
           " send a seat while one call holds it" : "two seconds of every other seat at -W, no host's acSize having"
           " said what one call holds");
  } else
    printf("the seats' queue: %lu bytes, as given (-Q)\n", qBytes);
  printf("declare: -W %u -L %u -S %u -D %u -d %u -R %lu -A %u -I %u", bw, delay, hostMs, loss, dg, retention, abandon, igr);
  if (burst)
    printf(" -B %u", burst);
  printf(" -s %u %u %u\n", sg, n, t);
  PUT32(deal, n);
  PUT32(deal + 4, t);
  PUT32(deal + 8, bw);
  PUT32(deal + 12, loss);
  PUT32(deal + 16, delay);
  PUT32(deal + 20, hostMs);
  PUT32(deal + 24, burst);
  PUT32(deal + 28, dg);
  PUT32(deal + 32, abandon);
  PUT32(deal + 36, sg);
  PUT32(deal + 40, igr);
  PUT32(deal + 44, retention);
  PUT32(deal + 48, retention >> 16 >> 16);
  k = sete ? oe : 3;
  PUT32(deal + 52, k);
  PUT32(deal + 56, longest);
  PUT32(deal + 60, ol);
  PUT32(deal + 64, qBytes);
  PUT32(deal + 68, LINK_MARK);
  for (i = 0; i < n; ++i) {
    sprintf(cmd, "%s exec ./testSeat%s%s", hs[ss[i].host].cmd, ss[i].rest ? " " : "", ss[i].rest ? ss[i].rest : "");
    printf("seat %u on %s: %s\n", i, hs[ss[i].host].name, strstr(cmd, "./testSeat"));
    if ((ss[i].child = spawn(cmd, &ss[i].up, &ss[i].down, 0)) < 0) {
      perror("fork");
      goto done;
    }
  }
  /* the secrets, made once the seats' commands are, so none of them
   * holds a row; the genesis once their keys say its width */
  for (i = 0; i < n; ++i)
    for (k = i + 1; k < n; ++k) {
      arc4random_buf(mesh + (i * n + k) * AC_PSK, AC_PSK);
      memcpy(mesh + (k * n + i) * AC_PSK, mesh + (i * n + k) * AC_PSK, AC_PSK);
    }
  /* the keys, each at most AC_HASH_MAX bytes, at that stride: the sign
   * role's width is the seats' to say, and every seat's alike */
  hashSz = 0;
  if (!(pubs = malloc(n * AC_HASH_MAX))) {
    fprintf(stderr, "allocation failed\n");
    goto done;
  }
  for (i = 0; i < n; ++i) {
    unsigned char l[2];
    unsigned char id;

    id = i;
    PUT16(l, strlen(bindL[i]));
    if (!writeAll(ss[i].down, deal, sizeof (deal)) || !writeAll(ss[i].down, &id, 1)
     || !writeAll(ss[i].down, l, 2) || !writeAll(ss[i].down, bindL[i], strlen(bindL[i])))
      goto linkLost;
  }
  for (i = 0; i < n; ++i) {
    unsigned char f[13];
    unsigned long w;
    unsigned int got;
    long r;

    /* the mark as far as it came: none, the link's end; part of it, or
     * other bytes, another build's */
    for (got = 0; got < 4 && !Stop; got += r > 0 ? r : 0)
      if ((r = read(ss[i].up, f + got, 4 - got)) == 0 || (r < 0 && errno != EINTR))
        break;
    f[4] = 1;
    if (got < 4 || GET32(f) != LINK_MARK || !readAll(ss[i].up, f + 4, 1) || f[4]
     || !readAll(ss[i].up, f + 5, 8)) {
      fprintf(stderr, "seat %u on %s gave no key: %s\n", i, hs[ss[i].host].name, !got ? Cause[1] : got < 4
              || GET32(f) != LINK_MARK
              ? "its link does not begin with this build's mark: the dealer and its seats run one build"
              : f[4] < sizeof (Cause) / sizeof (Cause[0]) ? Cause[f[4]] : "a cause this dealer does not name");
      goto done;
    }
    ss[i].proc = GET32(f + 5);
    if (!(w = GET32(f + 9)) || w > AC_HASH_MAX || (hashSz && w != hashSz)) {
      fprintf(stderr, "seat %u on %s says its sign hash is %lu bytes, where %s %u\n", i, hs[ss[i].host].name, w,
              hashSz ? "an earlier seat's is" : "a key is 1 to", hashSz ? hashSz : AC_HASH_MAX);
      goto done;
    }
    hashSz = w;
    if (!readAll(ss[i].up, pubs + i * AC_HASH_MAX, hashSz)) {
      fprintf(stderr, "seat %u on %s gave no key: %s\n", i, hs[ss[i].host].name, Cause[1]);
      goto done;
    }
  }
  keyed = 1;
  arc4random_buf(genesis, hashSz);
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
      memcpy(e + 1 + AC_PSK, pubs + k * AC_HASH_MAX, hashSz);
      PUT16(e + 1 + AC_PSK + hashSz, strlen(r));
      bad = !writeAll(ss[i].down, e, ENTRY_LEN(hashSz)) || !writeAll(ss[i].down, r, strlen(r));
      wipe(e, sizeof (e));
      if (bad)
        goto linkLost;
    }
    if (!writeAll(ss[i].down, genesis, hashSz))
      goto linkLost;
  }
  wipe(mesh, (unsigned long)n * n * AC_PSK);
  for (i = 0; i < n; ++i) {
    unsigned char r;

    r = 1;
    if (!readAll(ss[i].up, &r, 1) || r != 'r') {
      fprintf(stderr, "seat %u on %s failed before its go: %s\n", i, hs[ss[i].host].name,
              r < sizeof (Cause) / sizeof (Cause[0]) ? Cause[r] : "a cause this dealer does not name");
      goto done;
    }
  }
  for (i = 0; i < n; ++i)
    if (!writeAll(ss[i].down, "g", 1))
      goto linkLost;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  printf("the go: %u seats, each its process", n);
  for (i = 0; i < n; ++i)
    printf("%s %u on %s pid %lu", i ? "," : ":", i, hs[ss[i].host].name, ss[i].proc);
  printf("\n");

  /*
   * The run: every link up read as it comes, its frames taken whole.
   * The dealer says nothing; an interrupt ends every link down, and the
   * seats stop there.
   */
  for (i = 0; i < n; ++i) {
    ss[i].open = 1;
    fcntl(ss[i].up, F_SETFL, fcntl(ss[i].up, F_GETFL) | O_NONBLOCK);
  }
  for (;;) {
    unsigned int np;

    if (Stop == 1) {
      printf("dealer: interrupted: every link ended, the seats stop\n");
      for (i = 0; i < n; ++i)
        if (ss[i].down >= 0) {
          close(ss[i].down);
          ss[i].down = -1;
        }
      Stop = 2;
    }
    for (np = 0, i = 0; i < n; ++i)
      if (ss[i].open) {
        pf[np].fd = ss[i].up;
        pf[np++].events = POLLIN;
      }
    if (!np)
      break;
    if (poll(pf, np, 1000) < 0) {
      if (errno == EINTR)
        continue;
      perror("poll");
      break;
    }
    clock_gettime(CLOCK_MONOTONIC, &now);
    ms = (now.tv_sec - t0.tv_sec) * 1000UL + (now.tv_nsec - t0.tv_nsec) / 1000000;
    for (np = 0, i = 0; i < n; ++i) {
      struct seat *s;
      unsigned char *b;
      unsigned long fl;
      long r;
      void *v;

      s = ss + i;
      if (!s->open)
        continue;
      if (!(pf[np++].revents & (POLLIN | POLLHUP | POLLERR)))
        continue;
      if (s->inLen + 65536 > s->inCap) {
        if (!(v = realloc(s->in, s->inLen + 65536))) {
          fprintf(stderr, "allocation failed\n");
          goto done;
        }
        s->in = v;
        s->inCap = s->inLen + 65536;
      }
      if ((r = read(s->up, s->in + s->inLen, s->inCap - s->inLen)) < 0 && (errno == EAGAIN || errno == EINTR))
        continue;
      if (r <= 0) {
        s->open = 0;
        close(s->up);
        s->up = -1;
        s->endMs = ms;
        if (!s->ended)
          printf("seat %u on %s: its link ended at %lu s%s\n", i, hs[s->host].name, ms / 1000,
                 s->inLen ? ", a frame cut short" : "");
        continue;
      }
      s->inLen += r;
      /* the frames whole so far */
      for (b = s->in; b < s->in + s->inLen; b += 5 + fl) {
        if (*b && *b < sizeof (Cause) / sizeof (Cause[0])) {
          /* a cause byte where a frame was: the seat failed past its go */
          s->rc = *b;
          printf("seat %u on %s failed: %s\n", i, hs[s->host].name, Cause[*b]);
          s->bad = 1;
          b = s->in + s->inLen;
          break;
        }
        if (s->inLen - (b - s->in) < 5)
          break;
        if ((fl = GET32(b + 1)) > FRAME_MAX) {
          printf("seat %u on %s: a frame of %lu bytes, past any this build sends: its link ended\n", i,
                 hs[s->host].name, fl);
          s->bad = 1;
          s->open = 0;
          b = s->in + s->inLen;
          close(s->up);
          s->up = -1;
          break;
        }
        if (s->inLen - (b - s->in) < 5 + fl)
          break;
        if (*b == 'C' && fl >= 20 + 2 * hashSz) {
          unsigned long pos;

          pos = GET32(b + 5);
          if (pos != s->folded + 1
           || memcmp(b + 25, s->folded ? s->link + (s->folded - 1) * hashSz : genesis, hashSz)) {
            printf("seat %u on %s: chain report %lu out of order, or not headed by the link before it\n", i,
                   hs[s->host].name, pos);
            s->bad = 1;
          } else {
            if (s->folded == s->cap) {
              if (!(v = realloc(s->link, (s->cap + 64) * hashSz))) {
                fprintf(stderr, "allocation failed\n");
                goto done;
              }
              s->link = v;
              s->cap += 64;
            }
            memcpy(s->link + s->folded * hashSz, b + 25 + hashSz, hashSz);
            ++s->folded;
            if (GET32(b + 13))
              s->endAt = pos;
          }
          printf("seat %u chain %lu at %lu s: %lu members, ticks %lu to %lu, ", i, pos, ms / 1000, GET32(b + 9),
                 GET32(b + 17), GET32(b + 21));
          hex(b + 25 + hashSz, hashSz);
          printf("%s\n", GET32(b + 13) ? " the end" : "");
        } else if (*b == 'K') {
          if (fl > s->kwLen && !(v = realloc(s->kw, fl))) {
            fprintf(stderr, "allocation failed\n");
            goto done;
          } else if (fl > s->kwLen)
            s->kw = v;
          if (fl)
            memcpy(s->kw, b + 5, fl);
          s->kwLen = fl;
          printf("seat %u at %lu s: folded %lu, ticks %lu, CPU %lu ms, delivered %lu; lost %lu, passes past their"
                 " tick %lu, re-sent %lu %lu %lu %lu\n", i, KWORD(s, KW_MS) / 1000, KWORD(s, KW_FOLDED),
                 KWORD(s, KW_TICKS), KWORD(s, KW_CPU), KWORD(s, KW_GOT), KWORD(s, KW_LOSS), KWORD(s, KW_PASSLONG),
                 KWORD(s, KW_SWEEP), KWORD(s, KW_SWEEP + 1), KWORD(s, KW_SWEEP + 2), KWORD(s, KW_SWEEP + 3));
        } else if (*b == 'E' && fl >= 8) {
          s->ended = 1;
          s->rc = GET32(b + 5);
          s->dropped = GET32(b + 9);
          s->endMs = ms;
          printf("seat %u on %s: %s at %lu s\n", i, hs[s->host].name, s->rc ? "failed after its go" : "ended",
                 ms / 1000);
        } else {
          printf("seat %u on %s: a frame of type %u this build does not send\n", i, hs[s->host].name, *b);
          s->bad = 1;
        }
      }
      memmove(s->in, b, s->inLen - (b - s->in));
      s->inLen -= b - s->in;
    }
  }
  for (i = 0; i < n; ++i) {
    int st;

    if (ss[i].up >= 0) {
      close(ss[i].up);
      ss[i].up = -1;
    }
    if (ss[i].down >= 0) {
      close(ss[i].down);
      ss[i].down = -1;
    }
    while (waitpid(ss[i].child, &st, 0) < 0 && errno == EINTR)
      ;
    ss[i].child = 0;
  }
  clock_gettime(CLOCK_MONOTONIC, &now);
  ms = (now.tv_sec - t0.tv_sec) * 1000UL + (now.tv_nsec - t0.tv_nsec) / 1000000;

  /*
   * The summary.
   */
  rc = 0;
  printf("summary: %u seats, t %u, sized in %lu s, run %lu s from the go to the last link's end\n", n, t,
         sizeMs / 1000, ms / 1000);
  printf("  under: -W %u -L %u -S %u -D %u -d %u -R %lu -A %u -I %u -B %u -s %u, -e %u%s\n", bw, delay, hostMs, loss, dg,
         retention, abandon, igr, burst, sg, sete ? oe : 3, longest ? " -m" : "");
  for (i = 0; i < n; ++i) {
    struct seat *s;

    s = ss + i;
    printf("seat %u on %s, process %lu: %s", i, hs[s->host].name, s->proc, s->ended && !s->rc ? "ended"
           : s->ended ? "failed" : "did not end");
    if (s->endAt) {
      printf(" at %lu s, the chain's end link %u of %u folded, final hash ", s->endMs / 1000, s->endAt, s->folded);
      hex(s->link + (s->endAt - 1) * hashSz, hashSz);
    } else
      printf(", %u links folded, no end", s->folded);
    printf("\n");
    if (!s->kwLen) {
      printf("  no counters came\n");
    } else {
      printf("  delivered %lu messages, %lu reported with none; CPU %lu ms in %lu ms, the most resident %lu (ru_maxrss: KB, bytes on macOS);"
             " ticks %lu of %lu ms, exchange tick %lu ms, patience %lu, abandon %lu\n",
             KWORD(s, KW_GOT), KWORD(s, KW_NONE), KWORD(s, KW_CPU), KWORD(s, KW_MS), KWORD(s, KW_RSS),
             KWORD(s, KW_TICKS), KWORD(s, KW_TICKMS), KWORD(s, KW_LEGTICKMS), KWORD(s, KW_PATIENCE),
             KWORD(s, KW_ABANDON));
      printf("  re-sends by the sweeps: agreements %lu (%lu KB), distributes %lu (%lu KB), exchanges %lu (%lu KB),"
             " recover %lu (%lu KB); replies %lu\n", KWORD(s, KW_SWEEP), KWORD(s, KW_SWEEPKB), KWORD(s, KW_SWEEP + 1),
             KWORD(s, KW_SWEEPKB + 1), KWORD(s, KW_SWEEP + 2), KWORD(s, KW_SWEEPKB + 2), KWORD(s, KW_SWEEP + 3),
             KWORD(s, KW_SWEEPKB + 3), KWORD(s, KW_REPLIES));
      printf("  losses: ingress %lu (%lu units), evicted %lu (%lu by a full table); sends lost here for want of"
             " buffer %lu, of carrier, route or host %lu, otherwise %lu; pushed back %lu\n", KWORD(s, KW_LOSS),
             KWORD(s, KW_LOSSUNIT), KWORD(s, KW_EVICT), KWORD(s, KW_EVICTFULL), KWORD(s, KW_LOSTBUF),
             KWORD(s, KW_LOSTDOWN), KWORD(s, KW_LOSTOTHER), KWORD(s, KW_REFUSED));
      printf("  passes past their tick %lu, a tick started past its due by at most %lu ms; the longest acWork %lu"
             " ms, acInput %lu ms; a message waited in the egress at most %lu ms; cycles at most: agreement %lu ms,"
             " exchange %lu ms\n", KWORD(s, KW_PASSLONG), KWORD(s, KW_OVER), KWORD(s, KW_WORK), KWORD(s, KW_INPUT),
             KWORD(s, KW_EGRWAIT), KWORD(s, KW_AGREECYC), KWORD(s, KW_LEGCYC));
      printf("  the longest agreement %lu sweeps, abandoned without a subset %lu, at most %lu links live; held"
             " ahead %lu, not held %lu, naming a record %lu, recover legs started %lu, DISCOVERed %lu, kept now %lu;"
             " refused at the gate %lu, by HMAC %lu, unread as held %lu, HMACs run %lu; datagrams %lu, %lu KB;"
             " frames dropped %lu\n", KWORD(s, KW_SUBMOST), KWORD(s, KW_NOSUB), KWORD(s, KW_LIVEMOST),
             KWORD(s, KW_HELD), KWORD(s, KW_NOTHELD), KWORD(s, KW_RECORD), KWORD(s, KW_RCVSTART),
             KWORD(s, KW_DISCOVER), KWORD(s, KW_KEPTNOW), KWORD(s, KW_GATE), KWORD(s, KW_AUTH), KWORD(s, KW_COPY),
             KWORD(s, KW_AUTHRUN), KWORD(s, KW_DGSENT), KWORD(s, KW_DGKB), s->ended ? s->dropped
             : KWORD(s, KW_DROPPED));
      printf("  the reader's queue: at most %lu of its %lu bytes at once, %lu datagrams let go full%s",
             KWORD(s, KW_QHIGH), KWORD(s, KW_QCAP), KWORD(s, KW_QDROP), KWORD(s, KW_QDEAD)
             ? "; the reader stopped before the seat's end" : "");
      if (KWORD(s, KW_QERR))
        printf(", at a receive refused (%lu, the first errno %lu)", KWORD(s, KW_QERR), KWORD(s, KW_QERRNO));
      printf("\n");
    }
    if (!s->ended || s->rc || s->bad || !s->endAt || s->dropped) {
      if (s->ended && !s->rc && !s->endAt)
        printf("  ended with no chain report of the end here\n");
      if (s->dropped || KWORD(s, KW_DROPPED))
        printf("  frames dropped at the seat: its reports here are short\n");
      rc = 1;
    }
  }
  /* what each seat's ingress completed from every other, KB: a path
   * that carried nothing is a zero */
  printf("received, KB, by the seat in each row from the seat in each column:\n      ");
  for (k = 0; k < n; ++k)
    printf(" %7u", k);
  printf("\n");
  for (i = 0; i < n; ++i) {
    struct seat *s;
    unsigned char *p;

    s = ss + i;
    printf("  %3u ", i);
    for (k = 0; k < n; ++k) {
      unsigned long x;

      x = ~0UL;
      if (s->kwLen >= 4 + 4 * KW_COUNT)
        for (p = s->kw + 4 + 4 * KW_COUNT; p + 4 * PW_COUNT <= s->kw + s->kwLen; p += 4 * PW_COUNT)
          if (GET32(p + 4 * PW_SEAT) == k)
            x = GET32(p + 4 * PW_RECVKB);
      if (x == ~0UL)
        printf("       -");
      else
        printf(" %7lu", x);
    }
    printf("\n");
  }
  /* every two seats alike at every link both folded, the end among them */
  for (i = 0; i < n; ++i)
    for (k = i + 1; k < n; ++k) {
      unsigned int m;

      m = ss[i].folded < ss[k].folded ? ss[i].folded : ss[k].folded;
      for (j = 0; j < m; ++j)
        if (memcmp(ss[i].link + j * hashSz, ss[k].link + j * hashSz, hashSz))
          break;
      if (j < m) {
        printf("seats %u and %u disagree at link %u\n", i, k, j + 1);
        rc = 1;
      } else if (ss[i].ended && ss[k].ended && ss[i].endAt != ss[k].endAt) {
        printf("seats %u and %u end the chain at different links, %u and %u\n", i, k, ss[i].endAt, ss[k].endAt);
        rc = 1;
      }
    }
  printf("%s\n", rc ? "FAIL: a seat did not end, failed, or two seats disagree" : "every seat ended, and every two"
         " agree on every link both folded and on the chain's end");
  goto done;
sizeStop:
  /* an interrupt while sizing: every acSize of this round still running
   * ended on its host, by the process its shell said and that alone,
   * then the commands here */
  fprintf(stderr, "dealer: interrupted while sizing\n");
  for (i = 0; i < nh; ++i) {
    pid_t p;
    int fd;
    char b[256];

    if (!hs[i].used || hs[i].pid <= 0)
      continue;
    /* that process only while it is still an acSize there, since one
     * that ended may already be another's; a second interrupt gives up
     * the wait on a host that does not answer */
    if (hs[i].rpid && (hs[i].fd >= 0 || hs[i].efd >= 0)) {
      int st;

      sprintf(cmd, "%s 'ps -o comm= -p %lu | grep -q acSize && kill' %lu", hs[i].cmd, hs[i].rpid, hs[i].rpid);
      if ((p = spawn(cmd, &fd, 0, 0)) > 0) {
        while (read(fd, b, sizeof (b)) > 0)
          ;
        close(fd);
        st = 1;
        if (waitpid(p, &st, 0) < 0) {
          kill(p, SIGTERM);
          waitpid(p, 0, 0);
        }
        fprintf(stderr, "dealer: %s: acSize %lu %s there\n", hs[i].name, hs[i].rpid,
                WIFEXITED(st) && !WEXITSTATUS(st) ? "ended" : "not ended: no longer an acSize, or the host did not say");
      }
    }
    kill(hs[i].pid, SIGTERM);
    while (waitpid(hs[i].pid, 0, 0) < 0 && errno == EINTR)
      ;
    hs[i].pid = 0;
  }
  goto done;
linkLost:
  /* a write that met a closed link: what the seat sent up before it
   * closed says why, as far as it came */
  {
    struct pollfd p1;
    unsigned char f[5];
    unsigned int want;
    unsigned int got;
    long r;

    want = keyed ? 1 : 5;
    for (got = 0; got < want; got += r) {
      p1.fd = ss[i].up;
      p1.events = POLLIN;
      if (poll(&p1, 1, 2000) <= 0 || (r = read(ss[i].up, f + got, want - got)) <= 0)
        break;
    }
    fprintf(stderr, "seat %u on %s: its link failed: %s\n", i, hs[ss[i].host].name, !keyed && got && (got < 4
            || GET32(f) != LINK_MARK)
            ? "its link does not begin with this build's mark: the dealer and its seats run one build"
            : got < want || !f[want - 1] || f[want - 1] == 'r' ? "its link ended"
            : f[want - 1] < sizeof (Cause) / sizeof (Cause[0]) ? Cause[f[want - 1]]
            : "a cause this dealer does not name");
  }
done:
  if (mesh)
    wipe(mesh, (unsigned long)n * n * AC_PSK);
  free(mesh);
  if (ss)
    for (i = 0; i < n; ++i) {
      if (ss[i].down >= 0)
        close(ss[i].down);
      if (ss[i].up >= 0)
        close(ss[i].up);
    }
  if (ss)
    for (i = 0; i < n; ++i)
      if (ss[i].child > 0)
        while (waitpid(ss[i].child, 0, 0) < 0 && errno == EINTR)
          ;
  if (ss)
    for (i = 0; i < n; ++i) {
      free(ss[i].in);
      free(ss[i].link);
      free(ss[i].kw);
    }
  for (i = 0; i < nh; ++i) {
    if (hs[i].fd >= 0)
      close(hs[i].fd);
    if (hs[i].efd >= 0)
      close(hs[i].efd);
    free(hs[i].out);
    free(hs[i].err);
  }
  free(hs);
  free(ss);
  free(pf);
  free(bindL);
  free(reachL);
  free(cfg);
  free(cmd);
  free(pubs);
  return (rc);

usage:
  fprintf(stderr, "usage: testDealer [-W bits_per_s] [-P round_trip_ms] [-D loss_pct] [-B burst_ms] [-d dgram_bytes]"
                  " [-M memory_bytes]\n"
                  "                [-e messages] [-S host_ms] [-A abandon] [-Q queue_bytes] [-m] [-l ms] [-v] -o config"
                  " N t\n"
                  "       testDealer -k -W bits_per_s -A abandon [-P round_trip_ms] [-S host_ms] [-D loss_pct]"
                  " [-B burst_ms] [-d dgram_bytes]\n"
                  "                [-R retention_bytes] [-I igr_entries] [-Q queue_bytes] [-e messages] [-m] [-l ms] [-v]"
                  " -o config"
                  " N t\n");
  return (1);
}
