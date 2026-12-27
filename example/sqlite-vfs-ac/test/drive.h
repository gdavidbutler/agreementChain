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
 * drive.h: what the test programs share: the seats, processes told a line
 * and heard a line, and the end of a scene.
 *
 * The seats are the fake's process, or where the knobs begin with a - a
 * real chain on the loopback: the knobs are then what acDealer is given,
 * a sizing's declare: line, and each seat is svacseat.  A watch beside
 * them ends a seat past its memory.
 */

#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sqlite3.h"

/* acvfs.c linked in; such an extension has no header */
int sqlite3_register_acvfs(const char *);


struct proc {
  FILE *to;
  int from;
  pid_t pid;
};

static struct proc Fake;
static struct proc P[16];
static const char *Dir;
static int N;                           /* seats */
static int Gone;                        /* a bit for each seat that is to stop */
static int Killed;                      /* and for each the scene ended itself */
static int Asked;                       /* and for each it asked for the end */
static int Real;                        /* a real chain, and these its processes */
static int Limit = 170;                 /* a process's time, s */
static struct proc Seats[4];
static struct proc Dealer;
static struct proc Relay;               /* between seat 0 and the others, if asked */
static struct proc Watch;
static int Late;                        /* the wait, ms, that brought no line */

#define MUST(x) do { if (!(x)) fail(__LINE__, #x); } while (0)

static void
fail(
  int line
 ,const char *what
){
  int st;
  int i;

  fprintf(stderr, "line %d: not so: %s\n", line, what);
  if (Late)
    fprintf(stderr, "OUT OF TIME: nothing heard for %d ms.  A slow host has this as well as a fault\n", Late);
  /* a process or the fake may have ended itself, and so was not heard */
  for (i = 0; i < (int)(sizeof (P) / sizeof (P[0])); ++i)
    if (P[i].pid > 0) {
      if (waitpid(P[i].pid, &st, WNOHANG) != P[i].pid)
        kill(P[i].pid, SIGKILL);
      else if (WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM)
        fprintf(stderr, "OUT OF TIME: a process past the time it is given.  A slow host has this as well as a fault\n");
    }
  if (Fake.pid > 0) {
    if (waitpid(Fake.pid, &st, WNOHANG) != Fake.pid)
      kill(Fake.pid, SIGKILL);
    else if (WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM)
      fprintf(stderr, "OUT OF TIME: the fake past the time it is given.  A slow host has this as well as a fault\n");
  }
  for (i = 0; i < 4; ++i)
    if (Seats[i].pid > 0)
      kill(Seats[i].pid, SIGKILL);
  if (Dealer.pid > 0)
    kill(Dealer.pid, SIGKILL);
  if (Relay.pid > 0)
    kill(Relay.pid, SIGKILL);
  if (Watch.pid > 0)
    kill(Watch.pid, SIGKILL);
  exit(1);
}

static void
tell(
  struct proc *p
 ,const char *s
){
  fprintf(p->to, "%s\n", s);
  fflush(p->to);
}

/* a line of p's within ms, or 0: none, or p ended */
static int
hears(
  struct proc *p
 ,char *b
 ,int max
 ,int ms
){
  struct pollfd pf;
  int n;

  pf.fd = p->from;
  pf.events = POLLIN;
  Late = 0;
  if (poll(&pf, 1, ms) <= 0) {
    Late = ms < 1000 ? 0 : ms;
    return (0);
  }
  for (n = 0; n < max - 1 && read(p->from, b + n, 1) == 1 && b[n] != '\n'; ++n);
  b[n] = 0;
  return (n);
}

/* a process with its lines on 0 and 1, 0 in it; it ends itself in time */
static int
spawn(
  struct proc *p
){
  int to[2];
  int from[2];
  int i;

  if (pipe(to) || pipe(from) || (p->pid = fork()) < 0)
    fail(__LINE__, "fork");
  if (p->pid) {
    close(to[0]);
    close(from[1]);
    p->to = fdopen(to[1], "w");
    p->from = from[0];
    return (1);
  }
  alarm(Limit);
  dup2(to[0], 0);
  dup2(from[1], 1);
  for (i = 3; i < 100; ++i)
    close(i);
  setvbuf(stdin, 0, _IONBF, 0);
  setvbuf(stdout, 0, _IOLBF, 0);
  return (0);
}

/* p killed, or found killed */
static void
bury(
  struct proc *p
){
  kill(p->pid, SIGKILL);
  MUST(waitpid(p->pid, 0, 0) == p->pid);
  fclose(p->to);
  close(p->from);
  p->pid = 0;
}

/* datagrams between seat 0 and the others, seat i at port + i, dropped
 * while cut.  Each comes in on port + 4 + the seat it is for */
static void
relay(
  int port
){
  static unsigned char b[65536];
  struct sockaddr_in a;
  struct pollfd pf[5];
  char line[16];
  long l;
  int cut;
  int v;
  int i;

  memset(&a, 0, sizeof (a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  for (i = 0; i < 4; ++i) {
    a.sin_port = htons(port + 4 + i);
    pf[i].fd = socket(AF_INET, SOCK_DGRAM, 0);
    pf[i].events = POLLIN;
    v = 4 << 20;
    if (setsockopt(pf[i].fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof (v)) || bind(pf[i].fd, (struct sockaddr *)&a, sizeof (a)))
      _exit(1);
  }
  pf[4].fd = 0;
  pf[4].events = POLLIN;
  printf("ready\n");
  for (cut = 0;;) {
    poll(pf, 5, -1);
    for (i = 0; i < 4; ++i)
      if (pf[i].revents && (l = recv(pf[i].fd, b, sizeof (b), 0)) >= 0 && !cut) {
        a.sin_port = htons(port + i);
        (void)sendto(pf[i].fd, b, l, 0, (struct sockaddr *)&a, sizeof (a));
      }
    if (pf[4].revents) {
      if (!fgets(line, sizeof (line), stdin))
        _exit(0);
      cut = *line == 'c';
      printf("%s", line);
    }
  }
}

/* a real chain: the dealer, and each seat with the key it prints.  no is
 * the seats that are not to start, and rl whether seat 0 is relayed */
static void
realStart(
  const char *knobs
 ,int no
 ,int rl
){
  static char k[1024];
  char *av[40];
  char b[1024];
  char f[1024];
  char c[64];
  FILE *o;
  int port;
  int n;
  int i;
  int j;

  Real = 1;
  /* the declaration ends in n and t, a digit each */
  N = knobs[strlen(knobs) - 3] - '0';
  MUST(N > 2 && N < 5);
  Limit = 3500;
  alarm(Limit + 5);
  signal(SIGPIPE, SIG_IGN);
  mkdir(Dir, 0700);
  for (i = 0; i < N; ++i) {
    sprintf(b, "%s/%d", Dir, i);
    mkdir(b, 0700);
  }
  port = 20000 + getpid() % 2000 * 10;
  sprintf(c, "127.0.0.1:%d", port + 9);
  if (rl) {
    if (!spawn(&Relay))
      relay(port);
    MUST(hears(&Relay, b, sizeof (b), 5000));
    sprintf(f, "%s/cfg", Dir);
    MUST((o = fopen(f, "w")));
    for (i = 0; i < N; ++i)
      fprintf(o, "bind %d 127.0.0.1:%d\nreach %d 127.0.0.1:%d\n", i, port + i, i, i ? port + i : port + 4);
    for (i = 1; i < N; ++i)
      fprintf(o, "reach %d 127.0.0.1:%d from 0\n", i, port + 4 + i);
    MUST(!fclose(o));
  }
  if (!spawn(&Dealer)) {
    n = 0;
    av[n++] = "acDealer";
    av[n++] = "-a";
    av[n++] = c;
    av[n++] = rl ? "-o" : "-p";
    sprintf(b, "%d", port);
    av[n++] = rl ? f : b;
    strcpy(k, knobs);
    for (av[n] = strtok(k, " "); av[n] && n < 39; av[++n] = strtok(0, " "));
    av[n] = 0;
    execv("../../acDealer", av);
    _exit(127);
  }
  for (j = 0; j < N; ) {
    MUST(hears(&Dealer, b, sizeof (b), 20000));
    if (sscanf(b, "  seat %d:", &i) != 1)
      continue;
    MUST(i == j);
    if (!spawn(Seats + i)) {
      char l[1024];
      char s[1024];

      sprintf(f, "%s/%d.err", Dir, i);
      sprintf(l, "%s/%d.log", Dir, i);
      sprintf(s, "%s/%d.sock", Dir, i);
      dup2(open(f, O_WRONLY | O_CREAT | O_TRUNC, 0600), 2);
      sprintf(f, "%s/%d", Dir, i);
      execl("./svacseat", "svacseat", "-l", l, c, f, s, (char *)0);
      _exit(127);
    }
    tell(Seats + i, b);
    ++j;
  }
  while (hears(&Dealer, b, sizeof (b), 60000));
  MUST(waitpid(Dealer.pid, &i, 0) == Dealer.pid && WIFEXITED(i) && !WEXITSTATUS(i));
  Dealer.pid = 0;
  if (!spawn(&Watch)) {
    long most;
    long r;

    for (most = 0;; sleep(1))
      for (i = 0; i < N; ++i) {
        sprintf(b, "ps -o rss= -p %d", (int)Seats[i].pid);
        r = 0;
        if (Seats[i].pid > 0 && (o = popen(b, "r"))) {
          if (fscanf(o, "%ld", &r) != 1)
            r = 0;
          pclose(o);
        }
        if (r > 2000L * 1024)
          kill(Seats[i].pid, SIGKILL);
        if (r > most) {
          most = r;
          sprintf(b, "%s/rss", Dir);
          if ((o = fopen(b, "w"))) {
            fprintf(o, "%ld KB\n", most);
            fclose(o);
          }
        }
      }
  }
  /* a seat that did not start is gone, and says why */
  for (i = 0; i < N; ++i)
    if (no >> i & 1) {
      MUST(waitpid(Seats[i].pid, &n, 0) == Seats[i].pid && WIFEXITED(n) && WEXITSTATUS(n) == 1);
      Seats[i].pid = 0;
      sprintf(b, "grep -q 'not started' '%s/%d.err'", Dir, i);
      MUST(!system(b));
    }
  Killed = no;
}

/* the last position in a seat's log */
static unsigned long
logged(
  int seat
){
  char b[512];
  FILE *f;
  unsigned long u;
  long l;
  char *z;

  sprintf(b, "%s/%d.log", Dir, seat);
  u = 0;
  if ((f = fopen(b, "r"))) {
    fseek(f, 0, SEEK_END);
    l = ftell(f);
    fseek(f, l > 300 ? l - 300 : 0, SEEK_SET);
    l = fread(b, 1, 300, f);
    fclose(f);
    for (z = b + l - 1; z > b && z[-1] != '\n'; --z);
    if (l > 0)
      u = strtoul(z, 0, 10);
  }
  return (u);
}

static void
fakeStart(
  const char *knobs
){
  char b[1024];
  int i;

  if (*knobs == '-') {
    realStart(knobs, 0, 0);
    return;
  }
  MUST(sscanf(knobs, "t=%d", &N) == 1);
  N = 3 * N + 1;
  alarm(175);
  signal(SIGPIPE, SIG_IGN);
  mkdir(Dir, 0700);
  for (i = 0; i < N; ++i) {
    sprintf(b, "%s/%d", Dir, i);
    MUST(!mkdir(b, 0700));
  }
  if (!spawn(&Fake)) {
    execl("./fake", "fake", knobs, Dir, (char *)0);
    _exit(127);
  }
  MUST(hears(&Fake, b, sizeof (b), 20000) && !strcmp(b, "ready"));
}

/* wait until every seat has delivered the same positions and no more
 * come, which is returned; their directories are then the same */
static unsigned long
settle(
  void
){
  char b[4096];
  char *z;
  unsigned long x[16];
  unsigned long last;
  int n;
  int i;
  int j;

  /* a real seat says where it is by its log */
  if (Real) {
    for (last = 0, i = 0;; ++i) {
      MUST(i < 600);
      for (j = 0; j < N; ++j)
        if (!((Gone | Killed) >> j & 1))
          MUST(!waitpid(Seats[j].pid, 0, WNOHANG));
      for (n = 0; (Gone | Killed) >> n & 1; ++n);
      if (last && logged(n) == last) {
        for (j = 0; j < N; ++j) {
          if (j == n || (Gone | Killed) >> j & 1)
            continue;
          sprintf(b, "cmp -s '%s/%d.log' '%s/%d.log' && diff -r '%s/%d' '%s/%d' > /dev/null", Dir, n, Dir, j, Dir, n, Dir, j);
          if (system(b))
            break;
        }
        if (j == N)
          return (last);
      }
      last = logged(n);
      sleep(1);
    }
  }
  for (last = 0, i = 0;; ++i) {
    MUST(i < 1000);
    tell(&Fake, "pos");
    MUST(hears(&Fake, b, sizeof (b), 20000));
    for (z = b, j = 0; j < N; ++j)
      x[j] = strtoul(z, &z, 10);
    n = atoi(z);
    MUST(!(n & ~Gone));
    for (j = 1; j < N && (Gone >> j & 1 || x[j] == x[0]); ++j);
    if (j == N && n == Gone && x[0] == last)
      break;
    last = x[0];
    usleep(20000);
  }
  for (i = 1; i < N; ++i) {
    if (Gone >> i & 1)
      continue;
    sprintf(b, "diff -r '%s/0' '%s/%d' && cmp '%s/0.log' '%s/%d.log'", Dir, Dir, i, Dir, Dir, i);
    MUST(!system(b));
  }
  return (last);
}

/* a program past its memory ends */
static void
memory(
  void
){
  struct rusage ru;

  getrusage(RUSAGE_SELF, &ru);
#ifdef __APPLE__
  ru.ru_maxrss /= 1024;
#endif
  if (ru.ru_maxrss > 256L * 1024) {
    fprintf(stderr, "past its memory\n");
    _exit(1);
  }
}

static void
fakeEnd(
  void
){
  int i;
  int j;

  for (i = 0; i < (int)(sizeof (P) / sizeof (P[0])); ++i)
    if (P[i].pid > 0)
      bury(P + i);
  if (Real) {
    /* one that stopped has gone, with its own status and its reason; the
     * others ask for the end and end alike */
    for (i = 0; i < N; ++i)
      if (!((Killed | Gone | Asked) >> i & 1))
        kill(Seats[i].pid, SIGINT);
    for (i = 0; i < N; ++i) {
      char b[512];
      int st;

      if (Killed >> i & 1)
        continue;
      MUST(waitpid(Seats[i].pid, &st, 0) == Seats[i].pid && WIFEXITED(st) && WEXITSTATUS(st) == (Gone >> i & 1 ? 2 : 0));
      Seats[i].pid = 0;
      if (Gone >> i & 1) {
        sprintf(b, "grep -q STOPPED '%s/%d.err'", Dir, i);
        MUST(!system(b));
      }
    }
    for (j = 0; (Killed | Gone) >> j & 1; ++j);
    for (i = j; i < N; ++i)
      if (!((Killed | Gone) >> i & 1)) {
        char b[2048];

        sprintf(b, "grep -q ': ended, ' '%s/%d.err' && cmp '%s/%d.log' '%s/%d.log' && diff -r '%s/%d' '%s/%d'", Dir, i, Dir, j, Dir, i, Dir, j, Dir, i);
        MUST(!system(b));
      }
    if (Relay.pid > 0)
      bury(&Relay);
    bury(&Watch);
    Asked = 0;
    return;
  }
  tell(&Fake, "quit");
  MUST(waitpid(Fake.pid, &i, 0) == Fake.pid && WIFEXITED(i) && !WEXITSTATUS(i));
}
