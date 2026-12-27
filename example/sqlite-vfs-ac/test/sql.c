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
 * sql: SQLite over the seats, by processes told one statement at a time.
 *
 *   sql scene journal_mode knobs dir [first [step [points]]]
 *
 * diff  one schedule played twice, by processes on one host with SQLite's
 *       own VFS and by processes spread over the seats: every answer and
 *       the databases left are the same.  first seeds its random part
 * kill  a writer is killed as the first, then each step'th later, of its
 *       seat's proposals lands, a call or an answer's confirming, until
 *       its commit is done or that many points
 * cut   the writer's seat is cut there instead.  Another writer, with its
 *       own journal, is at work when the seat is healed, and then ends or
 *       is killed itself
 * kill2, cut2   the same, and gone2 below, each commit in two databases: a
 *       trigger writes in the second what is written in the first, so both
 *       journals name a super-journal, and a commit seen in one shows
 * cost  the positions a read and a write take, and none more come after
 * hurt  seat 2's copy or disk goes bad as Bad[step] says, and a process at
 *       seat first meets it: seat 2 stops, its processes have errors and
 *       never what is not so, and the others go on
 * all   every seat's disk fails alike as All[first] says: none stops, the
 *       process has the error, and the next small write is done
 * lie   t seats' proposals carry false hashes: none stops
 * uri   what a database's URI may say: no socket, one with no seat, the
 *       right one after it, another seat's, and SQLite's shell by it
 *
 * wal   WAL mode in exclusive locking mode, all a version 1 VFS has of it: a
 *       connection holds the file, others are busy, and one not in that
 *       mode cannot open it; then its process is killed, or with first 1
 *       its seat cut, and the next reads every commit and none begun
 *
 * On a real chain alone, each with the one seat gone that n = 4 allows:
 *
 * gone  a writer's seat is killed at its first'th write to the database
 *       under EXCLUSIVE, or in gone2 with its super-journal made: the others undo what it began, and go on
 * away  a writer's seat, its journal hot, is cut off, by a relay or with
 *       first 1 by stopping its process, and comes back after the others
 *       have undone that and written: its process is refused until it has
 *       unlocked, and then goes on
 * other seat 3 has other files at the go, or with first 1 two have, and
 *       none starts; then sqlite3_rsync brings them to seat 0's, and all do
 * three seats at t = 0: they work; and one's damaged file, which no seat can
 *       say whose is right, stops them all
 * end   a seat is asked for the end while its process has a write begun:
 *       that is undone and the others go on; then the rest are asked, all
 *       of them end alike, and the next deal starts from their files
 *
 * In kill and cut every row carries the number of the transaction that
 * wrote it, so a commit seen in part shows.
 */

#ifdef __linux__
#define _DEFAULT_SOURCE
#endif

#include <sys/time.h>
#include <time.h>
#include "drive.h"

static const char *Mode;
static char R[4096];                    /* the last answer */
static int Ms = 60000;                  /* the longest wait for one */

/* a process at a seat, with seat -1 on dir/ref by SQLite alone, or with
 * seat N one that has no VFS of ours until it loads it.  Told
 * a line it answers one: the extended result, a hash of the rows, and the
 * rows as far as they fit
 *   o name    open         c    close
 *   n name    open, the name as it is
 *   l file    load the extension, as SQLite's documentation has it
 *   x sql     execute      f sql  a forked child opens db and executes */
static void
client(
  struct proc *p
 ,int seat
){
  static char line[4096];
  char row[1024];
  char uri[2048];
  sqlite3 *db;
  sqlite3_stmt *st;
  const char *z;
  const char *q;
  unsigned long h;
  pid_t kid;
  int rc;
  int i;
  int n;

  if (spawn(p))
    return;
  if (seat < 0) {
    sprintf(line, "%s/ref", Dir);
    if (chdir(line))
      _exit(1);
  } else if (seat < N && sqlite3_register_acvfs(0) != SQLITE_OK)
    _exit(1);
  db = 0;
  while (fgets(line, sizeof (line), stdin)) {
    line[strcspn(line, "\n")] = 0;
    rc = 0;
    h = 5381;
    n = 0;
    row[0] = 0;
    kid = 0;
    if (*line == 'f') {
      fflush(stdout);
      if ((kid = fork())) {
        waitpid(kid, 0, 0);
        continue;
      }
      alarm(Limit);
    }
    if (*line == 'o' || *line == 'f' || *line == 'n') {
      z = *line == 'f' ? "db" : line + 2;
      if (seat >= 0 && *line != 'n') {
        sprintf(uri, "file:%s?vfs=acvfs&socket=%s/%d.sock", z, Dir, seat);
        z = uri;
      }
      rc = sqlite3_open_v2(z, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, 0);
      sqlite3_extended_result_codes(db, 1);
    } else if (*line == 'l') {
      if (!(rc = sqlite3_open(":memory:", &db)) &&
       !(rc = sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 1, (int *)0)))
        rc = sqlite3_load_extension(db, line + 2, 0, 0);
      sqlite3_close(db);
      db = 0;
    } else if (*line == 'c') {
      rc = sqlite3_close(db);
      db = 0;
    }
    for (z = line + 2; (*line == 'x' || *line == 'f') && !rc && *z; z = q) {
      if ((rc = sqlite3_prepare_v2(db, z, -1, &st, &q)))
        break;
      while ((rc = sqlite3_step(st)) == SQLITE_ROW)
        for (i = 0; i < sqlite3_column_count(st); ++i) {
          z = (const char *)sqlite3_column_text(st, i);
          n += sprintf(row + n, "%.*s|", n > 900 ? 0 : 100, z ? z : "null");
          if (n > 900)
            n = 900;
          for (; z && *z; ++z)
            h = (h * 33 ^ *(const unsigned char *)z) & 0xffffffff;
        }
      rc = sqlite3_finalize(st);
      memory();
    }
    /* an integrity check's row may be several lines */
    for (i = 0; row[i]; ++i)
      if (row[i] == '\n')
        row[i] = '/';
    printf("%d %lx %s\n", rc, h, row);
    if (*line == 'f') {
      if (db)
        sqlite3_close(db);
      _exit(0);
    }
  }
  _exit(0);
}

/* the result of a line told, its answer in R */
static int
told(
  struct proc *p
 ,const char *s
){
  tell(p, s);
  MUST(hears(p, R, sizeof (R), Ms));
  return (atoi(R));
}

/* the one number every row carries, asked until it is answered */
static int Again;
static int Two;                         /* a second database: 1 to be made, 2 made */
static int Super;                       /* a super-journal was there at the kill or cut */

static int
seen(
  struct proc *p
){
  int n;
  int g;
  int i;

  for (i = 0; told(p, Two ? "x SELECT count(DISTINCT g), min(g), count(*)/2 FROM (SELECT g FROM t UNION ALL SELECT g FROM t2)"
   : "x SELECT count(DISTINCT g), min(g), count(*) FROM t"); ++i) {
    MUST(i < 100);
    ++Again;
  }
  n = g = 0;
  MUST(sscanf(R, "%*d %*s %d|%d|40|", &n, &g) == 2);
  MUST(n == 1);
  /* a read refused in its course it tells as a row, not a result */
  for (i = 0; told(p, "x PRAGMA integrity_check") || strstr(R, "error code=10/") || strstr(R, "error code=10|"); ++i) {
    MUST(i < 100);
    ++Again;
  }
  if (!strstr(R, " ok|"))
    fprintf(stderr, "%s\n", R);
  MUST(strstr(R, " ok|"));
  return (g);
}

#define TRIGGER "x CREATE TEMP TRIGGER IF NOT EXISTS w AFTER UPDATE ON main.t BEGIN UPDATE t2 SET g=new.g, s=new.s WHERE i=new.i; END"

/* is one there now, at seat 1 */
static int
super(
  void
){
  char b[512];

  sprintf(b, "ls '%s/1' | grep -q 'db-mj'", Dir);
  return (!system(b));
}

/* a process ready to read and write t, spilling as it goes */
static void
worker(
  struct proc *p
 ,int seat
){
  char b[256];
  int i;

  client(p, seat);
  MUST(!told(p, "o db"));
  for (i = 0; Two && told(p, "x ATTACH 'db2' AS two"); ++i)
    MUST(i < 100);
  sprintf(b, "x PRAGMA busy_timeout=20000; PRAGMA cache_size=4; %sPRAGMA journal_mode=%s", Two ? "PRAGMA two.cache_size=4; " : "", Mode);
  for (i = 0; told(p, b); ++i)
    MUST(i < 100);
  for (i = 0; Two > 1 && told(p, TRIGGER); ++i)
    MUST(i < 100);
}

/* a write at p done, if it takes many tries; what c then reads */
static int
wrote(
  struct proc *p
 ,struct proc *c
 ,int g
){
  int v;
  int i;

  for (v = g, i = 0; v == g; ++i) {
    MUST(i < 100);
    if (told(p, "x BEGIN; UPDATE t SET g=g+1, s=substr(s,2)||'x'; COMMIT"))
      (void)told(p, "x ROLLBACK");
    v = seen(c);
  }
  MUST(v == g + 1);
  return (v);
}

/* milliseconds from the last call */
static double
lap(
  void
){
  static struct timeval was;
  struct timeval now;
  double d;

  gettimeofday(&now, 0);
  d = (now.tv_sec - was.tv_sec) * 1000.0 + (now.tv_usec - was.tv_usec) / 1000.0;
  was = now;
  return (d);
}

/* what goes bad at a seat, and whether a read meets it, or only a write */
enum { FLIP, PAGE, SHORT, COMMIT, EXCLUSIVE, IMMEDIATE, READ, WRITES, SYNC, FULL };
static const char Meets[] = "rrrrrwrwww";

/* each row, short: what is left of s shows what it should not hold */
#define ROWS "x SELECT i, trim(s, '0x') FROM t"

/* what fails at all, the first number to fake's "fail", and the answer */
static const struct { int op; long past; int rc; } All[] = {
  {4, 65536, SQLITE_FULL}, {1, 0, SQLITE_IOERR_READ}, {2, 0, SQLITE_IOERR_WRITE}, {3, 0, SQLITE_IOERR_FSYNC}
};

#define WRITE "UPDATE t SET g=g+1, s=substr(s,2)||'x'"

static const char *const Plan[] = {
  "0o db", "1o db", "2o db", "3o db", "4o db", "5o db"
 ,"0x PRAGMA page_size=1024", "0x PRAGMA journal_mode=%s", "1x PRAGMA journal_mode=%s", "2x PRAGMA journal_mode=%s"
 ,"3x PRAGMA journal_mode=%s", "4x PRAGMA journal_mode=%s", "5x PRAGMA journal_mode=%s"
 ,"0x CREATE TABLE a(i INTEGER PRIMARY KEY, v, s)", "1x CREATE INDEX av ON a(v)"
 ,"2x INSERT INTO a VALUES(1,10,'one'),(2,20,'two')", "3x SELECT * FROM a"
  /* readers beside a writer, then in its way */
 ,"0x BEGIN", "0x SELECT count(*) FROM a", "1x BEGIN IMMEDIATE", "1x INSERT INTO a VALUES(3,30,'three')"
 ,"2x SELECT * FROM a", "2x INSERT INTO a VALUES(4,40,'four')", "4x BEGIN IMMEDIATE", "1x COMMIT"
 ,"3x SELECT * FROM a", "0x SELECT * FROM a", "1x COMMIT", "0x COMMIT", "1x COMMIT", "3x SELECT * FROM a"
 ,"0x BEGIN EXCLUSIVE", "4x SELECT * FROM a", "5x INSERT INTO a VALUES(5,50,'five')", "0x ROLLBACK", "4x SELECT * FROM a"
  /* a read that would write and may not wait */
 ,"0x BEGIN", "1x BEGIN", "0x SELECT * FROM a", "1x SELECT * FROM a", "0x UPDATE a SET v=v+1", "1x UPDATE a SET v=v+1"
 ,"0x COMMIT", "1x ROLLBACK", "0x COMMIT", "2x SELECT * FROM a"
  /* spilling, and back */
 ,"3x PRAGMA cache_size=4", "3x BEGIN"
 ,"3x WITH c(n) AS (VALUES(10) UNION ALL SELECT n+1 FROM c WHERE n<70) INSERT INTO a SELECT n,n*7%%13,hex(zeroblob(400)) FROM c"
 ,"4x SELECT count(*) FROM a", "3x SAVEPOINT p", "3x DELETE FROM a WHERE i%%2", "3x ROLLBACK TO p"
 ,"3x UPDATE a SET s=s||s WHERE i>40", "3x ROLLBACK", "4x SELECT count(*), sum(length(s)) FROM a"
 ,"3x WITH c(n) AS (VALUES(10) UNION ALL SELECT n+1 FROM c WHERE n<70) INSERT INTO a SELECT n,n*7%%13,hex(zeroblob(400)) FROM c"
 ,"5x INSERT INTO a VALUES(100,1,zeroblob(90000))", "0x SELECT i,v,length(s) FROM a ORDER BY v,i"
 ,"1x SELECT * FROM a WHERE nosuch", "1x INSERT INTO a VALUES(100,1,1)"
  /* a child of a process with it open, and of one with it closed */
 ,"2f INSERT INTO a VALUES(200,2,'child'); SELECT count(*) FROM a", "2x SELECT count(*) FROM a", "2c", "2f SELECT sum(v) FROM a"
 ,"2o db", "2x SELECT max(i) FROM a", "0x DELETE FROM a WHERE i BETWEEN 20 AND 60"
 ,"0x BEGIN", "0x SELECT 1 FROM a", "1x VACUUM", "0x COMMIT", "1x VACUUM", "0x PRAGMA integrity_check", "0x PRAGMA page_count"
  /* two databases in one commit */
 ,"4x ATTACH 'db2' AS two", "5x ATTACH 'db2' AS two", "4x CREATE TABLE two.b(i INTEGER PRIMARY KEY, v)"
 ,"4x BEGIN; INSERT INTO a VALUES(300,3,'both'); INSERT INTO two.b VALUES(1,300)", "5x SELECT count(*) FROM two.b"
 ,"4x COMMIT", "5x SELECT a.i,b.i FROM a JOIN two.b ON b.v=a.i", "5x BEGIN; SELECT * FROM two.b"
 ,"4x BEGIN; DELETE FROM a WHERE i=300; DELETE FROM two.b", "4x COMMIT", "5x SELECT * FROM two.b", "5x COMMIT", "4x COMMIT"
 ,"5x SELECT count(*) FROM two.b", "4x DETACH two", "5x DETACH two"
};

/* the schedule's random part: what a process may be told */
static const char *const Any[] = {
  "x BEGIN", "x BEGIN IMMEDIATE", "x COMMIT", "x COMMIT", "x ROLLBACK", "x SAVEPOINT s", "x ROLLBACK TO s", "x RELEASE s"
 ,"x SELECT count(*), sum(v), sum(length(s)) FROM a", "x SELECT i, v FROM a ORDER BY v, i LIMIT 9"
 ,"x INSERT INTO a(v,s) SELECT %d, hex(zeroblob(%d))", "x INSERT INTO a(v,s) SELECT %d, hex(zeroblob(%d))"
 ,"x UPDATE a SET v=v+%d WHERE i%%7=%d%%7", "x DELETE FROM a WHERE i%%%d=%d%%5", "x PRAGMA cache_size=%d"
 ,"f UPDATE a SET v=v+%d WHERE i<%d", "x PRAGMA integrity_check"
};

int
main(
  int argc
 ,char *argv[]
){
  static char (*ans)[4096];
  char b[4096];
  char want[4096];
  sqlite3 *db;
  FILE *f;
  struct proc *w;
  struct proc *c;
  struct proc *d;
  unsigned long u;
  unsigned long y;
  unsigned int r;
  int first;
  int step;
  int points;
  int again;
  int any;
  int hot;
  int back;
  int e;
  int g;
  int i;
  int k;
  int n;
  int v;

  if (argc < 5)
    return (2);
  Mode = argv[2];
  Dir = argv[4];
  first = argc > 5 ? atoi(argv[5]) : 1;
  step = argc > 6 ? atoi(argv[6]) : 1;
  points = argc > 7 ? atoi(argv[7]) : -1;
  again = hot = back = 0;
  setvbuf(stdout, 0, _IOLBF, 0);

  if (!strcmp(argv[1], "other")) {
    Ms = 600000;
    MUST(!mkdir(Dir, 0700));
    for (i = 0; i < 4; ++i) {
      sprintf(b, "%s/%d", Dir, i);
      MUST(!mkdir(b, 0700));
      strcat(b, "/db");
      MUST(!sqlite3_open(b, &db));
      MUST(!sqlite3_exec(db, i > 2 - first ? "CREATE TABLE t(i,g,s);INSERT INTO t VALUES(1,8,'')"
                         : "CREATE TABLE t(i,g,s);INSERT INTO t VALUES(1,7,'')", 0, 0, 0));
      MUST(!sqlite3_close(db));
    }
    realStart(argv[3], 15, 0);
    bury(&Watch);
    /* each says which of its files are not the same */
    sprintf(b, "test $(cat '%s/0.err' '%s/3.err' | sed -n 's/.*starts from \\([0-9a-f]* db\\)$/\\1/p' | sort -u | wc -l) -eq 2",
            Dir, Dir);
    MUST(!system(b));
    sprintf(b, "grep -q 'Alike are seats 0 1%s\\.' '%s/3.err'", first ? "; 2 3" : " 2; 3", Dir);
    MUST(!system(b));
    for (i = 3 - first; i < 4; ++i) {
      sprintf(b, "./sqlite3_rsync '%s/0/db' '%s/%d/db'", Dir, Dir, i);
      MUST(!system(b));
      /* a copy by it is not its origin, in the header */
      sprintf(b, "cmp -s '%s/0/db' '%s/%d/db'", Dir, Dir, i);
      MUST(system(b));
    }
    realStart(argv[3], 0, 0);
    for (i = 0; i < 4; ++i) {
      client(P + i, i);
      MUST(!told(P + i, "o db") && !told(P + i, "x SELECT g FROM t") && strstr(R, " 7|"));
    }
    MUST(!told(P, "x UPDATE t SET g=9"));
    MUST(!told(P + 1, "x SELECT g FROM t") && strstr(R, " 9|"));
    printf("%lu positions, none started, then all alike\n", settle());
    goto end;
  }

  if ((!strcmp(argv[1], "away") && !first) || (!strcmp(argv[1], "wal") && first && *argv[3] == '-'))
    realStart(argv[3], 0, 1);
  else
    fakeStart(argv[3]);
  if (Real)
    Ms = 900000;

  if (!strcmp(argv[1], "uri")) {
    client(P, 0);
    MUST(told(P, "n file:db?vfs=acvfs") == SQLITE_CANTOPEN && !told(P, "c"));
    MUST(told(P, "n file:db?vfs=acvfs&socket=") == SQLITE_CANTOPEN && !told(P, "c"));
    MUST(told(P, "n file:db?vfs=acvfs&socket=/none/here") && !told(P, "c"));
    MUST(!told(P, "o db") && !told(P, "x CREATE TABLE t(x); INSERT INTO t VALUES(5)"));
    /* the time is this host's, by whichever routine the VFS below has */
    sprintf(b, "x SELECT abs(strftime('%%s','now')-%ld)<600", (long)time(0));
    MUST(!told(P, b) && strstr(R, " 1|") && !told(P, "c"));
    sprintf(b, "n file:db?vfs=acvfs&socket=%s/1.sock", Dir);
    MUST(told(P, b) == SQLITE_CANTOPEN && !told(P, "c"));
    /* once named, it need not be again; and a plain name is this host's own */
    MUST(!told(P, "n file:db?vfs=acvfs") && !told(P, "x ATTACH 'db2' AS two; CREATE TABLE two.u(x); SELECT x FROM t"));
    MUST(strstr(R, " 5|") && !told(P, "c"));
    sprintf(b, "n %s/own", Dir);
    MUST(!told(P, b) && !told(P, "x CREATE TABLE own(x)") && !told(P, "c"));
    sprintf(b, "%s/own", Dir);
    MUST(!access(b, F_OK));
    /* the same VFS, loaded */
    client(P + 1, N);
    MUST(told(P + 1, "n file:db?vfs=acvfs") == SQLITE_ERROR && !told(P + 1, "c"));
    MUST(!told(P + 1, "l ./acvfs.so"));
    sprintf(b, "n file:db?vfs=acvfs&socket=%s/1.sock", Dir);
    MUST(!told(P + 1, b) && !told(P + 1, "x SELECT x FROM t") && strstr(R, " 5|") && !told(P + 1, "c"));
    sprintf(b, "./sqlite3 'file:db?vfs=acvfs&socket=%s/2.sock' 'INSERT INTO t VALUES(6)' &&"
     " test \"$(./sqlite3 'file:db?vfs=acvfs&socket=%s/3.sock' 'SELECT sum(x) FROM t')\" = 11 &&"
     " test \"$(./sqlite3 'file:db?vfs=acvfs&socket=%s/3.sock' 'SELECT x FROM t LIMIT 0' .vfsname)\" = acvfs/unix &&"
     " test \"$(./sqlite3 '%s/own' .tables)\" = own", Dir, Dir, Dir, Dir);
    MUST(!system(b));
    printf("%lu positions\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "wal")) {
    static const char ex[] = "x PRAGMA locking_mode=EXCLUSIVE; PRAGMA journal_mode=WAL; PRAGMA cache_size=4";

    for (i = 0; i < 3; ++i) {
      client(P + i, i);
      MUST(!told(P + i, "o db"));
    }
    MUST(!told(P, ex) && strstr(R, "wal|"));
    MUST(!told(P, "x CREATE TABLE t(i INTEGER PRIMARY KEY, g)"));
    MUST(!told(P, "x INSERT INTO t WITH c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<200) SELECT i,1 FROM c"));
    MUST(!told(P, "x UPDATE t SET g=2") && !told(P, "x SELECT DISTINCT g FROM t") && strstr(R, " 2|"));
    sprintf(b, "%s/2/db-wal", Dir);
    MUST(!access(b, F_OK));
    MUST((told(P + 1, "x SELECT count(*) FROM t") & 0xff) == SQLITE_BUSY);
    MUST(!told(P, "x BEGIN; UPDATE t SET g=3"));
    if (first) {
      if (Real) {
        tell(&Relay, "cut");
        MUST(hears(&Relay, b, sizeof (b), 5000));
      } else
        tell(&Fake, "cutafter 0 1");
      tell(P, "x COMMIT");
    } else
      bury(P);
    /* the next has it once the lock is lost, and recovers the log */
    for (i = 0; told(P + 1, "x PRAGMA locking_mode=EXCLUSIVE; SELECT DISTINCT g FROM t"); ++i) {
      MUST(i < 100);
      usleep(20000);
    }
    MUST(strstr(R, " exclusive|2|"));
    MUST(!told(P + 1, "x UPDATE t SET g=4"));
    if (first) {
      if (Real) {
        tell(&Relay, "heal");
        MUST(hears(&Relay, b, sizeof (b), 5000));
      } else
        tell(&Fake, "heal 0");
      MUST(hears(P, R, sizeof (R), Ms) && atoi(R));
      (void)told(P, "x ROLLBACK");
      MUST(told(P, "x UPDATE t SET g=5"));
    }
    MUST(!told(P + 1, "x SELECT DISTINCT g FROM t") && strstr(R, " 4|"));
    MUST(!told(P + 1, "c"));
    /* not in that mode, it is no database a version 1 VFS can open */
    client(P + 3, 3);
    MUST(!told(P + 3, "o db"));
    MUST(told(P + 3, "x SELECT DISTINCT g FROM t"));
    printf("not exclusive: %d; ", atoi(R));
    MUST(!told(P + 2, "x PRAGMA locking_mode=EXCLUSIVE; SELECT DISTINCT g FROM t") && strstr(R, " exclusive|4|"));
    MUST(!told(P + 2, "x PRAGMA integrity_check") && strstr(R, " ok|"));
    /* and out of it, it is as any other */
    MUST(!told(P + 2, "x PRAGMA journal_mode=DELETE; PRAGMA locking_mode=NORMAL; SELECT count(*) FROM t"));
    MUST(!told(P + 3, "x SELECT DISTINCT g FROM t") && strstr(R, " 4|"));
    printf("%lu positions, all alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "diff")) {
    n = sizeof (Plan) / sizeof (Plan[0]);
    any = argc > 6 ? step : 150;
    MUST((ans = calloc(n + any, sizeof (*ans))));
    sprintf(b, "%s/ref", Dir);
    MUST(!mkdir(b, 0700));
    for (k = 0; k < 2; ++k) {
      for (i = 0; i < 6; ++i)
        client(P + i, k ? i % N : -1);
      for (r = first, i = 0; i < n + any; ++i) {
        if (i < n) {
          e = Plan[i][0] - '0';
          sprintf(b, Plan[i] + 1, Mode);
        } else {
          r = r * 1103515245 + 12345;
          e = (r >> 16) % 6;
          v = (r >> 20) % 97 + 2;
          r = r * 1103515245 + 12345;
          sprintf(b, Any[(r >> 16) % (sizeof (Any) / sizeof (Any[0]))], v, (r >> 22) % 900 + 2);
        }
        (void)told(P + e, b);
        if (!k) {
          strcpy(ans[i], R);
          ++*(atoi(R) ? &again : &hot);
        } else if (strcmp(ans[i], R)) {
          fprintf(stderr, "step %d, process %d: %s\nalone: %s\nseats: %s\n", i, e, b, ans[i], R);
          MUST(!"the same answer");
        }
      }
      for (i = 0; i < 6; ++i) {
        (void)told(P + i, "x ROLLBACK");
        MUST(!told(P + i, "c"));
        bury(P + i);
      }
    }
    printf("%d answers the same, %d of them errors; ", again + hot, again);
    u = settle();
    sprintf(b, "cmp '%s/ref/db' '%s/0/db' && cmp '%s/ref/db2' '%s/0/db2'", Dir, Dir, Dir, Dir);
    MUST(!system(b));
    printf("%lu positions\n", u);
    goto end;
  }

  Two = !strcmp(argv[1], "kill2") || !strcmp(argv[1], "cut2") || !strcmp(argv[1], "gone2");
  if (Two)
    argv[1][strlen(argv[1]) - 1] = 0;
  w = P;
  c = P + 1;
  d = P + 2;
  worker(d, 2);
  while (told(d, "x PRAGMA page_size=1024; CREATE TABLE IF NOT EXISTS t(i INTEGER PRIMARY KEY, g, s)"))
    MUST(++again < 100);
  /* small rows in gone2: undone with a seat gone, and both databases */
  sprintf(b, "x INSERT INTO t WITH c(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM c WHERE n<40) SELECT n,0,hex(zeroblob(%d)) FROM c",
   Two && !strcmp(argv[1], "gone") ? 5 : 150);
  while (told(d, b))
    MUST(++again < 100);
  if (Two) {
    while (told(d, "x PRAGMA two.page_size=1024; CREATE TABLE IF NOT EXISTS two.t2(i INTEGER PRIMARY KEY, g, s)"))
      MUST(++again < 100);
    while (told(d, "x INSERT INTO t2 SELECT * FROM t"))
      MUST(++again < 100);
    while (told(d, TRIGGER))
      MUST(++again < 100);
    Two = 2;
  }
  g = 0;
  worker(w, 0);
  worker(c, 1);
  /* with a seat gone a position takes its patience: only w spills */
  if (Real)
    MUST(!told(c, "x PRAGMA cache_size=100") && !told(d, "x PRAGMA cache_size=100")
     && (!Two || (!told(c, "x PRAGMA two.cache_size=100") && !told(d, "x PRAGMA two.cache_size=100"))));

  if (!strcmp(argv[1], "cost")) {
    MUST(!told(w, "x SELECT g FROM t WHERE i=1"));
    u = settle();
    MUST(!told(w, "x SELECT g FROM t WHERE i=1"));
    y = settle();
    printf("a read %lu positions, ", y - u);
    MUST(!told(w, "x UPDATE t SET g=g+1 WHERE i=1"));
    u = settle();
    MUST(!told(w, "x UPDATE t SET g=g+1 WHERE i=1"));
    y = settle();
    printf("a write of one row %lu\n", y - u);
    /* the last answer is confirmed: nobody has a reason to go on */
    usleep(1000000);
    MUST(settle() == y);
    goto end;
  }

  if (!strcmp(argv[1], "gone")) {
    MUST(Real);
    /* seat 1's log shows the writer's EXCLUSIVE land, then its writes; or of
     * two databases the super-journal made, then its writes to any file */
    sprintf(b, "%s/1.log", Dir);
    MUST((f = fopen(b, "r")) && !fseek(f, 0, SEEK_END));
    tell(w, "x BEGIN; " WRITE "; COMMIT");
    for (u = 0, k = first; k; ) {
      unsigned long x[5];
      long at;

      at = ftell(f);
      if (!fgets(b, sizeof (b), f) || !strchr(b, '\n')) {
        MUST(!fseek(f, at, SEEK_SET));
        usleep(1000);
        continue;
      }
      if (sscanf(b, "%*u %lu %*u %lu %lu %lu %lu", x, x + 1, x + 2, x + 3, x + 4) != 5 || x[0])
        continue;
      if (Two ? x[2] == 1 && x[3] & SQLITE_OPEN_SUPER_JOURNAL : x[2] == 8 && x[3] == SQLITE_LOCK_EXCLUSIVE && !x[4])
        u = x[1];
      else if (u && (Two || x[1] == u) && x[2] == 4)
        --k;
      MUST(!u || x[2] != 11);
    }
    fclose(f);
    kill(Seats[0].pid, SIGKILL);
    MUST(waitpid(Seats[0].pid, 0, 0) == Seats[0].pid);
    Seats[0].pid = 0;
    Killed = 1;
    (void)lap();
    MUST(!Two || super());
    MUST(hears(w, R, sizeof (R), 5000) && atoi(R));
    MUST(seen(c) == g);
    printf("undone and checked in %.0f s, ", lap() / 1000);
    g = wrote(d, c, g);
    printf("the next write and its check %.0f s, ", lap() / 1000);
    /* the writer's lock went, and a process of another seat ended its
     * journal: deleted it, where that is how one ends */
    sprintf(b, "grep -q '^[0-9]* 0 [0-9]* [0-9]* 0 1 0$' '%s/1.log'",
            Dir);
    MUST(!system(b));
    sprintf(b, "grep -q '^[0-9]* [12] [0-9]* 0 11 [0-9]* 0$' '%s/1.log'", Dir);
    if (!strcmp(Mode, "delete"))
      MUST(!system(b));
    printf("%lu positions, the others alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "away")) {
    MUST(Real);
    /* spilled: EXCLUSIVE, and its journal hot */
    MUST(!told(w, "x BEGIN; " WRITE));
    (void)settle();
    sprintf(b, "%s/1/db-journal", Dir);
    MUST(!access(b, F_OK));
    if (first)
      kill(Seats[0].pid, SIGSTOP);
    else {
      tell(&Relay, "cut");
      MUST(hears(&Relay, b, sizeof (b), 5000));
      /* it runs on, and does not know */
      tell(w, "x COMMIT");
    }
    (void)lap();
    MUST(seen(c) == g);
    printf("undone and checked in %.0f s, ", lap() / 1000);
    MUST(!told(c, "x " WRITE));
    ++g;
    printf("the next write %.0f s; ", lap() / 1000);
    /* c is in the middle of another */
    MUST(!told(c, "x BEGIN; " WRITE));
    if (first) {
      kill(Seats[0].pid, SIGCONT);
      tell(w, "x COMMIT");
    } else {
      MUST(!hears(w, R, sizeof (R), 1));
      tell(&Relay, "heal");
      MUST(hears(&Relay, b, sizeof (b), 5000));
    }
    (void)lap();
    MUST(hears(w, R, sizeof (R), Ms) && atoi(R));
    printf("back: refused, %d, after %.0f s; ", atoi(R), lap() / 1000);
    (void)told(w, "x ROLLBACK");
    MUST(!told(c, "x COMMIT"));
    ++g;
    MUST(seen(w) == g);
    g = wrote(w, c, g);
    MUST(seen(d) == g);
    printf("%lu positions, all alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "end")) {
    MUST(Real);
    MUST(!told(w, "x BEGIN; " WRITE));
    (void)settle();
    sprintf(b, "%s/1/db-journal", Dir);
    MUST(!access(b, F_OK));
    kill(Seats[0].pid, SIGINT);
    Asked = 1;
    MUST(told(w, "x COMMIT"));
    /* one is not more than t: it stays, and the others work */
    MUST(seen(c) == g);
    g = wrote(d, c, g);
    (void)settle();
    /* and a write begun as the chain ends is left to the next */
    MUST(!told(c, "x BEGIN; " WRITE));
    fakeEnd();
    MUST(!access(b, F_OK));
    realStart(argv[3], 0, 0);
    worker(w, 0);
    MUST(seen(w) == g);
    worker(c, 1);
    g = wrote(c, w, g);
    printf("ended alike, and dealt again: %lu positions, all alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "three")) {
    MUST(Real && N == 3);
    g = wrote(w, c, g);
    g = wrote(d, w, g);
    (void)settle();
    sprintf(b, "%s/2/db", Dir);
    MUST((f = fopen(b, "r+")) && !fseek(f, 5 * 1024 + 700, SEEK_SET));
    for (i = 0; i < 1024; ++i)
      MUST(putc(i * 7 & 0xff, f) != EOF);
    MUST(!fclose(f));
    client(P + 3, 0);
    MUST(told(P + 3, "o db") || told(P + 3, ROWS));
    Gone = 7;
    printf("at t = 0 all work, and all stop at a difference\n");
    goto end;
  }

  if (!strcmp(argv[1], "hurt")) {
    g = wrote(w, c, g);
    client(P + 3, first);
    MUST(!told(P + 3, "o db"));
    while (told(P + 3, ROWS))
      MUST(++again < 100);
    strcpy(want, R);
    bury(P + 3);
    client(P + 3, first);
    MUST(!told(P + 3, "o db"));
    (void)settle();
    sprintf(b, "%s/2/db", Dir);
    db = 0;
    if (step <= SHORT) {
      MUST((f = fopen(b, "r+")) && !fseek(f, 5 * 1024 + 700, SEEK_SET));
      if (step == FLIP) {
        n = getc(f);
        MUST(n == '0' && !fseek(f, -1, SEEK_CUR) && putc(n ^ 1, f) != EOF);
      } else if (step == PAGE)
        for (i = 0; i < 1024; ++i)
          MUST(putc(i * 7 & 0xff, f) != EOF);
      else
        MUST(!ftruncate(fileno(f), 5 * 1024));
      MUST(!fclose(f));
    } else if (step <= IMMEDIATE) {
      MUST(!sqlite3_open(b, &db));
      MUST(!sqlite3_exec(db, step == COMMIT ? "UPDATE t SET s='not so' WHERE i=20" : step == EXCLUSIVE
                         ? "BEGIN EXCLUSIVE" : "BEGIN IMMEDIATE", 0, 0, 0));
    } else {
      sprintf(b, "fail 2 %d 0", step - READ + 1);
      tell(&Fake, b);
    }
    Gone = 4;
    if (Meets[step] == 'r')
      for (i = 0;; ++i) {
        MUST(i < 100);
        n = told(P + 3, ROWS);
        /* the rows before an error, if any, are true ones */
        k = strlen(strchr(strchr(R, ' ') + 1, ' ') + 1);
        MUST(!strncmp(strchr(strchr(R, ' ') + 1, ' ') + 1, strchr(strchr(want, ' ') + 1, ' ') + 1, k));
        if (!n) {
          MUST(first != 2 && !strcmp(R, want));
          break;
        }
        if (first == 2)
          break;
      }
    else if (first == 2) {
      MUST(told(P + 3, "x UPDATE t SET g=g+1"));
    } else
      g = wrote(P + 3, c, g);
    /* seat 2's own have errors, at once, one that comes later too */
    tell(d, "x SELECT s FROM t");
    MUST(hears(d, R, sizeof (R), 5000) && atoi(R));
    client(P + 4, 2);
    tell(P + 4, "o db");
    MUST(hears(P + 4, R, sizeof (R), 5000) && atoi(R));
    sprintf(b, "%s/2.sock", Dir);
    MUST(access(b, F_OK));
    for (i = 0; i < 2 - Real; ++i) {
      g = wrote(w, c, g);
      g = wrote(c, w, g);
    }
    if (db)
      sqlite3_close(db);
    printf("%lu positions, the others alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "all")) {
    g = wrote(w, c, g);
    (void)settle();
    for (i = 0; i < N; ++i) {
      sprintf(b, "fail %d %d %ld", i, All[first].op, All[first].past);
      tell(&Fake, b);
    }
    MUST(told(w, "x INSERT INTO t SELECT i+1000,g,hex(zeroblob(2000)) FROM t") == All[first].rc);
    (void)told(w, "x ROLLBACK");
    /* a full disk stays full */
    for (i = 0; i < N && All[first].op != 4; ++i) {
      sprintf(b, "fail %d 0 0", i);
      tell(&Fake, b);
    }
    MUST(seen(c) == g);
    MUST(!told(w, "x UPDATE t SET g=g+1"));
    MUST(seen(c) == g + 1 && seen(d) == g + 1);
    printf("%lu positions, all alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "lie")) {
    /* the liars come first in a link */
    for (k = 1; k <= 3; ++k) {
      for (i = 0; i < (N - 1) / 3; ++i) {
        sprintf(b, "lie %d %d", i, k);
        tell(&Fake, b);
      }
      g = wrote(d, w, g);
      g = wrote(c, d, g);
      g = wrote(w, c, g);
      (void)settle();
    }
    printf("%lu positions, all alike\n", settle());
    goto end;
  }

  if (!strcmp(argv[1], "kill")) {
    for (k = first; points--; k += step) {
      sprintf(b, "killafter 0 %d %d", k, (int)w->pid);
      tell(&Fake, b);
      tell(w, "x BEGIN; " WRITE "; COMMIT");
      n = hears(w, R, sizeof (R), 60000);
      tell(&Fake, "killafter 0 0 0");
      e = n ? atoi(R) : -1;
      Super += Two && super();
      bury(w);
      /* read at another seat, or at its own */
      v = seen(k / step % 2 ? c : d);
      MUST(v == g || v == g + 1);
      MUST(e || v == g + 1);
      ++*(v == g ? &back : &hot);
      g = v;
      if (!e)
        break;
      worker(w, 0);
      MUST(seen(w) == g);
    }
    printf("killed as %d.. of its proposals landed: %d undone, %d done; asked again %d, a super-journal there %d\n", k, back, hot, Again, Super);
    (void)settle();
    goto end;
  }

  if (!strcmp(argv[1], "cut")) {
    for (k = first; points--; k += step) {
      sprintf(b, "cutafter 0 %d", k);
      tell(&Fake, b);
      tell(w, "x BEGIN; " WRITE "; COMMIT");
      for (i = 0; !(n = hears(w, R, sizeof (R), 5)); ++i) {
        MUST(i < 12000);
        tell(&Fake, "iscut 0");
        MUST(hears(&Fake, b, sizeof (b), 20000));
        if (*b == '1')
          break;
      }
      if (n) {
        tell(&Fake, "cutafter 0 0");
        /* done with no cut, or the cut came with its answer on the way */
        tell(&Fake, "heal 0");
        e = atoi(R);
        v = seen(c);
        MUST(v == g + 1 || (e && v == g));
        g = v;
        if (!e)
          break;
        (void)told(w, "x ROLLBACK");
        continue;
      }
      Super += Two && super();
      v = seen(c);
      MUST(v == g || v == g + 1);
      ++*(v == g ? &back : &hot);
      /* c is at work, its journal beside a database written in part */
      while (told(c, "x BEGIN; " WRITE)) {
        MUST(++again < 100);
        (void)told(c, "x ROLLBACK");
      }
      tell(&Fake, "heal 0");
      MUST(hears(w, R, sizeof (R), 60000));
      e = atoi(R);
      MUST(e || v == g + 1);
      (void)told(w, "x ROLLBACK");
      g = v;
      if (k / step % 2) {
        bury(c);
        MUST(seen(d) == g);
        worker(c, 1);
      } else {
        e = told(c, "x COMMIT");
        v = seen(d);
        MUST(v == g + 1 || (e && v == g));
        if (e)
          (void)told(c, "x ROLLBACK");
        g = v;
      }
      MUST(seen(w) == g);
    }
    printf("cut as %d.. of its proposals landed: %d undone, %d done; asked again %d, a super-journal there %d\n", k, back, hot, Again + again, Super);
    (void)settle();
    goto end;
  }
  return (2);

end:
  fakeEnd();
  return (0);
}
