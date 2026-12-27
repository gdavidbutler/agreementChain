# sqlite-vfs-ac

Generated with Claude Code (https://claude.ai/code)

## What this is

SQLite on several hosts, each with its own copy of the same database, every copy given the same operations in the same order. An application on any of the hosts opens the database with SQLite, reads it and writes it, much as if all of them ran on one host and shared one file. With n hosts, up to t of them (n > 3t) may crash, be cut off, or have a disk fail, and the rest carry on. Not even a host that has been taken over can make the others' copies differ, though it can still use the database as any of them can.

It is also a worked example of [agreementChain](../../README.md), which does the hard part. That library gives an application one thing: a log of messages that every correct host holds alike, with no leader. This shows what an ordinary program, one never designed to be distributed, needs added to stand on such a log. SQLite itself is not changed.

If you know SQLite and not agreementChain, read [`atomiccommit.md`](atomiccommit.md) first. It follows a commit through several hosts in SQLite's own terms.

## Why it is small

SQLite never touches a disk itself. It asks a VFS, a table of routines such as open, read, write, sync and lock, and on UNIX the one that comes with it is named "unix". Several processes on one host share a database because the kernel under that VFS gives them two things: one order for their calls, and one file for the calls to land on.

agreementChain gives the first. The second follows: if every host starts with the same file and makes the same calls on it in the same order, then every host has the same file.

```
application processes, any number, short-lived, may fork
  SQLite
  this VFS, linked in
    | a local socket
one seat process a host, long-lived  <-> agreementChain <->  the other seats
  SQLite's own "unix" VFS
  this host's own copy of the files
```

So this VFS does no file work. It hands each call to the host's seat, the long-lived process that is one member of the chain. The seat proposes the call, and once the chain has delivered it, every seat makes it on its own copy through SQLite's own "unix" VFS. The seat that proposed it answers its process with what its own VFS said.

Everything SQLite's authors learned about files, syncs and locks stays where it was. This code does not know which locks are compatible or what is in a page, and does not predict what a call will answer. Where SQLite asks about the host and not the file, the size of a disk's sector say, the answer is a constant, the same everywhere.

**It deliberately does not** put the network where SQLite's own advice would, between the application and SQLite. Far less would cross it there. But the application would then be the client of a server and no longer a program that calls SQLite, and it would have to be changed. Under SQLite, the network costs more and the application goes on calling SQLite as it did.

**Nor does it** ship SQL statements, or pages changed, or a journal. Statements give different results on different hosts (`random()`, the time), and pages or journals need code that knows SQLite's formats and must follow them from release to release. The VFS interface is documented, stable, and already the place where SQLite meets the world.

## What an application gets wrong about a chain

These are the choices worth reading if you mean to build something of your own on agreementChain.

**Reads are proposed too.** It is tempting to answer a read from the local copy and send only the writes. But a read under SQLite's shared lock means something only at a point in the order of locks and writes, and this host's copy may be behind that point. A read costs what a write costs here, and there is no second kind of answer to reason about.

**A call left out has not happened.** Agreement is on a subset of what the hosts proposed, and an honest host's proposal can miss one. The seat proposes the same bytes again, and its process waits. It never answers on its own account.

**A lock belongs to a host that is present.** What becomes of a lock whose holder falls silent? Nobody can tell a dead host from a slow one, so a rule that waits for it can wait forever, and a rule with a timer will one day be wrong about a host that was only slow. The chain offers a fact in place of a guess: each link names the hosts that are in it. A host that is not in a link has lost its locks at that link, at every seat, and the others may take them from the next one. It is not a judgment on that host, which may be perfectly honest and only late. When it catches up it reads the same link and learns the same thing, and its process, which still believes it holds the lock, has errors until it lets go, so that it cannot write over the work of whoever holds it now. The journal it left behind is rolled back by the next to open the database, as SQLite does after any crash.

**Agreed is not true.** The chain promises that every seat hears the same thing, not that the thing is so. A host whose disk has failed, or whose copy somebody has edited with another program, makes the same calls and gets other answers. So each seat keeps a running hash of every answer its own VFS has given, and puts it at the head of whatever it proposes. In one link, a hash that more than t seats carry is a correct seat's. A seat that has a different one stops, and where t is not 0 the rest go on. And no process is given an answer until such a hash covers it, so none ever acts on something only a damaged copy said. An error is not a difference: a disk that is full at every host is an answer, `SQLITE_FULL`, as it is on one.

**It does not protect a database from those who may use it.** A program that writes nonsense has written nonsense, on every host alike. SQLite on one host cannot prevent that, and neither can this. A host that has been taken over is such a program: it can write the database, delete it, or take its lock and keep it, and every copy will show the same. The chain orders what each host asks for and vouches for none of it. An application that must not take one host's word needs a rule of its own, and cannot make it from the database alone, which does not say which host wrote a row: one host could write them all. Counting what more than t hosts asked for alike is done on the chain, by an application built on it. agreementChain's README has that under "From agreed to true" and "What agreed leaves to the application".

**Reports arrive in pieces.** The library reports a link and the messages in it separately, each as it is ready, and never reports a host's own message back to it. So a seat keeps what it proposed, waits until a link has everything, and only then makes the calls: links in order, and in each link the hosts in order.

## What it promises, and what it asks

It promises what one host with SQLite on it does, and no more: the same locks, the same `SQLITE_BUSY`, the same recovery after a crash. What it adds is that up to t hosts can be lost. What it takes away is that a process can lose its locks while it runs, because its host was left out of a link. The next call SQLite makes for it, but to let the lock go, then has `SQLITE_IOERR`, and it rolls back and starts its transaction again. (In exclusive locking mode it must first close the database, as below.) A transaction that wrote nothing to the seats' databases may have made no such call. It ends with no error, and what it read was so when it began (in exclusive locking mode it may be older, as below), but it did not keep others from writing. The error is the whole process's: until each of its connections that lost a lock has ended its transaction, or in that mode closed its database, the others have the error too, on any of the seats' databases.

In return:

- **It is slow.** SQLite waits for each call before it makes the next, a small transaction is dozens of calls, and each waits for the hosts to agree and again for its answer to be confirmed. This suits a database that must outlive any one host and is not busy: configuration, keys, accounts, an audit trail.
- **It is slower still with a host gone.** While no more than t are, each agreement waits as long as an honest host's message could take to arrive before it goes on without it. A process that sets a busy timeout is measuring time, and there will be more of it.
- **A host cut off for a moment** catches up by itself, within the retention the operator gave the chain. **One that crashed, or where t is not 0 was away longer,** is out until the next chain, and starts that one with a fresh copy.
- **Applications on a lost host are lost with it.** If its seat has ended, or stopped because its copy is damaged, they see a dead disk: every call is an error, and is until they are started again with a new seat there. If it is cut off, or was for too long to catch up, they wait, with no limit, because a seat that is cut off cannot know it. A busy timeout does not end that wait. The operator does, by interrupting the seat twice, the second as soon as it says it has the first. The first frees them, but also asks for the chain's end, and that counts if the host is heard from again before the second, which makes the seat leave. The host is then gone until the next chain.
- **A commit cut short leaves a question,** as when a disk fails on one host. If the seat stops, the chain ends, or its host loses its locks, while `COMMIT` is under way, the application has an error, and must look to know if the commit was made.
- **More than t hosts damaged is past what it promises.** It may stop, or, if enough are damaged alike, go on with them.
- **Room is yours to provide, on every host for all of them.** Every seat holds a full copy of the files, and opens a file for each open of it by a program on any host. So a host's limit on open files (`ulimit -n`, where the seat is started) has to cover the programs of all the hosts together, their journals with their databases, and a connection for each program of its own. A host that runs out of disk or open files where the others did not has a different answer from theirs, and its seat stops. Hosts that all have the same low limit can stop one after another, until too few are left to go on.

## Using it from an application

A database is named with one of SQLite's [URI file names](https://sqlite.org/uri.html), which says the VFS and, as its parameter, the socket of this host's seat:

```
file:db?vfs=acvfs&socket=/run/its.sock
```

The VFS is a SQLite extension like those in SQLite's own `ext/misc`, and SQLite is given it in either of the usual ways. The head of [`acvfs.c`](acvfs.c) has the commands.

- **Loaded.** `sqlite3_load_extension` loads `acvfs.so`, which `make` builds, on any connection, and it stays. The program's SQLite need not be the one built here.
- **Linked in.** Compile SQLite with its option `-DSQLITE_EXTRA_INIT=sqlite3_register_acvfs`, and it registers the VFS as it starts. An application that takes a URI for its database's name then needs no change at all. The `sqlite3` that `make` builds is SQLite's own shell done this way. A file it is given in the ordinary way it opens as any `sqlite3` does.

What to know when using it:

- A database's name in the URI is a plain file name, with no directory in it, since every host must have the same names and journals record them.
- URI file names are off in SQLite unless they are asked for: `SQLITE_OPEN_URI` in `sqlite3_open_v2`, or `-DSQLITE_USE_URI=1` when SQLite is compiled. While they are off, that name is taken as it stands for a file on this host.
- A name that does not say `vfs=acvfs` is a file of this host's own. But `ATTACH` uses the VFS of the connection's main database unless told another, so there `ATTACH 'db2'` is the seats' `db2`, and one of the host's own is `ATTACH 'file:/its/path?vfs=unix'`. A process's unnamed temporary files stay on its own host.
- **In a transaction that writes two or more databases, those and the connection's main database must all be the seats', or all the host's own.** A main database of `:memory:` is not the seats'. `BEGIN IMMEDIATE` and `BEGIN EXCLUSIVE` count as writing every database attached. Temporary tables never count. In a transaction begun any other way, reading them is fine. A connection with only one kind open keeps to this by itself. SQLite makes such a commit whole with one more file, a super-journal, that every database's journal names. It puts that beside the main database, even one the transaction does not change, and here each VFS would look for it where the other did not put it. If the process ends in the middle, or its host is left out of a link, one database may keep the change and the other not. Where the main database is the host's own it is worse: a database of the seats' may then not open again on any host. SQLite says nothing when it is done. Two of the seats' databases, under a main database that is theirs too, are whole together, but not in WAL mode or with `PRAGMA synchronous=OFF`. SQLite then makes no super-journal, and a host left out of one link is enough to leave one with the change and the other without, alike at every host.
- A process has one seat. Once a URI has named its socket, others may leave `socket=` out. A different one is refused, `SQLITE_CANTOPEN`, because SQLite gives a VFS the parameters only where it opens a database or its journal, and asks it to delete a file by the name alone.
- This is a version 1 VFS, one without shared memory. A database in WAL mode is used as SQLite's documentation says for those: `PRAGMA locking_mode=EXCLUSIVE` before its first use. Without that it cannot be opened.
- **Keep the journal in a file.** With `PRAGMA journal_mode` MEMORY or OFF, a process that is killed in the middle of a write can leave the database half written, as on one host. Here a host left out of one link is enough: the process has lost its lock and can no longer undo what it wrote. Every copy is then damaged alike, so comparing them finds nothing. The default, DELETE, is safe, and so are TRUNCATE and PERSIST.
- **A connection opened read-only cannot undo a write left half made.** It has the error `SQLITE_READONLY_ROLLBACK`, at every host, until a connection that can write next uses the database. On one host that takes a crash. Here it takes a host left out of one link, so where some programs only read, have one that can write come by, or open them all to write.
- In the exclusive locking mode, whatever the journal, SQLite keeps its lock between transactions and may answer a read from its cache with no call to any VFS. So a process whose host was left out of a link, and has lost the lock, can go on reading what was so before another host's commit. Its writes are refused, and any read that needs the file, until it closes the database and opens it again, since in that mode SQLite does not unlock when a transaction ends. **Close it at the first `SQLITE_IOERR`:** a read that the cache can answer still succeeds after one, with what is old. One host has a small form of this: a process that is being killed may still get the result of a read out to a socket, just after the system has dropped its lock and another process has taken it and made a change. Here that moment is stretched, and lasts until the process closes the database. In the normal mode every transaction takes its lock anew, so an old read goes no further than the transaction it is in. Where that longer moment would do harm, use the normal mode.
- A process may fork, and the child may use SQLite as it could on one host: with connections of its own, opened after the fork.
- Whoever can connect to the socket can read and write the files. Guard it with the permissions of the directory it is in, which cannot be the one that holds the files.
- Do not open a seat's files with anything else while the seat runs. If something does change them there, that seat stops when it reads what the others did not, or at t = 0 every seat does, but damage nobody reads is not noticed until the next start.

### An example: a core of Fossil servers

[Fossil](https://fossil-scm.org) is the version control system SQLite's own developers wrote and use, and a repository is one SQLite database. Its shape is why this is two programs, a VFS and a seat. Every command is a new process, a server forks one for each request, and that one may fork another to tidy up after it. None of them lives long enough to be a member of a chain, so the seat is, and they are its processes.

That suggests a **core**: a few hosts, each with a seat and a `fossil server` on the one replicated repository. Everyone else has the Fossil they always had, with a clone of their own, and syncs with any of the core. What is pushed to one server is in the repository at all of them when the push is done, so there is no main server to lose and no mirror to be behind.

It differs from what Fossil does already. Clones that sync with each other come to have the same check-ins in time, but each is a database of its own, with its own users and settings, and a moment when it has not yet heard of another's check-in. A core is one database: what one of its servers has accepted, the next request at any of them finds. Fossil's way needs no agreement, works with every other host out of reach, and is right for a developer's clone. The core is for the place they all meet.

What to know before trying it:

- **Only the servers use this VFS.** A check-out opened directly on the core's repository would be wrong, not only slow: a check-in writes to the repository and to the check-out's database in one transaction, which is the case warned of above. Work in a clone, and sync.
- **A client trusts the server it syncs with,** as Fossil's always have. The core keeps its servers' repositories alike. What one server tells a client is still one host's word.
- **It is slow, and with a host gone it may be too slow for Fossil's clients.** A request makes many calls, each of them agreed on. Tried with four seats on one computer, clones, check-ins and syncs by stock Fossil through different servers worked. With one seat killed the others went on agreeing, but each agreement waited for the missing one, and a client gave up on its sync before the reply came: it waits a fixed time for one. So do not leave a core short of a host. End the chain, and deal the hosts that remain.
- **The repository stays out of WAL mode,** since a server is many processes.
- **Fossil does not take a URI for a repository's name today.** It looks for a file by that name first. Past that check, its server needs only its SQLite compiled with this VFS linked in, as above, and with `-DSQLITE_USE_URI=1`. That is Fossil's to change, and nothing of Fossil is in this repository.

## Running it

A deployment is one seat on each host, `svacseat`, and a dealer, agreementChain's own example `acDealer`. The dealer hands out the keys at the start of a chain and exits. It is on no path that a call takes.

### Try it on one host

Five terminals and a Bourne shell. In the first:

```
make
../../acSize -W 100000000 -u 4200 4 1 > sz
../../acDealer $(sed -n 's/^declare: //p' sz)
```

`acSize`, also agreementChain's, measures the host and prints what the chain should be told of it, and the dealer prints four keys. In each of the other four, with its own number in place of 0, start a seat and paste in one of the keys:

```
mkdir d0
./svacseat 127.0.0.1:43000 d0 s0
```

When all four say "the go", the first terminal is free. Write at one seat and read at another:

```
./sqlite3 'file:db?vfs=acvfs&socket=s0' "CREATE TABLE t(x); INSERT INTO t VALUES(1)"
./sqlite3 'file:db?vfs=acvfs&socket=s3' "SELECT x FROM t"
```

Ctrl-C at each seat asks for the end, and afterward the files in `d0` to `d3` are the same. Kill one instead, with `kill -9`, and the other three go on.

### On several hosts

It is the same, with a seat started on each host by whoever runs that host. The dealer is given a file that says what address each seat listens on and where the others reach it, two lines a seat:

```
bind 0 :43001
reach 0 192.168.1.10:43001
```

```
../../acDealer -o net.cfg -W ... 4 1
./svacseat dealer.host:43000 /its/dir /run/its.sock
```

The seats talk to each other over UDP, and reach the dealer over TCP. A seat's key is the first line of its standard input, as the dealer printed it. Never put it on a command line. The head of [`dealer.c`](../dealer.c) has the rest, for hosts behind address translation among other things.

### Sizing

How long an agreement waits, and how much bandwidth a host may use, follow from the slowest host and the network between them. Do not guess them. Run this on every host, with your own network's bandwidth, round trip and loss, and for the n and t you will deal:

```
../../acSize -W 10000000 -P 40 -D 1 -u 4200 4 1
```

`-u` is the length of the messages to size for: a database page and a little more. Run it on every host a second time at the least `-W` any of them printed, then combine the `declare:` lines into the one the dealer is given. agreementChain's README says how, under "Combining the hosts", and says there what to put for `-R`: the line printed keeps the least that a host can need to come back, a single record, and more of it buys a longer absence. Size again when the hosts, the network, n or t change, and not otherwise.

### Starting

**All n seats must start with the same files, or none starts.** A seat that starts with a different copy is a fault spent before the first link, while the operator is standing there able to mend it. Each seat hashes its directory, the dealer carries the hashes round, and if they differ every seat says which are alike and exits. The hosts may run different systems. (A copy by `sqlite3_rsync` differs in a few counters in the database's header. The hash passes over those, and each seat sets them alike as the chain starts.)

For a first start, make one copy from any database, then the others from that:

```
./sqlite3 old "VACUUM INTO 'd0/db'"
cd d0 && ../sqlite3_rsync db user@host:/its/dir/db --exe /path/there/sqlite3_rsync
```

Here `user` is the one the seat there runs as, the directory exists, and `--exe` says where that host has the copier. `sqlite3_rsync` is SQLite's own, built here. It sends only what differs, so it is also the way to bring back a host that was lost.

**When the copies differ,** or may:

1. End every program that uses the files.
2. Bring the whole directory of every host of the last chain to one host you trust, each into a directory of its own, and leave the originals as they are. The rest is done on these. Leave out a copy that was made since that chain ended or stopped: it says only what its source does.
3. Run `PRAGMA integrity_check` on every database, with `sqlite3` run *in* that database's directory. This reads it, and so undoes a write left half made. Run from anywhere else, SQLite may not find the super-journal of a commit in two databases. It then takes that commit as finished, leaves it half made, and says nothing.
4. Compare the hosts, and choose one whose databases all passed. Good copies can differ in unused pages, so compare what `.sha3sum --schema` in `sqlite3` prints for each database, not the files. Take all of its databases or none, since one from another host could hold half of a commit that wrote both. Where more than t hosts have them all alike, t being the last chain's, one of those is a correct seat's, so they are true. They may still be old, and lack a commit that a program was told was made. So look for later work at any other host whose databases all pass the check. But nothing vouches for it, and the check does not find every damage, such as a value changed: keep it only if you trust that host and its disk. Of those you could keep, keep the one with the latest work. If no more than t are alike, or t is 0, nothing vouches for any, and to keep one is to trust its host and its disk.
5. Empty every host's directory, copy the kept databases into it, and nothing else, and deal again.

**If a host cannot be mended, leave it out.** With no more than t gone, end the last chain at the others, as below. With more, act as under "With more than t hosts gone". Then deal the others as a chain of their own, `3 0` in place of `4 1`, sized for that, with its lines gone from the dealer's file and the seats left numbered from 0 again. A chain has at least three seats, so with only two hosts left, put another in the lost one's place first. Three seats at t = 0 are faster than four at t = 1 with one missing. Neither can lose another, and the four wait out the missing one at every agreement. So add the fourth when it is back. And at t = 0 there is no protection from a host that is damaged or taken over: one can stop the others, or make their copies differ.

### Ending, and changing the hosts

End the programs that use the files, where you can. Then interrupt each seat once, with Ctrl-C or `kill`. Any processes left are cut off, and what they left open is closed. The chain ends at one link, the same everywhere, once enough seats have asked. All of them asking makes it sure, and fewer can be enough. Every seat that reaches that end has made the same calls, and its files are the same unless something damaged them. A seat stays a while after the last link, for any that are behind, and then exits: let it. But when some have exited and others do not follow, those may be behind with too few left to carry them, and then they never exit: interrupt them again, and if the copies differ, do as above. A second interrupt leaves without the end: to the others it is one more silent host, and its copy may be behind. To start again, start the dealer and the seats as before, with the same line and new keys.

**A host is lost while the chain runs.** Its seat says that it stopped, or says nothing, and the others go on while no more than t are gone. So do not leave it long. When it is mended or replaced, end the chain at the others, wait until their seats have exited, and interrupt its own twice if that still runs. Then copy each database to it with `sqlite3_rsync`, run *in* the directory of a host that reached the end, for the reason in step 3 above, and deal again. If the copies differ then, as they can for a write cut off at the end or a journal left behind, do as when the copies differ. The hosts in a chain are fixed when it is dealt, so adding one is the same: end the chain, copy, deal.

**With more than t hosts gone,** no matter how, nothing more is agreed. (At t = 0 that is any host.) The rest go on trying, forever, since they cannot tell a slow host from a lost one. Only two things end that. Either t or fewer are gone again, and it goes on from where it was, or you decide to act. A seat interrupted twice does not come back, so decide first. To act:

1. Before you stop anything, make sure that fewer than n - t of its seats could still be running once you have. Count every host you cannot reach and do not know to be off, and up to t of those you will stop, since one that was taken over can say it left and go on. On the side of a broken network that has too few, nothing is agreed, while the other side may go on, and to deal again then makes two databases of one. One operator decides this for all the hosts: with one on each side, both could pass this count, and both deal.
2. Interrupt each seat twice.
3. Do as when the copies differ. A host out of reach may hold a commit that the others lack, and that commit is lost.

## Building

This directory comes with agreementChain. Clone that and the repositories it needs side by side, as [its README](../../README.md) lists, and run what follows here. What is theirs is built where it is, under their own names, and used from there.

SQLite is not in this repository. Get the release you want to use:

1. From <https://sqlite.org/download.html>, take two files of the same release: `sqlite-amalgamation-NNNNNNN.zip` and `sqlite-src-NNNNNNN.zip`. The first is SQLite and its shell. The second has the source of `sqlite3_rsync`, which the first does not.
2. Unzip both in this directory. Each makes a directory of its own name.
3. Set `SQLITE`, near the top of the [`Makefile`](Makefile), to that number, the release as sqlite.org writes it in file names. 3550000 is 3.55.0, the release this was tested with.

To change to another release later, do the same, then `make clobber` before `make`, and run the tests.

```
make              # the seat, the VFS, SQLite's sqlite3 and sqlite3_rsync, and in agreementChain its dealer and sizing
make check        # this code over a stand-in for the chain
make check_long   # the same and much longer, with a crash at every call of a commit
make check_real   # four seats on the real chain, on this host: it waits out seats that are gone
make clobber      # remove what make built here; the other repositories keep what it built there
```

The tests take SQLite, its "unix" VFS and agreementChain as given. What they judge is what is added here: that every seat makes the same calls and has the same files, that a lock ends when it should and not before, and that a damaged copy stops its seat and no other.

The head comments of [`acseat.c`](acseat.c), [`acvfs.c`](acvfs.c) and [`svacseat.c`](svacseat.c) say why each is as it is.

LGPLv3, as agreementChain is: [`COPYING.LESSER`](../../COPYING.LESSER), the additional permissions on the GPLv3 in [`COPYING`](../../COPYING).
