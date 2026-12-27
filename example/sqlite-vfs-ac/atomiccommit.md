# Atomic Commit On Several Hosts

This is a companion to [Atomic Commit In SQLite](https://sqlite.org/atomiccommit.html), for readers who know SQLite and not this program. It is not a document of the SQLite project. Where it uses that article's section numbers it says only what is different when the database is on several hosts, and where a section is missing nothing is. Sections 1.1 to 1.4 and 9.6 to 9.9 are its own. Read that article first, or beside this one.

As that article does, this one describes rollback mode. WAL mode is in section 7.2.

## 1. Introduction

SQLite makes the changes of a transaction appear to happen all at once or not at all, even if the program, the operating system or the power fails in the middle. It does this for processes on one host that share one database file. With sqlite-vfs-ac, processes on several hosts share a database in the same way, each host has a whole copy of it, and some of the hosts can be lost.

### 1.1. Why The Network Is Under SQLite

SQLite's own advice, in [SQLite Over a Network](https://sqlite.org/useovernet.html), is to put the network between the application and SQLite, where the least traffic crosses it. That is good advice for an application not yet written. Followed for one that exists, it means changing the application: it no longer calls SQLite, it calls a server. [Bedrock](https://bedrockdb.com), [dqlite](https://canonical.com/dqlite) and [rqlite](https://rqlite.io) are built that way. Each has SQLite inside it, and an application reaches it through a protocol or a client library.

sqlite-vfs-ac puts the network under SQLite, so that the application need not change. It calls the same SQLite library, in its own process, with the same statements and transactions, and with SQL functions and virtual tables of its own. The cost is the one that advice warns of: far more crosses the network, and it is slow.

What is left for the application to do:

- Name a shared database with a [URI file name](https://sqlite.org/uri.html): `file:db?vfs=acvfs&socket=/run/its.sock`. The name in it is a plain one, with no directory. Any other database is one of the host's own, but for `ATTACH`, which uses the VFS of the connection's main database unless told another. Under a shared one, one of the host's own is `ATTACH 'file:/its/path?vfs=unix'`. A transaction that writes two or more databases must have them, and the connection's main database, all of one kind: section 5 of that article puts the super-journal beside the main database, and both kinds would have to find it there. `BEGIN IMMEDIATE` and `BEGIN EXCLUSIVE` count as writing every database attached. Temporary tables never count.
- Use a SQLite that has the "acvfs" VFS. It is an extension, loaded with `sqlite3_load_extension()`, or linked in with SQLite's compile-time option `SQLITE_EXTRA_INIT`, which takes no call in the application.
- Keep SQLite's defaults for `journal_mode` and `synchronous`, or know what a change gives up. What on one host takes a crash to do harm, here can take only a host left out (sections 5 and 7.6).
- Use WAL mode, if it does, only with `PRAGMA locking_mode=EXCLUSIVE`, which lets one connection at a time, on all the hosts, use the database. Close the database at the first `SQLITE_IOERR` (section 7.2).
- Expect that a transaction can fail with `SQLITE_IOERR`, that `SQLITE_BUSY` can take longer to clear, and that a call can wait as long as its host is cut off (section 9.7). In the normal locking mode, an application that already handles the first two needs little new for them. A busy timeout may have to be longer, and an `SQLITE_IOERR` for a lost lock is had by every connection of the process until each that lost one has ended its transaction, or in exclusive locking mode closed its database.

### 1.2. It Is Not A Network Filesystem

That same page warns of two other things: a network filesystem may not lock correctly, and may not sync when it says it has. Neither is relied on here. Every host locks, writes and syncs files on its own disk, through the operating system it runs on. What crosses the network is the agreement on which calls are made, and in what order.

### 1.3. One Host

This is SQLite as it comes. Each process has its own copy of the library. The processes share a database because the operating system under them gives their calls one order, keeps one set of locks, and holds one file.

```
+---------------+  +---------------+  +---------------+
| process 1     |  | process 2     |  | process 3     |
|  application  |  |  application  |  |  application  |
|  SQLite       |  |  SQLite       |  |  SQLite       |
|  "unix" VFS   |  |  "unix" VFS   |  |  "unix" VFS   |
+-------+-------+  +-------+-------+  +-------+-------+
        |                  |                  |
+-------+------------------+------------------+-------+
| operating system:  the locks, the disk cache        |
+--------------------------+--------------------------+
                           |
+--------------------------+--------------------------+
| disk:  db  db-journal                               |
+-----------------------------------------------------+
```

### 1.4. Several Hosts

```
        host 0                    host 1                   host n-1
+-------------------+     +-------------------+     +-------------------+
| processes         |     | processes         |     | processes         |
|  application      |     |  application      |     |  application      |
|  SQLite           |     |  SQLite           |     |  SQLite           |
|  "acvfs" VFS      |     |  "acvfs" VFS      |     |  "acvfs" VFS      |
+---------+---------+     +---------+---------+     +---------+---------+
          |                         |                         |
+---------+---------+     +---------+---------+     +---------+---------+
| seat, one process | <-> | seat, one process | <-> | seat, one process |
|  "unix" VFS       |     |  "unix" VFS       |     |  "unix" VFS       |
+---------+---------+     +---------+---------+     +---------+---------+
          |                         |                         |
+---------+---------+     +---------+---------+     +---------+---------+
| operating system  |     | operating system  |     | operating system  |
+---------+---------+     +---------+---------+     +---------+---------+
          |                         |                         |
+---------+---------+     +---------+---------+     +---------+---------+
| disk: db          |     | disk: db          |     | disk: db          |
|       db-journal  |     |       db-journal  |     |       db-journal  |
+-------------------+     +-------------------+     +-------------------+
```

The "unix" VFS has moved out of the application's process and into a **seat**, one long-running process on each host. In its place is a VFS that does no file work. When SQLite calls it, to read or write or lock, it hands the call to the seat on its host and waits. Temporary files with no name are the exception: they stay with the process, on its own host.

A seat keeps the files in one directory on its host, and a database's plain name means a file there. The seats start only if all of them have the same files. [`README.md`](README.md) says how to give a database to every host.

The seats agree on one order for all the calls of all the processes on all the hosts. Then every seat makes every call, in that order, on its own copy of the files. The copies start alike and are given the same calls, so they stay alike, and each call has the same answer everywhere. The process is given the answer its own seat had, once enough seats are known to have had the same one.

There are **n** hosts, and up to **t** of them may be lost, where n is more than three times t: four hosts can lose one, seven can lose two. A host is lost if it crashes, is cut off by the network, or has a copy of the files that is no longer the same as the others'. The rest go on without it. (Where t is 0, as with three hosts, none may be lost: the others wait for one that is cut off, and all stop at a difference.) A host may also be **left out** of an agreement only because it was slow. It then catches up by itself, if it was not away longer than the others keep what it missed, but its processes have lost any locks they held (section 3.2).

How the seats agree is the work of [agreementChain](../../README.md), and nothing below depends on knowing how.

## 2. Hardware Assumptions

Everything SQLite assumes of a disk and an operating system is still assumed, of each host separately. Nothing here makes a disk that ignores a sync safe on that host.

What is new is that the assumptions may fail on up to t hosts. A disk that loses a write, returns the wrong bytes or stops working gives a different answer from the others' when a call meets the damage. SQLite "does not add any redundancy to the database file for the purpose of detecting corruption or I/O errors". Here the other hosts' copies are that redundancy: the seats compare the answers of every call, reads included, and one whose answers differ stops. A process acts only on an answer that more than t seats had alike.

SQLite asks its VFS for the sector size and for what the device promises. The hosts' disks may not be the same, so the answers here are constants. They claim powersafe overwrite, as the "unix" VFS does by default, and with it SQLite does not use the sector size. Atomic writes and safe append are never claimed.

## 3. Single File Commit

These are the calls SQLite makes for one `UPDATE` of one row, in a small database, from the read lock on. They are from a seat's log. Every seat's log had the same lines. The process was on one of the hosts, and every host made all of these calls.

| Section | Step | Calls |
|---|---|---|
| 3.2 | Acquiring a read lock | `xLock` SHARED, then `xAccess` to look for a journal |
| 3.3 | Reading | `xRead` of the change counter, `xAccess`, `xFileSize`, and `xRead` of any page not in the cache |
| 3.4 | Obtaining a reserved lock | `xLock` RESERVED |
| 3.5 | Creating the rollback journal | `xOpen` of `db-journal`, and an `xWrite` for each part of it |
| 3.6 | Changing pages in user space | none |
| 3.8 | Obtaining an exclusive lock | `xLock` EXCLUSIVE |
| 3.7 | Flushing the journal | `xWrite` of the last page to go in it (the first page of the database, for its change counter), a short `xRead` at its end, `xSync`, `xWrite` of the page count in its header, `xSync` |
| 3.9 | Writing the database | an `xWrite` for each page |
| 3.10 | Flushing the database | `xSync` |
| 3.11 | Deleting the journal | `xClose`, `xDelete` |
| 3.12 | Releasing the lock | `xUnlock` SHARED, `xUnlock` NONE |

(The current release of SQLite takes the exclusive lock before it flushes the journal. The article has them the other way about. It makes no difference here.)

### 3.1. Initial State

Each host has its own disk and its own disk cache. The user space, on the left in that article's pictures, is in one process on one host. The other two columns are on every host.

### 3.2. Acquiring A Read Lock

The lock is taken at every host, for that one process, by each host's own operating system. Whether it can be had is decided there, by the "unix" VFS, exactly as on one host. Every host decides alike, because every host makes the same lock calls in the same order. So a process on one host that holds a SHARED lock keeps a process on another from writing.

On one host "the lock will vanish if the process that created the lock exits". That is still so. When a process ends, the files it had open are closed at every host, at one place in the order.

**There is one more way for a lock to vanish: its host is left out.** The others cannot tell a host that has crashed from one that is only slow, and a lock that waited for it could wait forever. So whenever the seats agree on something without some host, even once, the locks of every process on that host are released, at every host, at that same point in the order.

The process that held the lock may be running still, and believe it holds it. If it were let write, it could write over the work of whoever holds the lock now. So its next call, but to let the lock go, fails with `SQLITE_IOERR`, and so does every other it makes, on any of the seats' files, until it has unlocked or closed each file whose lock it lost. In the normal locking mode SQLite does that by itself when it ends the transaction, and the application can start another. A transaction that wrote nothing to them may make no other call. It ends with no error, and what it read was so when it began (in exclusive locking mode it may be older, section 7.2), but it did not keep others from writing. In exclusive locking mode SQLite does not unlock at the end of a transaction (section 7.2).

```
order   a process on host 0                 a process on host 1
  |
  |     xLock EXCLUSIVE    SQLITE_OK
  |     xWrite db          SQLITE_OK        xLock SHARED     SQLITE_BUSY
  |
  |     - - - host 0 is left out: every host releases its locks - - -
  |
  |                                         xLock SHARED     SQLITE_OK
  |                                         xAccess          a journal: is it hot?
  |                                         xLock EXCLUSIVE  SQLITE_OK
  |                                         ... rolls back, as in section 4 ...
  |     - - - host 0 is heard from again, and makes all of the above - - -
  |
  |     xWrite db          SQLITE_IOERR
  |     xUnlock NONE       SQLITE_OK
  v
```

### 3.3. Reading Information Out Of The Database

A read is agreed on like a write. The page is read at every host, and the process is given the bytes its own host had, once they are known to be right. Nothing is answered from the local copy alone: that copy may not yet have had a write the others have, or may be damaged.

### 3.5. Creating A Rollback Journal File

The journal is made at every host, so any of them has what is needed to undo the transaction. This is why the host that was writing can be lost.

### 3.6. Changing Database Pages In User Space

This is in one process, and no other host sees it. SQL is run once, on the host where it was asked for. `random()`, the time and an application's own functions need not give the same result on another host, because no other host runs them. What crosses the network is the calls SQLite makes of its VFS, the writes of the changed pages among them.

### 3.7. Flushing The Rollback Journal File To Mass Storage

Each host flushes its own disk. The process waits for its own host to have done so, and until enough others are known to have as well. The same is so of the flush in section 3.10.

### 3.11. Deleting The Rollback Journal

This is still the instant where the transaction commits. The deletion has one place in the order of calls, the same at every host. From the exclusive lock until then, a process on any host finds the database locked. Once SQLite has released the lock, a process on any host finds the transaction complete. There is no point in the order at which it has committed on some hosts and not on others.

There is a moment in which one host has made that call and another has not yet come to it. It cannot be seen, because a process on the slower host is given no answer from beyond the point its host has reached.

With `PRAGMA journal_mode=TRUNCATE` or `PERSIST` the instant is the truncation, or the write of zeros over the header, and the same is true of it.

## 4. Rollback

### 4.1. When Something Goes Wrong...

That article cuts the power to the computer. On several hosts there are more cases.

- **The process ends,** and its host does not. This is as on one host. Its locks are released and its journal is left behind, at every host.
- **Its host is lost, or only left out,** in the middle of a commit. To the others this is the same: the locks are released and the journal is left behind. They have all of it, and need nothing from the lost host.
- **Another host is lost.** Where t is not 0 the commit goes on. That host's files are left wherever they were. If it was cut off for a moment, it catches up. If it crashed, or was away too long, it is out until every seat is stopped and all are started again, with a new copy for it.
- **Every host loses power.** Each disk is then in one of the states that article describes, and each can be rolled back by itself, by SQLite run in that copy's own directory. (Do that in copies, and leave the files themselves as they are.) But they may not have stopped at the same call, and one may have finished a commit that another has not. The seats do not start with copies that differ. [`README.md`](README.md) says which to keep, under "When the copies differ".

### 4.2. Hot Rollback Journals

The next process to use the database, on any host, finds the journal and does the rollback. Its connection must be one that can write: a read-only one has an error until another has done it. The test for a hot journal is SQLite's own, and has the same answer everywhere.

Each of the steps in 4.3 to 4.6 is an ordinary call, made at every host. So every copy is rolled back alike, by one process, and if that process or its host is lost in the middle, the next one starts the rollback again.

## 5. Multi-file Commit

The super-journal is a file like the others, made at every host. Its random name is chosen once, by the process, and is then the same everywhere. The transaction commits when it is deleted (section 5.5), and that has one place in the order of calls, as in section 3.11.

If the host doing the commit is left out in the middle of it, SQLite's rule for each journal left behind, when its database is next used, is as on one host: it is rolled back, unless it names a super-journal that is gone. Every host has the same journals and the same super-journal or none, so every host does the same. So a transaction in several databases is atomic on several hosts for the reason it is on one: the super-journal. SQLite makes none in WAL mode or with `PRAGMA synchronous=OFF`, and then the databases can part, as on one host after a crash, but here for a host left out of one link.

The super-journal has the names of the journals in it, and they have its name in them. This is why a database's name here has no directory in it: the same bytes must name the same file on every host.

## 6. Additional Details Of The Commit Process

Nothing in this section is different from SQLite on UNIX with its defaults.

## 7. Optimizations

The optimizations that need atomic writes or safe append, 7.4 and 7.5, are never used (section 2). The others matter more here than on one host, since a call not made is one the hosts need not agree on.

### 7.1. Cache Retained Between Transactions

This works across hosts with nothing added. The change counter is in the database file, and is read under the lock, so a process finds that a process on another host has changed the database just as it would find one on its own.

### 7.2. Exclusive Access Mode

In this mode SQLite keeps its lock between transactions, and may answer a read from its cache without calling the VFS. If the host is left out, and the lock is lost, SQLite does not know until its next call. That fails, and so does every call after it, even in a new transaction, because in this mode SQLite does not unlock when a transaction ends. But a read the cache can answer makes no call. It succeeds, before that error and after it, with what was so before another host's commit. The application must close the database at the first `SQLITE_IOERR`, and open it again.

One host has a small form of this. A process that is being killed may still get the result of a read out to a socket, just after the operating system has dropped its lock and another process has made a change. Here that moment lasts until the process closes the database. In the normal mode every transaction takes its lock anew, and an old read goes no further than the transaction it is in. Where the longer moment would do harm, use the normal mode.

**WAL mode** is possible only with this one. Without it, WAL mode needs memory shared by all the processes using the database, which processes on different hosts do not have. SQLite's documentation gives the rule for a VFS without shared memory: `PRAGMA locking_mode=EXCLUSIVE` before the first use of the database. Otherwise it cannot be opened.

### 7.6. Persistent Rollback Journals

The delete, truncate and persist journal modes all work, and are tested. Memory and off keep no journal that another host's process could use, and a host left out in the middle of a write then leaves the database damaged, alike at every host. Which is faster on a disk matters little here, where the time is spent in agreeing.

## 8. Testing Atomic Commit Behavior

SQLite's crash tests are SQLite's, and are not repeated. What is tested here is what is added: a commit is interrupted at each of its calls, by killing the process and by cutting off its host, in each of the three journal modes, and in two databases at once. After each, the transaction must be there whole or not at all, and the same at every host. `make check` does this at some of the calls, and `make check_long` at all of them for one database, and through the life of the super-journal for two. Both run on a stand-in for agreementChain, with every seat on one host. `make check_real` runs a few such cases on the real one.

## 9. Things That Can Go Wrong

### 9.1. Broken Locking Implementations

Each seat's directory must be on a disk of its own host, for the reasons that article gives. Locking that is broken on one host stops its seat when a lock is answered differently there.

### 9.2. Incomplete Disk Flushes

A disk that says it has flushed and has not is found out only when the power fails. If that is one host, its copy may be damaged, and it is replaced from another before the next start. If it is every host at once, each is as that article says.

### 9.3. Partial File Deletions

This too is a matter for each host by itself.

### 9.4. Garbage Written Into Files

If some other program on one host writes into the files there, that host's seat stops when it reads what the others did not, or at t = 0 every seat does. The damage does not reach the other hosts. Damage that nobody reads is not noticed until the seats are next started, when the whole of the files is compared.

A program that writes garbage through SQLite, holding the lock, has written it on every host. SQLite cannot prevent that on one, and this does not on several.

### 9.5. Deleting Or Renaming A Hot Journal

Done by hand on one host, this is damage to one copy, as above. Done while no seat runs, it can lose what is needed to undo a commit left half made. Do not delete a journal that a stopped seat has left. `README.md` says, under "When the copies differ", how to mend what it left.

### 9.6. COMMIT Fails, And The Transaction May Have Committed

If the host is left out while `COMMIT` is under way, the application has an error. The journal may have been deleted before its host was left out, or not. The application must look in the database to know. This can happen on one host as well, if the disk fails at that moment. Here a network can cause it.

### 9.7. A Process Waits

A host that is cut off cannot know that it is, or for how long. Its processes wait until it has caught up, and a busy timeout does not end the wait. If it is not coming back, or was away longer than the others keep what it missed, whoever runs that host ends the wait by interrupting its seat twice, the second as soon as it says it has the first. That takes the host out until the next chain.

When a seat has ended or stopped, its processes have an error from every call, as they would from a disk that has failed. They must be started again themselves once there is a new seat.

### 9.8. More Than t Hosts Are Lost

Then nothing more is agreed. Those that remain go on trying, forever, since they cannot tell a slow host from a lost one, and their processes wait. Either t or fewer are gone again, and it goes on from where it was, or an operator decides to act. [`README.md`](README.md) says how, and what to be sure of first, so that there are not two databases where there was one. More than t copies damaged alike is past what is promised.

### 9.9. It Is Slow

Each call waits for the hosts to agree, and SQLite does not make the next until it has the answer. One small transaction is dozens of calls. With a host lost, and no more than t, it is slower again, since each agreement first allows that host the time in which it might have been heard from. This suits a database that must outlive any one host and is not busy.

## 10. Conclusion

Atomic commit rests on two things: calls that happen in one order, and a file that is there or is not. On one host the operating system provides them. Here the hosts agree on the first, and the second follows. The rest is SQLite's, and is not changed.

[`README.md`](README.md) says how to build this and run it, and why it is made as it is.
