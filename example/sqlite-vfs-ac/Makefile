CFLAGS = -I. -Os -g
# the SQLite release, as sqlite.org names its files: sqlite-amalgamation- and
# sqlite-src- followed by this, each unzipped here
SQLITE = 3550000
SQL = sqlite-amalgamation-$(SQLITE)
SQLSRC = sqlite-src-$(SQLITE)
# two of the options SQLite recommends.  The second leaves the "unix" VFS with
# no xCurrentTime, as an application's own SQLite may; the shell is without it
SQLFLAGS = -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_DEPRECATED
# what SQLite binds
LIBS = -lpthread -ldl -lm
# agreementChain, whose example this is, and the repositories cloned beside
# it; an object of theirs not yet built is made from its source by make's
# built-in rule, and what is agreementChain's by its own Makefile
AC = ../..
ABAP = ../../../asynchronousByzantineAgreementProtocols
RSEC = ../../../ReedSolomonErasureCoding
SSS = ../../../ShamirSecretSharing
MLS = ../../../MerkleLamportSignature
HUF = ../../../canonicalHuffman
RMD128 = ../../../rmd128
RMD160 = ../../../rmd160
SHA256 = ../../../sha256
SHA3 = ../../../sha3
INC = -I$(SQL) -I$(AC) -I$(SHA256) -I$(RMD128)
# the hash suites a seat is dealt, and with them all that ac.o binds
HASHOBJ = $(RMD128)/rmd128.o $(SHA256)/sha256.o
SEATOBJ = $(AC)/rsecFrm.o $(AC)/halfsiphash.o $(ABAP)/bkr94acs.o $(ABAP)/bracha87Fig1.o $(RSEC)/rsec.o \
 $(RSEC)/rsecMk.o $(SSS)/sss.o $(SSS)/sssMk.o $(MLS)/mls.o $(HUF)/huf.o $(HASHOBJ)

# a deployment: agreementChain's dealer, once, and its sizing, on each host;
# a seat on each host, and the shell and the copier on any
all: $(AC)/acDealer $(AC)/acSize svacseat acvfs.so sqlite3 sqlite3_rsync

clean:
	rm -f acseat.o acvfs.o sqlite3.o

clobber: clean
	rm -f svacseat acvfs.so sqlite3 sqlite3_rsync fake scenes sql bad

svacseat: svacseat.c acseat.h acseat.o sqlite3.o $(AC)/ac.h $(AC)/ac.o $(SEATOBJ)
	$(CC) $(CFLAGS) $(INC) -o svacseat svacseat.c acseat.o sqlite3.o $(AC)/ac.o $(SEATOBJ) $(LIBS)

# SQLite's shell as SQLite says to compile it, and with its own option for an
# extension linked in: there a URI may name this VFS.  All else is stock
sqlite3: $(SQL)/shell.c $(SQL)/sqlite3.c $(SQL)/sqlite3.h acvfs.o
	$(CC) -Os -g -DSQLITE_EXTRA_INIT=sqlite3_register_acvfs -I$(SQL) -o sqlite3 $(SQL)/shell.c $(SQL)/sqlite3.c acvfs.o $(LIBS)

sqlite3.o: $(SQL)/sqlite3.c $(SQL)/sqlite3.h
	$(CC) -Os -g $(SQLFLAGS) -c $(SQL)/sqlite3.c

# SQLite's copier, unchanged, for the copies a deal starts from
sqlite3_rsync: $(SQLSRC)/tool/sqlite3_rsync.c $(SQL)/sqlite3.c
	$(CC) -Os -g $(SQLFLAGS) -DSQLITE_ENABLE_DBPAGE_VTAB -I$(SQL) -o sqlite3_rsync \
	 $(SQLSRC)/tool/sqlite3_rsync.c $(SQL)/sqlite3.c $(LIBS)

# the VFS, a SQLite extension: linked in, or loaded by any SQLite
acvfs.o: acvfs.c accall.h $(SQL)/sqlite3.h
	$(CC) $(CFLAGS) $(INC) -DSQLITE_ACVFS_STATIC -c acvfs.c

acvfs.so: acvfs.c accall.h $(SQL)/sqlite3ext.h
	$(CC) $(CFLAGS) $(INC) -fPIC -shared -o acvfs.so acvfs.c

acseat.o: acseat.c acseat.h accall.h $(AC)/ac.h $(SQL)/sqlite3.h
	$(CC) $(CFLAGS) $(INC) -c acseat.c

# agreementChain's
$(AC)/ac.o: $(AC)/ac.c $(AC)/ac.h
	cd $(AC) && $(MAKE) ac.o

$(AC)/rsecFrm.o: $(AC)/rsecFrm.c $(AC)/rsecFrm.h
	cd $(AC) && $(MAKE) rsecFrm.o

$(AC)/halfsiphash.o: $(AC)/halfsiphash.c $(AC)/halfsiphash.h
	cd $(AC) && $(MAKE) halfsiphash.o

$(AC)/acfake.o: $(AC)/acfake.c $(AC)/acfake.h $(AC)/ac.h
	cd $(AC) && $(MAKE) acfake.o

$(AC)/acDealer: $(AC)/example/dealer.c $(AC)/ac.o $(SEATOBJ)
	cd $(AC) && $(MAKE) acDealer

$(AC)/acSize: $(AC)/acSize.c $(AC)/ac.o $(SEATOBJ) $(RMD160)/rmd160.o $(SHA3)/sha3256.o $(SHA3)/sha3512.o
	cd $(AC) && $(MAKE) acSize

fake: test/fake.c acseat.o $(AC)/acfake.o $(HASHOBJ) sqlite3.o
	$(CC) $(CFLAGS) $(INC) -o fake test/fake.c acseat.o $(AC)/acfake.o $(HASHOBJ) sqlite3.o $(LIBS)

scenes: test/scenes.c test/drive.h acvfs.o sqlite3.o
	$(CC) $(CFLAGS) $(INC) -o scenes test/scenes.c acvfs.o sqlite3.o $(LIBS)

sql: test/sql.c test/drive.h acvfs.o sqlite3.o
	$(CC) $(CFLAGS) $(INC) -o sql test/sql.c acvfs.o sqlite3.o $(LIBS)

# the seat's own source is in it
bad: test/bad.c acseat.c acseat.h accall.h $(AC)/acfake.o $(HASHOBJ) sqlite3.o
	$(CC) $(CFLAGS) $(INC) -o bad test/bad.c $(AC)/acfake.o $(HASHOBJ) sqlite3.o $(LIBS)

# a kill and a cut at some of a commit's calls; then, many times longer, at
# every one, with more seeds
check: fake scenes sql bad acvfs.so sqlite3
	sh test/check.sh short

check_long: fake scenes sql bad acvfs.so sqlite3
	sh test/check.sh long

# svacseat on the real chain, four seats on the loopback: what the fake does
# not have, the start, the stop, the end and the loop, and each way a lock
# is lost once.  With a seat gone every position takes its patience
check_real: $(AC)/acDealer $(AC)/acSize svacseat sqlite3_rsync sql
	sh test/real.sh 3500 diff:delete:1:30 other:delete:0 other:delete:1 gone:delete:2 away:delete:0 hurt:delete:2:1 \
	 end:delete:0 three:delete
	sh test/real.sh 1500 wal:wal:0 wal:wal:1 gone2:delete:12

.PHONY: all clean clobber check check_long check_real
